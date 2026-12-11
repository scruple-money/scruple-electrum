//! In-memory mempool tracker, fee estimator, DSProof cache, and local broadcast pre-verification.
//!
//! Owned by the `syncer` builder.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use parking_lot::RwLock;
use scruple::crypto::{
    check_signature_hints_fast, validate_public_key_curve, verify_signature, CryptoError, Hash32,
};
use scruple::p2p::MAX_TX_BUMP_LEN;
use scruple::params::{
    is_supported_addr_version, NetworkParams, CONSENSUS_MIN_OUTPUT, DUST_FLOOR, MAX_BLOCK_SIZE,
    MAX_MULTISIG_KEYS, MAX_STANDARD_TX_OUTPUTS, MAX_TX_IO, MAX_TX_SIZE, MIN_RELAY_FEE_PER_BYTE,
};
use scruple::types::{
    rbf_shrink_sighash, OutPoint, RbfShrinkProof, Transaction, TxAuth, TxBump, Utxo,
    MAX_RBF_SHRINK_PROOFS,
};

use crate::error::{AppError, AppResult};
use crate::store::IndexStore;
use crate::types::{
    format_outpoint_str, parse_hash32_hex, parse_outpoint_str, DsProofInfo, FeeHistogramBin,
    MempoolItem, MempoolTxEntry, StatusHistoryItem,
};

/// Usable serialized transaction byte budget per Scruple block for fee estimation
/// (leaves headroom under `MAX_BLOCK_SIZE` = 1,000,000 B for the 85-byte header,
/// coinbase transaction, and block-packing variance).
const USABLE_BLOCK_BYTES: u64 = (MAX_BLOCK_SIZE as u64) - 50_000;

/// Maximum number of bins emitted by [`MempoolState::fee_histogram`] so large mempools
/// still yield a compact payload for mobile wallets.
const MAX_HISTOGRAM_BINS: usize = 64;

/// Result of reconciling a new mempool & DSProof snapshot against [`MempoolState`].
#[derive(Debug, Clone, Default)]
pub struct MempoolDiff {
    /// Deduplicated address hashes whose mempool state changed (added, removed, or replaced).
    pub affected_addresses: Vec<Hash32>,
    /// Newly observed 0-conf double-spend fraud proofs since the previous snapshot.
    pub new_dsproofs: Vec<DsProofInfo>,
}

#[derive(Default)]
struct MempoolInner {
    /// Live mempool transactions indexed by non-malleable `txid`.
    entries: HashMap<Hash32, MempoolTxEntry>,
    /// `addr_hash ->` sorted ascending `txid`s touching that address.
    addr_index: HashMap<Hash32, Vec<Hash32>>,
    /// `addr_hash ->` signed net unconfirmed balance delta in grains.
    addr_deltas: HashMap<Hash32, i64>,
    /// Confirmed `OutPoint` currently spent in mempool -> spending `txid`.
    spent_outpoints: HashMap<OutPoint, Hash32>,
    /// Active 0-conf double-spend proofs sorted deterministically.
    dsproofs: Vec<DsProofInfo>,
    /// Parsed `OutPoint`s targeted by active double-spend proofs (for O(1) lookup).
    dsproof_outpoints: HashSet<OutPoint>,
    /// Original and conflicting `txid`s referenced by active double-spend proofs (for O(1) lookup).
    dsproof_txids: HashSet<Hash32>,
    /// Total serialized bytes across all tracked mempool entries.
    total_bytes: usize,
}

/// Thread-safe in-memory mirror of the upstream Scruple node's mempool and active DSProofs.
pub struct MempoolState {
    inner: RwLock<MempoolInner>,
}

impl Default for MempoolState {
    fn default() -> Self {
        Self::new()
    }
}

impl MempoolState {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(MempoolInner::default()),
        }
    }

    /// Atomically replace the mempool and DSProof state with a freshly fetched snapshot,
    /// returning affected addresses and newly discovered DSProofs for push notifications.
    pub fn update_from_snapshot(
        &self,
        entries: Vec<MempoolTxEntry>,
        dsproofs: Vec<DsProofInfo>,
    ) -> MempoolDiff {
        // Build new maps off-lock to minimize write-lock hold duration.
        let mut new_entries: HashMap<Hash32, MempoolTxEntry> =
            HashMap::with_capacity(entries.len());
        let mut addr_sets: HashMap<Hash32, BTreeSet<Hash32>> = HashMap::new();
        let mut addr_deltas_i128: HashMap<Hash32, i128> = HashMap::new();
        let mut spent_outpoints: HashMap<OutPoint, Hash32> = HashMap::new();
        let mut total_bytes: usize = 0;

        for mut entry in entries {
            let txid = entry.txid;
            // Ensure affected_addresses always contains the deduplicated sorted union of
            // spent inputs, outputs, and any caller-supplied addresses.
            let mut touched: BTreeSet<Hash32> = entry.affected_addresses.iter().copied().collect();
            for u in &entry.spent_utxos {
                touched.insert(u.addr_hash);
            }
            for out in &entry.tx.outputs {
                touched.insert(out.addr_hash);
            }
            entry.affected_addresses = touched.into_iter().collect();

            // Replace if duplicate txid appeared in input Vec; we index after deduplication below.
            new_entries.insert(txid, entry);
        }

        for (&txid, entry) in &new_entries {
            total_bytes = total_bytes.saturating_add(entry.bytes);
            for op in &entry.tx.inputs {
                spent_outpoints.insert(*op, txid);
            }
            for &addr in &entry.affected_addresses {
                addr_sets.entry(addr).or_default().insert(txid);
            }
            for u in &entry.spent_utxos {
                *addr_deltas_i128.entry(u.addr_hash).or_insert(0) -= i128::from(u.amount);
            }
            for out in &entry.tx.outputs {
                *addr_deltas_i128.entry(out.addr_hash).or_insert(0) += i128::from(out.amount);
            }
        }

        let addr_index: HashMap<Hash32, Vec<Hash32>> = addr_sets
            .into_iter()
            .map(|(addr, set)| (addr, set.into_iter().collect()))
            .collect();
        let addr_deltas: HashMap<Hash32, i64> = addr_deltas_i128
            .into_iter()
            .map(|(addr, delta)| {
                let clamped = delta.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
                (addr, clamped)
            })
            .collect();

        // Deduplicate and deterministically sort DSProofs.
        let mut sorted_dsproofs = dsproofs;
        sorted_dsproofs.sort_by(|a, b| {
            a.outpoint
                .cmp(&b.outpoint)
                .then_with(|| a.original_txid.cmp(&b.original_txid))
                .then_with(|| a.conflicting_txid.cmp(&b.conflicting_txid))
        });
        sorted_dsproofs.dedup_by(|a, b| {
            a.outpoint == b.outpoint
                && a.original_txid == b.original_txid
                && a.conflicting_txid == b.conflicting_txid
        });

        let mut dsproof_outpoints = HashSet::with_capacity(sorted_dsproofs.len());
        let mut dsproof_txids = HashSet::with_capacity(sorted_dsproofs.len() * 2);
        for dsp in &sorted_dsproofs {
            if let Ok(op) = parse_outpoint_str(&dsp.outpoint) {
                dsproof_outpoints.insert(op);
            }
            if let Ok(orig) = parse_hash32_hex(&dsp.original_txid) {
                dsproof_txids.insert(orig);
            }
            if let Ok(conf) = parse_hash32_hex(&dsp.conflicting_txid) {
                dsproof_txids.insert(conf);
            }
        }

        // Compute diff & swap atomically under write lock.
        let mut guard = self.inner.write();

        let mut affected: BTreeSet<Hash32> = BTreeSet::new();
        for (txid, old_entry) in &guard.entries {
            match new_entries.get(txid) {
                None => {
                    affected.extend(old_entry.affected_addresses.iter().copied());
                }
                Some(new_entry) => {
                    if old_entry.wtxid != new_entry.wtxid
                        || old_entry.fee != new_entry.fee
                        || old_entry.spent_utxos != new_entry.spent_utxos
                    {
                        affected.extend(old_entry.affected_addresses.iter().copied());
                        affected.extend(new_entry.affected_addresses.iter().copied());
                    }
                }
            }
        }
        for (txid, new_entry) in &new_entries {
            if !guard.entries.contains_key(txid) {
                affected.extend(new_entry.affected_addresses.iter().copied());
            }
        }

        let old_dsp_keys: HashSet<(&str, &str, &str)> = guard
            .dsproofs
            .iter()
            .map(|d| {
                (
                    d.outpoint.as_str(),
                    d.original_txid.as_str(),
                    d.conflicting_txid.as_str(),
                )
            })
            .collect();
        let new_dsproofs: Vec<DsProofInfo> = sorted_dsproofs
            .iter()
            .filter(|d| {
                !old_dsp_keys.contains(&(
                    d.outpoint.as_str(),
                    d.original_txid.as_str(),
                    d.conflicting_txid.as_str(),
                ))
            })
            .cloned()
            .collect();

        guard.entries = new_entries;
        guard.addr_index = addr_index;
        guard.addr_deltas = addr_deltas;
        guard.spent_outpoints = spent_outpoints;
        guard.dsproofs = sorted_dsproofs;
        guard.dsproof_outpoints = dsproof_outpoints;
        guard.dsproof_txids = dsproof_txids;
        guard.total_bytes = total_bytes;

        MempoolDiff {
            affected_addresses: affected.into_iter().collect(),
            new_dsproofs,
        }
    }

    /// Look up a tracked mempool transaction by `txid`.
    pub fn get_tx(&self, txid: &Hash32) -> Option<MempoolTxEntry> {
        self.inner.read().entries.get(txid).cloned()
    }

    /// Check whether `txid` is currently in the tracked mempool.
    pub fn contains_tx(&self, txid: &Hash32) -> bool {
        self.inner.read().entries.contains_key(txid)
    }

    /// Return a snapshot clone of all currently tracked `txid -> MempoolTxEntry` entries
    /// (used by [`crate::sync::SyncEngine`] to avoid re-fetching unchanged transactions).
    pub fn entries_snapshot(&self) -> HashMap<Hash32, MempoolTxEntry> {
        self.inner.read().entries.clone()
    }

    /// Return the mempool `txid` currently spending `outpoint`, if any.
    pub fn spending_txid(&self, outpoint: &OutPoint) -> Option<Hash32> {
        self.inner.read().spent_outpoints.get(outpoint).copied()
    }

    /// Return `true` if a confirmed `outpoint` is currently being spent by a mempool transaction.
    pub fn is_outpoint_spent(&self, outpoint: &OutPoint) -> bool {
        self.inner.read().spent_outpoints.contains_key(outpoint)
    }

    /// Return all mempool transactions touching `addr_hash`, sorted deterministically by `txid`.
    pub fn address_entries(&self, addr_hash: &Hash32) -> Vec<MempoolTxEntry> {
        let guard = self.inner.read();
        let Some(txids) = guard.addr_index.get(addr_hash) else {
            return Vec::new();
        };
        txids
            .iter()
            .filter_map(|id| guard.entries.get(id).cloned())
            .collect()
    }

    /// Return public [`MempoolItem`] DTOs for `addr_hash`, sorted deterministically by `txid`,
    /// with per-address `net_delta` and live `double_spend_detected` flags.
    pub fn address_mempool_items(&self, addr_hash: &Hash32) -> Vec<MempoolItem> {
        let guard = self.inner.read();
        let Some(txids) = guard.addr_index.get(addr_hash) else {
            return Vec::new();
        };
        txids
            .iter()
            .filter_map(|id| {
                let entry = guard.entries.get(id)?;
                let ds = has_dsproof_locked(&guard, id);
                Some(MempoolItem {
                    tx_hash: hex::encode(entry.txid),
                    height: -1,
                    fee: entry.fee,
                    bytes: entry.bytes,
                    fee_per_byte: entry.fee_per_byte,
                    net_delta: entry_net_delta_for_address(entry, addr_hash),
                    double_spend_detected: ds,
                })
            })
            .collect()
    }

    /// Compute the signed unconfirmed balance delta in grains for `addr_hash`
    /// (`incoming mempool outputs - confirmed UTXOs spent in mempool`).
    pub fn address_unconfirmed_delta(&self, addr_hash: &Hash32) -> i64 {
        self.inner
            .read()
            .addr_deltas
            .get(addr_hash)
            .copied()
            .unwrap_or(0)
    }

    /// Return unconfirmed `(txid, -1)` status items for `addr_hash`.
    pub fn address_status_items(&self, addr_hash: &Hash32) -> Vec<StatusHistoryItem> {
        let guard = self.inner.read();
        let Some(txids) = guard.addr_index.get(addr_hash) else {
            return Vec::new();
        };
        txids
            .iter()
            .map(|&txid| StatusHistoryItem { txid, height: -1 })
            .collect()
    }

    /// Compute Electrum fee histogram `[[fee_rate_grains_per_byte, cumulative_bytes], ...]`
    /// sorted strictly descending by fee rate.
    pub fn fee_histogram(&self) -> Vec<FeeHistogramBin> {
        let guard = self.inner.read();
        if guard.entries.is_empty() {
            return Vec::new();
        }

        // Quantize fee rates into clean buckets keyed by tenths of a grain/byte (u64) so
        // identical or nearby fee rates coalesce without floating-point noise.
        let mut buckets: BTreeMap<u64, u64> = BTreeMap::new();
        for entry in guard.entries.values() {
            let size = entry.bytes.max(1) as u64;
            let rate = (entry.fee as f64) / (size as f64);
            let bucket_tenths = quantize_fee_rate_tenths(rate);
            *buckets.entry(bucket_tenths).or_insert(0) += size;
        }

        // Convert to descending `(rate, bin_bytes)` pairs.
        let mut desc: Vec<(f64, u64)> = buckets
            .into_iter()
            .rev()
            .map(|(tenths, bytes)| ((tenths as f64) / 10.0, bytes))
            .collect();

        // Compact down to at most `MAX_HISTOGRAM_BINS` by merging adjacent lowest-volume bins
        // into the lower fee-rate neighbor (preserving descending order and exact byte sum).
        while desc.len() > MAX_HISTOGRAM_BINS {
            let mut min_idx = 0usize;
            let mut min_bytes = u64::MAX;
            for i in 0..desc.len() - 1 {
                let combined = desc[i].1.saturating_add(desc[i + 1].1);
                if combined < min_bytes {
                    min_bytes = combined;
                    min_idx = i;
                }
            }
            let hi = desc.remove(min_idx);
            desc[min_idx].1 = desc[min_idx].1.saturating_add(hi.1);
        }

        // Accumulate cumulative bytes from highest fee rate to lowest.
        let mut cumulative: u64 = 0;
        let mut out = Vec::with_capacity(desc.len());
        for (rate, bin_bytes) in desc {
            cumulative = cumulative.saturating_add(bin_bytes);
            out.push(FeeHistogramBin(rate, cumulative));
        }
        out
    }

    /// Estimate fee rate (grains/byte) for confirmation within `target_blocks`.
    /// Always returns at least `MIN_RELAY_FEE_PER_BYTE as f64`.
    pub fn estimate_fee(&self, target_blocks: u32) -> f64 {
        let min_rate = MIN_RELAY_FEE_PER_BYTE as f64;
        let target = u64::from(target_blocks.clamp(1, 100));
        let budget_bytes = target.saturating_mul(USABLE_BLOCK_BYTES);

        let guard = self.inner.read();
        if (guard.total_bytes as u64) < budget_bytes {
            return min_rate;
        }

        // Sort all mempool entries descending by exact fee rate (fee / bytes).
        let mut ranked: Vec<(u64, u64)> = guard
            .entries
            .values()
            .map(|e| (e.fee, e.bytes.max(1) as u64))
            .collect();
        drop(guard);

        ranked.sort_by(|a, b| {
            let lhs = u128::from(b.0) * u128::from(a.1);
            let rhs = u128::from(a.0) * u128::from(b.1);
            lhs.cmp(&rhs)
        });

        let mut acc_bytes: u64 = 0;
        for (fee, size) in ranked {
            acc_bytes = acc_bytes.saturating_add(size);
            if acc_bytes >= budget_bytes {
                let marginal_rate = (fee as f64) / (size as f64);
                // Bid slightly above the displaced marginal transaction so the new tx clears the
                // target-block cutoff cleanly.
                let recommended = (marginal_rate * 1.1).max(marginal_rate + min_rate);
                let rounded = (recommended * 10.0).ceil() / 10.0;
                return rounded.max(min_rate);
            }
        }

        min_rate
    }

    /// Return all currently tracked 0-conf double-spend fraud proofs.
    pub fn dsproofs(&self) -> Vec<DsProofInfo> {
        self.inner.read().dsproofs.clone()
    }

    /// Return count of currently tracked 0-conf double-spend fraud proofs.
    pub fn dsproof_count(&self) -> usize {
        self.inner.read().dsproofs.len()
    }

    /// Return `true` if an active double-spend fraud proof targets `txid`.
    pub fn has_dsproof_for_tx(&self, txid: &Hash32) -> bool {
        let guard = self.inner.read();
        has_dsproof_locked(&guard, txid)
    }

    /// Return `(tx_count, total_bytes)` currently in the tracked mempool.
    pub fn stats(&self) -> (usize, usize) {
        let guard = self.inner.read();
        (guard.entries.len(), guard.total_bytes)
    }
}

fn has_dsproof_locked(guard: &MempoolInner, txid: &Hash32) -> bool {
    if guard.dsproof_txids.contains(txid) {
        return true;
    }
    if let Some(entry) = guard.entries.get(txid) {
        if entry
            .tx
            .inputs
            .iter()
            .any(|op| guard.dsproof_outpoints.contains(op))
        {
            return true;
        }
    }
    false
}

/// Quantize a fee rate (grains/byte) into tenths of a grain/byte with clean bucketing:
/// - `< 10.0`: 0.1 grain/byte steps
/// - `10.0 .. 100.0`: 1.0 grain/byte steps
/// - `100.0 .. 1000.0`: 5.0 grain/byte steps
/// - `>= 1000.0`: 25.0 grain/byte steps
fn quantize_fee_rate_tenths(rate: f64) -> u64 {
    if !rate.is_finite() || rate <= 0.0 {
        return 0;
    }
    if rate < 10.0 {
        (rate * 10.0).floor() as u64
    } else if rate < 100.0 {
        (rate.floor() as u64) * 10
    } else if rate < 1_000.0 {
        let step = ((rate / 5.0).floor() as u64) * 5;
        step * 10
    } else {
        let step = ((rate / 25.0).floor() as u64).saturating_mul(25);
        step.saturating_mul(10)
    }
}

/// Compute the signed net balance delta in grains of `entry` for `addr_hash`.
pub fn entry_net_delta_for_address(entry: &MempoolTxEntry, addr_hash: &Hash32) -> i64 {
    let mut delta: i128 = 0;
    for u in &entry.spent_utxos {
        if &u.addr_hash == addr_hash {
            delta -= i128::from(u.amount);
        }
    }
    for out in &entry.tx.outputs {
        if &out.addr_hash == addr_hash {
            delta += i128::from(out.amount);
        }
    }
    delta.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

// ---------------------------------------------------------------------------
// Local broadcast & FSS-RBF pre-verification (DoS shield for local Scruple node)
// ---------------------------------------------------------------------------

/// Decode hex and run [`verify_tx_for_broadcast`], returning `(Transaction, raw_bytes)`.
pub fn decode_and_verify_tx_hex(
    tx_hex: &str,
    store: &IndexStore,
    network_params: &NetworkParams,
) -> AppResult<(Transaction, Vec<u8>)> {
    let trimmed = tx_hex.trim();
    if trimmed.is_empty() {
        return Err(AppError::BroadcastRejected("empty transaction hex".into()));
    }
    if trimmed.len() > MAX_TX_SIZE * 2 {
        return Err(AppError::BroadcastRejected(format!(
            "transaction size exceeds max {MAX_TX_SIZE} bytes"
        )));
    }
    let raw = hex::decode(trimmed)
        .map_err(|e| AppError::BroadcastRejected(format!("invalid transaction hex: {e}")))?;
    let tx = verify_tx_for_broadcast(&raw, store, network_params)?;
    Ok((tx, raw))
}

/// Decode hex and run [`verify_bump_for_broadcast`], returning `(TxBump, raw_bytes)`.
pub fn decode_and_verify_bump_hex(
    bump_hex: &str,
    store: &IndexStore,
    mempool: &MempoolState,
    network_params: &NetworkParams,
) -> AppResult<(TxBump, Vec<u8>)> {
    let trimmed = bump_hex.trim();
    if trimmed.is_empty() {
        return Err(AppError::BroadcastRejected("empty bump hex".into()));
    }
    if trimmed.len() > MAX_TX_BUMP_LEN * 2 {
        return Err(AppError::BroadcastRejected(format!(
            "RBF bump size exceeds max {MAX_TX_BUMP_LEN} bytes"
        )));
    }
    let raw = hex::decode(trimmed)
        .map_err(|e| AppError::BroadcastRejected(format!("invalid bump hex: {e}")))?;
    let bump = verify_bump_for_broadcast(&raw, store, mempool, network_params)?;
    Ok((bump, raw))
}

/// Locally pre-verify a raw transaction before forwarding to the Scruple node (`submit_tx`).
///
/// Validates size caps, canonical decoding, non-coinbase structure, strict ascending input/output/auth
/// ordering, standardness (dust floor, max outputs, min relay fee), confirmed UTXO existence and
/// coinbase maturity, SQIsign fast hint check, full SQIsign Round-3 signature verification, and
/// non-signing multisig cosigner curve validation.
pub fn verify_tx_for_broadcast(
    raw_tx: &[u8],
    store: &IndexStore,
    network_params: &NetworkParams,
) -> AppResult<Transaction> {
    if raw_tx.is_empty() {
        return Err(AppError::BroadcastRejected(
            "empty transaction payload".into(),
        ));
    }
    if raw_tx.len() > MAX_TX_SIZE {
        return Err(AppError::BroadcastRejected(format!(
            "tx size {} exceeds max {MAX_TX_SIZE}",
            raw_tx.len()
        )));
    }

    let tx = Transaction::from_bytes(raw_tx)
        .map_err(|e| AppError::BroadcastRejected(format!("malformed transaction encoding: {e}")))?;

    let (_fee, _size, spent_utxos) = check_tx_pre_sigs(&tx, raw_tx.len(), store, network_params)?;
    check_tx_sig_hints(&tx)?;
    verify_tx_sigs(&tx, &spent_utxos)?;
    check_multisig_cosigner_curves(&tx)?;

    Ok(tx)
}

/// Locally pre-verify a Scruple Ownership-Proven FSS-RBF `TxBump` bundle before forwarding to
/// the Scruple node (`bump_tx`).
pub fn verify_bump_for_broadcast(
    raw_bump: &[u8],
    store: &IndexStore,
    mempool: &MempoolState,
    network_params: &NetworkParams,
) -> AppResult<TxBump> {
    if raw_bump.is_empty() {
        return Err(AppError::BroadcastRejected("empty RBF bump payload".into()));
    }
    if raw_bump.len() > MAX_TX_BUMP_LEN {
        return Err(AppError::BroadcastRejected(format!(
            "RBF bump size {} exceeds max {MAX_TX_BUMP_LEN}",
            raw_bump.len()
        )));
    }

    let bump = TxBump::from_bytes(raw_bump)
        .map_err(|e| AppError::BroadcastRejected(format!("malformed RBF bump encoding: {e}")))?;
    if bump.shrink_proofs.len() > MAX_RBF_SHRINK_PROOFS {
        return Err(AppError::BroadcastRejected(format!(
            "too many RBF shrink proofs ({} > {MAX_RBF_SHRINK_PROOFS})",
            bump.shrink_proofs.len()
        )));
    }

    // Validate all provided shrink proofs structurally + fast hints up front so junk proofs
    // are rejected even if the conflicted tx has not yet appeared in our mempool mirror.
    for p in &bump.shrink_proofs {
        check_auth_sig_hints(&p.auth)?;
    }

    let tx_size = bump.tx.to_bytes().len();
    let (fee, _size, spent_utxos) = check_tx_pre_sigs(&bump.tx, tx_size, store, network_params)?;

    // Gather all conflicted mempool transactions currently mirrored locally.
    let mut conflicted_entries: Vec<MempoolTxEntry> = Vec::new();
    let mut seen_conflicts: HashSet<Hash32> = HashSet::new();
    for op in &bump.tx.inputs {
        if let Some(old_id) = mempool.spending_txid(op) {
            if seen_conflicts.insert(old_id) {
                if let Some(old_entry) = mempool.get_tx(&old_id) {
                    conflicted_entries.push(old_entry);
                }
            }
        }
    }

    let new_txid = bump.tx.txid();
    let mut matched_shrink_proofs: Vec<(&RbfShrinkProof, Hash32)> = Vec::new();

    if !conflicted_entries.is_empty() {
        // 1. Strict fee-rate and absolute-fee bump rules matching `ChainState::evaluate_rbf_bump_policy`.
        let min_relay_fee = (tx_size as u64).saturating_mul(MIN_RELAY_FEE_PER_BYTE);
        let mut sum_old_fees: u64 = 0;
        for old in &conflicted_entries {
            sum_old_fees = sum_old_fees.saturating_add(old.fee);
            let old_size = old.bytes.max(1) as u128;
            let new_size = tx_size.max(1) as u128;
            let lhs = u128::from(fee) * old_size;
            let rhs = u128::from(old.fee) * new_size
                + u128::from(MIN_RELAY_FEE_PER_BYTE) * new_size * old_size;
            if lhs < rhs {
                return Err(AppError::BroadcastRejected(format!(
                    "RBF bump fee rate too low: must exceed replaced tx by at least {MIN_RELAY_FEE_PER_BYTE} grain/B"
                )));
            }
        }
        let min_abs_fee = sum_old_fees.saturating_add(min_relay_fee);
        if fee < min_abs_fee {
            return Err(AppError::BroadcastRejected(format!(
                "RBF bump fee {fee} grains < minimum {min_abs_fee} grains"
            )));
        }

        // 2. Ownership-Proven multiset output preservation across ALL conflicted txs.
        let mut remaining_new_outputs: HashMap<(u8, Hash32, u64), usize> = HashMap::new();
        for out in &bump.tx.outputs {
            *remaining_new_outputs
                .entry((out.addr_version, out.addr_hash, out.amount))
                .or_insert(0) += 1;
        }

        let mut required_shrinks: BTreeSet<(Hash32, u8, Hash32)> = BTreeSet::new();
        for old in &conflicted_entries {
            for out in &old.tx.outputs {
                let key = (out.addr_version, out.addr_hash, out.amount);
                if let Some(cnt) = remaining_new_outputs.get_mut(&key) {
                    if *cnt > 0 {
                        *cnt -= 1;
                        continue;
                    }
                }
                required_shrinks.insert((old.txid, out.addr_version, out.addr_hash));
            }
        }

        // Match every required shrink authorization to a supplied proof.
        for (old_id, ver, addr_hash) in &required_shrinks {
            let matched = bump.shrink_proofs.iter().find(|p| {
                p.old_txid == *old_id
                    && p.auth.addr_version() == *ver
                    && p.auth.addr_hash() == *addr_hash
            });
            let Some(proof) = matched else {
                return Err(AppError::BroadcastRejected(
                    "RBF bump modifies or removes a payment output without valid owner shrink proof"
                        .into(),
                ));
            };
            matched_shrink_proofs.push((proof, rbf_shrink_sighash(old_id, &new_txid)));
        }
    }

    // 3. Fast hint check on `bump.tx` before running expensive SQIsign verifications.
    check_tx_sig_hints(&bump.tx)?;

    // 4. Verify shrink-proof SQIsign signatures (if any were matched).
    for (proof, digest) in matched_shrink_proofs {
        verify_single_auth(&proof.auth, &digest)?;
    }

    // 5. Verify replacement tx SQIsign spend signatures and non-signing multisig cosigner curves.
    verify_tx_sigs(&bump.tx, &spent_utxos)?;
    check_multisig_cosigner_curves(&bump.tx)?;

    Ok(bump)
}

/// Consensus + standardness + UTXO + maturity + fee + auth-matching checks (everything before
/// SQIsign signature verification), mirroring `scruple::chain::ChainState`.
fn check_tx_pre_sigs(
    tx: &Transaction,
    encoded_len: usize,
    store: &IndexStore,
    network_params: &NetworkParams,
) -> AppResult<(u64, usize, Vec<Utxo>)> {
    if tx.is_coinbase() {
        return Err(AppError::BroadcastRejected(
            "coinbase transactions cannot be broadcast".into(),
        ));
    }
    if tx.inputs.is_empty() || tx.inputs.len() > MAX_TX_IO {
        return Err(AppError::BroadcastRejected(format!(
            "invalid input count {}",
            tx.inputs.len()
        )));
    }
    if tx.outputs.is_empty() || tx.outputs.len() > MAX_TX_IO {
        return Err(AppError::BroadcastRejected(format!(
            "invalid output count {}",
            tx.outputs.len()
        )));
    }
    if tx.auth.is_empty() || tx.auth.len() > tx.inputs.len() {
        return Err(AppError::BroadcastRejected(format!(
            "invalid auth count {}",
            tx.auth.len()
        )));
    }
    if encoded_len > MAX_TX_SIZE {
        return Err(AppError::BroadcastRejected(format!(
            "tx size {encoded_len} exceeds max {MAX_TX_SIZE}"
        )));
    }

    // Strict ascending inputs (also guarantees zero duplicate inputs).
    for w in tx.inputs.windows(2) {
        if w[0] >= w[1] {
            return Err(AppError::BroadcastRejected(
                "inputs must be strictly sorted ascending without duplicates".into(),
            ));
        }
    }

    // Canonical non-decreasing outputs.
    for w in tx.outputs.windows(2) {
        if w[0] > w[1] {
            return Err(AppError::BroadcastRejected(
                "outputs must be canonically sorted".into(),
            ));
        }
    }

    // Consensus output checks (version, non-zero min, no overflow).
    let mut total_out: u64 = 0;
    for out in &tx.outputs {
        if !is_supported_addr_version(out.addr_version) {
            return Err(AppError::BroadcastRejected(format!(
                "unsupported output address version {}",
                out.addr_version
            )));
        }
        if out.amount < CONSENSUS_MIN_OUTPUT {
            return Err(AppError::BroadcastRejected(format!(
                "output amount {} below consensus minimum {CONSENSUS_MIN_OUTPUT}",
                out.amount
            )));
        }
        total_out = total_out
            .checked_add(out.amount)
            .ok_or_else(|| AppError::BroadcastRejected("output sum overflow".into()))?;
    }

    // Standardness mempool/relay policy checks (output cap & dust floor).
    if tx.outputs.len() > MAX_STANDARD_TX_OUTPUTS {
        return Err(AppError::BroadcastRejected(format!(
            "non-standard tx: output count {} exceeds standard limit {MAX_STANDARD_TX_OUTPUTS}",
            tx.outputs.len()
        )));
    }
    for out in &tx.outputs {
        if out.amount < DUST_FLOOR {
            return Err(AppError::BroadcastRejected(format!(
                "output amount {} below dust floor {DUST_FLOOR}",
                out.amount
            )));
        }
    }

    // Resolve all spent confirmed UTXOs from `IndexStore` and check coinbase maturity.
    // Note: Scruple uses positional OutPoints `(height, tx_index, out_index)` so mempool
    // transactions can only spend confirmed UTXOs.
    let spend_height = store.height()?.map(|h| h.saturating_add(1)).unwrap_or(1);
    let mut spent_utxos: Vec<Utxo> = Vec::with_capacity(tx.inputs.len());
    let mut required_addrs: BTreeSet<(u8, Hash32)> = BTreeSet::new();
    let mut total_in: u64 = 0;

    for op in &tx.inputs {
        let stored = store.get_utxo(op)?.ok_or_else(|| {
            AppError::BroadcastRejected(format!(
                "missing or already-spent UTXO {}",
                format_outpoint_str(op)
            ))
        })?;
        if !is_supported_addr_version(stored.addr_version) {
            return Err(AppError::BroadcastRejected(format!(
                "unsupported spent UTXO address version {}",
                stored.addr_version
            )));
        }
        if stored.is_coinbase
            && spend_height < op.height.saturating_add(network_params.coinbase_maturity)
        {
            return Err(AppError::BroadcastRejected(format!(
                "immature coinbase UTXO at height {} (spend height {spend_height}, maturity {})",
                op.height, network_params.coinbase_maturity
            )));
        }
        total_in = total_in
            .checked_add(stored.amount)
            .ok_or_else(|| AppError::BroadcastRejected("input sum overflow".into()))?;
        required_addrs.insert((stored.addr_version, stored.addr_hash));
        spent_utxos.push(stored.to_core_utxo());
    }

    if total_in < total_out {
        return Err(AppError::BroadcastRejected(format!(
            "insufficient input value ({total_in} < {total_out})"
        )));
    }
    let fee = total_in - total_out;

    // Enforce minimum relay fee rate.
    let min_fee = (encoded_len as u64).saturating_mul(MIN_RELAY_FEE_PER_BYTE);
    if fee < min_fee {
        return Err(AppError::BroadcastRejected(format!(
            "transaction fee too low: {fee} grains < minimum {min_fee} grains for {encoded_len} B ({MIN_RELAY_FEE_PER_BYTE} grain/B)"
        )));
    }

    // Validate auth structure, strict ascending order by `(addr_version, addr_hash)`,
    // and exact 1-to-1 match with spent UTXO signer addresses.
    let mut auth_addrs: Vec<(u8, Hash32)> = Vec::with_capacity(tx.auth.len());
    for a in &tx.auth {
        a.validate_structure()
            .map_err(AppError::BroadcastRejected)?;
        auth_addrs.push((a.addr_version(), a.addr_hash()));
    }
    for w in auth_addrs.windows(2) {
        if w[0] >= w[1] {
            return Err(AppError::BroadcastRejected(
                "auth entries must be strictly sorted by (addr_version, addr_hash)".into(),
            ));
        }
    }
    let expected_addrs: Vec<(u8, Hash32)> = required_addrs.into_iter().collect();
    if auth_addrs != expected_addrs {
        return Err(AppError::BroadcastRejected(
            "auth entries do not match spent UTXO addresses".into(),
        ));
    }

    Ok((fee, encoded_len, spent_utxos))
}

fn check_auth_sig_hints(a: &TxAuth) -> AppResult<()> {
    a.validate_structure()
        .map_err(AppError::BroadcastRejected)?;
    match a {
        TxAuth::SingleSig { pubkey, sig } => match check_signature_hints_fast(pubkey, sig) {
            Ok(()) => Ok(()),
            Err(CryptoError::NonCanonicalHint) => Err(AppError::BroadcastRejected(
                "non-standard tx: non-canonical SQIsign basis hint".into(),
            )),
            Err(e) => Err(AppError::BroadcastRejected(format!(
                "SQIsign verification failed: {e}"
            ))),
        },
        TxAuth::Multisig { pubkeys, sigs, .. } => {
            for (signer_idx, sig) in sigs {
                let pk = pubkeys.get(*signer_idx as usize).ok_or_else(|| {
                    AppError::BroadcastRejected(format!(
                        "multisig signer index {signer_idx} out of bounds"
                    ))
                })?;
                match check_signature_hints_fast(pk, sig) {
                    Ok(()) => {}
                    Err(CryptoError::NonCanonicalHint) => {
                        return Err(AppError::BroadcastRejected(format!(
                            "non-standard tx: non-canonical SQIsign basis hint for signer {signer_idx}"
                        )));
                    }
                    Err(e) => {
                        return Err(AppError::BroadcastRejected(format!(
                            "SQIsign multisig verification failed for signer {signer_idx}: {e}"
                        )));
                    }
                }
            }
            Ok(())
        }
    }
}

fn check_tx_sig_hints(tx: &Transaction) -> AppResult<()> {
    for a in &tx.auth {
        check_auth_sig_hints(a)?;
    }
    Ok(())
}

fn verify_single_auth(a: &TxAuth, digest: &Hash32) -> AppResult<()> {
    check_auth_sig_hints(a)?;
    match a {
        TxAuth::SingleSig { pubkey, sig } => verify_signature(pubkey, digest, sig)
            .map_err(|e| AppError::BroadcastRejected(format!("SQIsign verification failed: {e}"))),
        TxAuth::Multisig {
            threshold,
            pubkeys,
            sigs,
        } => {
            if *threshold == 0
                || pubkeys.is_empty()
                || pubkeys.len() > MAX_MULTISIG_KEYS
                || (*threshold as usize) > pubkeys.len()
                || sigs.len() != *threshold as usize
            {
                return Err(AppError::BroadcastRejected(
                    "invalid multisig auth structure".into(),
                ));
            }
            for (signer_idx, sig) in sigs {
                let pk = pubkeys.get(*signer_idx as usize).ok_or_else(|| {
                    AppError::BroadcastRejected(format!(
                        "multisig signer index {signer_idx} out of bounds"
                    ))
                })?;
                verify_signature(pk, digest, sig).map_err(|e| {
                    AppError::BroadcastRejected(format!(
                        "SQIsign multisig verification failed for signer {signer_idx}: {e}"
                    ))
                })?;
            }
            Ok(())
        }
    }
}

fn verify_tx_sigs(tx: &Transaction, spent_utxos: &[Utxo]) -> AppResult<()> {
    if tx.inputs.len() != spent_utxos.len() {
        return Err(AppError::BroadcastRejected(
            "spent_utxos length does not match transaction inputs".into(),
        ));
    }
    let sighash = tx.sighash(spent_utxos);
    for a in &tx.auth {
        verify_single_auth(a, &sighash)?;
    }
    Ok(())
}

fn check_multisig_cosigner_curves(tx: &Transaction) -> AppResult<()> {
    for a in &tx.auth {
        if let TxAuth::Multisig { pubkeys, sigs, .. } = a {
            for (idx, pk) in pubkeys.iter().enumerate() {
                if sigs
                    .iter()
                    .any(|(signer_idx, _)| *signer_idx as usize == idx)
                {
                    continue;
                }
                validate_public_key_curve(pk).map_err(|_| {
                    AppError::BroadcastRejected(format!(
                        "non-standard tx: invalid SQIsign curve in cosigner pubkey #{idx}"
                    ))
                })?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::chain::genesis_block;
    use scruple::crypto::{
        address_hash_from_pubkey, generate_keypair_from_seed, multisig_address_hash, sign_message,
    };
    use scruple::params::{
        Network, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1, BLOCK_REWARD,
        BLOCK_VERSION,
    };
    use scruple::types::{Block, BlockHeader, Output};

    use crate::types::StoredUtxo;

    #[allow(clippy::too_many_arguments)]
    fn make_dummy_entry(
        seed: u8,
        spent_op: OutPoint,
        sender: Hash32,
        in_amount: u64,
        recipient: Hash32,
        out_amount: u64,
        change_amount: u64,
        bytes: usize,
    ) -> MempoolTxEntry {
        let mut outputs = vec![Output::new_v1(recipient, out_amount)];
        if change_amount > 0 {
            outputs.push(Output::new_v1(sender, change_amount));
        }
        outputs.sort();
        let tx = Transaction {
            coinbase_height: None,
            inputs: vec![spent_op],
            outputs,
            auth: vec![TxAuth::single_sig([seed; 83], [seed; 176])],
        };
        let txid = tx.txid();
        let wtxid = tx.wtxid();
        let fee = in_amount.saturating_sub(out_amount + change_amount);
        let spent = StoredUtxo {
            outpoint: spent_op,
            txid: [seed.wrapping_add(100); 32],
            addr_version: ADDR_VERSION_SQISIGN_L1,
            addr_hash: sender,
            amount: in_amount,
            is_coinbase: false,
        };
        MempoolTxEntry {
            txid,
            wtxid,
            raw_bytes: vec![0u8; bytes],
            tx,
            fee,
            bytes,
            fee_per_byte: fee as f64 / bytes.max(1) as f64,
            spent_utxos: vec![spent],
            affected_addresses: vec![],
            first_seen: 1_700_000_000,
        }
    }

    #[test]
    fn mempool_diff_balance_spent_tracking_and_dsproofs() {
        let mp = MempoolState::new();
        let alice = [0x11; 32];
        let bob = [0x22; 32];
        let carol = [0x33; 32];

        let op1 = OutPoint {
            height: 10,
            tx_index: 1,
            out_index: 0,
        };
        let e1 = make_dummy_entry(1, op1, alice, 100_000, bob, 60_000, 39_000, 350);
        let txid1 = e1.txid;

        // First snapshot adds e1.
        let diff1 = mp.update_from_snapshot(vec![e1.clone()], vec![]);
        assert_eq!(diff1.affected_addresses, vec![alice, bob]);
        assert!(diff1.new_dsproofs.is_empty());

        assert!(mp.contains_tx(&txid1));
        assert!(mp.is_outpoint_spent(&op1));
        assert_eq!(mp.spending_txid(&op1), Some(txid1));
        assert_eq!(mp.stats(), (1, 350));

        // Alice spent 100_000 and received 39_000 change -> net -61_000.
        assert_eq!(mp.address_unconfirmed_delta(&alice), -61_000);
        // Bob received 60_000 -> net +60_000.
        assert_eq!(mp.address_unconfirmed_delta(&bob), 60_000);
        assert_eq!(mp.address_unconfirmed_delta(&carol), 0);

        let alice_status = mp.address_status_items(&alice);
        assert_eq!(alice_status.len(), 1);
        assert_eq!(alice_status[0].txid, txid1);
        assert_eq!(alice_status[0].height, -1);

        // Identical snapshot produces empty diff (no redundant WS wakeups).
        let diff_noop = mp.update_from_snapshot(vec![e1.clone()], vec![]);
        assert!(diff_noop.affected_addresses.is_empty());
        assert!(diff_noop.new_dsproofs.is_empty());

        // DSProof arrives targeting op1 / txid1.
        let dsp = DsProofInfo {
            outpoint: format_outpoint_str(&op1),
            original_txid: hex::encode(txid1),
            conflicting_txid: hex::encode([0xfe; 32]),
            affected_addresses: vec![hex::encode(alice), hex::encode(bob)],
        };
        let diff_dsp = mp.update_from_snapshot(vec![e1.clone()], vec![dsp.clone()]);
        assert!(diff_dsp.affected_addresses.is_empty());
        assert_eq!(diff_dsp.new_dsproofs, vec![dsp.clone()]);
        assert!(mp.has_dsproof_for_tx(&txid1));
        assert!(mp.has_dsproof_for_tx(&[0xfe; 32]));
        assert_eq!(mp.dsproofs(), vec![dsp.clone()]);

        let bob_items = mp.address_mempool_items(&bob);
        assert_eq!(bob_items.len(), 1);
        assert!(bob_items[0].double_spend_detected);
        assert_eq!(bob_items[0].net_delta, 60_000);

        // Confirming/vanishing e1 removes it and notifies alice & bob.
        let op2 = OutPoint {
            height: 11,
            tx_index: 0,
            out_index: 0,
        };
        let e2 = make_dummy_entry(2, op2, carol, 50_000, bob, 49_000, 0, 340);
        let diff2 = mp.update_from_snapshot(vec![e2], vec![]);
        assert_eq!(diff2.affected_addresses, vec![alice, bob, carol]);
        assert!(!mp.is_outpoint_spent(&op1));
        assert!(mp.is_outpoint_spent(&op2));
        assert_eq!(mp.address_unconfirmed_delta(&alice), 0);
        assert_eq!(mp.address_unconfirmed_delta(&bob), 49_000);
        assert_eq!(mp.address_unconfirmed_delta(&carol), -50_000);
    }

    #[test]
    fn fee_histogram_and_estimate_fee_behave_accurately() {
        let mp = MempoolState::new();
        assert!(mp.fee_histogram().is_empty());
        assert_eq!(mp.estimate_fee(1), MIN_RELAY_FEE_PER_BYTE as f64);
        assert_eq!(mp.estimate_fee(0), MIN_RELAY_FEE_PER_BYTE as f64);

        let alice = [0x11; 32];
        let bob = [0x22; 32];

        // Light mempool (well under 1 block): estimate_fee stays at MIN_RELAY_FEE_PER_BYTE.
        let e_low = make_dummy_entry(
            1,
            OutPoint {
                height: 1,
                tx_index: 0,
                out_index: 0,
            },
            alice,
            100_000,
            bob,
            99_000,
            0,
            1_000, // 1.0 grain/B
        );
        let e_mid = make_dummy_entry(
            2,
            OutPoint {
                height: 2,
                tx_index: 0,
                out_index: 0,
            },
            alice,
            100_000,
            bob,
            95_000,
            0,
            1_000, // 5.0 grain/B
        );
        let e_high = make_dummy_entry(
            3,
            OutPoint {
                height: 3,
                tx_index: 0,
                out_index: 0,
            },
            alice,
            100_000,
            bob,
            90_000,
            0,
            1_000, // 10.0 grain/B
        );

        mp.update_from_snapshot(vec![e_low, e_mid, e_high], vec![]);
        let hist = mp.fee_histogram();
        assert_eq!(
            hist,
            vec![
                FeeHistogramBin(10.0, 1_000),
                FeeHistogramBin(5.0, 2_000),
                FeeHistogramBin(1.0, 3_000),
            ]
        );
        assert_eq!(mp.estimate_fee(1), 1.0);

        // Congested mempool (> 2 full blocks): 600KB @ 10 gr/B, 600KB @ 5 gr/B, 1MB @ 1 gr/B.
        let mut congested = Vec::new();
        for i in 0..6u32 {
            // 100_000 B each @ 10 gr/B -> 600_000 B total
            congested.push(make_dummy_entry(
                (10 + i) as u8,
                OutPoint {
                    height: 10,
                    tx_index: 0,
                    out_index: i,
                },
                alice,
                2_000_000,
                bob,
                1_000_000,
                0,
                100_000,
            ));
        }
        for i in 0..6u32 {
            // 100_000 B each @ 5 gr/B -> 600_000 B total (crosses 1-block budget at 5 gr/B)
            congested.push(make_dummy_entry(
                (30 + i) as u8,
                OutPoint {
                    height: 11,
                    tx_index: 0,
                    out_index: i,
                },
                alice,
                1_500_000,
                bob,
                1_000_000,
                0,
                100_000,
            ));
        }
        for i in 0..10u32 {
            // 100_000 B each @ 1 gr/B -> 1_000_000 B total (crosses 2-block budget at 1 gr/B)
            congested.push(make_dummy_entry(
                (50 + i) as u8,
                OutPoint {
                    height: 12,
                    tx_index: 0,
                    out_index: i,
                },
                alice,
                1_100_000,
                bob,
                1_000_000,
                0,
                100_000,
            ));
        }
        mp.update_from_snapshot(congested, vec![]);

        let fee_1 = mp.estimate_fee(1);
        let fee_2 = mp.estimate_fee(2);
        let fee_5 = mp.estimate_fee(5);
        // 1-block cutoff hits the 5 gr/B tier -> > 5.0
        assert!(fee_1 >= 6.0, "expected fee_1 >= 6.0, got {fee_1}");
        // 2-block cutoff hits the 1 gr/B tier -> >= 2.0 and <= fee_1
        assert!(
            fee_2 >= 2.0 && fee_2 < fee_1,
            "expected 2.0 <= fee_2 < fee_1, got {fee_2}"
        );
        // 5-block window fits all 2.2 MB comfortably -> min relay fee 1.0
        assert_eq!(fee_5, 1.0);
    }

    /// Helper: build a valid indexed store with genesis + `extra_blocks` paying coinbase to
    /// `(addr_version, addr_hash)` so block 1's coinbase is mature under Devnet (`maturity = 2`).
    fn build_devnet_store_with_utxo(
        addr_version: u8,
        addr_hash: Hash32,
        extra_blocks: u64,
    ) -> (IndexStore, NetworkParams, OutPoint) {
        let params = NetworkParams::for_network(Network::Devnet);
        let store = IndexStore::open_in_memory().expect("open_in_memory");
        let gen = genesis_block(&params);
        store.apply_block(0, &gen).expect("apply genesis");

        let mut prev_hash = gen.header.block_hash();
        let mut ts = params.genesis_timestamp;
        for h in 1..=extra_blocks {
            ts += 300;
            let cb = Transaction::new_coinbase_to(h, addr_version, addr_hash, BLOCK_REWARD);
            let txs = vec![cb];
            let merkle_root = Block::compute_merkle_root(&txs);
            let blk = Block {
                header: BlockHeader {
                    version: BLOCK_VERSION,
                    prev_hash,
                    merkle_root,
                    timestamp: ts,
                    target_bits: params.initial_target_bits,
                    nonce: h,
                },
                transactions: txs,
            };
            prev_hash = blk.header.block_hash();
            store.apply_block(h, &blk).expect("apply block");
        }
        let op = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        (store, params, op)
    }

    fn sign_single_sig_tx(
        pk: [u8; 83],
        sk: &[u8],
        op: OutPoint,
        spent_utxo: &StoredUtxo,
        outputs: Vec<Output>,
    ) -> Transaction {
        let mut sorted_outputs = outputs;
        sorted_outputs.sort();
        let mut tx = Transaction {
            coinbase_height: None,
            inputs: vec![op],
            outputs: sorted_outputs,
            auth: Vec::new(),
        };
        let sighash = tx.sighash(&[spent_utxo.to_core_utxo()]);
        let sig = sign_message(sk, &sighash).expect("sqisign sign");
        tx.auth = vec![TxAuth::single_sig(pk, sig)];
        tx
    }

    #[test]
    fn broadcast_preverification_rejects_bad_inputs_and_accepts_real_signed_tx() {
        let (pk, sk) = generate_keypair_from_seed([0x42; 32]);
        let alice = address_hash_from_pubkey(&pk);
        let bob = [0x99; 32];

        // Devnet maturity = 2. At tip height 2, spend_height = 3 >= 1 + 2 (mature!).
        let (store, params, op) = build_devnet_store_with_utxo(ADDR_VERSION_SQISIGN_L1, alice, 2);
        let utxo = store.get_utxo(&op).unwrap().unwrap();

        // 1. Malformed hex rejected.
        let err = decode_and_verify_tx_hex("not-valid-hex!!!", &store, &params).unwrap_err();
        assert!(matches!(err, AppError::BroadcastRejected(_)));

        // 2. Oversized tx rejected before decode.
        let huge = vec![0u8; MAX_TX_SIZE + 1];
        let err = verify_tx_for_broadcast(&huge, &store, &params).unwrap_err();
        assert!(matches!(err, AppError::BroadcastRejected(_)));

        // 3. Dust output (< 5,000 grains) rejected.
        let dust_tx = sign_single_sig_tx(
            pk,
            &sk,
            op,
            &utxo,
            vec![
                Output::new_v1(bob, DUST_FLOOR - 1),
                Output::new_v1(alice, BLOCK_REWARD - DUST_FLOOR - 10_000),
            ],
        );
        let err = verify_tx_for_broadcast(&dust_tx.to_bytes(), &store, &params).unwrap_err();
        assert!(matches!(err, AppError::BroadcastRejected(_)));
        assert!(err.to_string().contains("dust"));

        // 4. Fee below MIN_RELAY_FEE_PER_BYTE rejected.
        let low_fee_tx = sign_single_sig_tx(
            pk,
            &sk,
            op,
            &utxo,
            vec![Output::new_v1(bob, BLOCK_REWARD - 10)],
        );
        let err = verify_tx_for_broadcast(&low_fee_tx.to_bytes(), &store, &params).unwrap_err();
        assert!(matches!(err, AppError::BroadcastRejected(_)));
        assert!(err.to_string().contains("fee too low"));

        // 5. Real signed SQIsign transaction accepted!
        let valid_tx = sign_single_sig_tx(
            pk,
            &sk,
            op,
            &utxo,
            vec![
                Output::new_v1(bob, 40_000_000),
                Output::new_v1(alice, 59_990_000), // 10_000 grains fee (> ~380 B)
            ],
        );
        let raw_valid = valid_tx.to_bytes();
        let verified = verify_tx_for_broadcast(&raw_valid, &store, &params).unwrap();
        assert_eq!(verified.txid(), valid_tx.txid());

        let (hex_verified, decoded_bytes) =
            decode_and_verify_tx_hex(&hex::encode(&raw_valid), &store, &params).unwrap();
        assert_eq!(hex_verified.txid(), valid_tx.txid());
        assert_eq!(decoded_bytes, raw_valid);

        // 6. Corrupted SQIsign signature rejected!
        let mut bad_sig_tx = valid_tx.clone();
        if let TxAuth::SingleSig { ref mut sig, .. } = bad_sig_tx.auth[0] {
            sig[10] ^= 0x01;
        }
        let err = verify_tx_for_broadcast(&bad_sig_tx.to_bytes(), &store, &params).unwrap_err();
        assert!(matches!(err, AppError::BroadcastRejected(_)));

        // 7. Immature coinbase rejected (tip height 1 => spend_height = 2 < 1 + 2).
        let (immature_store, _, op_imm) =
            build_devnet_store_with_utxo(ADDR_VERSION_SQISIGN_L1, alice, 1);
        let err = verify_tx_for_broadcast(&raw_valid, &immature_store, &params).unwrap_err();
        assert!(matches!(err, AppError::BroadcastRejected(_)));
        assert!(err.to_string().contains("immature"), "got {err}");
        let _ = op_imm;
    }

    #[test]
    fn broadcast_preverification_accepts_real_2of3_multisig_and_fss_rbf_bump() {
        // Generate 3 SQIsign keypairs and sort pubkeys strictly ascending for v2 multisig.
        let mut keypairs = [
            generate_keypair_from_seed([0x11; 32]),
            generate_keypair_from_seed([0x22; 32]),
            generate_keypair_from_seed([0x33; 32]),
        ];
        keypairs.sort_by_key(|a| a.0);
        let pubkeys: Vec<[u8; 83]> = keypairs.iter().map(|(pk, _)| *pk).collect();
        let ms_hash = multisig_address_hash(2, &pubkeys).unwrap();
        let merchant = [0xaa; 32];

        let (store, params, op) =
            build_devnet_store_with_utxo(ADDR_VERSION_MULTISIG_SQISIGN_L1, ms_hash, 2);
        let utxo = store.get_utxo(&op).unwrap().unwrap();

        // Build and sign a 2-of-3 multisig tx (signers 0 and 2).
        let mut outputs1 = vec![
            Output::new_v1(merchant, 40_000_000),
            Output::new_v2(ms_hash, 59_995_000), // 5_000 grains fee
        ];
        outputs1.sort();
        let mut tx1 = Transaction {
            coinbase_height: None,
            inputs: vec![op],
            outputs: outputs1,
            auth: Vec::new(),
        };
        let sighash1 = tx1.sighash(&[utxo.to_core_utxo()]);
        let sig0 = sign_message(&keypairs[0].1, &sighash1).unwrap();
        let sig2 = sign_message(&keypairs[2].1, &sighash1).unwrap();
        tx1.auth = vec![TxAuth::multisig(
            2,
            pubkeys.clone(),
            vec![(0, sig0), (2, sig2)],
        )];

        // Valid 2-of-3 multisig tx passes pre-verification (including non-signing cosigner #1 curve check).
        let verified = verify_tx_for_broadcast(&tx1.to_bytes(), &store, &params).unwrap();
        assert_eq!(verified.txid(), tx1.txid());

        // Put tx1 into MempoolState and construct an Ownership-Proven FSS-RBF TxBump shrinking change.
        let mp = MempoolState::new();
        let raw1 = tx1.to_bytes();
        mp.update_from_snapshot(
            vec![MempoolTxEntry {
                txid: tx1.txid(),
                wtxid: tx1.wtxid(),
                tx: tx1.clone(),
                bytes: raw1.len(),
                raw_bytes: raw1,
                fee: 5_000,
                fee_per_byte: 5_000.0 / tx1.to_bytes().len() as f64,
                spent_utxos: vec![utxo.clone()],
                affected_addresses: vec![ms_hash, merchant],
                first_seen: 1_700_000_000,
            }],
            vec![],
        );

        let mut outputs2 = vec![
            Output::new_v1(merchant, 40_000_000), // merchant payment preserved verbatim!
            Output::new_v2(ms_hash, 59_980_000),  // change shrunk by 15_000 -> fee = 20_000
        ];
        outputs2.sort();
        let mut tx2 = Transaction {
            coinbase_height: None,
            inputs: vec![op],
            outputs: outputs2,
            auth: Vec::new(),
        };
        let sighash2 = tx2.sighash(&[utxo.to_core_utxo()]);
        let s2_0 = sign_message(&keypairs[0].1, &sighash2).unwrap();
        let s2_1 = sign_message(&keypairs[1].1, &sighash2).unwrap();
        tx2.auth = vec![TxAuth::multisig(
            2,
            pubkeys.clone(),
            vec![(0, s2_0), (1, s2_1)],
        )];

        // Without shrink proof for shrunk change output -> rejected!
        let bump_missing_proof = TxBump {
            tx: tx2.clone(),
            shrink_proofs: vec![],
        };
        let err = verify_bump_for_broadcast(&bump_missing_proof.to_bytes(), &store, &mp, &params)
            .unwrap_err();
        assert!(matches!(err, AppError::BroadcastRejected(_)));
        assert!(err.to_string().contains("shrink proof"));

        // With valid 2-of-3 multisig shrink proof authorizing change reduction -> accepted!
        let shrink_digest = rbf_shrink_sighash(&tx1.txid(), &tx2.txid());
        let sh0 = sign_message(&keypairs[0].1, &shrink_digest).unwrap();
        let sh2 = sign_message(&keypairs[2].1, &shrink_digest).unwrap();
        let bump_valid = TxBump {
            tx: tx2.clone(),
            shrink_proofs: vec![RbfShrinkProof {
                old_txid: tx1.txid(),
                auth: TxAuth::multisig(2, pubkeys.clone(), vec![(0, sh0), (2, sh2)]),
            }],
        };
        let ok_bump =
            verify_bump_for_broadcast(&bump_valid.to_bytes(), &store, &mp, &params).unwrap();
        assert_eq!(ok_bump.tx.txid(), tx2.txid());

        // Corrupted shrink-proof signature -> rejected!
        let mut bad_sh0 = sh0;
        bad_sh0[5] ^= 0x80;
        let bump_bad_sig = TxBump {
            tx: tx2.clone(),
            shrink_proofs: vec![RbfShrinkProof {
                old_txid: tx1.txid(),
                auth: TxAuth::multisig(2, pubkeys.clone(), vec![(0, bad_sh0), (2, sh2)]),
            }],
        };
        let err =
            verify_bump_for_broadcast(&bump_bad_sig.to_bytes(), &store, &mp, &params).unwrap_err();
        assert!(matches!(err, AppError::BroadcastRejected(_)));

        // Insufficient RBF fee bump (only +100 grains over 5_000, below +MIN_RELAY_FEE_PER_BYTE*size) -> rejected!
        let mut outputs_low_bump = vec![
            Output::new_v1(merchant, 40_000_000),
            Output::new_v2(ms_hash, 59_994_900), // fee = 5_100 < 5_000 + ~700
        ];
        outputs_low_bump.sort();
        let mut tx_low_bump = Transaction {
            coinbase_height: None,
            inputs: vec![op],
            outputs: outputs_low_bump,
            auth: Vec::new(),
        };
        let sh_low = tx_low_bump.sighash(&[utxo.to_core_utxo()]);
        let sl0 = sign_message(&keypairs[0].1, &sh_low).unwrap();
        let sl1 = sign_message(&keypairs[1].1, &sh_low).unwrap();
        tx_low_bump.auth = vec![TxAuth::multisig(2, pubkeys, vec![(0, sl0), (1, sl1)])];
        let bump_low_fee = TxBump {
            tx: tx_low_bump,
            shrink_proofs: vec![],
        };
        let err =
            verify_bump_for_broadcast(&bump_low_fee.to_bytes(), &store, &mp, &params).unwrap_err();
        assert!(matches!(err, AppError::BroadcastRejected(_)));
        assert!(err.to_string().contains("fee"), "got {err}");
    }

    #[test]
    fn broadcast_preverification_rejects_coinbase_unsorted_outputs_and_fake_multisig_cosigner() {
        let (pk, sk) = generate_keypair_from_seed([0x55; 32]);
        let alice = address_hash_from_pubkey(&pk);
        let (store, params, op) = build_devnet_store_with_utxo(ADDR_VERSION_SQISIGN_L1, alice, 2);

        // Coinbase tx rejected.
        let cb = Transaction::new_coinbase(3, alice, BLOCK_REWARD);
        let err = verify_tx_for_broadcast(&cb.to_bytes(), &store, &params).unwrap_err();
        assert!(matches!(err, AppError::BroadcastRejected(_)));
        assert!(err.to_string().contains("coinbase"));

        // Unsorted outputs rejected.
        let utxo = store.get_utxo(&op).unwrap().unwrap();
        let out_hi = Output::new_v1([0xff; 32], 50_000_000);
        let out_lo = Output::new_v1([0x01; 32], 49_990_000);
        let mut unsorted_tx = Transaction {
            coinbase_height: None,
            inputs: vec![op],
            outputs: vec![out_hi, out_lo], // intentionally descending
            auth: Vec::new(),
        };
        let sh = unsorted_tx.sighash(&[utxo.to_core_utxo()]);
        let sig = sign_message(&sk, &sh).unwrap();
        unsorted_tx.auth = vec![TxAuth::single_sig(pk, sig)];
        let err = verify_tx_for_broadcast(&unsorted_tx.to_bytes(), &store, &params).unwrap_err();
        assert!(matches!(err, AppError::BroadcastRejected(_)));
        assert!(err.to_string().contains("sorted"));

        // 1-of-2 multisig with an arbitrary garbage/inscription non-signing cosigner pubkey rejected.
        let mut fake_pk = [0xffu8; 83];
        fake_pk[0] = 0x7f;
        let mut pks = vec![pk, fake_pk];
        pks.sort();
        let real_idx = pks.iter().position(|k| k == &pk).unwrap() as u8;
        let fake_ms_hash = multisig_address_hash(1, &pks).unwrap();
        let (ms_store, _, ms_op) =
            build_devnet_store_with_utxo(ADDR_VERSION_MULTISIG_SQISIGN_L1, fake_ms_hash, 2);
        let ms_utxo = ms_store.get_utxo(&ms_op).unwrap().unwrap();
        let mut ms_tx = Transaction {
            coinbase_height: None,
            inputs: vec![ms_op],
            outputs: vec![Output::new_v1(alice, 99_990_000)],
            auth: Vec::new(),
        };
        let ms_sh = ms_tx.sighash(&[ms_utxo.to_core_utxo()]);
        let ms_sig = sign_message(&sk, &ms_sh).unwrap();
        ms_tx.auth = vec![TxAuth::multisig(1, pks, vec![(real_idx, ms_sig)])];
        let err = verify_tx_for_broadcast(&ms_tx.to_bytes(), &ms_store, &params).unwrap_err();
        assert!(matches!(err, AppError::BroadcastRejected(_)));
        assert!(err.to_string().contains("cosigner pubkey"), "got {err}");
    }
}
