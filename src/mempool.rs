//! In-memory mempool tracker, fee estimator, DSProof cache, and local broadcast pre-verification.
//!
//! Owned by the `syncer` builder.

use scruple::crypto::Hash32;
use scruple::params::NetworkParams;
use scruple::types::{OutPoint, Transaction, TxBump};

use crate::error::AppResult;
use crate::store::IndexStore;
use crate::types::{DsProofInfo, FeeHistogramBin, MempoolTxEntry, StatusHistoryItem};

/// Result of reconciling a new mempool & DSProof snapshot against [`MempoolState`].
#[derive(Debug, Clone, Default)]
pub struct MempoolDiff {
    /// Deduplicated address hashes whose mempool state changed (added, removed, or replaced).
    pub affected_addresses: Vec<Hash32>,
    /// Newly observed 0-conf double-spend fraud proofs since the previous snapshot.
    pub new_dsproofs: Vec<DsProofInfo>,
}

/// Thread-safe in-memory mirror of the upstream Scruple node's mempool and active DSProofs.
pub struct MempoolState {
    _private: (),
}

impl Default for MempoolState {
    fn default() -> Self {
        Self::new()
    }
}

impl MempoolState {
    pub fn new() -> Self {
        Self { _private: () }
    }

    /// Atomically replace the mempool and DSProof state with a freshly fetched snapshot,
    /// returning affected addresses and newly discovered DSProofs for push notifications.
    pub fn update_from_snapshot(
        &self,
        _entries: Vec<MempoolTxEntry>,
        _dsproofs: Vec<DsProofInfo>,
    ) -> MempoolDiff {
        todo!("implemented by syncer builder")
    }

    /// Look up a tracked mempool transaction by `txid`.
    pub fn get_tx(&self, _txid: &Hash32) -> Option<MempoolTxEntry> {
        todo!("implemented by syncer builder")
    }

    /// Check whether `txid` is currently in the tracked mempool.
    pub fn contains_tx(&self, _txid: &Hash32) -> bool {
        todo!("implemented by syncer builder")
    }

    /// Return `true` if a confirmed `outpoint` is currently being spent by a mempool transaction.
    pub fn is_outpoint_spent(&self, _outpoint: &OutPoint) -> bool {
        todo!("implemented by syncer builder")
    }

    /// Return all mempool transactions touching `addr_hash`, sorted deterministically by `txid`.
    pub fn address_entries(&self, _addr_hash: &Hash32) -> Vec<MempoolTxEntry> {
        todo!("implemented by syncer builder")
    }

    /// Compute the signed unconfirmed balance delta in grains for `addr_hash`
    /// (`incoming mempool outputs - confirmed UTXOs spent in mempool`).
    pub fn address_unconfirmed_delta(&self, _addr_hash: &Hash32) -> i64 {
        todo!("implemented by syncer builder")
    }

    /// Return unconfirmed `(txid, -1)` status items for `addr_hash`.
    pub fn address_status_items(&self, _addr_hash: &Hash32) -> Vec<StatusHistoryItem> {
        todo!("implemented by syncer builder")
    }

    /// Compute Electrum fee histogram `[[fee_rate_grains_per_byte, bytes], ...]` sorted descending.
    pub fn fee_histogram(&self) -> Vec<FeeHistogramBin> {
        todo!("implemented by syncer builder")
    }

    /// Estimate fee rate (grains/byte) for confirmation within `target_blocks`.
    /// Always returns at least `MIN_RELAY_FEE_PER_BYTE as f64`.
    pub fn estimate_fee(&self, _target_blocks: u32) -> f64 {
        todo!("implemented by syncer builder")
    }

    /// Return all currently tracked 0-conf double-spend fraud proofs.
    pub fn dsproofs(&self) -> Vec<DsProofInfo> {
        todo!("implemented by syncer builder")
    }

    /// Return `true` if an active double-spend fraud proof targets `txid`.
    pub fn has_dsproof_for_tx(&self, _txid: &Hash32) -> bool {
        todo!("implemented by syncer builder")
    }

    /// Return `(tx_count, total_bytes)` currently in the tracked mempool.
    pub fn stats(&self) -> (usize, usize) {
        todo!("implemented by syncer builder")
    }
}

/// Locally pre-verify a raw transaction before forwarding to the Scruple node (`submit_tx`).
///
/// Validates size caps, canonical decoding, non-coinbase structure, strict ascending input/output/auth
/// ordering, standardness (dust floor, max outputs, min relay fee), confirmed UTXO existence and
/// coinbase maturity, SQIsign fast hint check, and full SQIsign signature verification.
pub fn verify_tx_for_broadcast(
    _raw_tx: &[u8],
    _store: &IndexStore,
    _network_params: &NetworkParams,
) -> AppResult<Transaction> {
    todo!("implemented by syncer builder")
}

/// Locally pre-verify a Scruple Ownership-Proven FSS-RBF `TxBump` bundle before forwarding to
/// the Scruple node (`bump_tx`).
pub fn verify_bump_for_broadcast(
    _raw_bump: &[u8],
    _store: &IndexStore,
    _mempool: &MempoolState,
    _network_params: &NetworkParams,
) -> AppResult<TxBump> {
    todo!("implemented by syncer builder")
}
