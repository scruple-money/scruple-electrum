//! Chain synchronization loop, reorg handler, and WebSocket event broadcast bus.
//!
//! Owned by the `syncer` builder.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use scruple::chain::genesis_block;
use scruple::crypto::Hash32;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};
use tracing::{debug, error, info, warn};

use crate::config::Config;
use crate::error::{AppError, AppResult};
use crate::mempool::{MempoolDiff, MempoolState};
use crate::rpc_client::{NodeDsProofItem, NodeRpc};
use crate::store::IndexStore;
use crate::types::{
    format_outpoint_str, network_name, parse_hash32_hex, ChainEvent, DsProofInfo, MempoolTxEntry,
    StoredHeader,
};

/// Number of headers fetched per backwards step when scanning for a common ancestor during a reorg.
const REORG_SCAN_CHUNK: usize = 64;
/// Maximum consecutive reorg-race retries within a single `sync_once` invocation.
const MAX_CONCURRENT_REORG_RETRIES: usize = 3;
/// Maximum exponential error backoff interval during upstream node outages.
const MAX_ERROR_BACKOFF: Duration = Duration::from_secs(30);

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Broadcast channel fan-out connecting [`SyncEngine`] to WebSocket client sessions.
#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<ChainEvent>,
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    pub fn publish(&self, event: ChainEvent) {
        let _ = self.tx.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ChainEvent> {
        self.tx.subscribe()
    }

    /// Current number of active event subscribers.
    pub fn receiver_count(&self) -> usize {
        self.tx.receiver_count()
    }
}

/// Live synchronization status exposed via `/health` and metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncStatus {
    pub synced: bool,
    pub indexed_height: u64,
    pub node_height: u64,
    pub tip_hash: Option<String>,
    pub last_sync_unix: u64,
    pub reorg_count: u64,
}

/// Background chain and mempool synchronizer polling the local Scruple node RPC.
pub struct SyncEngine {
    rpc: Arc<dyn NodeRpc>,
    store: Arc<IndexStore>,
    mempool: Arc<MempoolState>,
    events: EventBus,
    config: Config,
    status: RwLock<SyncStatus>,
    genesis_verified: AtomicBool,
    consecutive_errors: AtomicU64,
    total_errors: AtomicU64,
}

impl SyncEngine {
    pub fn new(
        rpc: Arc<dyn NodeRpc>,
        store: Arc<IndexStore>,
        mempool: Arc<MempoolState>,
        events: EventBus,
        config: Config,
    ) -> Self {
        let initial_status = match store.tip() {
            Ok(Some(tip)) => SyncStatus {
                synced: false,
                indexed_height: tip.height,
                node_height: tip.height,
                tip_hash: Some(hex::encode(tip.hash)),
                last_sync_unix: 0,
                reorg_count: 0,
            },
            _ => SyncStatus::default(),
        };
        Self {
            rpc,
            store,
            mempool,
            events,
            config,
            status: RwLock::new(initial_status),
            genesis_verified: AtomicBool::new(false),
            consecutive_errors: AtomicU64::new(0),
            total_errors: AtomicU64::new(0),
        }
    }

    /// Return a snapshot of the current sync status.
    pub fn status(&self) -> SyncStatus {
        self.status.read().clone()
    }

    /// Return the number of consecutive sync errors since the last successful cycle.
    pub fn consecutive_errors(&self) -> u64 {
        self.consecutive_errors.load(Ordering::Relaxed)
    }

    /// Return the monotonic total number of sync errors encountered since startup.
    pub fn total_errors(&self) -> u64 {
        self.total_errors.load(Ordering::Relaxed)
    }

    /// Verify that the upstream Scruple node is running on the configured network and matches
    /// both the canonical Scruple genesis block hash and any previously persisted `IndexStore`
    /// genesis hash.
    pub async fn verify_node_genesis(&self) -> AppResult<Hash32> {
        let info = self.rpc.info().await?;
        self.verify_info_genesis(&info)
    }

    fn verify_info_genesis(&self, info: &scruple::rpc::ChainInfo) -> AppResult<Hash32> {
        let expected_net = network_name(self.config.network);
        if !info.network.trim().is_empty()
            && !info.network.trim().eq_ignore_ascii_case(expected_net)
        {
            return Err(AppError::Config(format!(
                "upstream Scruple node network mismatch: configured for '{expected_net}', but node reports '{}'",
                info.network
            )));
        }

        let node_genesis = parse_hash32_hex(&info.genesis_hash)
            .map_err(|e| AppError::Rpc(format!("invalid genesis_hash from upstream node: {e}")))?;
        let expected_genesis = genesis_block(&self.config.network_params())
            .header
            .block_hash();
        if node_genesis != expected_genesis {
            return Err(AppError::Config(format!(
                "upstream Scruple node genesis mismatch for '{expected_net}': expected {}, got {}",
                hex::encode(expected_genesis),
                hex::encode(node_genesis)
            )));
        }

        if let Some(stored_genesis) = self.store.genesis_hash()? {
            if stored_genesis != node_genesis {
                return Err(AppError::Config(format!(
                    "local index genesis hash {} does not match node genesis hash {} (wrong --data-dir or --network?)",
                    hex::encode(stored_genesis),
                    hex::encode(node_genesis)
                )));
            }
        }

        self.genesis_verified.store(true, Ordering::Release);
        Ok(node_genesis)
    }

    /// Perform a single synchronization cycle (chain tip catch-up, reorg rollback if needed,
    /// and mempool + DSProof reconciliation).
    pub async fn sync_once(&self) -> AppResult<()> {
        let res = self.sync_once_inner(None).await;
        if res.is_err() {
            self.total_errors.fetch_add(1, Ordering::Relaxed);
        }
        res
    }

    async fn sync_once_inner(&self, shutdown: Option<&watch::Receiver<bool>>) -> AppResult<()> {
        let initial_tip = self.store.tip()?;
        let mut block_affected: BTreeSet<Hash32> = BTreeSet::new();
        let mut reorg_info: Option<(u64, u64)> = None;
        let mut node_height: u64 = 0;
        let mut interrupted = false;

        for attempt in 0..MAX_CONCURRENT_REORG_RETRIES {
            if is_shutdown(shutdown) {
                interrupted = true;
                break;
            }

            let info = self.rpc.info().await?;
            node_height = info.height;
            let node_tip_hash = parse_hash32_hex(&info.tip_hash)
                .map_err(|e| AppError::Rpc(format!("invalid tip_hash from upstream node: {e}")))?;

            let node_genesis = if !self.genesis_verified.load(Ordering::Acquire) {
                self.verify_info_genesis(&info)?
            } else {
                parse_hash32_hex(&info.genesis_hash).map_err(|e| {
                    AppError::Rpc(format!("invalid genesis_hash from upstream node: {e}"))
                })?
            };

            // Update observed node_height immediately so /health reflects live catch-up progress.
            self.status.write().node_height = node_height;

            let local_tip = self.store.tip()?;

            // Fast path: local index is already at the node's exact canonical tip.
            if let Some(ref tip) = local_tip {
                if tip.height == node_height && tip.hash == node_tip_hash {
                    break;
                }
            }

            // Determine starting height, checking for and resolving chain reorgs if needed.
            let next_height = match local_tip {
                None => {
                    // Fresh index: fetch and index genesis block (height 0).
                    let gen_resp = self.rpc.get_block_by_height(0).await?;
                    let gen_hash = gen_resp.block.header.block_hash();
                    if gen_hash != node_genesis {
                        return Err(AppError::Config(format!(
                            "node returned genesis block {} != reported genesis_hash {}",
                            hex::encode(gen_hash),
                            hex::encode(node_genesis)
                        )));
                    }
                    let touched = self.store.apply_block(0, &gen_resp.block)?;
                    block_affected.extend(touched);
                    self.update_progress(0, node_height, gen_hash, false);
                    1
                }
                Some(ref tip) => {
                    let needs_reorg = if tip.height > node_height {
                        true
                    } else {
                        let hdr_resp = self.rpc.get_headers(tip.height, 1).await?;
                        !matches!(
                            hdr_resp.headers.first(),
                            Some(h) if h.height == tip.height && h.hash == tip.hash
                        )
                    };

                    if needs_reorg {
                        let scan_from = tip.height.min(node_height);
                        let common_height = self.find_common_ancestor(scan_from).await?;
                        warn!(
                            old_height = tip.height,
                            common_height,
                            node_height,
                            "chain reorg detected; rolling back index to common ancestor"
                        );

                        while let Some(cur_h) = self.store.height()? {
                            if cur_h <= common_height {
                                break;
                            }
                            let (rolled_h, touched) = self.store.rollback_tip()?;
                            debug!(
                                height = rolled_h,
                                touched = touched.len(),
                                "rolled back block"
                            );
                            block_affected.extend(touched);
                        }

                        reorg_info = Some(match reorg_info {
                            Some((orig_old, prev_common)) => {
                                (orig_old, prev_common.min(common_height))
                            }
                            None => (tip.height, common_height),
                        });

                        if let Some(anc_tip) = self.store.tip()? {
                            self.update_progress(anc_tip.height, node_height, anc_tip.hash, false);
                        }
                        common_height.saturating_add(1)
                    } else {
                        tip.height.saturating_add(1)
                    }
                }
            };

            // Apply canonical blocks from `next_height..=node_height`.
            let mut mid_sync_reorg = false;
            for h in next_height..=node_height {
                if is_shutdown(shutdown) {
                    interrupted = true;
                    break;
                }

                let blk_resp = match self.rpc.get_block_by_height(h).await {
                    Ok(resp) => resp,
                    Err(AppError::RpcNotFound(_)) => {
                        // Upstream node may have reorged to a shorter chain mid-sync.
                        mid_sync_reorg = true;
                        break;
                    }
                    Err(err) => return Err(err),
                };

                // Guard against a concurrent reorg on the upstream node mid-catch-up.
                if let Some(cur_tip) = self.store.tip()? {
                    if blk_resp.block.header.prev_hash != cur_tip.hash {
                        warn!(
                            height = h,
                            expected_prev = %hex::encode(cur_tip.hash),
                            got_prev = %hex::encode(blk_resp.block.header.prev_hash),
                            "upstream node reorged during block catch-up; restarting reconciliation"
                        );
                        mid_sync_reorg = true;
                        break;
                    }
                }

                let blk_hash = blk_resp.block.header.block_hash();
                let touched = self.store.apply_block(h, &blk_resp.block)?;
                block_affected.extend(touched);
                self.update_progress(h, node_height, blk_hash, false);
            }

            if interrupted {
                break;
            }
            if !mid_sync_reorg {
                break;
            }
            if attempt + 1 == MAX_CONCURRENT_REORG_RETRIES {
                return Err(AppError::Rpc(
                    "upstream chain kept reorganizing during sync cycle; will retry".into(),
                ));
            }
        }

        if interrupted {
            return Ok(());
        }

        // Reconcile mempool and active 0-conf DSProofs AFTER block state is up-to-date so
        // subscribers waking on `NewTip` / `AddressesChanged` never observe double-counted balances.
        let mempool_diff = self.sync_mempool(reorg_info.is_some()).await?;

        let final_tip = self.store.tip()?;
        let now = now_unix_secs();
        {
            let mut st = self.status.write();
            st.node_height = node_height;
            st.last_sync_unix = now;
            if let Some(ref tip) = final_tip {
                st.indexed_height = tip.height;
                st.tip_hash = Some(hex::encode(tip.hash));
                st.synced = tip.height >= node_height;
            } else {
                st.synced = false;
            }
            if reorg_info.is_some() {
                st.reorg_count = st.reorg_count.saturating_add(1);
            }
        }

        // Emit WebSocket push notifications in deterministic order:
        // 1. Reorg notice (if any)
        // 2. NewTip header (if chain tip changed)
        // 3. Single deduplicated AddressesChanged (union of block & mempool diffs)
        // 4. Newly observed 0-conf DSProofs
        if let (Some((old_height, common_height)), Some(ref tip)) = (reorg_info, &final_tip) {
            info!(
                old_height,
                new_height = tip.height,
                common_height,
                "chain reorg reconciled"
            );
            self.events.publish(ChainEvent::Reorg {
                old_height,
                new_height: tip.height,
                common_height,
            });
        }

        if let Some(ref tip) = final_tip {
            let tip_changed = match &initial_tip {
                None => true,
                Some(prev) => prev.height != tip.height || prev.hash != tip.hash,
            };
            if tip_changed {
                self.events.publish(ChainEvent::NewTip(tip.to_summary()));
            }
        }

        block_affected.extend(mempool_diff.affected_addresses);
        if !block_affected.is_empty() {
            self.events.publish(ChainEvent::AddressesChanged(
                block_affected.into_iter().collect(),
            ));
        }

        for dsp in mempool_diff.new_dsproofs {
            self.events.publish(ChainEvent::NewDsProof(dsp));
        }

        Ok(())
    }

    /// Walk backwards in batches via `get_headers` to locate the highest block height whose hash
    /// matches between our local `IndexStore` and the upstream Scruple node.
    async fn find_common_ancestor(&self, max_height: u64) -> AppResult<u64> {
        let mut cursor = max_height;
        loop {
            let chunk_len = (cursor + 1).min(REORG_SCAN_CHUNK as u64);
            let start = cursor + 1 - chunk_len;
            let resp = self.rpc.get_headers(start, chunk_len as usize).await?;

            for hdr in resp.headers.iter().rev() {
                if let Some(local_hash) = self.store.get_block_hash(hdr.height)? {
                    if local_hash == hdr.hash {
                        return Ok(hdr.height);
                    }
                }
            }

            if start == 0 {
                return Err(AppError::Config(
                    "no common ancestor found with upstream node (genesis hash mismatch)".into(),
                ));
            }
            cursor = start - 1;
        }
    }

    /// Reconcile live mempool transactions and 0-conf double-spend proofs from the upstream node,
    /// fetching full transaction payloads only for newly seen txids (or after a reorg).
    async fn sync_mempool(&self, force_refresh: bool) -> AppResult<MempoolDiff> {
        let mp_resp = self.rpc.mempool().await?;
        let dsp_items = self.rpc.dsproofs().await?;

        let existing = if force_refresh {
            HashMap::new()
        } else {
            self.mempool.entries_snapshot()
        };

        let mut new_entries: Vec<MempoolTxEntry> = Vec::with_capacity(mp_resp.txs.len());
        let mut entries_by_id: HashMap<Hash32, usize> = HashMap::with_capacity(mp_resp.txs.len());
        let now = now_unix_secs();

        for item in mp_resp.txs {
            if let Some(cached) = existing.get(&item.txid) {
                let idx = new_entries.len();
                entries_by_id.insert(item.txid, idx);
                new_entries.push(cached.clone());
                continue;
            }

            let tx_resp = match self.rpc.get_tx(&item.txid).await {
                Ok(resp) => resp,
                Err(AppError::RpcNotFound(_)) => {
                    // Transaction was mined or evicted between `mempool()` and `get_tx()`.
                    debug!(txid = %hex::encode(item.txid), "mempool tx vanished before fetch");
                    continue;
                }
                Err(err) => return Err(err),
            };

            let mut spent_utxos = Vec::with_capacity(tx_resp.tx.inputs.len());
            let mut touched: BTreeSet<Hash32> = BTreeSet::new();
            for op in &tx_resp.tx.inputs {
                if let Some(stored) = self.store.get_utxo(op)? {
                    touched.insert(stored.addr_hash);
                    spent_utxos.push(stored);
                }
            }
            for out in &tx_resp.tx.outputs {
                touched.insert(out.addr_hash);
            }

            let fee = tx_resp.fee.unwrap_or(item.fee);
            let bytes = tx_resp
                .raw_bytes
                .len()
                .max(tx_resp.bytes)
                .max(item.bytes)
                .max(1);
            let fee_per_byte = tx_resp
                .fee_per_byte
                .filter(|v| v.is_finite())
                .unwrap_or_else(|| fee as f64 / bytes as f64);

            let entry = MempoolTxEntry {
                txid: tx_resp.txid,
                wtxid: tx_resp.wtxid,
                tx: tx_resp.tx,
                raw_bytes: tx_resp.raw_bytes,
                fee,
                bytes,
                fee_per_byte,
                spent_utxos,
                affected_addresses: touched.into_iter().collect(),
                first_seen: now,
            };

            let idx = new_entries.len();
            entries_by_id.insert(entry.txid, idx);
            new_entries.push(entry);
        }

        let dsproof_infos = self.resolve_dsproofs(&dsp_items, &new_entries, &entries_by_id)?;
        Ok(self
            .mempool
            .update_from_snapshot(new_entries, dsproof_infos))
    }

    fn resolve_dsproofs(
        &self,
        items: &[NodeDsProofItem],
        entries: &[MempoolTxEntry],
        entries_by_id: &HashMap<Hash32, usize>,
    ) -> AppResult<Vec<DsProofInfo>> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let mut addrs: BTreeSet<Hash32> = BTreeSet::new();
            if let Some(utxo) = self.store.get_utxo(&item.outpoint)? {
                addrs.insert(utxo.addr_hash);
            }
            if let Some(&idx) = entries_by_id.get(&item.original_txid) {
                addrs.extend(entries[idx].affected_addresses.iter().copied());
            }
            out.push(DsProofInfo {
                outpoint: format_outpoint_str(&item.outpoint),
                original_txid: hex::encode(item.original_txid),
                conflicting_txid: hex::encode(item.conflicting_txid),
                affected_addresses: addrs.into_iter().map(hex::encode).collect(),
            });
        }
        Ok(out)
    }

    fn update_progress(
        &self,
        indexed_height: u64,
        node_height: u64,
        tip_hash: Hash32,
        synced: bool,
    ) {
        let mut st = self.status.write();
        st.indexed_height = indexed_height;
        st.node_height = node_height;
        st.tip_hash = Some(hex::encode(tip_hash));
        st.synced = synced;
    }

    /// Run the continuous synchronization loop until `shutdown` transitions to `true`.
    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let base_interval = self.config.poll_interval();
        let max_backoff = MAX_ERROR_BACKOFF.max(base_interval);

        info!(
            network = network_name(self.config.network),
            poll_interval_ms = base_interval.as_millis() as u64,
            "starting SyncEngine loop"
        );

        loop {
            if *shutdown.borrow() {
                break;
            }

            let wait_dur = match self.sync_once_inner(Some(&shutdown)).await {
                Ok(()) => {
                    let prev_errs = self.consecutive_errors.swap(0, Ordering::Relaxed);
                    if prev_errs > 0 {
                        info!(
                            recovered_after_errors = prev_errs,
                            "SyncEngine recovered connection to upstream Scruple node"
                        );
                    }
                    base_interval
                }
                Err(AppError::Config(msg)) => {
                    self.consecutive_errors.fetch_add(1, Ordering::Relaxed);
                    self.total_errors.fetch_add(1, Ordering::Relaxed);
                    self.status.write().synced = false;
                    error!(error = %msg, "fatal SyncEngine configuration/genesis mismatch; stopping sync loop");
                    break;
                }
                Err(err) => {
                    let err_count = self.consecutive_errors.fetch_add(1, Ordering::Relaxed) + 1;
                    self.total_errors.fetch_add(1, Ordering::Relaxed);
                    self.status.write().synced = false;
                    let shift = (err_count - 1).min(5) as u32;
                    let backoff = base_interval
                        .checked_mul(1u32 << shift)
                        .unwrap_or(max_backoff)
                        .min(max_backoff);
                    warn!(
                        consecutive_errors = err_count,
                        backoff_ms = backoff.as_millis() as u64,
                        error = %err,
                        "sync cycle failed; backing off before retry"
                    );
                    backoff
                }
            };

            if *shutdown.borrow() {
                break;
            }

            tokio::select! {
                _ = tokio::time::sleep(wait_dur) => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }

        info!("SyncEngine stopped cleanly");
    }
}

fn is_shutdown(shutdown: Option<&watch::Receiver<bool>>) -> bool {
    shutdown.is_some_and(|rx| *rx.borrow())
}

/// Helper to build a [`StoredHeader`] summary outside tests (re-export convenience check).
#[allow(dead_code)]
fn _assert_stored_header_usable(_h: &StoredHeader) {}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use scruple::crypto::{address_hash_from_pubkey, generate_keypair_from_seed, sign_message};
    use scruple::params::{Network, NetworkParams, BLOCK_REWARD, BLOCK_VERSION};
    use scruple::rpc::ChainInfo;
    use scruple::types::{Block, BlockHeader, OutPoint, Output, Transaction, TxAuth};

    use crate::rpc_client::{
        NodeBlockResponse, NodeHeaderItem, NodeHeadersResponse, NodeMempoolEntry,
        NodeMempoolResponse, NodeTxResponse,
    };
    use crate::types::{BroadcastResult, BumpResult};

    struct MockNodeState {
        network: String,
        blocks: Vec<Block>,
        mempool: Vec<(Transaction, u64)>, // (tx, fee)
        dsproofs: Vec<NodeDsProofItem>,
        fail_info: bool,
    }

    struct MockNodeRpc {
        state: RwLock<MockNodeState>,
    }

    impl MockNodeRpc {
        fn new_devnet() -> Self {
            let params = NetworkParams::for_network(Network::Devnet);
            let gen = genesis_block(&params);
            Self {
                state: RwLock::new(MockNodeState {
                    network: "devnet".to_string(),
                    blocks: vec![gen],
                    mempool: Vec::new(),
                    dsproofs: Vec::new(),
                    fail_info: false,
                }),
            }
        }

        fn push_coinbase_block(&self, miner: Hash32, nonce: u64) -> Block {
            let mut st = self.state.write();
            let height = st.blocks.len() as u64;
            let prev = st.blocks.last().unwrap();
            let prev_hash = prev.header.block_hash();
            let ts = prev.header.timestamp + 300;
            let cb = Transaction::new_coinbase(height, miner, BLOCK_REWARD);
            let txs = vec![cb];
            let blk = Block {
                header: BlockHeader {
                    version: BLOCK_VERSION,
                    prev_hash,
                    merkle_root: Block::compute_merkle_root(&txs),
                    timestamp: ts,
                    target_bits: prev.header.target_bits,
                    nonce,
                },
                transactions: txs,
            };
            st.blocks.push(blk.clone());
            blk
        }

        fn push_block_with_txs(
            &self,
            miner: Hash32,
            extra_txs: Vec<Transaction>,
            fee_sum: u64,
            nonce: u64,
        ) -> Block {
            let mut st = self.state.write();
            let height = st.blocks.len() as u64;
            let prev = st.blocks.last().unwrap();
            let prev_hash = prev.header.block_hash();
            let ts = prev.header.timestamp + 300;
            let mut txs = Vec::with_capacity(1 + extra_txs.len());
            txs.push(Transaction::new_coinbase(
                height,
                miner,
                BLOCK_REWARD + fee_sum,
            ));
            txs.extend(extra_txs);
            let blk = Block {
                header: BlockHeader {
                    version: BLOCK_VERSION,
                    prev_hash,
                    merkle_root: Block::compute_merkle_root(&txs),
                    timestamp: ts,
                    target_bits: prev.header.target_bits,
                    nonce,
                },
                transactions: txs,
            };
            st.blocks.push(blk.clone());
            blk
        }

        fn replace_from_height(&self, fork_base_height: u64, new_miners: &[(Hash32, u64)]) {
            let mut st = self.state.write();
            st.blocks.truncate((fork_base_height + 1) as usize);
            for &(miner, nonce) in new_miners {
                let height = st.blocks.len() as u64;
                let prev = st.blocks.last().unwrap();
                let prev_hash = prev.header.block_hash();
                let ts = prev.header.timestamp + 301;
                let cb = Transaction::new_coinbase(height, miner, BLOCK_REWARD);
                let txs = vec![cb];
                let blk = Block {
                    header: BlockHeader {
                        version: BLOCK_VERSION,
                        prev_hash,
                        merkle_root: Block::compute_merkle_root(&txs),
                        timestamp: ts,
                        target_bits: prev.header.target_bits,
                        nonce,
                    },
                    transactions: txs,
                };
                st.blocks.push(blk);
            }
        }
    }

    #[async_trait]
    impl NodeRpc for MockNodeRpc {
        async fn info(&self) -> AppResult<ChainInfo> {
            let st = self.state.read();
            if st.fail_info {
                return Err(AppError::Rpc("simulated node outage".into()));
            }
            let tip = st.blocks.last().unwrap();
            let gen = st.blocks.first().unwrap();
            let mp_bytes: usize = st.mempool.iter().map(|(t, _)| t.to_bytes().len()).sum();
            Ok(ChainInfo {
                height: (st.blocks.len() - 1) as u64,
                header_height: (st.blocks.len() - 1) as u64,
                tip_hash: hex::encode(tip.header.block_hash()),
                genesis_hash: hex::encode(gen.header.block_hash()),
                mempool_len: st.mempool.len(),
                mempool_bytes: mp_bytes,
                utxo_count: 0,
                pruned_below_height: 0,
                next_target_bits: format!("0x{:08x}", tip.header.target_bits),
                peers: vec![],
                connected_peers: 0,
                ban_count: 0,
                network: st.network.clone(),
                coinbase_maturity: 2,
                block_reward: BLOCK_REWARD,
                dust_floor: 5_000,
                txindex: true,
                clock_skew_warnings: 0,
                dsproof_count: st.dsproofs.len(),
            })
        }

        async fn get_headers(
            &self,
            from_height: u64,
            count: usize,
        ) -> AppResult<NodeHeadersResponse> {
            let st = self.state.read();
            let tip_height = (st.blocks.len() - 1) as u64;
            let mut headers = Vec::new();
            let start = from_height as usize;
            let end = (start.saturating_add(count)).min(st.blocks.len());
            for (h, blk) in st.blocks.iter().enumerate().take(end).skip(start) {
                headers.push(NodeHeaderItem {
                    height: h as u64,
                    hash: blk.header.block_hash(),
                    prev_hash: blk.header.prev_hash,
                    merkle_root: blk.header.merkle_root,
                    timestamp: blk.header.timestamp,
                    target_bits: blk.header.target_bits,
                    nonce: blk.header.nonce,
                    tx_count: blk.transactions.len() as u32,
                    bytes: blk.to_bytes().len() as u32,
                });
            }
            Ok(NodeHeadersResponse {
                tip_height,
                headers,
            })
        }

        async fn get_block_by_height(&self, height: u64) -> AppResult<NodeBlockResponse> {
            let st = self.state.read();
            let blk = st.blocks.get(height as usize).cloned().ok_or_else(|| {
                AppError::RpcNotFound(format!("block at height {height} not found"))
            })?;
            let raw_bytes = blk.to_bytes();
            let hash = blk.header.block_hash();
            Ok(NodeBlockResponse {
                height: Some(height),
                hash,
                block: blk,
                raw_bytes,
            })
        }

        async fn get_block_by_hash(&self, hash: &Hash32) -> AppResult<NodeBlockResponse> {
            let st = self.state.read();
            for (h, blk) in st.blocks.iter().enumerate() {
                if blk.header.block_hash() == *hash {
                    return Ok(NodeBlockResponse {
                        height: Some(h as u64),
                        hash: *hash,
                        block: blk.clone(),
                        raw_bytes: blk.to_bytes(),
                    });
                }
            }
            Err(AppError::RpcNotFound("block hash not found".into()))
        }

        async fn mempool(&self) -> AppResult<NodeMempoolResponse> {
            let st = self.state.read();
            let mut txs = Vec::with_capacity(st.mempool.len());
            let mut total_bytes = 0usize;
            for (tx, fee) in &st.mempool {
                let bytes = tx.to_bytes().len();
                total_bytes += bytes;
                txs.push(NodeMempoolEntry {
                    txid: tx.txid(),
                    fee: *fee,
                    bytes,
                    fee_per_byte: *fee as f64 / bytes.max(1) as f64,
                    inputs: tx.inputs.len(),
                    outputs: tx.outputs.len(),
                });
            }
            Ok(NodeMempoolResponse {
                count: txs.len(),
                bytes: total_bytes,
                txs,
            })
        }

        async fn get_tx(&self, txid: &Hash32) -> AppResult<NodeTxResponse> {
            let st = self.state.read();
            for (tx, fee) in &st.mempool {
                if tx.txid() == *txid {
                    let raw_bytes = tx.to_bytes();
                    let bytes = raw_bytes.len();
                    let ds = st
                        .dsproofs
                        .iter()
                        .any(|d| d.original_txid == *txid || d.conflicting_txid == *txid);
                    return Ok(NodeTxResponse {
                        txid: *txid,
                        wtxid: tx.wtxid(),
                        in_mempool: true,
                        confirmations: 0,
                        block_height: None,
                        block_hash: None,
                        tx_index: None,
                        timestamp: None,
                        is_coinbase: false,
                        bytes,
                        fee: Some(*fee),
                        fee_per_byte: Some(*fee as f64 / bytes.max(1) as f64),
                        double_spend_detected: ds,
                        raw_bytes,
                        tx: tx.clone(),
                    });
                }
            }
            Err(AppError::RpcNotFound("tx not found".into()))
        }

        async fn dsproofs(&self) -> AppResult<Vec<NodeDsProofItem>> {
            Ok(self.state.read().dsproofs.clone())
        }

        async fn submit_tx(&self, _tx_hex: &str, _fast_fluff: bool) -> AppResult<BroadcastResult> {
            Err(AppError::Internal("unused in sync mock".into()))
        }

        async fn bump_tx(&self, _bump_hex: &str) -> AppResult<BumpResult> {
            Err(AppError::Internal("unused in sync mock".into()))
        }
    }

    fn devnet_config() -> Config {
        Config {
            network: Network::Devnet,
            poll_interval_ms: 50,
            ..Config::default()
        }
    }

    #[tokio::test]
    async fn startup_genesis_and_network_mismatch_fails_fast() {
        let rpc = Arc::new(MockNodeRpc::new_devnet());
        let store = Arc::new(IndexStore::open_in_memory().unwrap());
        let mempool = Arc::new(MempoolState::new());
        let events = EventBus::new(32);

        // Configure SyncEngine for Mainnet while node is on Devnet -> must fail with AppError::Config!
        let mut wrong_cfg = devnet_config();
        wrong_cfg.network = Network::Mainnet;
        let engine = SyncEngine::new(rpc, store, mempool, events, wrong_cfg);
        let err = engine.sync_once().await.unwrap_err();
        assert!(
            matches!(err, AppError::Config(_)),
            "expected Config mismatch error, got {err:?}"
        );
    }

    #[tokio::test]
    async fn sync_engine_catchup_live_block_mempool_dsproof_and_multi_block_reorg() {
        let rpc = Arc::new(MockNodeRpc::new_devnet());
        let store = Arc::new(IndexStore::open_in_memory().unwrap());
        let mempool = Arc::new(MempoolState::new());
        let events = EventBus::new(64);
        let mut rx = events.subscribe();

        let (alice_pk, alice_sk) = generate_keypair_from_seed([0x07; 32]);
        let alice = address_hash_from_pubkey(&alice_pk);
        let bob = [0x22; 32];
        let fork_miner_a = [0xa1; 32];
        let fork_miner_b = [0xb2; 32];
        let alt_miner_1 = [0xc1; 32];
        let alt_miner_2 = [0xc2; 32];
        let alt_miner_3 = [0xc3; 32];

        // 1. Initial chain has genesis + 3 blocks (height 3).
        rpc.push_coinbase_block(alice, 1);
        rpc.push_coinbase_block(alice, 2);
        let blk3 = rpc.push_coinbase_block(fork_miner_a, 3);

        let engine = SyncEngine::new(
            rpc.clone(),
            store.clone(),
            mempool.clone(),
            events.clone(),
            devnet_config(),
        );
        engine.sync_once().await.unwrap();

        let st = engine.status();
        assert!(st.synced);
        assert_eq!(st.indexed_height, 3);
        assert_eq!(st.node_height, 3);
        assert_eq!(
            st.tip_hash.as_deref(),
            Some(hex::encode(blk3.header.block_hash()).as_str())
        );
        assert_eq!(st.reorg_count, 0);

        // Drain initial catch-up events: NewTip(3) + AddressesChanged containing alice & fork_miner_a.
        let mut saw_tip_3 = false;
        let mut saw_initial_addrs = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                ChainEvent::NewTip(hdr) if hdr.height == 3 => saw_tip_3 = true,
                ChainEvent::AddressesChanged(addrs)
                    if addrs.contains(&alice) && addrs.contains(&fork_miner_a) =>
                {
                    saw_initial_addrs = true;
                }
                _ => {}
            }
        }
        assert!(saw_tip_3);
        assert!(saw_initial_addrs);

        // 2. Add a live signed mempool tx spending block 1 coinbase (alice -> bob) + a DSProof.
        let op1 = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let utxo1 = store.get_utxo(&op1).unwrap().unwrap();
        let mut mp_outputs = vec![
            Output::new_v1(bob, 30_000_000),
            Output::new_v1(alice, 69_995_000),
        ];
        mp_outputs.sort();
        let mut mp_tx = Transaction {
            coinbase_height: None,
            inputs: vec![op1],
            outputs: mp_outputs,
            auth: Vec::new(),
        };
        let sh = mp_tx.sighash(&[utxo1.to_core_utxo()]);
        let sig = sign_message(&alice_sk, &sh).unwrap();
        mp_tx.auth = vec![TxAuth::single_sig(alice_pk, sig)];
        let mp_txid = mp_tx.txid();

        {
            let mut node = rpc.state.write();
            node.mempool.push((mp_tx.clone(), 5_000));
            node.dsproofs.push(NodeDsProofItem {
                outpoint: op1,
                original_txid: mp_txid,
                conflicting_txid: [0xee; 32],
            });
        }

        engine.sync_once().await.unwrap();
        assert!(mempool.contains_tx(&mp_txid));
        assert!(mempool.is_outpoint_spent(&op1));
        assert_eq!(mempool.address_unconfirmed_delta(&bob), 30_000_000);
        assert_eq!(mempool.address_unconfirmed_delta(&alice), -30_005_000);
        assert!(mempool.has_dsproof_for_tx(&mp_txid));

        let mut saw_mp_addrs = false;
        let mut saw_dsp = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                ChainEvent::AddressesChanged(addrs) => {
                    if addrs.contains(&alice) && addrs.contains(&bob) {
                        saw_mp_addrs = true;
                    }
                }
                ChainEvent::NewDsProof(dsp) => {
                    assert_eq!(dsp.original_txid, hex::encode(mp_txid));
                    assert!(dsp.affected_addresses.contains(&hex::encode(alice)));
                    assert!(dsp.affected_addresses.contains(&hex::encode(bob)));
                    saw_dsp = true;
                }
                _ => {}
            }
        }
        assert!(saw_mp_addrs);
        assert!(saw_dsp);

        // 3. Live block 4 confirms `mp_tx` and clears mempool & dsproofs.
        {
            let mut node = rpc.state.write();
            node.mempool.clear();
            node.dsproofs.clear();
        }
        let blk4 = rpc.push_block_with_txs(fork_miner_b, vec![mp_tx.clone()], 5_000, 4);
        engine.sync_once().await.unwrap();
        assert_eq!(engine.status().indexed_height, 4);
        assert!(!mempool.contains_tx(&mp_txid));
        assert!(!mempool.is_outpoint_spent(&op1));
        assert!(store.get_utxo(&op1).unwrap().is_none());

        let mut saw_tip_4 = false;
        let mut saw_blk4_addrs = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                ChainEvent::NewTip(hdr)
                    if hdr.height == 4 && hdr.hash == hex::encode(blk4.header.block_hash()) =>
                {
                    saw_tip_4 = true;
                }
                ChainEvent::AddressesChanged(addrs)
                    if addrs.contains(&alice)
                        && addrs.contains(&bob)
                        && addrs.contains(&fork_miner_b) =>
                {
                    saw_blk4_addrs = true;
                }
                _ => {}
            }
        }
        assert!(saw_tip_4);
        assert!(saw_blk4_addrs);

        // 4. Multi-block reorg: roll back heights 3 & 4 (fork_miner_a, fork_miner_b, bob, alice)
        //    and replace from common ancestor height 2 with 3 new blocks (heights 3, 4, 5)!
        rpc.replace_from_height(
            2,
            &[(alt_miner_1, 103), (alt_miner_2, 104), (alt_miner_3, 105)],
        );

        engine.sync_once().await.unwrap();

        let st_reorg = engine.status();
        assert!(st_reorg.synced);
        assert_eq!(st_reorg.indexed_height, 5);
        assert_eq!(st_reorg.node_height, 5);
        assert_eq!(st_reorg.reorg_count, 1);
        // Block 4's spend of op1 was rolled back -> op1 is unspent again!
        assert!(store.get_utxo(&op1).unwrap().is_some());

        let mut saw_reorg_event = false;
        let mut saw_tip_5 = false;
        let mut reorg_addrs: BTreeSet<Hash32> = BTreeSet::new();
        while let Ok(ev) = rx.try_recv() {
            match ev {
                ChainEvent::Reorg {
                    old_height,
                    new_height,
                    common_height,
                } => {
                    assert_eq!(old_height, 4);
                    assert_eq!(new_height, 5);
                    assert_eq!(common_height, 2);
                    saw_reorg_event = true;
                }
                ChainEvent::NewTip(hdr) if hdr.height == 5 => {
                    saw_tip_5 = true;
                }
                ChainEvent::AddressesChanged(addrs) => {
                    reorg_addrs.extend(addrs);
                }
                _ => {}
            }
        }
        assert!(saw_reorg_event, "expected ChainEvent::Reorg");
        assert!(saw_tip_5, "expected ChainEvent::NewTip at height 5");
        // Both rolled-back addresses (fork_miner_a, fork_miner_b, alice, bob) AND new-fork
        // addresses (alt_miner_1, alt_miner_2, alt_miner_3) must be notified!
        for addr in [
            alice,
            bob,
            fork_miner_a,
            fork_miner_b,
            alt_miner_1,
            alt_miner_2,
            alt_miner_3,
        ] {
            assert!(
                reorg_addrs.contains(&addr),
                "missing reorg notification for addr {}",
                hex::encode(addr)
            );
        }
    }

    #[tokio::test]
    async fn sync_engine_run_recovers_after_transient_outage_and_shuts_down_cleanly() {
        let rpc = Arc::new(MockNodeRpc::new_devnet());
        rpc.state.write().fail_info = true;

        let store = Arc::new(IndexStore::open_in_memory().unwrap());
        let mempool = Arc::new(MempoolState::new());
        let events = EventBus::new(16);
        let engine = Arc::new(SyncEngine::new(
            rpc.clone(),
            store.clone(),
            mempool.clone(),
            events,
            devnet_config(),
        ));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(engine.clone().run(shutdown_rx));

        // Wait for at least one transient error to be recorded.
        for _ in 0..40 {
            if engine.consecutive_errors() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(engine.consecutive_errors() >= 1);
        assert!(!engine.status().synced);

        // Restore upstream node and add block 1; SyncEngine should recover automatically.
        rpc.push_coinbase_block([0x55; 32], 1);
        rpc.state.write().fail_info = false;

        for _ in 0..80 {
            if engine.status().synced && engine.status().indexed_height == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(engine.status().synced);
        assert_eq!(engine.status().indexed_height, 1);
        assert_eq!(engine.consecutive_errors(), 0);
        assert!(engine.total_errors() >= 1);

        // Trigger graceful shutdown.
        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("SyncEngine::run should exit promptly on shutdown")
            .unwrap();
    }

    #[tokio::test]
    async fn sync_engine_handles_shorter_chain_reorg_and_local_genesis_mismatch() {
        // 1. Shorter-chain reorg (height 4 -> common 2 -> height 3) + same-height reorg (3 -> 3').
        let rpc = Arc::new(MockNodeRpc::new_devnet());
        let store = Arc::new(IndexStore::open_in_memory().unwrap());
        let mempool = Arc::new(MempoolState::new());
        let events = EventBus::new(32);
        let mut rx = events.subscribe();

        let m1 = [0x11; 32];
        let m2 = [0x22; 32];
        let m3 = [0x33; 32];
        let m4 = [0x44; 32];
        let alt3 = [0x55; 32];
        let alt3b = [0x66; 32];

        rpc.push_coinbase_block(m1, 1);
        rpc.push_coinbase_block(m2, 2);
        rpc.push_coinbase_block(m3, 3);
        rpc.push_coinbase_block(m4, 4);

        let engine = SyncEngine::new(
            rpc.clone(),
            store.clone(),
            mempool.clone(),
            events,
            devnet_config(),
        );
        engine.sync_once().await.unwrap();
        assert_eq!(engine.status().indexed_height, 4);
        while rx.try_recv().is_ok() {}

        // Reorg to shorter chain (height 3).
        rpc.replace_from_height(2, &[(alt3, 99)]);
        engine.sync_once().await.unwrap();
        assert_eq!(engine.status().indexed_height, 3);
        assert_eq!(engine.status().node_height, 3);
        assert!(engine.status().synced);
        assert_eq!(engine.status().reorg_count, 1);

        let mut saw_shorter_reorg = false;
        let mut addrs = BTreeSet::new();
        while let Ok(ev) = rx.try_recv() {
            match ev {
                ChainEvent::Reorg {
                    old_height: 4,
                    new_height: 3,
                    common_height: 2,
                } => saw_shorter_reorg = true,
                ChainEvent::AddressesChanged(a) => addrs.extend(a),
                _ => {}
            }
        }
        assert!(saw_shorter_reorg);
        assert!(addrs.contains(&m3));
        assert!(addrs.contains(&m4));
        assert!(addrs.contains(&alt3));

        // Same-height reorg (height 3 -> different block at height 3).
        rpc.replace_from_height(2, &[(alt3b, 199)]);
        engine.sync_once().await.unwrap();
        assert_eq!(engine.status().indexed_height, 3);
        assert_eq!(engine.status().reorg_count, 2);

        let mut saw_same_height_reorg = false;
        while let Ok(ev) = rx.try_recv() {
            if matches!(
                ev,
                ChainEvent::Reorg {
                    old_height: 3,
                    new_height: 3,
                    common_height: 2
                }
            ) {
                saw_same_height_reorg = true;
            }
        }
        assert!(saw_same_height_reorg);

        // 2. Local IndexStore initialized with Testnet genesis fails fast against Devnet node.
        let testnet_store = Arc::new(IndexStore::open_in_memory().unwrap());
        let testnet_gen = genesis_block(&NetworkParams::for_network(Network::Testnet));
        testnet_store.apply_block(0, &testnet_gen).unwrap();
        let bad_engine = SyncEngine::new(
            rpc,
            testnet_store,
            Arc::new(MempoolState::new()),
            EventBus::new(16),
            devnet_config(),
        );
        let err = bad_engine.sync_once().await.unwrap_err();
        assert!(matches!(err, AppError::Config(_)), "got {err:?}");
    }
}
