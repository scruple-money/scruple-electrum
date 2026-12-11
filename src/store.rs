//! Persistent `redb`-backed blockchain index for `scruple-electrum`.
//!
//! Owned by the `storage` builder. Provides atomic block application, undo-log reorg rollback,
//! O(log N) UTXO/address/tx lookups, and local dual-root Merkle proof generation.
//!
//! ## Scruple Consensus Alignment
//! - **Genesis (height 0):** Per Scruple consensus (`scruple::chain::genesis_block`), the height-0
//!   coinbase output is an unspendable burn output (`genesis_commitment`). Its header, block hash,
//!   and coinbase transaction metadata/raw bytes/Merkle leaves ARE indexed, while its unspendable
//!   burn output is NOT inserted into `UTXOS_TABLE`, `ADDR_UTXOS_TABLE`, or `ADDR_HISTORY_TABLE`
//!   so `utxo_count()` and UTXO lookups match the Scruple node 1:1.
//! - **Intra-block spends:** Scruple forbids intra-block UTXO chaining. All non-coinbase inputs in
//!   a block are resolved and removed against the pre-block UTXO set before newly created outputs of
//!   the block are inserted, rejecting intra-block double-spends atomically.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use redb::{backends::InMemoryBackend, Database, ReadableTable, TableDefinition, WriteTransaction};
use scruple::codec::Decoder;
use scruple::crypto::Hash32;
use scruple::types::{Block, BlockHeader, OutPoint, Transaction};

use crate::error::{AppError, AppResult};
use crate::types::{
    compute_merkle_proof_from_hashes, ConfirmedHistoryRecord, MerkleProof, StatusHistoryItem,
    StoredHeader, StoredTxMeta, StoredUtxo,
};

/// On-disk index schema version stored in `META_TABLE`.
const SCHEMA_VERSION: u32 = 1;

// ---------------------------------------------------------------------------
// redb table definitions (lexicographic big-endian composite keys for range scans)
// ---------------------------------------------------------------------------

/// Singleton metadata (`schema_version`, `tip_height`, `tip_hash`, `genesis_hash`, `utxo_count`).
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
/// `height (u64) -> StoredHeader` (fixed 125 B).
const HEADERS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("headers");
/// `block_hash ([u8; 32]) -> height (u64)`.
const HASH_TO_HEIGHT_TABLE: TableDefinition<&[u8; 32], u64> =
    TableDefinition::new("hash_to_height");
/// `txid ([u8; 32]) -> StoredTxMeta` (fixed 97 B, excludes raw bytes for fast metadata queries).
const TX_META_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("tx_meta");
/// `txid ([u8; 32]) -> canonical raw transaction bytes`.
const TX_RAW_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("tx_raw");
/// `(height[8 BE] || tx_index[4 BE]) -> (txid[32] || wtxid[32])` for O(1) position lookup & Merkle proofs.
const BLOCK_TXS_TABLE: TableDefinition<&[u8; 12], &[u8; 64]> = TableDefinition::new("block_txs");
/// `(height[8 BE] || tx_index[4 BE] || out_index[4 BE]) -> StoredUtxo payload` (fixed 74 B).
const UTXOS_TABLE: TableDefinition<&[u8; 16], &[u8]> = TableDefinition::new("utxos");
/// `(addr_hash[32] || outpoint[16 BE]) -> ()` secondary index for sub-ms `list_unspent`.
const ADDR_UTXOS_TABLE: TableDefinition<&[u8; 48], ()> = TableDefinition::new("addr_utxos");
/// `(addr_hash[32] || height[8 BE] || tx_index[4 BE]) -> ConfirmedHistoryRecord payload` (fixed 57 B).
const ADDR_HISTORY_TABLE: TableDefinition<&[u8; 44], &[u8]> = TableDefinition::new("addr_history");
/// `addr_hash ([u8; 32]) -> total confirmed history entry count (u64)` for O(1) pagination totals.
const ADDR_HISTORY_COUNT_TABLE: TableDefinition<&[u8; 32], u64> =
    TableDefinition::new("addr_history_count");
/// `height (u64) -> serialized BlockUndo` for atomic O(block_size) reorg rollbacks.
const BLOCK_UNDO_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("block_undo");

const META_SCHEMA_VERSION: &str = "schema_version";
const META_TIP_HEIGHT: &str = "tip_height";
const META_TIP_HASH: &str = "tip_hash";
const META_GENESIS_HASH: &str = "genesis_hash";
const META_UTXO_COUNT: &str = "utxo_count";

const STORED_HEADER_LEN: usize = 32 + BlockHeader::BYTE_LEN + 4 + 4; // 125 bytes
const STORED_TX_META_LEN: usize = 32 + 8 + 4 + 32 + 8 + 8 + 4 + 1; // 97 bytes
const STORED_UTXO_VAL_LEN: usize = 32 + 1 + 32 + 8 + 1; // 74 bytes
const HISTORY_VAL_LEN: usize = 32 + 8 + 8 + 8 + 1; // 57 bytes

/// Thread-safe persistent index backed by pure-Rust `redb`.
#[derive(Clone)]
pub struct IndexStore {
    db: Arc<Database>,
}

impl fmt::Debug for IndexStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexStore").finish_non_exhaustive()
    }
}

/// Complete undo log recorded atomically with every applied block.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BlockUndo {
    block_hash: Hash32,
    txids: Vec<Hash32>,
    created_utxos: Vec<(OutPoint, Hash32)>,
    spent_utxos: Vec<StoredUtxo>,
    history_keys: Vec<[u8; 44]>,
}

struct PreparedTx {
    txid: Hash32,
    wtxid: Hash32,
    raw_bytes: Vec<u8>,
    bytes_len: u32,
}

struct PendingTxHistory {
    tx_index: u32,
    txid: Hash32,
    is_coinbase: bool,
    fee: u64,
    addr_deltas: BTreeMap<Hash32, i128>,
}

impl IndexStore {
    /// Open or initialize the persistent `redb` database at `path` (creating parent directories).
    pub fn open(path: &Path) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let db = Database::create(path).map_err(storage_err)?;
        let store = Self { db: Arc::new(db) };
        store.init_schema()?;
        Ok(store)
    }

    /// Open an ephemeral in-memory `redb` database (for unit & integration tests).
    pub fn open_in_memory() -> AppResult<Self> {
        let db = Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .map_err(storage_err)?;
        let store = Self { db: Arc::new(db) };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> AppResult<()> {
        let w = self.db.begin_write().map_err(storage_err)?;
        {
            let mut meta_tbl = w.open_table(META_TABLE).map_err(storage_err)?;
            let _ = w.open_table(HEADERS_TABLE).map_err(storage_err)?;
            let _ = w.open_table(HASH_TO_HEIGHT_TABLE).map_err(storage_err)?;
            let _ = w.open_table(TX_META_TABLE).map_err(storage_err)?;
            let _ = w.open_table(TX_RAW_TABLE).map_err(storage_err)?;
            let _ = w.open_table(BLOCK_TXS_TABLE).map_err(storage_err)?;
            let _ = w.open_table(UTXOS_TABLE).map_err(storage_err)?;
            let _ = w.open_table(ADDR_UTXOS_TABLE).map_err(storage_err)?;
            let _ = w.open_table(ADDR_HISTORY_TABLE).map_err(storage_err)?;
            let _ = w
                .open_table(ADDR_HISTORY_COUNT_TABLE)
                .map_err(storage_err)?;
            let _ = w.open_table(BLOCK_UNDO_TABLE).map_err(storage_err)?;

            let existing_ver = meta_tbl
                .get(META_SCHEMA_VERSION)
                .map_err(storage_err)?
                .map(|g| decode_u32(g.value(), META_SCHEMA_VERSION))
                .transpose()?;
            match existing_ver {
                Some(ver) if ver == SCHEMA_VERSION => {}
                Some(ver) => {
                    return Err(AppError::Storage(format!(
                        "unsupported index schema version {ver} (supported: {SCHEMA_VERSION})"
                    )));
                }
                None => {
                    let has_tip = meta_tbl
                        .get(META_TIP_HEIGHT)
                        .map_err(storage_err)?
                        .is_some();
                    let has_gen = meta_tbl
                        .get(META_GENESIS_HASH)
                        .map_err(storage_err)?
                        .is_some();
                    if has_tip || has_gen {
                        return Err(AppError::Storage(
                            "corrupt index database: missing schema_version".into(),
                        ));
                    }
                    meta_tbl
                        .insert(META_SCHEMA_VERSION, SCHEMA_VERSION.to_le_bytes().as_slice())
                        .map_err(storage_err)?;
                    meta_tbl
                        .insert(META_UTXO_COUNT, 0u64.to_le_bytes().as_slice())
                        .map_err(storage_err)?;
                }
            }
        }
        w.commit().map_err(storage_err)?;
        Ok(())
    }

    /// Return the currently indexed tip header, or `None` if no blocks (not even genesis) are indexed.
    pub fn tip(&self) -> AppResult<Option<StoredHeader>> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let meta_tbl = r.open_table(META_TABLE).map_err(storage_err)?;
        let Some(tip_guard) = meta_tbl.get(META_TIP_HEIGHT).map_err(storage_err)? else {
            return Ok(None);
        };
        let tip_h = decode_u64(tip_guard.value(), META_TIP_HEIGHT)?;
        let headers_tbl = r.open_table(HEADERS_TABLE).map_err(storage_err)?;
        let hdr_guard = headers_tbl
            .get(tip_h)
            .map_err(storage_err)?
            .ok_or_else(|| {
                AppError::Storage(format!(
                    "corrupt index: missing tip header at height {tip_h}"
                ))
            })?;
        Ok(Some(decode_header(tip_h, hdr_guard.value())?))
    }

    /// Return the currently indexed tip height, or `None` if the store is empty.
    pub fn height(&self) -> AppResult<Option<u64>> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let meta_tbl = r.open_table(META_TABLE).map_err(storage_err)?;
        match meta_tbl.get(META_TIP_HEIGHT).map_err(storage_err)? {
            Some(g) => Ok(Some(decode_u64(g.value(), META_TIP_HEIGHT)?)),
            None => Ok(None),
        }
    }

    /// Return the genesis block hash (height 0) if indexed.
    pub fn genesis_hash(&self) -> AppResult<Option<Hash32>> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let meta_tbl = r.open_table(META_TABLE).map_err(storage_err)?;
        match meta_tbl.get(META_GENESIS_HASH).map_err(storage_err)? {
            Some(g) => Ok(Some(decode_hash32(g.value(), META_GENESIS_HASH)?)),
            None => Ok(None),
        }
    }

    /// Fetch a stored block header by height.
    pub fn get_header(&self, height: u64) -> AppResult<Option<StoredHeader>> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let headers_tbl = r.open_table(HEADERS_TABLE).map_err(storage_err)?;
        match headers_tbl.get(height).map_err(storage_err)? {
            Some(g) => Ok(Some(decode_header(height, g.value())?)),
            None => Ok(None),
        }
    }

    /// Fetch up to `count` contiguous headers starting at `start_height` in ascending height order.
    pub fn get_headers_range(
        &self,
        start_height: u64,
        count: usize,
    ) -> AppResult<Vec<StoredHeader>> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let r = self.db.begin_read().map_err(storage_err)?;
        let meta_tbl = r.open_table(META_TABLE).map_err(storage_err)?;
        let Some(tip_guard) = meta_tbl.get(META_TIP_HEIGHT).map_err(storage_err)? else {
            return Ok(Vec::new());
        };
        let tip_h = decode_u64(tip_guard.value(), META_TIP_HEIGHT)?;
        if start_height > tip_h {
            return Ok(Vec::new());
        }
        let end_height = tip_h.min(start_height.saturating_add((count - 1) as u64));
        let expected_len = (end_height - start_height + 1) as usize;

        let headers_tbl = r.open_table(HEADERS_TABLE).map_err(storage_err)?;
        let mut out = Vec::with_capacity(expected_len);
        for item in headers_tbl
            .range(start_height..=end_height)
            .map_err(storage_err)?
        {
            let (k, v) = item.map_err(storage_err)?;
            out.push(decode_header(k.value(), v.value())?);
        }
        Ok(out)
    }

    /// Fetch the canonical block hash at `height`, if indexed.
    pub fn get_block_hash(&self, height: u64) -> AppResult<Option<Hash32>> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let headers_tbl = r.open_table(HEADERS_TABLE).map_err(storage_err)?;
        match headers_tbl.get(height).map_err(storage_err)? {
            Some(g) => {
                let bytes = g.value();
                if bytes.len() != STORED_HEADER_LEN {
                    return Err(AppError::Storage(format!(
                        "corrupt header record at height {height}: len {}",
                        bytes.len()
                    )));
                }
                Ok(Some(decode_hash32(&bytes[0..32], "header.hash")?))
            }
            None => Ok(None),
        }
    }

    /// Fetch the canonical block height for a given `block_hash`, if indexed.
    pub fn get_height_by_hash(&self, hash: &Hash32) -> AppResult<Option<u64>> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let tbl = r.open_table(HASH_TO_HEIGHT_TABLE).map_err(storage_err)?;
        Ok(tbl.get(hash).map_err(storage_err)?.map(|g| g.value()))
    }

    /// Atomically apply block at `height` (validating `height == 0` when empty or
    /// `height == tip.height + 1 && block.header.prev_hash == tip.hash`).
    ///
    /// Updates headers, UTXOs, address-to-UTXO index, address history, tx metadata/raw bytes,
    /// block txid/wtxid tables, and per-block undo log in a single ACID write transaction.
    ///
    /// Returns the deduplicated, deterministically sorted list of `addr_hash`es touched
    /// (credited or debited) by this block.
    pub fn apply_block(&self, height: u64, block: &Block) -> AppResult<Vec<Hash32>> {
        if block.transactions.is_empty() {
            return Err(AppError::Storage(format!(
                "cannot apply empty block at height {height}"
            )));
        }
        let tx_count = u32::try_from(block.transactions.len()).map_err(|_| {
            AppError::Storage(format!(
                "block at height {height} exceeds u32 transaction count"
            ))
        })?;
        if !block.transactions[0].is_coinbase() {
            return Err(AppError::Storage(format!(
                "block at height {height} tx[0] must be coinbase"
            )));
        }

        let block_hash = block.header.block_hash();
        let block_bytes = u32::try_from(block.to_bytes().len()).map_err(|_| {
            AppError::Storage(format!("block at height {height} exceeds u32 byte length"))
        })?;

        // Precompute txids, wtxids, and canonical raw bytes outside the write transaction.
        let mut prepared = Vec::with_capacity(block.transactions.len());
        let mut seen_txids = HashSet::with_capacity(block.transactions.len());
        for (idx, tx) in block.transactions.iter().enumerate() {
            if idx > 0 && tx.is_coinbase() {
                return Err(AppError::Storage(format!(
                    "unexpected coinbase tx at index {idx} in block {height}"
                )));
            }
            if u32::try_from(tx.outputs.len()).is_err() {
                return Err(AppError::Storage(format!(
                    "tx[{idx}] in block {height} exceeds u32 output count"
                )));
            }
            let raw_bytes = tx.to_bytes();
            let bytes_len = u32::try_from(raw_bytes.len()).map_err(|_| {
                AppError::Storage(format!("tx[{idx}] in block {height} exceeds u32 length"))
            })?;
            let txid = tx.txid();
            if !seen_txids.insert(txid) {
                return Err(AppError::Storage(format!(
                    "duplicate txid {} in block at height {height}",
                    hex::encode(txid)
                )));
            }
            let wtxid = tx.wtxid();
            prepared.push(PreparedTx {
                txid,
                wtxid,
                raw_bytes,
                bytes_len,
            });
        }

        let w = self.db.begin_write().map_err(storage_err)?;
        let affected = apply_block_in_txn(
            &w,
            height,
            block,
            block_hash,
            tx_count,
            block_bytes,
            &prepared,
        )?;
        w.commit().map_err(storage_err)?;
        Ok(affected)
    }

    /// Atomically roll back the current tip block using its persisted undo record.
    ///
    /// Returns `(rolled_back_height, affected_addr_hashes)`.
    pub fn rollback_tip(&self) -> AppResult<(u64, Vec<Hash32>)> {
        let w = self.db.begin_write().map_err(storage_err)?;
        let res = rollback_tip_in_txn(&w)?;
        w.commit().map_err(storage_err)?;
        Ok(res)
    }

    /// Look up a currently unspent confirmed UTXO by its compact `OutPoint`.
    pub fn get_utxo(&self, outpoint: &OutPoint) -> AppResult<Option<StoredUtxo>> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let utxos_tbl = r.open_table(UTXOS_TABLE).map_err(storage_err)?;
        let key = encode_outpoint_key(outpoint);
        match utxos_tbl.get(&key).map_err(storage_err)? {
            Some(g) => Ok(Some(decode_utxo_val(*outpoint, g.value())?)),
            None => Ok(None),
        }
    }

    /// List all currently unspent confirmed UTXOs for `addr_hash`, sorted by
    /// `(height ASC, tx_index ASC, out_index ASC)`.
    pub fn list_unspent(&self, addr_hash: &Hash32) -> AppResult<Vec<StoredUtxo>> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let addr_tbl = r.open_table(ADDR_UTXOS_TABLE).map_err(storage_err)?;
        let utxos_tbl = r.open_table(UTXOS_TABLE).map_err(storage_err)?;

        let (start, end) = addr_utxo_range(addr_hash);
        let mut out = Vec::new();
        for item in addr_tbl
            .range::<&[u8; 48]>(&start..=&end)
            .map_err(storage_err)?
        {
            let (k, _) = item.map_err(storage_err)?;
            let mut op_key = [0u8; 16];
            op_key.copy_from_slice(&k.value()[32..48]);
            let op = decode_outpoint_key(&op_key);
            let u_guard = utxos_tbl
                .get(&op_key)
                .map_err(storage_err)?
                .ok_or_else(|| {
                    AppError::Storage(format!(
                        "corrupt index: addr_utxos references missing outpoint {op:?}"
                    ))
                })?;
            out.push(decode_utxo_val(op, u_guard.value())?);
        }
        Ok(out)
    }

    /// Return paginated confirmed transaction history for `addr_hash`, ordered newest-first
    /// (`height DESC, tx_index DESC`), along with the total number of confirmed history entries.
    pub fn get_address_history(
        &self,
        addr_hash: &Hash32,
        offset: usize,
        limit: usize,
    ) -> AppResult<(Vec<ConfirmedHistoryRecord>, usize)> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let count_tbl = r
            .open_table(ADDR_HISTORY_COUNT_TABLE)
            .map_err(storage_err)?;
        let total = count_tbl
            .get(addr_hash)
            .map_err(storage_err)?
            .map(|g| g.value() as usize)
            .unwrap_or(0);

        if total == 0 || limit == 0 || offset >= total {
            return Ok((Vec::new(), total));
        }

        let hist_tbl = r.open_table(ADDR_HISTORY_TABLE).map_err(storage_err)?;
        let (start, end) = addr_history_range(addr_hash);
        let cap = limit.min(total.saturating_sub(offset));
        let mut items = Vec::with_capacity(cap);

        let range = hist_tbl
            .range::<&[u8; 44]>(&start..=&end)
            .map_err(storage_err)?;
        for item in range.rev().skip(offset).take(limit) {
            let (k, v) = item.map_err(storage_err)?;
            items.push(decode_history_entry(k.value(), v.value())?);
        }
        Ok((items, total))
    }

    /// Return all confirmed `(txid, height)` status items for `addr_hash` for computing
    /// [`crate::types::compute_status_hash`].
    pub fn get_address_status_items(
        &self,
        addr_hash: &Hash32,
    ) -> AppResult<Vec<StatusHistoryItem>> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let hist_tbl = r.open_table(ADDR_HISTORY_TABLE).map_err(storage_err)?;
        let (start, end) = addr_history_range(addr_hash);

        let mut out = Vec::new();
        for item in hist_tbl
            .range::<&[u8; 44]>(&start..=&end)
            .map_err(storage_err)?
        {
            let (k, v) = item.map_err(storage_err)?;
            let key_bytes = k.value();
            let val_bytes = v.value();
            if val_bytes.len() != HISTORY_VAL_LEN {
                return Err(AppError::Storage(format!(
                    "corrupt addr_history value len {}",
                    val_bytes.len()
                )));
            }
            let h_u64 = u64::from_be_bytes(
                key_bytes[32..40]
                    .try_into()
                    .map_err(|_| AppError::Storage("corrupt addr_history height key".into()))?,
            );
            let height = i64::try_from(h_u64)
                .map_err(|_| AppError::Storage(format!("block height {h_u64} exceeds i64::MAX")))?;
            let txid = decode_hash32(&val_bytes[0..32], "addr_history.txid")?;
            out.push(StatusHistoryItem { txid, height });
        }
        Ok(out)
    }

    /// Look up confirmed transaction metadata by non-malleable `txid`.
    pub fn get_tx_meta(&self, txid: &Hash32) -> AppResult<Option<StoredTxMeta>> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let tbl = r.open_table(TX_META_TABLE).map_err(storage_err)?;
        match tbl.get(txid).map_err(storage_err)? {
            Some(g) => Ok(Some(decode_tx_meta(*txid, g.value())?)),
            None => Ok(None),
        }
    }

    /// Look up raw serialized bytes of a confirmed transaction by `txid`.
    pub fn get_tx_raw(&self, txid: &Hash32) -> AppResult<Option<Vec<u8>>> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let tbl = r.open_table(TX_RAW_TABLE).map_err(storage_err)?;
        Ok(tbl
            .get(txid)
            .map_err(storage_err)?
            .map(|g| g.value().to_vec()))
    }

    /// Look up a confirmed transaction by its block position `(height, tx_index)`.
    /// Enables O(1) historical prevout resolution for verbose `blockchain.transaction.get`.
    pub fn get_tx_by_position(
        &self,
        height: u64,
        tx_index: u32,
    ) -> AppResult<Option<(Hash32, Transaction)>> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let block_txs_tbl = r.open_table(BLOCK_TXS_TABLE).map_err(storage_err)?;
        let key = encode_block_tx_key(height, tx_index);
        let Some(pos_guard) = block_txs_tbl.get(&key).map_err(storage_err)? else {
            return Ok(None);
        };
        let txid = decode_hash32(&pos_guard.value()[0..32], "block_txs.txid")?;
        let tx_raw_tbl = r.open_table(TX_RAW_TABLE).map_err(storage_err)?;
        let raw_guard = tx_raw_tbl.get(&txid).map_err(storage_err)?.ok_or_else(|| {
            AppError::Storage(format!(
                "corrupt index: missing raw tx for {} at ({height}, {tx_index})",
                hex::encode(txid)
            ))
        })?;
        let tx = Transaction::from_bytes(raw_guard.value()).map_err(|e| {
            AppError::Storage(format!(
                "corrupt raw tx {} at ({height}, {tx_index}): {e}",
                hex::encode(txid)
            ))
        })?;
        Ok(Some((txid, tx)))
    }

    /// Build the Scruple dual-root Merkle inclusion proof for a confirmed `txid`.
    pub fn get_merkle_proof(&self, txid: &Hash32) -> AppResult<Option<MerkleProof>> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let tx_meta_tbl = r.open_table(TX_META_TABLE).map_err(storage_err)?;
        let Some(meta_guard) = tx_meta_tbl.get(txid).map_err(storage_err)? else {
            return Ok(None);
        };
        let meta = decode_tx_meta(*txid, meta_guard.value())?;

        let block_txs_tbl = r.open_table(BLOCK_TXS_TABLE).map_err(storage_err)?;
        let start = encode_block_tx_key(meta.height, 0);
        let end = encode_block_tx_key(meta.height, u32::MAX);

        let mut txids = Vec::new();
        let mut wtxids = Vec::new();
        for item in block_txs_tbl
            .range::<&[u8; 12]>(&start..=&end)
            .map_err(storage_err)?
        {
            let (k, v) = item.map_err(storage_err)?;
            let expected_idx = txids.len() as u32;
            let got_idx = u32::from_be_bytes(
                k.value()[8..12]
                    .try_into()
                    .map_err(|_| AppError::Storage("corrupt block_txs key".into()))?,
            );
            if got_idx != expected_idx {
                return Err(AppError::Storage(format!(
                    "corrupt block_txs sequence at height {}: expected index {expected_idx}, got {got_idx}",
                    meta.height
                )));
            }
            let val = v.value();
            txids.push(decode_hash32(&val[0..32], "block_txs.txid")?);
            wtxids.push(decode_hash32(&val[32..64], "block_txs.wtxid")?);
        }

        let pos = meta.tx_index as usize;
        if txids.get(pos) != Some(txid) {
            return Err(AppError::Storage(format!(
                "corrupt index: txid {} mismatch at ({}, {})",
                hex::encode(txid),
                meta.height,
                meta.tx_index
            )));
        }

        let proof = compute_merkle_proof_from_hashes(meta.height, &txids, &wtxids, pos)
            .ok_or_else(|| {
                AppError::Storage(format!(
                    "failed to build merkle proof for {} at ({}, {})",
                    hex::encode(txid),
                    meta.height,
                    meta.tx_index
                ))
            })?;
        Ok(Some(proof))
    }

    /// Return total number of currently unspent confirmed UTXOs indexed.
    pub fn utxo_count(&self) -> AppResult<u64> {
        let r = self.db.begin_read().map_err(storage_err)?;
        let meta_tbl = r.open_table(META_TABLE).map_err(storage_err)?;
        match meta_tbl.get(META_UTXO_COUNT).map_err(storage_err)? {
            Some(g) => decode_u64(g.value(), META_UTXO_COUNT),
            None => Ok(0),
        }
    }
}

// ---------------------------------------------------------------------------
// Transactional block apply & rollback internals
// ---------------------------------------------------------------------------

fn apply_block_in_txn(
    w: &WriteTransaction,
    height: u64,
    block: &Block,
    block_hash: Hash32,
    tx_count: u32,
    block_bytes: u32,
    prepared: &[PreparedTx],
) -> AppResult<Vec<Hash32>> {
    let mut meta_tbl = w.open_table(META_TABLE).map_err(storage_err)?;
    let mut headers_tbl = w.open_table(HEADERS_TABLE).map_err(storage_err)?;
    let mut hash_to_height_tbl = w.open_table(HASH_TO_HEIGHT_TABLE).map_err(storage_err)?;
    let mut tx_meta_tbl = w.open_table(TX_META_TABLE).map_err(storage_err)?;
    let mut tx_raw_tbl = w.open_table(TX_RAW_TABLE).map_err(storage_err)?;
    let mut block_txs_tbl = w.open_table(BLOCK_TXS_TABLE).map_err(storage_err)?;
    let mut utxos_tbl = w.open_table(UTXOS_TABLE).map_err(storage_err)?;
    let mut addr_utxos_tbl = w.open_table(ADDR_UTXOS_TABLE).map_err(storage_err)?;
    let mut addr_history_tbl = w.open_table(ADDR_HISTORY_TABLE).map_err(storage_err)?;
    let mut addr_history_count_tbl = w
        .open_table(ADDR_HISTORY_COUNT_TABLE)
        .map_err(storage_err)?;
    let mut block_undo_tbl = w.open_table(BLOCK_UNDO_TABLE).map_err(storage_err)?;

    // 1. Validate strict chain continuity.
    let tip_height_opt = meta_tbl
        .get(META_TIP_HEIGHT)
        .map_err(storage_err)?
        .map(|g| decode_u64(g.value(), META_TIP_HEIGHT))
        .transpose()?;
    let tip_hash_opt = meta_tbl
        .get(META_TIP_HASH)
        .map_err(storage_err)?
        .map(|g| decode_hash32(g.value(), META_TIP_HASH))
        .transpose()?;

    match (tip_height_opt, tip_hash_opt) {
        (None, None) => {
            if height != 0 {
                return Err(AppError::Storage(format!(
                    "cannot apply height {height} to empty index (expected genesis height 0)"
                )));
            }
        }
        (Some(tip_h), Some(tip_hash)) => {
            let expected_h = tip_h
                .checked_add(1)
                .ok_or_else(|| AppError::Storage("block height overflow".into()))?;
            if height != expected_h {
                return Err(AppError::Storage(format!(
                    "non-contiguous block height {height} (expected {expected_h})"
                )));
            }
            if block.header.prev_hash != tip_hash {
                return Err(AppError::Storage(format!(
                    "prev_hash mismatch at height {height}: got {}, expected {}",
                    hex::encode(block.header.prev_hash),
                    hex::encode(tip_hash)
                )));
            }
        }
        _ => {
            return Err(AppError::Storage(
                "corrupt index metadata: inconsistent tip_height and tip_hash".into(),
            ));
        }
    }

    let current_utxo_count = meta_tbl
        .get(META_UTXO_COUNT)
        .map_err(storage_err)?
        .map(|g| decode_u64(g.value(), META_UTXO_COUNT))
        .transpose()?
        .unwrap_or(0);

    let timestamp = block.header.timestamp;
    let mut undo = BlockUndo {
        block_hash,
        txids: prepared.iter().map(|p| p.txid).collect(),
        created_utxos: Vec::new(),
        spent_utxos: Vec::new(),
        history_keys: Vec::new(),
    };
    let mut affected_addrs: BTreeSet<Hash32> = BTreeSet::new();
    let mut pending_created_utxos: Vec<StoredUtxo> = Vec::new();
    let mut tx_fees = vec![0u64; block.transactions.len()];
    let mut pending_history: Vec<PendingTxHistory> = Vec::with_capacity(block.transactions.len());

    // 2. Pass 1: resolve & remove all spent UTXOs for non-coinbase transactions against the
    //    pre-block UTXO set (Scruple forbids intra-block chaining and double-spends).
    for (idx, tx) in block.transactions.iter().enumerate().skip(1) {
        let tx_index = idx as u32;
        let prep = &prepared[idx];
        let mut addr_deltas: BTreeMap<Hash32, i128> = BTreeMap::new();
        let mut total_in: u64 = 0;

        for op in &tx.inputs {
            let op_key = encode_outpoint_key(op);
            let spent = match utxos_tbl.remove(&op_key).map_err(storage_err)? {
                Some(guard) => decode_utxo_val(*op, guard.value())?,
                None => {
                    return Err(AppError::Storage(format!(
                        "missing or already-spent UTXO {op:?} referenced by tx {} at height {height}",
                        hex::encode(prep.txid)
                    )));
                }
            };
            let addr_key = encode_addr_utxo_key(&spent.addr_hash, op);
            let removed_idx = addr_utxos_tbl.remove(&addr_key).map_err(storage_err)?;
            if removed_idx.is_none() {
                return Err(AppError::Storage(format!(
                    "corrupt index: missing addr_utxos entry for {op:?}"
                )));
            }

            total_in = total_in.checked_add(spent.amount).ok_or_else(|| {
                AppError::Storage(format!(
                    "input amount overflow in tx {} at height {height}",
                    hex::encode(prep.txid)
                ))
            })?;
            *addr_deltas.entry(spent.addr_hash).or_insert(0) -= i128::from(spent.amount);
            affected_addrs.insert(spent.addr_hash);
            undo.spent_utxos.push(spent);
        }

        let mut total_out: u64 = 0;
        for (out_idx, out) in tx.outputs.iter().enumerate() {
            total_out = total_out.checked_add(out.amount).ok_or_else(|| {
                AppError::Storage(format!(
                    "output amount overflow in tx {} at height {height}",
                    hex::encode(prep.txid)
                ))
            })?;
            *addr_deltas.entry(out.addr_hash).or_insert(0) += i128::from(out.amount);
            affected_addrs.insert(out.addr_hash);
            pending_created_utxos.push(StoredUtxo {
                outpoint: OutPoint {
                    height,
                    tx_index,
                    out_index: out_idx as u32,
                },
                txid: prep.txid,
                addr_version: out.addr_version,
                addr_hash: out.addr_hash,
                amount: out.amount,
                is_coinbase: false,
            });
        }

        let fee = total_in.checked_sub(total_out).ok_or_else(|| {
            AppError::Storage(format!(
                "tx {} at height {height} spends less ({total_in}) than outputs ({total_out})",
                hex::encode(prep.txid)
            ))
        })?;
        tx_fees[idx] = fee;
        pending_history.push(PendingTxHistory {
            tx_index,
            txid: prep.txid,
            is_coinbase: false,
            fee,
            addr_deltas,
        });
    }

    // 3. Coinbase outputs (height > 0 only; height 0 is Scruple's unspendable genesis burn).
    if height > 0 {
        let cb = &block.transactions[0];
        let cb_prep = &prepared[0];
        let mut cb_deltas: BTreeMap<Hash32, i128> = BTreeMap::new();
        for (out_idx, out) in cb.outputs.iter().enumerate() {
            *cb_deltas.entry(out.addr_hash).or_insert(0) += i128::from(out.amount);
            affected_addrs.insert(out.addr_hash);
            pending_created_utxos.push(StoredUtxo {
                outpoint: OutPoint {
                    height,
                    tx_index: 0,
                    out_index: out_idx as u32,
                },
                txid: cb_prep.txid,
                addr_version: out.addr_version,
                addr_hash: out.addr_hash,
                amount: out.amount,
                is_coinbase: true,
            });
        }
        pending_history.push(PendingTxHistory {
            tx_index: 0,
            txid: cb_prep.txid,
            is_coinbase: true,
            fee: 0,
            addr_deltas: cb_deltas,
        });
    }

    // 4. Pass 2: insert all newly created UTXOs into UTXOS_TABLE and ADDR_UTXOS_TABLE.
    for utxo in pending_created_utxos {
        let op_key = encode_outpoint_key(&utxo.outpoint);
        let val = encode_utxo_val(&utxo);
        if utxos_tbl
            .insert(&op_key, val.as_slice())
            .map_err(storage_err)?
            .is_some()
        {
            return Err(AppError::Storage(format!(
                "outpoint collision for {:?} at height {height}",
                utxo.outpoint
            )));
        }
        let addr_key = encode_addr_utxo_key(&utxo.addr_hash, &utxo.outpoint);
        addr_utxos_tbl.insert(&addr_key, ()).map_err(storage_err)?;
        undo.created_utxos.push((utxo.outpoint, utxo.addr_hash));
    }

    // 5. Persist tx metadata, raw tx bytes, and block_txs positional entries.
    for (idx, prep) in prepared.iter().enumerate() {
        let tx_index = idx as u32;
        let meta = StoredTxMeta {
            txid: prep.txid,
            wtxid: prep.wtxid,
            height,
            tx_index,
            block_hash,
            timestamp,
            fee: tx_fees[idx],
            bytes: prep.bytes_len,
            is_coinbase: idx == 0,
        };
        let encoded_meta = encode_tx_meta(&meta);
        if tx_meta_tbl
            .insert(&prep.txid, encoded_meta.as_slice())
            .map_err(storage_err)?
            .is_some()
        {
            return Err(AppError::Storage(format!(
                "duplicate txid {} already indexed prior to height {height}",
                hex::encode(prep.txid)
            )));
        }
        tx_raw_tbl
            .insert(&prep.txid, prep.raw_bytes.as_slice())
            .map_err(storage_err)?;
        let pos_key = encode_block_tx_key(height, tx_index);
        let pos_val = encode_block_tx_val(&prep.txid, &prep.wtxid);
        block_txs_tbl
            .insert(&pos_key, &pos_val)
            .map_err(storage_err)?;
    }

    // 6. Persist per-address history records and update O(1) history counters.
    for entry in pending_history {
        let PendingTxHistory {
            tx_index,
            txid,
            is_coinbase,
            fee,
            addr_deltas,
        } = entry;
        for (addr_hash, delta_i128) in addr_deltas {
            let net_delta = i64::try_from(delta_i128).map_err(|_| {
                AppError::Storage(format!(
                    "net_delta overflow ({delta_i128}) for tx {} at height {height}",
                    hex::encode(txid)
                ))
            })?;
            let hkey = encode_addr_history_key(&addr_hash, height, tx_index);
            let hval = encode_history_val(&txid, timestamp, fee, net_delta, is_coinbase);
            addr_history_tbl
                .insert(&hkey, hval.as_slice())
                .map_err(storage_err)?;
            let prev_count = addr_history_count_tbl
                .get(&addr_hash)
                .map_err(storage_err)?
                .map(|g| g.value())
                .unwrap_or(0);
            let next_count = prev_count
                .checked_add(1)
                .ok_or_else(|| AppError::Storage("address history count overflow".into()))?;
            addr_history_count_tbl
                .insert(&addr_hash, next_count)
                .map_err(storage_err)?;
            undo.history_keys.push(hkey);
        }
    }

    // 7. Persist header, hash->height mapping, undo log, and updated metadata.
    let stored_header = StoredHeader {
        height,
        hash: block_hash,
        header: block.header.clone(),
        tx_count,
        block_bytes,
    };
    let encoded_header = encode_header(&stored_header);
    headers_tbl
        .insert(height, encoded_header.as_slice())
        .map_err(storage_err)?;
    hash_to_height_tbl
        .insert(&block_hash, height)
        .map_err(storage_err)?;

    let encoded_undo = encode_undo(&undo);
    block_undo_tbl
        .insert(height, encoded_undo.as_slice())
        .map_err(storage_err)?;

    let new_utxo_count = current_utxo_count
        .checked_sub(undo.spent_utxos.len() as u64)
        .and_then(|c| c.checked_add(undo.created_utxos.len() as u64))
        .ok_or_else(|| AppError::Storage("utxo_count arithmetic overflow".into()))?;

    if height == 0 {
        meta_tbl
            .insert(META_GENESIS_HASH, block_hash.as_slice())
            .map_err(storage_err)?;
    }
    meta_tbl
        .insert(META_TIP_HEIGHT, height.to_le_bytes().as_slice())
        .map_err(storage_err)?;
    meta_tbl
        .insert(META_TIP_HASH, block_hash.as_slice())
        .map_err(storage_err)?;
    meta_tbl
        .insert(META_UTXO_COUNT, new_utxo_count.to_le_bytes().as_slice())
        .map_err(storage_err)?;

    Ok(affected_addrs.into_iter().collect())
}

fn rollback_tip_in_txn(w: &WriteTransaction) -> AppResult<(u64, Vec<Hash32>)> {
    let mut meta_tbl = w.open_table(META_TABLE).map_err(storage_err)?;
    let mut headers_tbl = w.open_table(HEADERS_TABLE).map_err(storage_err)?;
    let mut hash_to_height_tbl = w.open_table(HASH_TO_HEIGHT_TABLE).map_err(storage_err)?;
    let mut tx_meta_tbl = w.open_table(TX_META_TABLE).map_err(storage_err)?;
    let mut tx_raw_tbl = w.open_table(TX_RAW_TABLE).map_err(storage_err)?;
    let mut block_txs_tbl = w.open_table(BLOCK_TXS_TABLE).map_err(storage_err)?;
    let mut utxos_tbl = w.open_table(UTXOS_TABLE).map_err(storage_err)?;
    let mut addr_utxos_tbl = w.open_table(ADDR_UTXOS_TABLE).map_err(storage_err)?;
    let mut addr_history_tbl = w.open_table(ADDR_HISTORY_TABLE).map_err(storage_err)?;
    let mut addr_history_count_tbl = w
        .open_table(ADDR_HISTORY_COUNT_TABLE)
        .map_err(storage_err)?;
    let mut block_undo_tbl = w.open_table(BLOCK_UNDO_TABLE).map_err(storage_err)?;

    let tip_height = match meta_tbl.get(META_TIP_HEIGHT).map_err(storage_err)? {
        Some(g) => decode_u64(g.value(), META_TIP_HEIGHT)?,
        None => {
            return Err(AppError::Storage("cannot rollback empty index".into()));
        }
    };

    let undo = match block_undo_tbl.remove(tip_height).map_err(storage_err)? {
        Some(g) => decode_undo(g.value())?,
        None => {
            return Err(AppError::Storage(format!(
                "corrupt index: missing undo record for tip height {tip_height}"
            )));
        }
    };

    let mut affected_addrs: BTreeSet<Hash32> = BTreeSet::new();

    // 1. Delete UTXOs created by this block.
    for (op, addr_hash) in &undo.created_utxos {
        let op_key = encode_outpoint_key(op);
        if utxos_tbl.remove(&op_key).map_err(storage_err)?.is_none() {
            return Err(AppError::Storage(format!(
                "corrupt index during rollback: created UTXO {op:?} missing"
            )));
        }
        let addr_key = encode_addr_utxo_key(addr_hash, op);
        if addr_utxos_tbl
            .remove(&addr_key)
            .map_err(storage_err)?
            .is_none()
        {
            return Err(AppError::Storage(format!(
                "corrupt index during rollback: addr_utxos entry for {op:?} missing"
            )));
        }
        affected_addrs.insert(*addr_hash);
    }

    // 2. Restore UTXOs spent by this block.
    for utxo in &undo.spent_utxos {
        let op_key = encode_outpoint_key(&utxo.outpoint);
        let val = encode_utxo_val(utxo);
        if utxos_tbl
            .insert(&op_key, val.as_slice())
            .map_err(storage_err)?
            .is_some()
        {
            return Err(AppError::Storage(format!(
                "corrupt index during rollback: spent UTXO {:?} already present",
                utxo.outpoint
            )));
        }
        let addr_key = encode_addr_utxo_key(&utxo.addr_hash, &utxo.outpoint);
        addr_utxos_tbl.insert(&addr_key, ()).map_err(storage_err)?;
        affected_addrs.insert(utxo.addr_hash);
    }

    // 3. Remove address history entries and decrement history counts.
    for hkey in &undo.history_keys {
        if addr_history_tbl
            .remove(hkey)
            .map_err(storage_err)?
            .is_none()
        {
            return Err(AppError::Storage(format!(
                "corrupt index during rollback: missing addr_history entry at height {tip_height}"
            )));
        }
        let addr_hash = decode_hash32(&hkey[0..32], "undo.history_key.addr_hash")?;
        affected_addrs.insert(addr_hash);

        let cur_count = addr_history_count_tbl
            .get(&addr_hash)
            .map_err(storage_err)?
            .map(|g| g.value())
            .ok_or_else(|| {
                AppError::Storage(
                    "corrupt index during rollback: missing addr_history_count".into(),
                )
            })?;
        if cur_count <= 1 {
            addr_history_count_tbl
                .remove(&addr_hash)
                .map_err(storage_err)?;
        } else {
            addr_history_count_tbl
                .insert(&addr_hash, cur_count - 1)
                .map_err(storage_err)?;
        }
    }

    // 4. Remove transaction metadata, raw bytes, and positional block_txs entries.
    for (idx, txid) in undo.txids.iter().enumerate() {
        tx_meta_tbl.remove(txid).map_err(storage_err)?;
        tx_raw_tbl.remove(txid).map_err(storage_err)?;
        let pos_key = encode_block_tx_key(tip_height, idx as u32);
        block_txs_tbl.remove(&pos_key).map_err(storage_err)?;
    }

    // 5. Remove block header and hash->height index.
    headers_tbl.remove(tip_height).map_err(storage_err)?;
    hash_to_height_tbl
        .remove(&undo.block_hash)
        .map_err(storage_err)?;

    // 6. Update metadata (tip pointer and utxo_count).
    let current_utxo_count = meta_tbl
        .get(META_UTXO_COUNT)
        .map_err(storage_err)?
        .map(|g| decode_u64(g.value(), META_UTXO_COUNT))
        .transpose()?
        .unwrap_or(0);
    let restored_utxo_count = current_utxo_count
        .checked_sub(undo.created_utxos.len() as u64)
        .and_then(|c| c.checked_add(undo.spent_utxos.len() as u64))
        .ok_or_else(|| AppError::Storage("utxo_count underflow/overflow during rollback".into()))?;
    meta_tbl
        .insert(
            META_UTXO_COUNT,
            restored_utxo_count.to_le_bytes().as_slice(),
        )
        .map_err(storage_err)?;

    if tip_height == 0 {
        meta_tbl.remove(META_TIP_HEIGHT).map_err(storage_err)?;
        meta_tbl.remove(META_TIP_HASH).map_err(storage_err)?;
        meta_tbl.remove(META_GENESIS_HASH).map_err(storage_err)?;
    } else {
        let prev_height = tip_height - 1;
        let prev_hash = {
            let prev_guard = headers_tbl
                .get(prev_height)
                .map_err(storage_err)?
                .ok_or_else(|| {
                    AppError::Storage(format!(
                        "corrupt index during rollback: missing previous header at height {prev_height}"
                    ))
                })?;
            let prev_hdr = decode_header(prev_height, prev_guard.value())?;
            prev_hdr.hash
        };
        meta_tbl
            .insert(META_TIP_HEIGHT, prev_height.to_le_bytes().as_slice())
            .map_err(storage_err)?;
        meta_tbl
            .insert(META_TIP_HASH, prev_hash.as_slice())
            .map_err(storage_err)?;
    }

    Ok((tip_height, affected_addrs.into_iter().collect()))
}

// ---------------------------------------------------------------------------
// Compact deterministic binary codecs (zero panics / zero unwraps)
// ---------------------------------------------------------------------------

fn storage_err<E: fmt::Display>(err: E) -> AppError {
    AppError::Storage(err.to_string())
}

fn decode_hash32(bytes: &[u8], field: &str) -> AppResult<Hash32> {
    bytes
        .try_into()
        .map_err(|_| AppError::Storage(format!("corrupt {field} length {}", bytes.len())))
}

fn decode_u32(bytes: &[u8], field: &str) -> AppResult<u32> {
    let arr: [u8; 4] = bytes
        .try_into()
        .map_err(|_| AppError::Storage(format!("corrupt {field} u32 length {}", bytes.len())))?;
    Ok(u32::from_le_bytes(arr))
}

fn decode_u64(bytes: &[u8], field: &str) -> AppResult<u64> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| AppError::Storage(format!("corrupt {field} u64 length {}", bytes.len())))?;
    Ok(u64::from_le_bytes(arr))
}

fn decode_i64(bytes: &[u8], field: &str) -> AppResult<i64> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| AppError::Storage(format!("corrupt {field} i64 length {}", bytes.len())))?;
    Ok(i64::from_le_bytes(arr))
}

fn decode_bool(byte: u8, field: &str) -> AppResult<bool> {
    match byte {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(AppError::Storage(format!(
            "corrupt boolean flag {byte} in {field}"
        ))),
    }
}

fn encode_outpoint_key(op: &OutPoint) -> [u8; 16] {
    let mut key = [0u8; 16];
    key[0..8].copy_from_slice(&op.height.to_be_bytes());
    key[8..12].copy_from_slice(&op.tx_index.to_be_bytes());
    key[12..16].copy_from_slice(&op.out_index.to_be_bytes());
    key
}

fn decode_outpoint_key(key: &[u8; 16]) -> OutPoint {
    let h = [
        key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
    ];
    let t = [key[8], key[9], key[10], key[11]];
    let o = [key[12], key[13], key[14], key[15]];
    OutPoint {
        height: u64::from_be_bytes(h),
        tx_index: u32::from_be_bytes(t),
        out_index: u32::from_be_bytes(o),
    }
}

fn encode_addr_utxo_key(addr_hash: &Hash32, op: &OutPoint) -> [u8; 48] {
    let mut key = [0u8; 48];
    key[0..32].copy_from_slice(addr_hash);
    key[32..48].copy_from_slice(&encode_outpoint_key(op));
    key
}

fn addr_utxo_range(addr_hash: &Hash32) -> ([u8; 48], [u8; 48]) {
    let mut start = [0u8; 48];
    start[0..32].copy_from_slice(addr_hash);
    let mut end = [0xffu8; 48];
    end[0..32].copy_from_slice(addr_hash);
    (start, end)
}

fn encode_addr_history_key(addr_hash: &Hash32, height: u64, tx_index: u32) -> [u8; 44] {
    let mut key = [0u8; 44];
    key[0..32].copy_from_slice(addr_hash);
    key[32..40].copy_from_slice(&height.to_be_bytes());
    key[40..44].copy_from_slice(&tx_index.to_be_bytes());
    key
}

fn addr_history_range(addr_hash: &Hash32) -> ([u8; 44], [u8; 44]) {
    let mut start = [0u8; 44];
    start[0..32].copy_from_slice(addr_hash);
    let mut end = [0xffu8; 44];
    end[0..32].copy_from_slice(addr_hash);
    (start, end)
}

fn encode_block_tx_key(height: u64, tx_index: u32) -> [u8; 12] {
    let mut key = [0u8; 12];
    key[0..8].copy_from_slice(&height.to_be_bytes());
    key[8..12].copy_from_slice(&tx_index.to_be_bytes());
    key
}

fn encode_block_tx_val(txid: &Hash32, wtxid: &Hash32) -> [u8; 64] {
    let mut val = [0u8; 64];
    val[0..32].copy_from_slice(txid);
    val[32..64].copy_from_slice(wtxid);
    val
}

fn encode_header(h: &StoredHeader) -> [u8; STORED_HEADER_LEN] {
    let mut buf = [0u8; STORED_HEADER_LEN];
    buf[0..32].copy_from_slice(&h.hash);
    buf[32..117].copy_from_slice(&h.header.to_bytes());
    buf[117..121].copy_from_slice(&h.tx_count.to_le_bytes());
    buf[121..125].copy_from_slice(&h.block_bytes.to_le_bytes());
    buf
}

fn decode_header(height: u64, bytes: &[u8]) -> AppResult<StoredHeader> {
    if bytes.len() != STORED_HEADER_LEN {
        return Err(AppError::Storage(format!(
            "corrupt stored header at height {height}: len {}",
            bytes.len()
        )));
    }
    let hash = decode_hash32(&bytes[0..32], "header.hash")?;
    let mut dec = Decoder::new(&bytes[32..117]);
    let header = BlockHeader::decode(&mut dec).map_err(|e| {
        AppError::Storage(format!(
            "corrupt block header bytes at height {height}: {e}"
        ))
    })?;
    let tx_count = decode_u32(&bytes[117..121], "header.tx_count")?;
    let block_bytes = decode_u32(&bytes[121..125], "header.block_bytes")?;
    Ok(StoredHeader {
        height,
        hash,
        header,
        tx_count,
        block_bytes,
    })
}

fn encode_tx_meta(m: &StoredTxMeta) -> [u8; STORED_TX_META_LEN] {
    let mut buf = [0u8; STORED_TX_META_LEN];
    buf[0..32].copy_from_slice(&m.wtxid);
    buf[32..40].copy_from_slice(&m.height.to_le_bytes());
    buf[40..44].copy_from_slice(&m.tx_index.to_le_bytes());
    buf[44..76].copy_from_slice(&m.block_hash);
    buf[76..84].copy_from_slice(&m.timestamp.to_le_bytes());
    buf[84..92].copy_from_slice(&m.fee.to_le_bytes());
    buf[92..96].copy_from_slice(&m.bytes.to_le_bytes());
    buf[96] = u8::from(m.is_coinbase);
    buf
}

fn decode_tx_meta(txid: Hash32, bytes: &[u8]) -> AppResult<StoredTxMeta> {
    if bytes.len() != STORED_TX_META_LEN {
        return Err(AppError::Storage(format!(
            "corrupt stored tx meta for {}: len {}",
            hex::encode(txid),
            bytes.len()
        )));
    }
    Ok(StoredTxMeta {
        txid,
        wtxid: decode_hash32(&bytes[0..32], "tx_meta.wtxid")?,
        height: decode_u64(&bytes[32..40], "tx_meta.height")?,
        tx_index: decode_u32(&bytes[40..44], "tx_meta.tx_index")?,
        block_hash: decode_hash32(&bytes[44..76], "tx_meta.block_hash")?,
        timestamp: decode_u64(&bytes[76..84], "tx_meta.timestamp")?,
        fee: decode_u64(&bytes[84..92], "tx_meta.fee")?,
        bytes: decode_u32(&bytes[92..96], "tx_meta.bytes")?,
        is_coinbase: decode_bool(bytes[96], "tx_meta.is_coinbase")?,
    })
}

fn encode_utxo_val(u: &StoredUtxo) -> [u8; STORED_UTXO_VAL_LEN] {
    let mut buf = [0u8; STORED_UTXO_VAL_LEN];
    buf[0..32].copy_from_slice(&u.txid);
    buf[32] = u.addr_version;
    buf[33..65].copy_from_slice(&u.addr_hash);
    buf[65..73].copy_from_slice(&u.amount.to_le_bytes());
    buf[73] = u8::from(u.is_coinbase);
    buf
}

fn decode_utxo_val(outpoint: OutPoint, bytes: &[u8]) -> AppResult<StoredUtxo> {
    if bytes.len() != STORED_UTXO_VAL_LEN {
        return Err(AppError::Storage(format!(
            "corrupt stored utxo {outpoint:?}: len {}",
            bytes.len()
        )));
    }
    Ok(StoredUtxo {
        outpoint,
        txid: decode_hash32(&bytes[0..32], "utxo.txid")?,
        addr_version: bytes[32],
        addr_hash: decode_hash32(&bytes[33..65], "utxo.addr_hash")?,
        amount: decode_u64(&bytes[65..73], "utxo.amount")?,
        is_coinbase: decode_bool(bytes[73], "utxo.is_coinbase")?,
    })
}

fn encode_history_val(
    txid: &Hash32,
    timestamp: u64,
    fee: u64,
    net_delta: i64,
    is_coinbase: bool,
) -> [u8; HISTORY_VAL_LEN] {
    let mut buf = [0u8; HISTORY_VAL_LEN];
    buf[0..32].copy_from_slice(txid);
    buf[32..40].copy_from_slice(&timestamp.to_le_bytes());
    buf[40..48].copy_from_slice(&fee.to_le_bytes());
    buf[48..56].copy_from_slice(&net_delta.to_le_bytes());
    buf[56] = u8::from(is_coinbase);
    buf
}

fn decode_history_entry(key: &[u8; 44], val: &[u8]) -> AppResult<ConfirmedHistoryRecord> {
    if val.len() != HISTORY_VAL_LEN {
        return Err(AppError::Storage(format!(
            "corrupt addr_history value len {}",
            val.len()
        )));
    }
    let h_arr: [u8; 8] = key[32..40]
        .try_into()
        .map_err(|_| AppError::Storage("corrupt addr_history height".into()))?;
    let idx_arr: [u8; 4] = key[40..44]
        .try_into()
        .map_err(|_| AppError::Storage("corrupt addr_history tx_index".into()))?;
    Ok(ConfirmedHistoryRecord {
        height: u64::from_be_bytes(h_arr),
        tx_index: u32::from_be_bytes(idx_arr),
        txid: decode_hash32(&val[0..32], "history.txid")?,
        timestamp: decode_u64(&val[32..40], "history.timestamp")?,
        fee: decode_u64(&val[40..48], "history.fee")?,
        net_delta: decode_i64(&val[48..56], "history.net_delta")?,
        is_coinbase: decode_bool(val[56], "history.is_coinbase")?,
    })
}

fn encode_undo(undo: &BlockUndo) -> Vec<u8> {
    let cap = 32
        + 4
        + undo.txids.len() * 32
        + 4
        + undo.created_utxos.len() * (16 + 32)
        + 4
        + undo.spent_utxos.len() * (16 + STORED_UTXO_VAL_LEN)
        + 4
        + undo.history_keys.len() * 44;
    let mut buf = Vec::with_capacity(cap);

    buf.extend_from_slice(&undo.block_hash);

    buf.extend_from_slice(&(undo.txids.len() as u32).to_le_bytes());
    for txid in &undo.txids {
        buf.extend_from_slice(txid);
    }

    buf.extend_from_slice(&(undo.created_utxos.len() as u32).to_le_bytes());
    for (op, addr_hash) in &undo.created_utxos {
        buf.extend_from_slice(&encode_outpoint_key(op));
        buf.extend_from_slice(addr_hash);
    }

    buf.extend_from_slice(&(undo.spent_utxos.len() as u32).to_le_bytes());
    for utxo in &undo.spent_utxos {
        buf.extend_from_slice(&encode_outpoint_key(&utxo.outpoint));
        buf.extend_from_slice(&encode_utxo_val(utxo));
    }

    buf.extend_from_slice(&(undo.history_keys.len() as u32).to_le_bytes());
    for hkey in &undo.history_keys {
        buf.extend_from_slice(hkey);
    }

    buf
}

fn decode_undo(bytes: &[u8]) -> AppResult<BlockUndo> {
    let mut pos = 0usize;

    let read_slice = |pos: &mut usize, len: usize, field: &str| -> AppResult<&[u8]> {
        let end = pos
            .checked_add(len)
            .ok_or_else(|| AppError::Storage(format!("corrupt undo offset in {field}")))?;
        if end > bytes.len() {
            return Err(AppError::Storage(format!(
                "truncated undo record while reading {field}"
            )));
        }
        let slice = &bytes[*pos..end];
        *pos = end;
        Ok(slice)
    };

    let block_hash = decode_hash32(
        read_slice(&mut pos, 32, "undo.block_hash")?,
        "undo.block_hash",
    )?;

    let tx_count =
        decode_u32(read_slice(&mut pos, 4, "undo.txids.len")?, "undo.txids.len")? as usize;
    let tx_bytes_needed = tx_count
        .checked_mul(32)
        .ok_or_else(|| AppError::Storage("corrupt undo txids length".into()))?;
    if bytes.len() - pos < tx_bytes_needed {
        return Err(AppError::Storage("truncated undo txids".into()));
    }
    let mut txids = Vec::with_capacity(tx_count);
    for _ in 0..tx_count {
        txids.push(decode_hash32(
            read_slice(&mut pos, 32, "undo.txid")?,
            "undo.txid",
        )?);
    }

    let created_count = decode_u32(
        read_slice(&mut pos, 4, "undo.created.len")?,
        "undo.created.len",
    )? as usize;
    let created_bytes_needed = created_count
        .checked_mul(16 + 32)
        .ok_or_else(|| AppError::Storage("corrupt undo created length".into()))?;
    if bytes.len() - pos < created_bytes_needed {
        return Err(AppError::Storage("truncated undo created_utxos".into()));
    }
    let mut created_utxos = Vec::with_capacity(created_count);
    for _ in 0..created_count {
        let op_raw: [u8; 16] = read_slice(&mut pos, 16, "undo.created.op")?
            .try_into()
            .map_err(|_| AppError::Storage("corrupt undo created outpoint".into()))?;
        let addr_hash = decode_hash32(
            read_slice(&mut pos, 32, "undo.created.addr_hash")?,
            "undo.created.addr_hash",
        )?;
        created_utxos.push((decode_outpoint_key(&op_raw), addr_hash));
    }

    let spent_count =
        decode_u32(read_slice(&mut pos, 4, "undo.spent.len")?, "undo.spent.len")? as usize;
    let spent_bytes_needed = spent_count
        .checked_mul(16 + STORED_UTXO_VAL_LEN)
        .ok_or_else(|| AppError::Storage("corrupt undo spent length".into()))?;
    if bytes.len() - pos < spent_bytes_needed {
        return Err(AppError::Storage("truncated undo spent_utxos".into()));
    }
    let mut spent_utxos = Vec::with_capacity(spent_count);
    for _ in 0..spent_count {
        let op_raw: [u8; 16] = read_slice(&mut pos, 16, "undo.spent.op")?
            .try_into()
            .map_err(|_| AppError::Storage("corrupt undo spent outpoint".into()))?;
        let op = decode_outpoint_key(&op_raw);
        let u_bytes = read_slice(&mut pos, STORED_UTXO_VAL_LEN, "undo.spent.utxo")?;
        spent_utxos.push(decode_utxo_val(op, u_bytes)?);
    }

    let hist_count = decode_u32(
        read_slice(&mut pos, 4, "undo.history.len")?,
        "undo.history.len",
    )? as usize;
    let hist_bytes_needed = hist_count
        .checked_mul(44)
        .ok_or_else(|| AppError::Storage("corrupt undo history length".into()))?;
    if bytes.len() - pos < hist_bytes_needed {
        return Err(AppError::Storage("truncated undo history_keys".into()));
    }
    let mut history_keys = Vec::with_capacity(hist_count);
    for _ in 0..hist_count {
        let hkey: [u8; 44] = read_slice(&mut pos, 44, "undo.history_key")?
            .try_into()
            .map_err(|_| AppError::Storage("corrupt undo history key".into()))?;
        history_keys.push(hkey);
    }

    if pos != bytes.len() {
        return Err(AppError::Storage(format!(
            "trailing {} bytes in undo record",
            bytes.len() - pos
        )));
    }

    Ok(BlockUndo {
        block_hash,
        txids,
        created_utxos,
        spent_utxos,
        history_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::chain::genesis_block;
    use scruple::params::{
        Network, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
        BLOCK_REWARD, BLOCK_VERSION,
    };
    use scruple::types::{Output, TxAuth};

    use crate::types::{compute_status_hash, verify_merkle_proof};

    fn make_block(
        height: u64,
        prev_hash: Hash32,
        timestamp: u64,
        miner: Hash32,
        extra_txs: Vec<Transaction>,
        total_fees: u64,
    ) -> Block {
        let mut txs = Vec::with_capacity(1 + extra_txs.len());
        txs.push(Transaction::new_coinbase(
            height,
            miner,
            BLOCK_REWARD + total_fees,
        ));
        txs.extend(extra_txs);
        let merkle_root = Block::compute_merkle_root(&txs);
        Block {
            header: BlockHeader {
                version: BLOCK_VERSION,
                prev_hash,
                merkle_root,
                timestamp,
                target_bits: 0x1e0fffff,
                nonce: height,
            },
            transactions: txs,
        }
    }

    fn make_spend_tx(inputs: Vec<OutPoint>, outputs: Vec<Output>, tag: u8) -> Transaction {
        let mut inputs = inputs;
        inputs.sort();
        let mut outputs = outputs;
        outputs.sort();
        Transaction {
            coinbase_height: None,
            inputs,
            outputs,
            auth: vec![TxAuth::single_sig([tag; 83], [tag ^ 0x55; 176])],
        }
    }

    #[test]
    fn empty_store_and_genesis_and_continuity_checks() {
        let store = IndexStore::open_in_memory().unwrap();
        assert!(store.tip().unwrap().is_none());
        assert!(store.height().unwrap().is_none());
        assert!(store.genesis_hash().unwrap().is_none());
        assert_eq!(store.utxo_count().unwrap(), 0);
        assert!(store.get_header(0).unwrap().is_none());
        assert!(store.get_headers_range(0, 10).unwrap().is_empty());
        assert!(store.rollback_tip().is_err());

        let params = NetworkParams::for_network(Network::Devnet);
        let gen = genesis_block(&params);
        let gen_hash = gen.header.block_hash();

        // Reject non-zero height on empty store.
        assert!(store.apply_block(1, &gen).is_err());

        // Apply genesis at height 0.
        let gen_affected = store.apply_block(0, &gen).unwrap();
        assert!(gen_affected.is_empty());
        assert_eq!(store.height().unwrap(), Some(0));
        assert_eq!(store.genesis_hash().unwrap(), Some(gen_hash));
        assert_eq!(store.get_block_hash(0).unwrap(), Some(gen_hash));
        assert_eq!(store.get_height_by_hash(&gen_hash).unwrap(), Some(0));
        // Genesis coinbase is an unspendable burn output in Scruple -> utxo_count stays 0.
        assert_eq!(store.utxo_count().unwrap(), 0);
        assert!(store
            .get_utxo(&OutPoint {
                height: 0,
                tx_index: 0,
                out_index: 0,
            })
            .unwrap()
            .is_none());

        // Genesis coinbase tx IS indexed for tx lookups and Merkle proofs.
        let gen_txid = gen.transactions[0].txid();
        let gen_meta = store.get_tx_meta(&gen_txid).unwrap().unwrap();
        assert_eq!(gen_meta.height, 0);
        assert_eq!(gen_meta.tx_index, 0);
        assert!(gen_meta.is_coinbase);
        assert_eq!(gen_meta.fee, 0);
        assert_eq!(
            store.get_tx_raw(&gen_txid).unwrap().unwrap(),
            gen.transactions[0].to_bytes()
        );
        let (pos_txid, pos_tx) = store.get_tx_by_position(0, 0).unwrap().unwrap();
        assert_eq!(pos_txid, gen_txid);
        assert_eq!(pos_tx, gen.transactions[0]);
        let gen_proof = store.get_merkle_proof(&gen_txid).unwrap().unwrap();
        assert!(verify_merkle_proof(
            &gen_txid,
            &gen_proof,
            &gen.header.merkle_root
        ));

        // Wrong height or wrong prev_hash must be rejected atomically without mutating tip.
        let alice = [0xaa; 32];
        let bad_prev = make_block(1, [0x99; 32], gen.header.timestamp + 60, alice, vec![], 0);
        assert!(store.apply_block(1, &bad_prev).is_err());
        let good_b1 = make_block(1, gen_hash, gen.header.timestamp + 60, alice, vec![], 0);
        assert!(store.apply_block(2, &good_b1).is_err());
        assert_eq!(store.height().unwrap(), Some(0));

        // Rolling back genesis restores empty store cleanly.
        let (rb_h, rb_addrs) = store.rollback_tip().unwrap();
        assert_eq!(rb_h, 0);
        assert!(rb_addrs.is_empty());
        assert!(store.height().unwrap().is_none());
        assert!(store.genesis_hash().unwrap().is_none());
        assert!(store.get_tx_meta(&gen_txid).unwrap().is_none());
    }

    #[test]
    fn multi_block_utxos_history_pagination_maturity_and_merkle_proofs() {
        let store = IndexStore::open_in_memory().unwrap();
        let params = NetworkParams::for_network(Network::Devnet);
        let gen = genesis_block(&params);
        let gen_hash = gen.header.block_hash();
        store.apply_block(0, &gen).unwrap();

        let alice = [0x11; 32];
        let bob = [0x22; 32];
        let carol = [0x33; 32];
        let miner = [0x44; 32];

        // Block 1: coinbase to Alice (100_000_000 grains).
        let b1 = make_block(1, gen_hash, gen.header.timestamp + 60, alice, vec![], 0);
        let b1_hash = b1.header.block_hash();
        let b1_affected = store.apply_block(1, &b1).unwrap();
        assert_eq!(b1_affected, vec![alice]);
        assert_eq!(store.utxo_count().unwrap(), 1);

        let cb1_op = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let cb1_utxo = store.get_utxo(&cb1_op).unwrap().unwrap();
        assert!(cb1_utxo.is_coinbase);
        assert_eq!(cb1_utxo.amount, BLOCK_REWARD);
        assert_eq!(cb1_utxo.addr_version, ADDR_VERSION_SQISIGN_L1);
        assert_eq!(cb1_utxo.addr_hash, alice);
        // Check coinbase maturity flag helper (Devnet coinbase_maturity = 4 or 24).
        let maturity = params.coinbase_maturity;
        assert!(!cb1_utxo.is_mature(1, maturity));
        assert!(cb1_utxo.is_mature(1 + maturity - 1, maturity));

        // Block 2: Alice spends cb1_op -> 30M to Bob (v1), 69_999_000 change back to Alice (v1), 1_000 fee.
        let tx2_1 = make_spend_tx(
            vec![cb1_op],
            vec![
                Output::new_v1(bob, 30_000_000),
                Output::new_v1(alice, 69_999_000),
            ],
            1,
        );
        let tx2_1_id = tx2_1.txid();
        let b2 = make_block(
            2,
            b1_hash,
            b1.header.timestamp + 60,
            miner,
            vec![tx2_1.clone()],
            1_000,
        );
        let b2_hash = b2.header.block_hash();
        let b2_affected = store.apply_block(2, &b2).unwrap();
        assert_eq!(b2_affected, vec![alice, bob, miner]);

        // cb1_op is spent; 3 new UTXOs exist: miner coinbase (2:0:0), alice change (2:1:0), bob (2:1:1).
        assert!(store.get_utxo(&cb1_op).unwrap().is_none());
        assert_eq!(store.utxo_count().unwrap(), 3);

        let alice_utxos = store.list_unspent(&alice).unwrap();
        assert_eq!(alice_utxos.len(), 1);
        assert_eq!(alice_utxos[0].amount, 69_999_000);
        assert!(!alice_utxos[0].is_coinbase);
        let alice_change_op = alice_utxos[0].outpoint;

        let bob_utxos = store.list_unspent(&bob).unwrap();
        assert_eq!(bob_utxos.len(), 1);
        assert_eq!(bob_utxos[0].amount, 30_000_000);
        let bob_op = bob_utxos[0].outpoint;

        // Block 3: two independent spends in the same block (Alice -> Carol v2 multisig + Alice change;
        // Bob -> Alice + Carol) plus coinbase to Miner.
        let tx3_1 = make_spend_tx(
            vec![alice_change_op],
            vec![
                Output::new_v2(carol, 20_000_000),
                Output::new_v1(alice, 49_998_500),
            ],
            2,
        );
        let tx3_2 = make_spend_tx(
            vec![bob_op],
            vec![
                Output::new_v1(alice, 10_000_000),
                Output::new_v1(carol, 19_999_200),
            ],
            3,
        );
        let b3 = make_block(
            3,
            b2_hash,
            b2.header.timestamp + 60,
            miner,
            vec![tx3_1.clone(), tx3_2.clone()],
            1_300,
        );
        store.apply_block(3, &b3).unwrap();

        // Alice UTXOs sorted ascending by (height, tx_index, out_index).
        let alice_utxos = store.list_unspent(&alice).unwrap();
        assert_eq!(alice_utxos.len(), 2);
        assert_eq!(alice_utxos[0].outpoint.height, 3);
        assert_eq!(alice_utxos[0].outpoint.tx_index, 1);
        assert_eq!(alice_utxos[0].amount, 49_998_500);
        assert_eq!(alice_utxos[1].outpoint.height, 3);
        assert_eq!(alice_utxos[1].outpoint.tx_index, 2);
        assert_eq!(alice_utxos[1].amount, 10_000_000);

        // Carol has v2 multisig UTXO from tx3_1 and v1 UTXO from tx3_2.
        let carol_utxos = store.list_unspent(&carol).unwrap();
        assert_eq!(carol_utxos.len(), 2);
        assert_eq!(
            carol_utxos[0].addr_version,
            ADDR_VERSION_MULTISIG_SQISIGN_L1
        );
        assert_eq!(carol_utxos[1].addr_version, ADDR_VERSION_SQISIGN_L1);

        // Alice history: 4 entries newest-first: (3,2), (3,1), (2,1), (1,0).
        let (all_hist, total) = store.get_address_history(&alice, 0, 10).unwrap();
        assert_eq!(total, 4);
        assert_eq!(all_hist.len(), 4);
        assert_eq!((all_hist[0].height, all_hist[0].tx_index), (3, 2));
        assert_eq!(all_hist[0].net_delta, 10_000_000);
        assert_eq!(all_hist[0].fee, 800);
        assert_eq!((all_hist[1].height, all_hist[1].tx_index), (3, 1));
        assert_eq!(all_hist[1].net_delta, -20_000_500); // 49_998_500 - 69_999_000
        assert_eq!(all_hist[1].fee, 500);
        assert_eq!((all_hist[2].height, all_hist[2].tx_index), (2, 1));
        assert_eq!(all_hist[2].net_delta, -30_001_000); // 69_999_000 - 100_000_000
        assert_eq!(all_hist[2].fee, 1_000);
        assert_eq!((all_hist[3].height, all_hist[3].tx_index), (1, 0));
        assert_eq!(all_hist[3].net_delta, BLOCK_REWARD as i64);
        assert!(all_hist[3].is_coinbase);

        // Pagination slices match full history.
        let (page1, t1) = store.get_address_history(&alice, 1, 2).unwrap();
        assert_eq!(t1, 4);
        assert_eq!(page1, all_hist[1..3]);
        let (page_oob, t2) = store.get_address_history(&alice, 4, 10).unwrap();
        assert_eq!(t2, 4);
        assert!(page_oob.is_empty());
        let (page_zero, t3) = store.get_address_history(&alice, 0, 0).unwrap();
        assert_eq!(t3, 4);
        assert!(page_zero.is_empty());

        // Status items match history and produce deterministic status hash.
        let status_items = store.get_address_status_items(&alice).unwrap();
        assert_eq!(status_items.len(), 4);
        assert_eq!(status_items[0].height, 1);
        assert_eq!(status_items[3].height, 3);
        assert!(compute_status_hash(&status_items).is_some());
        assert!(store
            .get_address_status_items(&[0xfe; 32])
            .unwrap()
            .is_empty());

        // Headers range.
        let hdrs = store.get_headers_range(1, 2).unwrap();
        assert_eq!(hdrs.len(), 2);
        assert_eq!(hdrs[0].height, 1);
        assert_eq!(hdrs[1].height, 2);
        assert_eq!(hdrs[1].tx_count, 2);

        // Transaction metadata, raw bytes, position lookup, and dual-root Merkle proofs for all txs in b3.
        let tx2_meta = store.get_tx_meta(&tx2_1_id).unwrap().unwrap();
        assert_eq!(tx2_meta.fee, 1_000);
        assert_eq!(tx2_meta.block_hash, b2_hash);
        assert_eq!(
            store.get_tx_raw(&tx2_1_id).unwrap().unwrap(),
            tx2_1.to_bytes()
        );
        for (pos, tx) in b3.transactions.iter().enumerate() {
            let txid = tx.txid();
            let (got_id, got_tx) = store.get_tx_by_position(3, pos as u32).unwrap().unwrap();
            assert_eq!(got_id, txid);
            assert_eq!(got_tx, *tx);

            let proof = store.get_merkle_proof(&txid).unwrap().unwrap();
            assert_eq!(proof.block_height, 3);
            assert_eq!(proof.pos, pos as u32);
            assert!(verify_merkle_proof(&txid, &proof, &b3.header.merkle_root));
        }

        // Intra-block double-spend must fail atomically and leave state unchanged.
        let double_a = make_spend_tx(
            vec![alice_utxos[0].outpoint],
            vec![Output::new_v1(bob, 49_998_000)],
            4,
        );
        let double_b = make_spend_tx(
            vec![alice_utxos[0].outpoint],
            vec![Output::new_v1(carol, 49_998_000)],
            5,
        );
        let bad_b4 = make_block(
            4,
            b3.header.block_hash(),
            b3.header.timestamp + 60,
            miner,
            vec![double_a, double_b],
            1_000,
        );
        assert!(store.apply_block(4, &bad_b4).is_err());
        assert_eq!(store.height().unwrap(), Some(3));

        // Intra-block chaining (spending output created earlier in same block) must also fail atomically.
        let parent_tx = make_spend_tx(
            vec![alice_utxos[0].outpoint],
            vec![Output::new_v1(bob, 49_998_000)],
            6,
        );
        let child_tx = make_spend_tx(
            vec![OutPoint {
                height: 4,
                tx_index: 1,
                out_index: 0,
            }],
            vec![Output::new_v1(carol, 49_997_000)],
            7,
        );
        let bad_chain_b4 = make_block(
            4,
            b3.header.block_hash(),
            b3.header.timestamp + 60,
            miner,
            vec![parent_tx, child_tx],
            1_500,
        );
        assert!(store.apply_block(4, &bad_chain_b4).is_err());
        assert_eq!(store.height().unwrap(), Some(3));
    }

    #[test]
    fn multi_block_reorg_rollback_is_exact_and_accepts_alternate_fork() {
        let store = IndexStore::open_in_memory().unwrap();
        let params = NetworkParams::for_network(Network::Devnet);
        let gen = genesis_block(&params);
        let gen_hash = gen.header.block_hash();
        store.apply_block(0, &gen).unwrap();

        let alice = [0xa1; 32];
        let bob = [0xb2; 32];
        let carol = [0xc3; 32];
        let dave = [0xd4; 32];
        let addrs = [alice, bob, carol, dave];

        // Common ancestor: height 1 (coinbase to Alice).
        let b1 = make_block(1, gen_hash, gen.header.timestamp + 60, alice, vec![], 0);
        let b1_hash = b1.header.block_hash();
        store.apply_block(1, &b1).unwrap();

        // Snapshot full observable state at height 1 BEFORE applying fork A.
        let snap_tip = store.tip().unwrap();
        let snap_utxo_count = store.utxo_count().unwrap();
        let snap_headers = store.get_headers_range(0, 100).unwrap();
        let snap_utxos: Vec<_> = addrs
            .iter()
            .map(|a| store.list_unspent(a).unwrap())
            .collect();
        let snap_hist: Vec<_> = addrs
            .iter()
            .map(|a| store.get_address_history(a, 0, 100).unwrap())
            .collect();
        let snap_status: Vec<_> = addrs
            .iter()
            .map(|a| store.get_address_status_items(a).unwrap())
            .collect();

        // Apply Fork A: heights 2 and 3.
        let cb1_op = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let tx_a2 = make_spend_tx(
            vec![cb1_op],
            vec![
                Output::new_v1(bob, 40_000_000),
                Output::new_v1(alice, 59_999_000),
            ],
            10,
        );
        let tx_a2_id = tx_a2.txid();
        let b2_a = make_block(
            2,
            b1_hash,
            b1.header.timestamp + 60,
            bob,
            vec![tx_a2],
            1_000,
        );
        let b2_a_hash = b2_a.header.block_hash();
        store.apply_block(2, &b2_a).unwrap();

        let bob_utxo_a2 = store
            .list_unspent(&bob)
            .unwrap()
            .into_iter()
            .find(|u| !u.is_coinbase)
            .unwrap();
        let tx_a3 = make_spend_tx(
            vec![bob_utxo_a2.outpoint],
            vec![Output::new_v1(carol, 39_999_500)],
            11,
        );
        let tx_a3_id = tx_a3.txid();
        let b3_a = make_block(
            3,
            b2_a_hash,
            b2_a.header.timestamp + 60,
            carol,
            vec![tx_a3],
            500,
        );
        let b3_a_hash = b3_a.header.block_hash();
        store.apply_block(3, &b3_a).unwrap();
        assert_eq!(store.height().unwrap(), Some(3));

        // Roll back heights 3 and 2 back to height 1.
        let (h3, aff3) = store.rollback_tip().unwrap();
        assert_eq!(h3, 3);
        assert!(aff3.contains(&bob));
        assert!(aff3.contains(&carol));

        let (h2, aff2) = store.rollback_tip().unwrap();
        assert_eq!(h2, 2);
        assert!(aff2.contains(&alice));
        assert!(aff2.contains(&bob));

        // Assert bit-for-bit identical state to snapshot at height 1!
        assert_eq!(store.tip().unwrap(), snap_tip);
        assert_eq!(store.utxo_count().unwrap(), snap_utxo_count);
        assert_eq!(store.get_headers_range(0, 100).unwrap(), snap_headers);
        assert!(store.get_header(2).unwrap().is_none());
        assert!(store.get_header(3).unwrap().is_none());
        assert!(store.get_height_by_hash(&b2_a_hash).unwrap().is_none());
        assert!(store.get_height_by_hash(&b3_a_hash).unwrap().is_none());
        assert!(store.get_tx_meta(&tx_a2_id).unwrap().is_none());
        assert!(store.get_tx_raw(&tx_a2_id).unwrap().is_none());
        assert!(store.get_tx_meta(&tx_a3_id).unwrap().is_none());
        assert!(store.get_tx_by_position(2, 0).unwrap().is_none());
        assert!(store.get_tx_by_position(2, 1).unwrap().is_none());
        assert!(store.get_merkle_proof(&tx_a2_id).unwrap().is_none());
        for (i, a) in addrs.iter().enumerate() {
            assert_eq!(store.list_unspent(a).unwrap(), snap_utxos[i]);
            assert_eq!(store.get_address_history(a, 0, 100).unwrap(), snap_hist[i]);
            assert_eq!(store.get_address_status_items(a).unwrap(), snap_status[i]);
        }

        // Now apply alternate Fork B (heights 2, 3, 4) spending cb1_op to Dave instead!
        let tx_b2 = make_spend_tx(vec![cb1_op], vec![Output::new_v1(dave, 99_999_000)], 20);
        let tx_b2_id = tx_b2.txid();
        let b2_b = make_block(
            2,
            b1_hash,
            b1.header.timestamp + 75,
            dave,
            vec![tx_b2],
            1_000,
        );
        let b2_b_hash = b2_b.header.block_hash();
        store.apply_block(2, &b2_b).unwrap();

        let b3_b = make_block(3, b2_b_hash, b2_b.header.timestamp + 60, dave, vec![], 0);
        let b3_b_hash = b3_b.header.block_hash();
        store.apply_block(3, &b3_b).unwrap();

        let b4_b = make_block(4, b3_b_hash, b3_b.header.timestamp + 60, dave, vec![], 0);
        store.apply_block(4, &b4_b).unwrap();

        assert_eq!(store.height().unwrap(), Some(4));
        assert_eq!(store.get_block_hash(2).unwrap(), Some(b2_b_hash));
        assert!(store.list_unspent(&bob).unwrap().is_empty());
        assert!(store.list_unspent(&carol).unwrap().is_empty());
        assert_eq!(store.list_unspent(&dave).unwrap().len(), 4);
        assert_eq!(store.get_address_history(&bob, 0, 10).unwrap().1, 0);
        let proof_b2 = store.get_merkle_proof(&tx_b2_id).unwrap().unwrap();
        assert!(verify_merkle_proof(
            &tx_b2_id,
            &proof_b2,
            &b2_b.header.merkle_root
        ));
    }

    #[test]
    fn disk_persistence_reopen_preserves_full_index() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("nested").join("index.redb");

        let params = NetworkParams::for_network(Network::Devnet);
        let gen = genesis_block(&params);
        let gen_hash = gen.header.block_hash();
        let alice = [0x55; 32];
        let bob = [0x66; 32];

        let b1 = make_block(1, gen_hash, gen.header.timestamp + 60, alice, vec![], 0);
        let tx2 = make_spend_tx(
            vec![OutPoint {
                height: 1,
                tx_index: 0,
                out_index: 0,
            }],
            vec![
                Output::new_v1(bob, 25_000_000),
                Output::new_v1(alice, 74_999_000),
            ],
            30,
        );
        let tx2_id = tx2.txid();
        let b2 = make_block(
            2,
            b1.header.block_hash(),
            b1.header.timestamp + 60,
            bob,
            vec![tx2],
            1_000,
        );
        let b2_hash = b2.header.block_hash();

        {
            let store = IndexStore::open(&db_path).unwrap();
            store.apply_block(0, &gen).unwrap();
            store.apply_block(1, &b1).unwrap();
            store.apply_block(2, &b2).unwrap();
            assert_eq!(store.height().unwrap(), Some(2));
            assert_eq!(store.utxo_count().unwrap(), 3);
        }

        // Reopen from disk and verify every query & rollback still works.
        let reopened = IndexStore::open(&db_path).unwrap();
        assert_eq!(reopened.height().unwrap(), Some(2));
        assert_eq!(reopened.genesis_hash().unwrap(), Some(gen_hash));
        assert_eq!(reopened.get_block_hash(2).unwrap(), Some(b2_hash));
        assert_eq!(reopened.utxo_count().unwrap(), 3);
        assert_eq!(reopened.list_unspent(&alice).unwrap().len(), 1);
        assert_eq!(reopened.list_unspent(&bob).unwrap().len(), 2);
        assert_eq!(reopened.get_address_history(&alice, 0, 10).unwrap().1, 2);
        assert_eq!(reopened.get_address_history(&bob, 0, 10).unwrap().1, 2);
        let proof = reopened.get_merkle_proof(&tx2_id).unwrap().unwrap();
        assert!(verify_merkle_proof(&tx2_id, &proof, &b2.header.merkle_root));

        let (rb_h, _) = reopened.rollback_tip().unwrap();
        assert_eq!(rb_h, 2);
        assert_eq!(reopened.height().unwrap(), Some(1));
        assert_eq!(reopened.utxo_count().unwrap(), 1);
    }

    #[test]
    fn corrupt_undo_and_record_decoders_never_panic() {
        assert!(decode_undo(&[]).is_err());
        assert!(decode_undo(&[0u8; 32]).is_err());
        // Huge claimed count with no payload must fail without OOM/panic.
        let mut bogus = vec![0u8; 36];
        bogus[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_undo(&bogus).is_err());

        assert!(decode_header(0, &[0u8; 10]).is_err());
        assert!(decode_tx_meta([0u8; 32], &[0u8; 10]).is_err());
        assert!(decode_utxo_val(
            OutPoint {
                height: 1,
                tx_index: 0,
                out_index: 0,
            },
            &[0u8; 10]
        )
        .is_err());
        assert!(decode_history_entry(&[0u8; 44], &[0u8; 10]).is_err());
    }

    #[test]
    fn self_transfer_multi_io_deduplicates_history_and_atomic_inflation_reject() {
        fn assert_send_sync_clone<T: Send + Sync + Clone>() {}
        assert_send_sync_clone::<IndexStore>();

        let store = IndexStore::open_in_memory().unwrap();
        let params = NetworkParams::for_network(Network::Devnet);
        let gen = genesis_block(&params);
        let gen_hash = gen.header.block_hash();
        store.apply_block(0, &gen).unwrap();

        let alice = [0x77; 32];
        let miner = [0x88; 32];

        // Block 1: multi-output coinbase paying Alice twice in one coinbase tx.
        let cb1 = Transaction {
            coinbase_height: Some(1),
            inputs: Vec::new(),
            outputs: vec![
                Output::new_v1(alice, 40_000_000),
                Output::new_v1(alice, 60_000_000),
            ],
            auth: Vec::new(),
        };
        let b1 = Block {
            header: BlockHeader {
                version: BLOCK_VERSION,
                prev_hash: gen_hash,
                merkle_root: Block::compute_merkle_root(std::slice::from_ref(&cb1)),
                timestamp: gen.header.timestamp + 60,
                target_bits: 0x1e0fffff,
                nonce: 1,
            },
            transactions: vec![cb1],
        };
        let b1_hash = b1.header.block_hash();
        store.apply_block(1, &b1).unwrap();

        // Alice should have 2 UTXOs totaling 100M, but ONLY 1 history entry for block 1 coinbase!
        let alice_utxos = store.list_unspent(&alice).unwrap();
        assert_eq!(alice_utxos.len(), 2);
        assert_eq!(store.utxo_count().unwrap(), 2);
        let (hist1, total1) = store.get_address_history(&alice, 0, 10).unwrap();
        assert_eq!(total1, 1);
        assert_eq!(hist1[0].net_delta, 100_000_000);

        // Block 2: Alice consolidates both UTXOs into two outputs back to herself (fee = 1_500).
        let self_tx = make_spend_tx(
            vec![alice_utxos[0].outpoint, alice_utxos[1].outpoint],
            vec![
                Output::new_v1(alice, 30_000_000),
                Output::new_v1(alice, 69_998_500),
            ],
            40,
        );
        let b2 = make_block(
            2,
            b1_hash,
            b1.header.timestamp + 60,
            miner,
            vec![self_tx.clone()],
            1_500,
        );
        let b2_hash = b2.header.block_hash();
        store.apply_block(2, &b2).unwrap();

        let (hist2, total2) = store.get_address_history(&alice, 0, 10).unwrap();
        assert_eq!(total2, 2);
        assert_eq!(hist2[0].txid, self_tx.txid());
        assert_eq!(hist2[0].net_delta, -1_500);
        assert_eq!(hist2[0].fee, 1_500);
        assert_eq!(store.list_unspent(&alice).unwrap().len(), 2);
        assert_eq!(store.utxo_count().unwrap(), 3); // 2 alice + 1 miner

        // Block 3: tx1 valid spend + tx2 invalid inflation (output > input) must abort atomically!
        let cur_alice = store.list_unspent(&alice).unwrap();
        let valid_tx = make_spend_tx(
            vec![cur_alice[0].outpoint],
            vec![Output::new_v1(miner, cur_alice[0].amount - 500)],
            41,
        );
        let inflate_tx = make_spend_tx(
            vec![cur_alice[1].outpoint],
            vec![Output::new_v1(miner, cur_alice[1].amount + 1)],
            42,
        );
        let bad_b3 = make_block(
            3,
            b2_hash,
            b2.header.timestamp + 60,
            miner,
            vec![valid_tx, inflate_tx],
            500,
        );
        assert!(store.apply_block(3, &bad_b3).is_err());
        // Verify zero side-effects from rolled-back write transaction.
        assert_eq!(store.height().unwrap(), Some(2));
        assert_eq!(store.utxo_count().unwrap(), 3);
        assert_eq!(store.list_unspent(&alice).unwrap(), cur_alice);

        // Unknown lookups return Ok(None) / empty cleanly.
        assert!(store.get_tx_meta(&[0xee; 32]).unwrap().is_none());
        assert!(store.get_tx_raw(&[0xee; 32]).unwrap().is_none());
        assert!(store.get_tx_by_position(99, 0).unwrap().is_none());
        assert!(store.get_merkle_proof(&[0xee; 32]).unwrap().is_none());
        assert!(store
            .get_headers_range(u64::MAX - 2, 100)
            .unwrap()
            .is_empty());
    }
}
