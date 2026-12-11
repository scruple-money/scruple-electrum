//! Persistent `redb`-backed blockchain index for `scruple-electrum`.
//!
//! Owned by the `storage` builder. Provides atomic block application, undo-log reorg rollback,
//! O(1) UTXO/address/tx lookups, and local dual-root Merkle proof generation.

use std::path::Path;
use std::sync::Arc;

use scruple::crypto::Hash32;
use scruple::types::{Block, OutPoint, Transaction};

use crate::error::AppResult;
use crate::types::{
    ConfirmedHistoryRecord, MerkleProof, StatusHistoryItem, StoredHeader, StoredTxMeta, StoredUtxo,
};

/// Thread-safe persistent index backed by pure-Rust `redb`.
#[derive(Clone)]
pub struct IndexStore {
    _db: Arc<redb::Database>,
}

impl IndexStore {
    /// Open or initialize the persistent `redb` database at `path` (creating parent directories).
    pub fn open(_path: &Path) -> AppResult<Self> {
        todo!("implemented by storage builder")
    }

    /// Open an ephemeral in-memory `redb` database (for unit & integration tests).
    pub fn open_in_memory() -> AppResult<Self> {
        todo!("implemented by storage builder")
    }

    /// Return the currently indexed tip header, or `None` if no blocks (not even genesis) are indexed.
    pub fn tip(&self) -> AppResult<Option<StoredHeader>> {
        todo!("implemented by storage builder")
    }

    /// Return the currently indexed tip height, or `None` if the store is empty.
    pub fn height(&self) -> AppResult<Option<u64>> {
        todo!("implemented by storage builder")
    }

    /// Return the genesis block hash (height 0) if indexed.
    pub fn genesis_hash(&self) -> AppResult<Option<Hash32>> {
        todo!("implemented by storage builder")
    }

    /// Fetch a stored block header by height.
    pub fn get_header(&self, _height: u64) -> AppResult<Option<StoredHeader>> {
        todo!("implemented by storage builder")
    }

    /// Fetch up to `count` contiguous headers starting at `start_height` in ascending height order.
    pub fn get_headers_range(
        &self,
        _start_height: u64,
        _count: usize,
    ) -> AppResult<Vec<StoredHeader>> {
        todo!("implemented by storage builder")
    }

    /// Fetch the canonical block hash at `height`, if indexed.
    pub fn get_block_hash(&self, _height: u64) -> AppResult<Option<Hash32>> {
        todo!("implemented by storage builder")
    }

    /// Atomically apply block at `height` (validating `height == 0` when empty or
    /// `height == tip.height + 1 && block.header.prev_hash == tip.hash`).
    ///
    /// Updates headers, UTXOs, address-to-UTXO index, address history, tx metadata/raw bytes,
    /// block txid/wtxid tables, and per-block undo log in a single ACID write transaction.
    ///
    /// Returns the deduplicated list of `addr_hash`es touched (credited or debited) by this block.
    pub fn apply_block(&self, _height: u64, _block: &Block) -> AppResult<Vec<Hash32>> {
        todo!("implemented by storage builder")
    }

    /// Atomically roll back the current tip block using its persisted undo record.
    ///
    /// Returns `(rolled_back_height, affected_addr_hashes)`.
    pub fn rollback_tip(&self) -> AppResult<(u64, Vec<Hash32>)> {
        todo!("implemented by storage builder")
    }

    /// Look up a currently unspent confirmed UTXO by its compact `OutPoint`.
    pub fn get_utxo(&self, _outpoint: &OutPoint) -> AppResult<Option<StoredUtxo>> {
        todo!("implemented by storage builder")
    }

    /// List all currently unspent confirmed UTXOs for `addr_hash`, sorted by
    /// `(height ASC, tx_index ASC, out_index ASC)`.
    pub fn list_unspent(&self, _addr_hash: &Hash32) -> AppResult<Vec<StoredUtxo>> {
        todo!("implemented by storage builder")
    }

    /// Return paginated confirmed transaction history for `addr_hash`, ordered newest-first
    /// (`height DESC, tx_index DESC`), along with the total number of confirmed history entries.
    pub fn get_address_history(
        &self,
        _addr_hash: &Hash32,
        _offset: usize,
        _limit: usize,
    ) -> AppResult<(Vec<ConfirmedHistoryRecord>, usize)> {
        todo!("implemented by storage builder")
    }

    /// Return all confirmed `(txid, height)` status items for `addr_hash` for computing
    /// [`crate::types::compute_status_hash`].
    pub fn get_address_status_items(
        &self,
        _addr_hash: &Hash32,
    ) -> AppResult<Vec<StatusHistoryItem>> {
        todo!("implemented by storage builder")
    }

    /// Look up confirmed transaction metadata by non-malleable `txid`.
    pub fn get_tx_meta(&self, _txid: &Hash32) -> AppResult<Option<StoredTxMeta>> {
        todo!("implemented by storage builder")
    }

    /// Look up raw serialized bytes of a confirmed transaction by `txid`.
    pub fn get_tx_raw(&self, _txid: &Hash32) -> AppResult<Option<Vec<u8>>> {
        todo!("implemented by storage builder")
    }

    /// Look up a confirmed transaction by its block position `(height, tx_index)`.
    /// Enables O(1) historical prevout resolution for verbose `blockchain.transaction.get`.
    pub fn get_tx_by_position(
        &self,
        _height: u64,
        _tx_index: u32,
    ) -> AppResult<Option<(Hash32, Transaction)>> {
        todo!("implemented by storage builder")
    }

    /// Build the Scruple dual-root Merkle inclusion proof for a confirmed `txid`.
    pub fn get_merkle_proof(&self, _txid: &Hash32) -> AppResult<Option<MerkleProof>> {
        todo!("implemented by storage builder")
    }

    /// Return total number of currently unspent confirmed UTXOs indexed.
    pub fn utxo_count(&self) -> AppResult<u64> {
        todo!("implemented by storage builder")
    }
}
