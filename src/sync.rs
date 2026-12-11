//! Chain synchronization loop, reorg handler, and WebSocket event broadcast bus.
//!
//! Owned by the `syncer` builder.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};

use crate::config::Config;
use crate::error::AppResult;
use crate::mempool::MempoolState;
use crate::rpc_client::NodeRpc;
use crate::store::IndexStore;
use crate::types::ChainEvent;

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
    _rpc: Arc<dyn NodeRpc>,
    _store: Arc<IndexStore>,
    _mempool: Arc<MempoolState>,
    _events: EventBus,
    _config: Config,
}

impl SyncEngine {
    pub fn new(
        rpc: Arc<dyn NodeRpc>,
        store: Arc<IndexStore>,
        mempool: Arc<MempoolState>,
        events: EventBus,
        config: Config,
    ) -> Self {
        Self {
            _rpc: rpc,
            _store: store,
            _mempool: mempool,
            _events: events,
            _config: config,
        }
    }

    /// Return a snapshot of the current sync status.
    pub fn status(&self) -> SyncStatus {
        todo!("implemented by syncer builder")
    }

    /// Perform a single synchronization cycle (chain tip catch-up, reorg rollback if needed,
    /// and mempool + DSProof reconciliation).
    pub async fn sync_once(&self) -> AppResult<()> {
        todo!("implemented by syncer builder")
    }

    /// Run the continuous synchronization loop until `shutdown` transitions to `true`.
    pub async fn run(self: Arc<Self>, _shutdown: watch::Receiver<bool>) {
        todo!("implemented by syncer builder")
    }
}
