//! Prometheus metrics counters and gauges for `scruple-electrum`.
//!
//! Owned by the `server` builder.

use std::sync::atomic::{AtomicU64, Ordering};

/// Lock-free atomic metrics registry rendered on `GET /metrics`.
#[derive(Default)]
pub struct Metrics {
    pub rpc_requests_total: AtomicU64,
    pub rpc_errors_total: AtomicU64,
    pub broadcasts_total: AtomicU64,
    pub broadcasts_rejected_total: AtomicU64,
    pub rate_limited_total: AtomicU64,
    pub active_ws_connections: AtomicU64,
    pub active_subscriptions: AtomicU64,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_rpc_requests(&self) {
        self.rpc_requests_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_rpc_errors(&self) {
        self.rpc_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn render_prometheus(
        &self,
        _indexed_height: u64,
        _node_height: u64,
        _mempool_txs: usize,
        _mempool_bytes: usize,
        _utxo_count: u64,
    ) -> String {
        todo!("implemented by server builder")
    }
}
