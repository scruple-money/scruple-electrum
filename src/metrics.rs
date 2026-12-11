//! Lock-free Prometheus metrics counters and gauges for `scruple-electrum`.
//!
//! Owned by the `server` builder.

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};

/// Bounded set of known RPC method labels (plus `"unknown"` catch-all) so attackers cannot
/// cause unbounded Prometheus label cardinality explosion.
pub const KNOWN_METHODS: &[&str] = &[
    "server.version",
    "server.ping",
    "server.features",
    "blockchain.headers.subscribe",
    "blockchain.block.header",
    "blockchain.block.headers",
    "blockchain.address.subscribe",
    "blockchain.address.unsubscribe",
    "blockchain.address.get_balance",
    "blockchain.address.listunspent",
    "blockchain.address.get_history",
    "blockchain.address.get_mempool",
    "blockchain.transaction.get",
    "blockchain.transaction.get_merkle",
    "blockchain.transaction.broadcast",
    "blockchain.transaction.bump",
    "blockchain.estimatefee",
    "mempool.get_fee_histogram",
    "blockchain.dsproof.list",
    "blockchain.dsproof.subscribe",
    "unknown",
];

const UNKNOWN_METHOD_IDX: usize = KNOWN_METHODS.len() - 1;

/// Point-in-time chain/mempool gauges passed to [`Metrics::render_prometheus_snapshot`].
#[derive(Debug, Clone, Copy, Default)]
pub struct MetricsSnapshot {
    pub indexed_height: u64,
    pub node_height: u64,
    pub synced: bool,
    pub utxo_count: u64,
    pub mempool_txs: usize,
    pub mempool_bytes: usize,
    pub dsproofs: usize,
    pub sync_errors_total: u64,
}

/// Lock-free atomic metrics registry rendered on `GET /metrics`.
pub struct Metrics {
    pub rpc_requests_total: AtomicU64,
    pub rpc_errors_total: AtomicU64,
    pub broadcasts_total: AtomicU64,
    pub broadcasts_rejected_total: AtomicU64,
    pub rate_limited_total: AtomicU64,
    pub sync_errors_total: AtomicU64,
    pub active_ws_connections: AtomicU64,
    pub active_subscriptions: AtomicU64,
    method_counts: [AtomicU64; KNOWN_METHODS.len()],
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            rpc_requests_total: AtomicU64::new(0),
            rpc_errors_total: AtomicU64::new(0),
            broadcasts_total: AtomicU64::new(0),
            broadcasts_rejected_total: AtomicU64::new(0),
            rate_limited_total: AtomicU64::new(0),
            sync_errors_total: AtomicU64::new(0),
            active_ws_connections: AtomicU64::new(0),
            active_subscriptions: AtomicU64::new(0),
            method_counts: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Increment total RPC requests and the bounded per-method counter bucket.
    pub fn record_request(&self, method: &str) {
        self.rpc_requests_total.fetch_add(1, Ordering::Relaxed);
        let idx = method_bucket_index(method);
        self.method_counts[idx].fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_rpc_requests(&self) {
        self.rpc_requests_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_rpc_errors(&self) {
        self.rpc_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_rate_limited(&self) {
        self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_broadcasts(&self) {
        self.broadcasts_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_broadcast_rejected(&self) {
        self.broadcasts_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_sync_errors(&self) {
        self.sync_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_ws_connections(&self) {
        self.active_ws_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_ws_connections(&self) {
        saturating_sub_atomic(&self.active_ws_connections, 1);
    }

    pub fn add_subscriptions(&self, n: u64) {
        if n > 0 {
            self.active_subscriptions.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub fn sub_subscriptions(&self, n: u64) {
        if n > 0 {
            saturating_sub_atomic(&self.active_subscriptions, n);
        }
    }

    /// Read the counter value for a specific method label (unrecognized names map to `"unknown"`).
    pub fn method_count(&self, method: &str) -> u64 {
        self.method_counts[method_bucket_index(method)].load(Ordering::Relaxed)
    }

    /// Render all metrics in Prometheus text exposition format (`text/plain; version=0.0.4`).
    pub fn render_prometheus_snapshot(&self, snap: &MetricsSnapshot) -> String {
        let mut out = String::with_capacity(2048);

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_height Current indexed blockchain tip height."
        );
        let _ = writeln!(out, "# TYPE scruple_electrum_height gauge");
        let _ = writeln!(out, "scruple_electrum_height {}", snap.indexed_height);

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_node_height Upstream Scruple node reported chain height."
        );
        let _ = writeln!(out, "# TYPE scruple_electrum_node_height gauge");
        let _ = writeln!(out, "scruple_electrum_node_height {}", snap.node_height);

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_synced Whether the indexer is synced with the upstream node (1=synced, 0=syncing)."
        );
        let _ = writeln!(out, "# TYPE scruple_electrum_synced gauge");
        let _ = writeln!(out, "scruple_electrum_synced {}", u8::from(snap.synced));

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_utxo_count Total confirmed unspent transaction outputs indexed."
        );
        let _ = writeln!(out, "# TYPE scruple_electrum_utxo_count gauge");
        let _ = writeln!(out, "scruple_electrum_utxo_count {}", snap.utxo_count);

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_mempool_txs Current number of tracked mempool transactions."
        );
        let _ = writeln!(out, "# TYPE scruple_electrum_mempool_txs gauge");
        let _ = writeln!(out, "scruple_electrum_mempool_txs {}", snap.mempool_txs);

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_mempool_bytes Current total serialized bytes of tracked mempool transactions."
        );
        let _ = writeln!(out, "# TYPE scruple_electrum_mempool_bytes gauge");
        let _ = writeln!(out, "scruple_electrum_mempool_bytes {}", snap.mempool_bytes);

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_dsproofs Active 0-conf double-spend fraud proofs tracked."
        );
        let _ = writeln!(out, "# TYPE scruple_electrum_dsproofs gauge");
        let _ = writeln!(out, "scruple_electrum_dsproofs {}", snap.dsproofs);

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_ws_connections_active Active WebSocket client connections."
        );
        let _ = writeln!(out, "# TYPE scruple_electrum_ws_connections_active gauge");
        let _ = writeln!(
            out,
            "scruple_electrum_ws_connections_active {}",
            self.active_ws_connections.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_ws_subscriptions_active Active WebSocket subscriptions across all connections."
        );
        let _ = writeln!(out, "# TYPE scruple_electrum_ws_subscriptions_active gauge");
        let _ = writeln!(
            out,
            "scruple_electrum_ws_subscriptions_active {}",
            self.active_subscriptions.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_requests_total Total JSON-RPC requests handled, labeled by method."
        );
        let _ = writeln!(out, "# TYPE scruple_electrum_requests_total counter");
        for (idx, method) in KNOWN_METHODS.iter().enumerate() {
            let count = self.method_counts[idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "scruple_electrum_requests_total{{method=\"{method}\"}} {count}"
            );
        }

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_errors_total Total JSON-RPC error responses returned."
        );
        let _ = writeln!(out, "# TYPE scruple_electrum_errors_total counter");
        let _ = writeln!(
            out,
            "scruple_electrum_errors_total {}",
            self.rpc_errors_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_rate_limited_total Total requests rejected by rate limiting."
        );
        let _ = writeln!(out, "# TYPE scruple_electrum_rate_limited_total counter");
        let _ = writeln!(
            out,
            "scruple_electrum_rate_limited_total {}",
            self.rate_limited_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_broadcasts_total Total transactions and RBF bumps successfully broadcast."
        );
        let _ = writeln!(out, "# TYPE scruple_electrum_broadcasts_total counter");
        let _ = writeln!(
            out,
            "scruple_electrum_broadcasts_total {}",
            self.broadcasts_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_broadcast_rejected_total Total transactions and RBF bumps rejected before or by node."
        );
        let _ = writeln!(
            out,
            "# TYPE scruple_electrum_broadcast_rejected_total counter"
        );
        let _ = writeln!(
            out,
            "scruple_electrum_broadcast_rejected_total {}",
            self.broadcasts_rejected_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP scruple_electrum_sync_errors_total Total upstream sync errors observed."
        );
        let _ = writeln!(out, "# TYPE scruple_electrum_sync_errors_total counter");
        let _ = writeln!(
            out,
            "scruple_electrum_sync_errors_total {}",
            self.sync_errors_total
                .load(Ordering::Relaxed)
                .saturating_add(snap.sync_errors_total)
        );

        out
    }

    /// Convenience wrapper rendering Prometheus text format from the core chain counters.
    pub fn render_prometheus(
        &self,
        indexed_height: u64,
        node_height: u64,
        mempool_txs: usize,
        mempool_bytes: usize,
        utxo_count: u64,
    ) -> String {
        self.render_prometheus_snapshot(&MetricsSnapshot {
            indexed_height,
            node_height,
            synced: node_height > 0 && indexed_height >= node_height,
            utxo_count,
            mempool_txs,
            mempool_bytes,
            dsproofs: 0,
            sync_errors_total: 0,
        })
    }
}

fn saturating_sub_atomic(atom: &AtomicU64, n: u64) {
    let mut current = atom.load(Ordering::Relaxed);
    loop {
        let next = current.saturating_sub(n);
        match atom.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(observed) => current = observed,
        }
    }
}

fn method_bucket_index(method: &str) -> usize {
    match method {
        "server.version" => 0,
        "server.ping" => 1,
        "server.features" => 2,
        "blockchain.headers.subscribe" => 3,
        "blockchain.block.header" => 4,
        "blockchain.block.headers" => 5,
        "blockchain.address.subscribe" => 6,
        "blockchain.address.unsubscribe" => 7,
        "blockchain.address.get_balance" => 8,
        "blockchain.address.listunspent" => 9,
        "blockchain.address.get_history" => 10,
        "blockchain.address.get_mempool" => 11,
        "blockchain.transaction.get" => 12,
        "blockchain.transaction.get_merkle" => 13,
        "blockchain.transaction.broadcast" => 14,
        "blockchain.transaction.bump" => 15,
        "blockchain.estimatefee" => 16,
        "mempool.get_fee_histogram" => 17,
        "blockchain.dsproof.list" => 18,
        "blockchain.dsproof.subscribe" => 19,
        _ => UNKNOWN_METHOD_IDX,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_methods_and_unknown_bucket_prevent_cardinality_explosion() {
        let m = Metrics::new();
        m.record_request("server.ping");
        m.record_request("server.ping");
        m.record_request("blockchain.address.get_balance");
        m.record_request("evil.attacker.random.method.1");
        m.record_request("evil.attacker.random.method.2");

        assert_eq!(m.rpc_requests_total.load(Ordering::Relaxed), 5);
        assert_eq!(m.method_count("server.ping"), 2);
        assert_eq!(m.method_count("blockchain.address.get_balance"), 1);
        assert_eq!(m.method_count("unknown"), 2);
        assert_eq!(m.method_count("anything.else"), 2);
    }

    #[test]
    fn prometheus_exposition_contains_all_required_series() {
        let m = Metrics::new();
        m.record_request("server.version");
        m.inc_rpc_errors();
        m.inc_rate_limited();
        m.inc_broadcasts();
        m.inc_broadcast_rejected();
        m.inc_sync_errors();
        m.inc_ws_connections();
        m.add_subscriptions(3);
        m.sub_subscriptions(1);

        let text = m.render_prometheus_snapshot(&MetricsSnapshot {
            indexed_height: 420,
            node_height: 420,
            synced: true,
            utxo_count: 1500,
            mempool_txs: 7,
            mempool_bytes: 2800,
            dsproofs: 1,
            sync_errors_total: 2,
        });

        let expected = [
            "scruple_electrum_height 420",
            "scruple_electrum_node_height 420",
            "scruple_electrum_synced 1",
            "scruple_electrum_utxo_count 1500",
            "scruple_electrum_mempool_txs 7",
            "scruple_electrum_mempool_bytes 2800",
            "scruple_electrum_dsproofs 1",
            "scruple_electrum_ws_connections_active 1",
            "scruple_electrum_ws_subscriptions_active 2",
            "scruple_electrum_requests_total{method=\"server.version\"} 1",
            "scruple_electrum_requests_total{method=\"unknown\"} 0",
            "scruple_electrum_errors_total 1",
            "scruple_electrum_rate_limited_total 1",
            "scruple_electrum_broadcasts_total 1",
            "scruple_electrum_broadcast_rejected_total 1",
            "scruple_electrum_sync_errors_total 3",
        ];
        for needle in expected {
            assert!(
                text.contains(needle),
                "missing expected Prometheus line: {needle}\n---\n{text}"
            );
        }
        assert!(text.ends_with('\n'));
        // Ensure every known method index matches KNOWN_METHODS table.
        for (i, name) in KNOWN_METHODS.iter().enumerate() {
            assert_eq!(method_bucket_index(name), i, "index mismatch for {name}");
        }
    }

    #[test]
    fn saturating_decrements_never_underflow() {
        let m = Metrics::new();
        m.dec_ws_connections();
        m.sub_subscriptions(50);
        assert_eq!(m.active_ws_connections.load(Ordering::Relaxed), 0);
        assert_eq!(m.active_subscriptions.load(Ordering::Relaxed), 0);
    }
}
