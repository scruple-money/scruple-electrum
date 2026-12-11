//! Per-IP token-bucket rate limiter, connection quota tracker, and proxy-aware IP extraction.
//!
//! Owned by the `server` builder.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use parking_lot::Mutex;

use crate::config::Config;

/// Maximum number of distinct client IPs retained in the rate-limit table before forced eviction.
/// Bounds memory usage under distributed IP-spray attacks.
const DEFAULT_MAX_TRACKED_IPS: usize = 65_536;

/// Idle duration after which an inactive IP's rate-limit entry is eligible for eviction.
const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(300);

/// Minimum interval between full lazy sweeps of stale IP entries.
const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Reason a connection admission check was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionLimitError {
    GlobalCapReached,
    PerIpCapReached,
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(burst: f64, now: Instant) -> Self {
        Self {
            tokens: burst,
            last_refill: now,
        }
    }

    /// Attempt to consume `cost` tokens at `now`.
    /// Returns `Ok(())` on success or `Err(retry_after_secs)` (>= 1) when throttled.
    fn try_consume(&mut self, now: Instant, cost: f64, rps: f64, burst: f64) -> Result<(), u64> {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * rps).min(burst);
            self.last_refill = now;
        }
        // Cap effective cost at burst so a valid batch never permanently deadlocks when burst < batch_size.
        let effective_cost = cost.max(0.0).min(burst);
        if self.tokens + 1e-9 >= effective_cost {
            self.tokens = (self.tokens - effective_cost).max(0.0);
            Ok(())
        } else {
            let deficit = (effective_cost - self.tokens).max(0.0);
            let wait_secs = if rps > 0.0 {
                (deficit / rps).ceil().max(1.0) as u64
            } else {
                1
            };
            Err(wait_secs)
        }
    }
}

#[derive(Debug, Clone)]
struct IpBuckets {
    rpc: TokenBucket,
    broadcast: TokenBucket,
    last_seen: Instant,
}

struct BucketTable {
    entries: HashMap<IpAddr, IpBuckets>,
    last_sweep: Instant,
    max_entries: usize,
    idle_ttl: Duration,
    sweep_interval: Duration,
}

impl BucketTable {
    fn new(max_entries: usize, idle_ttl: Duration, sweep_interval: Duration, now: Instant) -> Self {
        Self {
            entries: HashMap::new(),
            last_sweep: now,
            max_entries: max_entries.max(1),
            idle_ttl,
            sweep_interval,
        }
    }

    fn maybe_evict(&mut self, now: Instant, incoming_ip: IpAddr) {
        let sweep_due = now.saturating_duration_since(self.last_sweep) >= self.sweep_interval;
        if sweep_due {
            self.evict_idle(now);
            self.last_sweep = now;
        }

        if !self.entries.contains_key(&incoming_ip) && self.entries.len() >= self.max_entries {
            if !sweep_due {
                self.evict_idle(now);
                self.last_sweep = now;
            }
            if self.entries.len() >= self.max_entries {
                self.evict_oldest_batch();
            }
        }
    }

    fn evict_idle(&mut self, now: Instant) {
        let ttl = self.idle_ttl;
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.last_seen) < ttl);
    }

    /// Evict the oldest ~10% of entries (at least 1) to make room with amortized O(1) cost under IP spray.
    fn evict_oldest_batch(&mut self) {
        let target_evict = (self.max_entries / 10).max(1).min(self.entries.len());
        let mut by_age: Vec<(Instant, IpAddr)> = self
            .entries
            .iter()
            .map(|(ip, entry)| (entry.last_seen, *ip))
            .collect();
        if target_evict < by_age.len() {
            by_age.select_nth_unstable_by_key(target_evict, |(ts, _)| *ts);
            for (_, ip) in by_age.into_iter().take(target_evict) {
                self.entries.remove(&ip);
            }
        } else {
            self.entries.clear();
        }
    }
}

struct ConnTracker {
    global_active: AtomicUsize,
    per_ip_ws: Mutex<HashMap<IpAddr, usize>>,
    max_global: usize,
    max_ws_per_ip: usize,
}

/// RAII guard for an active HTTP or WebSocket connection.
/// Automatically decrements the global (and, for WebSocket, per-IP) connection count on drop.
pub struct ConnectionGuard {
    tracker: Arc<ConnTracker>,
    ws_ip: Option<IpAddr>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if let Some(ip) = self.ws_ip {
            let mut map = self.tracker.per_ip_ws.lock();
            if let Some(count) = map.get_mut(&ip) {
                if *count <= 1 {
                    map.remove(&ip);
                } else {
                    *count -= 1;
                }
            }
        }
        self.tracker.global_active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Per-IP rate limiter (general RPC + stricter broadcast/bump bucket) and connection tracker.
pub struct RateLimiter {
    rpc_rps: f64,
    rpc_burst: f64,
    broadcast_rps: f64,
    broadcast_burst: f64,
    buckets: Mutex<BucketTable>,
    conns: Arc<ConnTracker>,
}

impl RateLimiter {
    pub fn new(config: &Config) -> Self {
        Self::with_table_limits(
            config,
            DEFAULT_MAX_TRACKED_IPS,
            DEFAULT_IDLE_TTL,
            DEFAULT_SWEEP_INTERVAL,
        )
    }

    /// Construct a [`RateLimiter`] with custom table capacity and eviction intervals (useful for tests).
    pub fn with_table_limits(
        config: &Config,
        max_tracked_ips: usize,
        idle_ttl: Duration,
        sweep_interval: Duration,
    ) -> Self {
        let now = Instant::now();
        Self {
            rpc_rps: config.rate_limit_rps,
            rpc_burst: config.rate_limit_burst as f64,
            broadcast_rps: config.broadcast_rps,
            broadcast_burst: config.broadcast_burst as f64,
            buckets: Mutex::new(BucketTable::new(
                max_tracked_ips,
                idle_ttl,
                sweep_interval,
                now,
            )),
            conns: Arc::new(ConnTracker {
                global_active: AtomicUsize::new(0),
                per_ip_ws: Mutex::new(HashMap::new()),
                max_global: config.max_connections.max(1),
                max_ws_per_ip: config.max_conns_per_ip.max(1),
            }),
        }
    }

    /// Attempt to consume `tokens` from the general per-IP request bucket.
    /// Returns `Ok(())` or `Err(retry_after_secs)`.
    pub fn check_rpc(&self, ip: IpAddr, tokens: u32) -> Result<(), u64> {
        self.check_rpc_at(ip, tokens, Instant::now())
    }

    /// Time-injectable variant of [`Self::check_rpc`] for deterministic unit tests.
    pub fn check_rpc_at(&self, ip: IpAddr, tokens: u32, now: Instant) -> Result<(), u64> {
        if tokens == 0 {
            return Ok(());
        }
        let mut table = self.buckets.lock();
        table.maybe_evict(now, ip);
        let entry = table.entries.entry(ip).or_insert_with(|| IpBuckets {
            rpc: TokenBucket::new(self.rpc_burst, now),
            broadcast: TokenBucket::new(self.broadcast_burst, now),
            last_seen: now,
        });
        entry.last_seen = now;
        entry
            .rpc
            .try_consume(now, tokens as f64, self.rpc_rps, self.rpc_burst)
    }

    /// Attempt to consume 1 token from the stricter per-IP broadcast/bump bucket.
    /// Returns `Ok(())` or `Err(retry_after_secs)`.
    pub fn check_broadcast(&self, ip: IpAddr) -> Result<(), u64> {
        self.check_broadcast_at(ip, Instant::now())
    }

    /// Time-injectable variant of [`Self::check_broadcast`] for deterministic unit tests.
    pub fn check_broadcast_at(&self, ip: IpAddr, now: Instant) -> Result<(), u64> {
        let mut table = self.buckets.lock();
        table.maybe_evict(now, ip);
        let entry = table.entries.entry(ip).or_insert_with(|| IpBuckets {
            rpc: TokenBucket::new(self.rpc_burst, now),
            broadcast: TokenBucket::new(self.broadcast_burst, now),
            last_seen: now,
        });
        entry.last_seen = now;
        entry
            .broadcast
            .try_consume(now, 1.0, self.broadcast_rps, self.broadcast_burst)
    }

    /// Acquire a global HTTP connection slot. Released automatically when the returned guard drops.
    pub fn try_acquire_http(&self) -> Result<ConnectionGuard, ConnectionLimitError> {
        if !self.try_inc_global() {
            return Err(ConnectionLimitError::GlobalCapReached);
        }
        Ok(ConnectionGuard {
            tracker: Arc::clone(&self.conns),
            ws_ip: None,
        })
    }

    /// Acquire both a global connection slot and a per-IP WebSocket slot.
    /// Released automatically when the returned guard drops.
    pub fn try_acquire_ws(&self, ip: IpAddr) -> Result<ConnectionGuard, ConnectionLimitError> {
        let mut per_ip = self.conns.per_ip_ws.lock();
        let current_for_ip = per_ip.get(&ip).copied().unwrap_or(0);
        if current_for_ip >= self.conns.max_ws_per_ip {
            return Err(ConnectionLimitError::PerIpCapReached);
        }
        if !self.try_inc_global() {
            return Err(ConnectionLimitError::GlobalCapReached);
        }
        *per_ip.entry(ip).or_insert(0) = current_for_ip + 1;
        drop(per_ip);

        Ok(ConnectionGuard {
            tracker: Arc::clone(&self.conns),
            ws_ip: Some(ip),
        })
    }

    fn try_inc_global(&self) -> bool {
        let max = self.conns.max_global;
        let mut cur = self.conns.global_active.load(Ordering::Acquire);
        loop {
            if cur >= max {
                return false;
            }
            match self.conns.global_active.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Current total active tracked connections (HTTP + WebSocket).
    pub fn active_connections(&self) -> usize {
        self.conns.global_active.load(Ordering::Acquire)
    }

    /// Current active WebSocket connections for `ip`.
    pub fn active_ws_for_ip(&self, ip: IpAddr) -> usize {
        self.conns.per_ip_ws.lock().get(&ip).copied().unwrap_or(0)
    }

    /// Number of IPs currently tracked in the token-bucket table.
    pub fn tracked_ip_count(&self) -> usize {
        self.buckets.lock().entries.len()
    }
}

/// Extract the client [`IpAddr`] from the peer `SocketAddr` and HTTP headers.
///
/// `X-Forwarded-For` and `X-Real-IP` are **strictly ignored** unless `trust_proxy` is `true`.
/// When `trust_proxy` is enabled, the right-most valid IP in `X-Forwarded-For` (appended by the
/// immediate trusted reverse proxy, immune to client-spoofed prefixes) is preferred, falling back
/// to `X-Real-IP`, and finally to `peer.ip()`.
pub fn extract_client_ip(peer: SocketAddr, headers: &HeaderMap, trust_proxy: bool) -> IpAddr {
    if !trust_proxy {
        return peer.ip();
    }

    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        for part in xff.rsplit(',') {
            let trimmed = part.trim();
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return ip;
            }
        }
    }

    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        if let Ok(ip) = real_ip.trim().parse::<IpAddr>() {
            return ip;
        }
    }

    peer.ip()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn test_config() -> Config {
        Config {
            rate_limit_rps: 10.0,
            rate_limit_burst: 5,
            broadcast_rps: 1.0,
            broadcast_burst: 2,
            max_connections: 4,
            max_conns_per_ip: 2,
            ..Config::default()
        }
    }

    #[test]
    fn rpc_and_broadcast_buckets_are_independent_and_refill() {
        let limiter = RateLimiter::new(&test_config());
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let t0 = Instant::now();

        // Exhaust general RPC burst (5 tokens).
        for _ in 0..5 {
            assert!(limiter.check_rpc_at(ip, 1, t0).is_ok());
        }
        let retry = limiter.check_rpc_at(ip, 1, t0).unwrap_err();
        assert!(retry >= 1);

        // Broadcast bucket is separate and still has its full burst (2 tokens).
        assert!(limiter.check_broadcast_at(ip, t0).is_ok());
        assert!(limiter.check_broadcast_at(ip, t0).is_ok());
        let b_retry = limiter.check_broadcast_at(ip, t0).unwrap_err();
        assert!(b_retry >= 1);

        // After 200ms, RPC bucket refills 2 tokens (10 rps * 0.2s), broadcast still < 1 token (1 rps * 0.2s).
        let t1 = t0 + Duration::from_millis(200);
        assert!(limiter.check_rpc_at(ip, 2, t1).is_ok());
        assert!(limiter.check_rpc_at(ip, 1, t1).is_err());
        assert!(limiter.check_broadcast_at(ip, t1).is_err());

        // After 1s total, broadcast refills 1 token.
        let t2 = t0 + Duration::from_secs(1);
        assert!(limiter.check_broadcast_at(ip, t2).is_ok());
    }

    #[test]
    fn table_evicts_idle_and_caps_memory_under_ip_spray() {
        let cfg = test_config();
        let limiter = RateLimiter::with_table_limits(
            &cfg,
            10,
            Duration::from_secs(30),
            Duration::from_secs(10),
        );
        let t0 = Instant::now();

        // Spray 50 distinct IPs at t0 -> table must stay bounded at <= 10.
        for i in 1..=50u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, i));
            assert!(limiter
                .check_rpc_at(ip, 1, t0 + Duration::from_millis(i as u64))
                .is_ok());
            assert!(limiter.tracked_ip_count() <= 10);
        }

        // After idle TTL + sweep interval, old entries are evicted on next request.
        let t_later = t0 + Duration::from_secs(60);
        let fresh_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
        assert!(limiter.check_rpc_at(fresh_ip, 1, t_later).is_ok());
        assert_eq!(limiter.tracked_ip_count(), 1);
    }

    #[test]
    fn connection_guards_enforce_global_and_per_ip_caps_and_release_on_drop() {
        let limiter = RateLimiter::new(&test_config()); // max_global=4, max_ws_per_ip=2
        let ip1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));

        let g1 = limiter.try_acquire_ws(ip1).unwrap();
        let g2 = limiter.try_acquire_ws(ip1).unwrap();
        assert_eq!(
            limiter.try_acquire_ws(ip1).err(),
            Some(ConnectionLimitError::PerIpCapReached)
        );
        assert_eq!(limiter.active_ws_for_ip(ip1), 2);

        let g3 = limiter.try_acquire_ws(ip2).unwrap();
        let g4 = limiter.try_acquire_http().unwrap();
        assert_eq!(limiter.active_connections(), 4);

        // Global cap blocks both HTTP and WS from another IP.
        assert_eq!(
            limiter.try_acquire_ws(ip3).err(),
            Some(ConnectionLimitError::GlobalCapReached)
        );
        assert_eq!(
            limiter.try_acquire_http().err(),
            Some(ConnectionLimitError::GlobalCapReached)
        );

        drop(g1);
        assert_eq!(limiter.active_connections(), 3);
        assert_eq!(limiter.active_ws_for_ip(ip1), 1);

        // Now ip1 and ip3 can acquire again.
        let g5 = limiter.try_acquire_ws(ip1).unwrap();
        assert_eq!(limiter.active_connections(), 4);

        drop(g2);
        drop(g3);
        drop(g4);
        drop(g5);
        assert_eq!(limiter.active_connections(), 0);
        assert_eq!(limiter.active_ws_for_ip(ip1), 0);
        assert_eq!(limiter.active_ws_for_ip(ip2), 0);
    }

    #[test]
    fn extract_client_ip_respects_trust_proxy_flag() {
        let peer: SocketAddr = "127.0.0.1:45678".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 203.0.113.42"),
        );
        headers.insert("x-real-ip", HeaderValue::from_static("198.51.100.7"));

        // When trust_proxy=false, headers MUST be ignored.
        assert_eq!(
            extract_client_ip(peer, &headers, false),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );

        // When trust_proxy=true, right-most X-Forwarded-For entry wins (blocks client prefix spoofing).
        assert_eq!(
            extract_client_ip(peer, &headers, true),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))
        );

        // When X-Forwarded-For is absent, falls back to X-Real-IP (including IPv6).
        headers.remove("x-forwarded-for");
        headers.insert("x-real-ip", HeaderValue::from_static("2001:db8::1"));
        assert_eq!(
            extract_client_ip(peer, &headers, true),
            IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())
        );

        // When headers are invalid/empty, falls back safely to peer IP.
        headers.insert("x-real-ip", HeaderValue::from_static("not-an-ip"));
        assert_eq!(
            extract_client_ip(peer, &headers, true),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
    }
}
