//! Per-IP token-bucket rate limiter and connection quota tracker.
//!
//! Owned by the `server` builder.

use std::net::IpAddr;

use crate::config::Config;

/// Per-IP rate limiter (general RPC + stricter broadcast/bump bucket) and connection tracker.
pub struct RateLimiter {
    _private: (),
}

impl RateLimiter {
    pub fn new(_config: &Config) -> Self {
        Self { _private: () }
    }

    /// Attempt to consume `tokens` from the general per-IP request bucket.
    /// Returns `Ok(())` or `Err(retry_after_secs)`.
    pub fn check_rpc(&self, _ip: IpAddr, _tokens: u32) -> Result<(), u64> {
        todo!("implemented by server builder")
    }

    /// Attempt to consume 1 token from the stricter per-IP broadcast/bump bucket.
    /// Returns `Ok(())` or `Err(retry_after_secs)`.
    pub fn check_broadcast(&self, _ip: IpAddr) -> Result<(), u64> {
        todo!("implemented by server builder")
    }
}
