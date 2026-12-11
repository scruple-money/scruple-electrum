use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use scruple::params::{Network, NetworkParams};

use crate::error::{AppError, AppResult};

/// Pure-Rust Electrum indexer and JSON-RPC/WebSocket server for Scruple (XSL).
#[derive(Debug, Clone, Parser)]
#[command(name = "scruple-electrum", version, about)]
pub struct Config {
    /// Active Scruple network (`mainnet`, `testnet`, or `devnet`).
    #[arg(
        long,
        env = "SCRUPLE_ELECTRUM_NETWORK",
        value_enum,
        default_value_t = Network::Mainnet
    )]
    pub network: Network,

    /// HTTP/WebSocket bind address for client wallet connections.
    #[arg(
        long,
        env = "SCRUPLE_ELECTRUM_LISTEN",
        default_value = "127.0.0.1:50001"
    )]
    pub listen: SocketAddr,

    /// Upstream Scruple node JSON-RPC endpoint (`host:port` or `http://host:port`).
    /// Defaults to `127.0.0.1:<network default_rpc_port>`.
    #[arg(long, env = "SCRUPLE_ELECTRUM_NODE_RPC")]
    pub node_rpc: Option<String>,

    /// Upstream Scruple node data directory used to locate `<dir>/.cookie` when
    /// `--node-cookie` and `$SCRUPLE_RPC_TOKEN` are not explicitly provided.
    #[arg(long, env = "SCRUPLE_ELECTRUM_NODE_DATA_DIR")]
    pub node_data_dir: Option<PathBuf>,

    /// Explicit Scruple node RPC cookie file path or literal auth token.
    /// Falls back to `$SCRUPLE_RPC_TOKEN`, then `<node_data_dir>/.cookie`.
    #[arg(long, env = "SCRUPLE_ELECTRUM_NODE_COOKIE")]
    pub node_cookie: Option<String>,

    /// Directory for the Electrum server's persistent `redb` index (`index.redb`).
    #[arg(
        long,
        env = "SCRUPLE_ELECTRUM_DATA_DIR",
        default_value = "./data-electrum"
    )]
    pub data_dir: PathBuf,

    /// Background sync poll interval in milliseconds.
    #[arg(
        long,
        env = "SCRUPLE_ELECTRUM_POLL_INTERVAL_MS",
        default_value_t = 1000
    )]
    pub poll_interval_ms: u64,

    /// Timeout in seconds for upstream Scruple node RPC calls.
    #[arg(long, env = "SCRUPLE_ELECTRUM_RPC_TIMEOUT_SECS", default_value_t = 15)]
    pub rpc_timeout_secs: u64,

    /// Maximum total concurrent WebSocket + HTTP connections.
    #[arg(long, env = "SCRUPLE_ELECTRUM_MAX_CONNECTIONS", default_value_t = 2048)]
    pub max_connections: usize,

    /// Maximum concurrent WebSocket connections per client IP.
    #[arg(long, env = "SCRUPLE_ELECTRUM_MAX_CONNS_PER_IP", default_value_t = 32)]
    pub max_conns_per_ip: usize,

    /// Maximum active subscriptions (addresses + headers + dsproofs) per WebSocket connection.
    #[arg(
        long,
        env = "SCRUPLE_ELECTRUM_MAX_SUBS_PER_CONN",
        default_value_t = 1000
    )]
    pub max_subs_per_conn: usize,

    /// Maximum JSON-RPC requests permitted in a single batch array.
    #[arg(long, env = "SCRUPLE_ELECTRUM_MAX_BATCH_SIZE", default_value_t = 100)]
    pub max_batch_size: usize,

    /// Maximum HTTP request body or WebSocket message size in bytes.
    #[arg(
        long,
        env = "SCRUPLE_ELECTRUM_MAX_REQUEST_BYTES",
        default_value_t = 1_048_576
    )]
    pub max_request_bytes: usize,

    /// Sustained per-IP JSON-RPC request rate limit (requests/sec).
    #[arg(long, env = "SCRUPLE_ELECTRUM_RATE_LIMIT_RPS", default_value_t = 50.0)]
    pub rate_limit_rps: f64,

    /// Per-IP JSON-RPC request token bucket burst capacity.
    #[arg(long, env = "SCRUPLE_ELECTRUM_RATE_LIMIT_BURST", default_value_t = 100)]
    pub rate_limit_burst: u32,

    /// Sustained per-IP broadcast / RBF bump rate limit (requests/sec).
    #[arg(long, env = "SCRUPLE_ELECTRUM_BROADCAST_RPS", default_value_t = 2.0)]
    pub broadcast_rps: f64,

    /// Per-IP broadcast / RBF bump burst capacity.
    #[arg(long, env = "SCRUPLE_ELECTRUM_BROADCAST_BURST", default_value_t = 5)]
    pub broadcast_burst: u32,

    /// Trust `X-Forwarded-For` / `X-Real-IP` headers from a local reverse proxy.
    #[arg(long, env = "SCRUPLE_ELECTRUM_TRUST_PROXY", default_value_t = false)]
    pub trust_proxy: bool,

    /// Allowed CORS origins (`*` for all browser extensions/web wallets, or comma-separated origins).
    #[arg(long, env = "SCRUPLE_ELECTRUM_CORS_ORIGIN", default_value = "*")]
    pub cors_origin: String,

    /// Tracing log filter (e.g. `info`, `debug`, `scruple_electrum=debug,tower_http=info`).
    #[arg(long, env = "SCRUPLE_ELECTRUM_LOG_LEVEL", default_value = "info")]
    pub log_level: String,

    /// Optional human-readable server banner string.
    #[arg(
        long,
        env = "SCRUPLE_ELECTRUM_BANNER",
        default_value = "scruple-electrum"
    )]
    pub server_banner: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            network: Network::Mainnet,
            listen: "127.0.0.1:50001".parse().expect("valid default SocketAddr"),
            node_rpc: None,
            node_data_dir: None,
            node_cookie: None,
            data_dir: PathBuf::from("./data-electrum"),
            poll_interval_ms: 1000,
            rpc_timeout_secs: 15,
            max_connections: 2048,
            max_conns_per_ip: 32,
            max_subs_per_conn: 1000,
            max_batch_size: 100,
            max_request_bytes: 1_048_576,
            rate_limit_rps: 50.0,
            rate_limit_burst: 100,
            broadcast_rps: 2.0,
            broadcast_burst: 5,
            trust_proxy: false,
            cors_origin: "*".to_string(),
            log_level: "info".to_string(),
            server_banner: "scruple-electrum".to_string(),
        }
    }
}

impl Config {
    /// Network consensus parameters for the configured network.
    pub fn network_params(&self) -> NetworkParams {
        NetworkParams::for_network(self.network)
    }

    /// Resolved upstream Scruple node RPC endpoint (`host:port`).
    pub fn effective_node_rpc(&self) -> String {
        match &self.node_rpc {
            Some(addr) if !addr.trim().is_empty() => addr.trim().to_string(),
            _ => format!("127.0.0.1:{}", self.network_params().default_rpc_port),
        }
    }

    /// Path to the persistent `redb` database file (`<data_dir>/index.redb`).
    pub fn index_db_path(&self) -> PathBuf {
        self.data_dir.join("index.redb")
    }

    /// Poll interval as a [`Duration`].
    pub fn poll_interval(&self) -> Duration {
        Duration::from_millis(self.poll_interval_ms.max(50))
    }

    /// Upstream RPC timeout as a [`Duration`].
    pub fn rpc_timeout(&self) -> Duration {
        Duration::from_secs(self.rpc_timeout_secs.max(1))
    }

    /// Validate configuration bounds at startup.
    pub fn validate(&self) -> AppResult<()> {
        if self.poll_interval_ms < 50 {
            return Err(AppError::Config(
                "--poll-interval-ms must be at least 50 ms".into(),
            ));
        }
        if self.rpc_timeout_secs == 0 {
            return Err(AppError::Config(
                "--rpc-timeout-secs must be at least 1".into(),
            ));
        }
        if self.max_connections == 0 {
            return Err(AppError::Config(
                "--max-connections must be at least 1".into(),
            ));
        }
        if self.max_conns_per_ip == 0 {
            return Err(AppError::Config(
                "--max-conns-per-ip must be at least 1".into(),
            ));
        }
        if self.max_subs_per_conn == 0 {
            return Err(AppError::Config(
                "--max-subs-per-conn must be at least 1".into(),
            ));
        }
        if self.max_batch_size == 0 {
            return Err(AppError::Config(
                "--max-batch-size must be at least 1".into(),
            ));
        }
        if self.max_request_bytes < 4096 {
            return Err(AppError::Config(
                "--max-request-bytes must be at least 4096".into(),
            ));
        }
        if !self.rate_limit_rps.is_finite() || self.rate_limit_rps <= 0.0 {
            return Err(AppError::Config(
                "--rate-limit-rps must be a finite positive number".into(),
            ));
        }
        if self.rate_limit_burst == 0 {
            return Err(AppError::Config(
                "--rate-limit-burst must be at least 1".into(),
            ));
        }
        if !self.broadcast_rps.is_finite() || self.broadcast_rps <= 0.0 {
            return Err(AppError::Config(
                "--broadcast-rps must be a finite positive number".into(),
            ));
        }
        if self.broadcast_burst == 0 {
            return Err(AppError::Config(
                "--broadcast-burst must be at least 1".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid_and_matches_network_ports() {
        let mut cfg = Config::default();
        cfg.validate().unwrap();
        assert_eq!(cfg.effective_node_rpc(), "127.0.0.1:18332");

        cfg.network = Network::Testnet;
        assert_eq!(cfg.effective_node_rpc(), "127.0.0.1:28332");

        cfg.network = Network::Devnet;
        assert_eq!(cfg.effective_node_rpc(), "127.0.0.1:18332");
    }
}
