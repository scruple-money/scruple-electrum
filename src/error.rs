use thiserror::Error;

/// Standard JSON-RPC 2.0 and Scruple Electrum error codes.
pub mod rpc_code {
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;

    pub const NOT_FOUND: i32 = -32001;
    pub const BROADCAST_REJECTED: i32 = -32002;
    pub const RATE_LIMITED: i32 = -32003;
    pub const LIMIT_EXCEEDED: i32 = -32004;
    pub const NODE_UNAVAILABLE: i32 = -32005;
    pub const INVALID_ADDRESS: i32 = -32006;
}

/// Unified application error type shared across storage, sync, RPC client, and server layers.
#[derive(Debug, Error)]
pub enum AppError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("node RPC error: {0}")]
    Rpc(String),

    #[error("node RPC unauthorized: {0}")]
    RpcUnauthorized(String),

    #[error("node RPC not found: {0}")]
    RpcNotFound(String),

    #[error("node rejected request: {0}")]
    RpcRejected(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("invalid address: {0}")]
    InvalidAddress(String),

    #[error("invalid params: {0}")]
    InvalidParams(String),

    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("method not found: {0}")]
    MethodNotFound(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("broadcast rejected: {0}")]
    BroadcastRejected(String),

    #[error("rate limit exceeded: {0}")]
    RateLimited(String),

    #[error("limit exceeded: {0}")]
    LimitExceeded(String),

    #[error("node unavailable: {0}")]
    NodeUnavailable(String),

    #[error("internal error: {0}")]
    Internal(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl AppError {
    /// Map this error to a JSON-RPC 2.0 error code as specified in `PROTOCOL.md`.
    pub fn rpc_code(&self) -> i32 {
        match self {
            Self::InvalidRequest(_) => rpc_code::INVALID_REQUEST,
            Self::MethodNotFound(_) => rpc_code::METHOD_NOT_FOUND,
            Self::InvalidParams(_) => rpc_code::INVALID_PARAMS,
            Self::InvalidAddress(_) => rpc_code::INVALID_ADDRESS,
            Self::NotFound(_) | Self::RpcNotFound(_) => rpc_code::NOT_FOUND,
            Self::BroadcastRejected(_) | Self::RpcRejected(_) => rpc_code::BROADCAST_REJECTED,
            Self::RateLimited(_) => rpc_code::RATE_LIMITED,
            Self::LimitExceeded(_) => rpc_code::LIMIT_EXCEEDED,
            Self::NodeUnavailable(_) | Self::Rpc(_) | Self::RpcUnauthorized(_) => {
                rpc_code::NODE_UNAVAILABLE
            }
            Self::Config(_) | Self::Storage(_) | Self::Internal(_) | Self::Io(_) => {
                rpc_code::INTERNAL_ERROR
            }
        }
    }

    /// Return a client-safe JSON-RPC error message (avoids leaking internal file paths or
    /// low-level storage/OS errors to public wallet clients).
    pub fn rpc_message(&self) -> String {
        match self {
            Self::InvalidAddress(m)
            | Self::InvalidParams(m)
            | Self::InvalidRequest(m)
            | Self::MethodNotFound(m)
            | Self::NotFound(m)
            | Self::RpcNotFound(m)
            | Self::BroadcastRejected(m)
            | Self::RpcRejected(m)
            | Self::RateLimited(m)
            | Self::LimitExceeded(m)
            | Self::NodeUnavailable(m) => m.clone(),
            Self::Rpc(_) | Self::RpcUnauthorized(_) => {
                "upstream Scruple node temporarily unavailable".to_string()
            }
            Self::Config(_) | Self::Storage(_) | Self::Internal(_) | Self::Io(_) => {
                "internal server error".to_string()
            }
        }
    }
}

pub type AppResult<T> = Result<T, AppError>;
