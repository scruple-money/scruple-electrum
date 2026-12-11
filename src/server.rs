//! Axum HTTP + WebSocket server (`/ws`, `POST /`, `/health`, `/metrics`).
//!
//! Owned by the `server` builder.

use std::sync::Arc;

use axum::Router;
use tokio::sync::watch;

use crate::config::Config;
use crate::error::AppResult;
use crate::mempool::MempoolState;
use crate::metrics::Metrics;
use crate::ratelimit::RateLimiter;
use crate::rpc_client::NodeRpc;
use crate::store::IndexStore;
use crate::sync::{EventBus, SyncEngine};

/// Shared immutable application state passed to Axum handlers.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub rpc: Arc<dyn NodeRpc>,
    pub store: Arc<IndexStore>,
    pub mempool: Arc<MempoolState>,
    pub sync: Arc<SyncEngine>,
    pub events: EventBus,
    pub rate_limiter: Arc<RateLimiter>,
    pub metrics: Arc<Metrics>,
}

/// Build the Axum [`Router`] with `/ws`, `POST /`, `/health`, `/metrics`, and CORS/limit middleware.
pub fn build_router(_state: AppState) -> Router {
    todo!("implemented by server builder")
}

/// Bind `config.listen` and serve HTTP/WebSocket traffic until `shutdown` transitions to `true`.
pub async fn serve(_state: AppState, _shutdown: watch::Receiver<bool>) -> AppResult<()> {
    todo!("implemented by server builder")
}
