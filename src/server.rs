//! Axum HTTP + WebSocket server (`/ws`, `POST /`, `/health`, `/metrics`).
//!
//! Owned by the `server` builder.

use std::collections::HashSet;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, State};
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::{interval, timeout, MissedTickBehavior};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::error::{rpc_code, AppError, AppResult};
use crate::mempool::MempoolState;
use crate::metrics::{Metrics, MetricsSnapshot};
use crate::protocol::{
    compute_address_status, dispatch_value, parse_payload, payload_request_count, ConnectionSubs,
    DispatchOutput, JsonRpcNotification, JsonRpcResponse, RpcEnv, Transport,
};
use crate::ratelimit::{extract_client_ip, ConnectionGuard, ConnectionLimitError, RateLimiter};
use crate::rpc_client::NodeRpc;
use crate::store::IndexStore;
use crate::sync::{EventBus, SyncEngine};
use crate::types::{network_name, ChainEvent};

/// Bounded per-WebSocket outbound queue capacity. Slow consumers that fill this queue are
/// disconnected immediately so they can never backpressure or OOM the server.
const WS_OUTBOUND_QUEUE_CAP: usize = 256;

/// Interval between server-initiated WebSocket heartbeat `Ping` frames.
const WS_PING_INTERVAL: Duration = Duration::from_secs(30);

/// Disconnect WebSocket clients silent for longer than this duration (no frames / pongs).
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum time allowed for flushing a single outbound WebSocket frame before closing a dead peer.
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(15);

/// Consecutive rate-limit violations on a single WebSocket connection before disconnecting.
const WS_MAX_CONSECUTIVE_RATE_LIMITS: u32 = 20;

/// Maximum block lag before `/health` transitions from `200` to `503`.
const HEALTH_MAX_BLOCK_LAG: u64 = 10;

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

impl AppState {
    /// Build a lightweight [`RpcEnv`] for JSON-RPC method dispatch.
    pub fn rpc_env(&self) -> RpcEnv {
        RpcEnv {
            config: Arc::clone(&self.config),
            rpc: Arc::clone(&self.rpc),
            store: Arc::clone(&self.store),
            mempool: Arc::clone(&self.mempool),
            rate_limiter: Arc::clone(&self.rate_limiter),
            metrics: Arc::clone(&self.metrics),
        }
    }
}

/// Optional shutdown channel injected by [`serve`] so active WebSockets drain cleanly.
#[derive(Clone)]
struct ShutdownSignal(watch::Receiver<bool>);

struct OptionalShutdown(Option<watch::Receiver<bool>>);

impl<S: Send + Sync> FromRequestParts<S> for OptionalShutdown {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let rx = parts
            .extensions
            .get::<ShutdownSignal>()
            .map(|s| s.0.clone());
        Ok(Self(rx))
    }
}

/// Extracts peer [`SocketAddr`] from `ConnectInfo` when running under a TCP server, falling back
/// to `127.0.0.1:0` in unit tests using `tower::ServiceExt::oneshot`.
struct OptionalPeerAddr(SocketAddr);

impl<S: Send + Sync> FromRequestParts<S> for OptionalPeerAddr {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0)
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
        Ok(Self(addr))
    }
}

/// Build the Axum [`Router`] with `/ws`, `POST /`, `/health`, `/metrics`, and CORS/limit middleware.
pub fn build_router(state: AppState) -> Router {
    let max_body = state.config.max_request_bytes;
    let cors = build_cors_layer(&state.config.cors_origin);

    Router::new()
        .route("/", post(http_rpc_handler))
        .route("/ws", get(ws_upgrade_handler))
        .route("/health", get(health_handler))
        .route("/metrics", get(metrics_handler))
        .layer(DefaultBodyLimit::max(max_body))
        .layer(cors)
        .with_state(state)
}

fn build_cors_layer(cors_origin: &str) -> CorsLayer {
    let trimmed = cors_origin.trim();
    let allow_origin = if trimmed.is_empty() || trimmed == "*" {
        AllowOrigin::any()
    } else {
        let origins: Vec<HeaderValue> = trimmed
            .split(',')
            .filter_map(|s| {
                let s = s.trim();
                if s.is_empty() {
                    None
                } else {
                    HeaderValue::from_str(s).ok()
                }
            })
            .collect();
        if origins.is_empty() {
            AllowOrigin::any()
        } else {
            AllowOrigin::list(origins)
        }
    };

    CorsLayer::new()
        .allow_origin(allow_origin)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers(Any)
        .expose_headers([HeaderName::from_static("retry-after")])
}

/// Bind `config.listen` and serve HTTP/WebSocket traffic until `shutdown` transitions to `true`.
pub async fn serve(state: AppState, shutdown: watch::Receiver<bool>) -> AppResult<()> {
    let listen_addr = state.config.listen;
    let listener = TcpListener::bind(listen_addr).await.map_err(|e| {
        AppError::Io(std::io::Error::new(
            e.kind(),
            format!("failed to bind {listen_addr}: {e}"),
        ))
    })?;
    serve_with_listener(listener, state, shutdown).await
}

/// Serve HTTP/WebSocket traffic on an already-bound [`TcpListener`] until `shutdown` transitions
/// to `true`. Useful for ephemeral `:0` port binding in integration tests while exercising the
/// exact production shutdown and `ConnectInfo` path.
pub async fn serve_with_listener(
    listener: TcpListener,
    state: AppState,
    mut shutdown: watch::Receiver<bool>,
) -> AppResult<()> {
    let bound_addr = listener.local_addr().unwrap_or(state.config.listen);

    info!(
        listen = %bound_addr,
        network = %network_name(state.config.network),
        trust_proxy = state.config.trust_proxy,
        cors_origin = %state.config.cors_origin,
        "scruple-electrum HTTP/WebSocket server listening"
    );

    let router = build_router(state).layer(Extension(ShutdownSignal(shutdown.clone())));

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        if *shutdown.borrow() {
            return;
        }
        while shutdown.changed().await.is_ok() {
            if *shutdown.borrow() {
                break;
            }
        }
        info!("HTTP/WebSocket server shutting down gracefully");
    })
    .await
    .map_err(AppError::Io)?;

    Ok(())
}

// ---------------------------------------------------------------------------
// HTTP JSON-RPC 2.0 handler (`POST /`)
// ---------------------------------------------------------------------------

async fn http_rpc_handler(
    State(state): State<AppState>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let _conn_guard = match state.rate_limiter.try_acquire_http() {
        Ok(g) => g,
        Err(_) => {
            state.metrics.inc_rpc_errors();
            let err_body = JsonRpcResponse::err(
                Value::Null,
                rpc_code::LIMIT_EXCEEDED,
                "server connection limit reached",
            );
            return (StatusCode::SERVICE_UNAVAILABLE, Json(err_body)).into_response();
        }
    };

    let client_ip = extract_client_ip(peer, &headers, state.config.trust_proxy);

    // Charge 1 token before JSON parsing to block unparsed CPU-DoS floods.
    if let Err(retry_after) = state.rate_limiter.check_rpc(client_ip, 1) {
        state.metrics.inc_rate_limited();
        state.metrics.inc_rpc_errors();
        return http_rate_limited_response(Value::Null, retry_after);
    }

    let parsed = match parse_payload(&body) {
        Ok(v) => v,
        Err(err_resp) => {
            state.metrics.inc_rpc_errors();
            return (StatusCode::OK, Json(err_resp)).into_response();
        }
    };

    // Charge remaining batch tokens (capped at max_batch_size; oversized batches are rejected below).
    let req_count = payload_request_count(&parsed);
    if req_count > 1 && req_count <= state.config.max_batch_size {
        let extra = (req_count - 1) as u32;
        if let Err(retry_after) = state.rate_limiter.check_rpc(client_ip, extra) {
            state.metrics.inc_rate_limited();
            state.metrics.inc_rpc_errors();
            return http_rate_limited_response(Value::Null, retry_after);
        }
    }

    let env = state.rpc_env();
    match dispatch_value(&env, Transport::Http, client_ip, None, parsed).await {
        DispatchOutput::Single {
            response,
            rate_limit_retry_after: Some(retry_after),
        } => {
            let mut resp = (StatusCode::TOO_MANY_REQUESTS, Json(response)).into_response();
            if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                resp.headers_mut().insert(RETRY_AFTER, val);
            }
            resp
        }
        DispatchOutput::Single {
            response,
            rate_limit_retry_after: None,
        } => (StatusCode::OK, Json(response)).into_response(),
        DispatchOutput::Batch(responses) => (StatusCode::OK, Json(responses)).into_response(),
        DispatchOutput::NoContent => StatusCode::NO_CONTENT.into_response(),
    }
}

fn http_rate_limited_response(id: Value, retry_after: u64) -> Response {
    let body = JsonRpcResponse::err(
        id,
        rpc_code::RATE_LIMITED,
        format!("rate limit exceeded; retry after {retry_after}s"),
    );
    let mut resp = (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response();
    if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
        resp.headers_mut().insert(RETRY_AFTER, val);
    }
    resp
}

// ---------------------------------------------------------------------------
// Health & Prometheus metrics handlers (`GET /health`, `GET /metrics`)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    network: &'static str,
    height: u64,
    node_height: u64,
    synced: bool,
    tip_hash: Option<String>,
    mempool_txs: usize,
    ws_connections: u64,
}

async fn health_handler(State(state): State<AppState>) -> Response {
    let sync_status = state.sync.status();
    let (mempool_txs, _mempool_bytes) = state.mempool.stats();
    let ws_connections = state.metrics.active_ws_connections.load(Ordering::Relaxed);

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let stale_threshold = (state.config.poll_interval().as_secs().saturating_mul(10)).max(30);
    let is_stale = sync_status.last_sync_unix == 0
        || now_unix.saturating_sub(sync_status.last_sync_unix) > stale_threshold
        || state.sync.consecutive_errors() >= 3;
    let lag = sync_status
        .node_height
        .saturating_sub(sync_status.indexed_height);

    let (status_label, http_code) = if is_stale {
        ("degraded", StatusCode::SERVICE_UNAVAILABLE)
    } else if sync_status.synced {
        ("ok", StatusCode::OK)
    } else if lag > HEALTH_MAX_BLOCK_LAG {
        ("syncing", StatusCode::SERVICE_UNAVAILABLE)
    } else {
        ("syncing", StatusCode::OK)
    };

    let payload = HealthResponse {
        status: status_label,
        network: network_name(state.config.network),
        height: sync_status.indexed_height,
        node_height: sync_status.node_height,
        synced: sync_status.synced,
        tip_hash: sync_status.tip_hash,
        mempool_txs,
        ws_connections,
    };

    (http_code, Json(payload)).into_response()
}

async fn metrics_handler(State(state): State<AppState>) -> Response {
    let sync_status = state.sync.status();
    let (mempool_txs, mempool_bytes) = state.mempool.stats();
    let dsproofs = state.mempool.dsproofs().len();
    let utxo_count = state.store.utxo_count().unwrap_or(0);

    let body = state.metrics.render_prometheus_snapshot(&MetricsSnapshot {
        indexed_height: sync_status.indexed_height,
        node_height: sync_status.node_height,
        synced: sync_status.synced,
        utxo_count,
        mempool_txs,
        mempool_bytes,
        dsproofs,
        sync_errors_total: state.sync.total_errors(),
    });

    (
        StatusCode::OK,
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// WebSocket JSON-RPC 2.0 + push subscription handler (`GET /ws`)
// ---------------------------------------------------------------------------

async fn ws_upgrade_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    OptionalShutdown(shutdown): OptionalShutdown,
    headers: HeaderMap,
) -> Response {
    let client_ip = extract_client_ip(peer, &headers, state.config.trust_proxy);

    if let Err(retry_after) = state.rate_limiter.check_rpc(client_ip, 1) {
        state.metrics.inc_rate_limited();
        return http_rate_limited_response(Value::Null, retry_after);
    }

    let conn_guard = match state.rate_limiter.try_acquire_ws(client_ip) {
        Ok(g) => g,
        Err(ConnectionLimitError::PerIpCapReached) => {
            state.metrics.inc_rate_limited();
            return (
                StatusCode::TOO_MANY_REQUESTS,
                "too many concurrent WebSocket connections from this IP",
            )
                .into_response();
        }
        Err(ConnectionLimitError::GlobalCapReached) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "server connection limit reached",
            )
                .into_response();
        }
    };

    let max_msg = state.config.max_request_bytes;
    ws.max_message_size(max_msg)
        .max_frame_size(max_msg)
        .on_upgrade(move |socket| {
            handle_ws_connection(socket, state, client_ip, conn_guard, shutdown)
        })
}

/// RAII tracker that guarantees `active_ws_connections` and `active_subscriptions` metrics are
/// always decremented when a WebSocket session terminates (even on abrupt disconnect or abort).
struct WsSessionMetrics {
    metrics: Arc<Metrics>,
    subs: ConnectionSubs,
}

impl WsSessionMetrics {
    fn new(metrics: Arc<Metrics>) -> Self {
        metrics.inc_ws_connections();
        Self {
            metrics,
            subs: ConnectionSubs::default(),
        }
    }
}

impl Drop for WsSessionMetrics {
    fn drop(&mut self) {
        let remaining = self.subs.total_count() as u64;
        self.metrics.sub_subscriptions(remaining);
        self.metrics.dec_ws_connections();
    }
}

async fn handle_ws_connection(
    socket: WebSocket,
    state: AppState,
    client_ip: IpAddr,
    _conn_guard: ConnectionGuard,
    mut shutdown: Option<watch::Receiver<bool>>,
) {
    let mut session = WsSessionMetrics::new(Arc::clone(&state.metrics));
    let mut event_rx = state.events.subscribe();
    let rpc_env = state.rpc_env();

    let (mut ws_sink, mut ws_stream) = socket.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Message>(WS_OUTBOUND_QUEUE_CAP);

    // Dedicated writer task with per-frame timeout so stalled sockets cannot hang the session.
    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let is_close = matches!(msg, Message::Close(_));
            match timeout(WS_WRITE_TIMEOUT, ws_sink.send(msg)).await {
                Ok(Ok(())) => {
                    if is_close {
                        break;
                    }
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
        let _ = timeout(Duration::from_secs(2), ws_sink.close()).await;
    });

    let mut ping_ticker = interval(WS_PING_INTERVAL);
    ping_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Consume the immediate first tick so we don't ping right on connect.
    ping_ticker.tick().await;

    let mut last_activity = Instant::now();
    let mut consecutive_rate_limits: u32 = 0;
    let mut sent_dsproofs: HashSet<(String, String, String)> = HashSet::new();

    debug!(ip = %client_ip, "WebSocket client connected");

    loop {
        tokio::select! {
            biased;

            // Graceful shutdown notification.
            _ = wait_for_shutdown(&mut shutdown) => {
                let _ = out_tx.try_send(Message::Close(None));
                break;
            }

            // Heartbeat ping & idle timeout check.
            _ = ping_ticker.tick() => {
                if last_activity.elapsed() > WS_IDLE_TIMEOUT {
                    debug!(ip = %client_ip, "disconnecting idle WebSocket client");
                    let _ = out_tx.try_send(Message::Close(None));
                    break;
                }
                if !enqueue_msg(&out_tx, Message::Ping(Bytes::new()), client_ip) {
                    break;
                }
            }

            // Real-time chain/mempool/DSProof events from SyncEngine.
            event_res = event_rx.recv() => {
                match event_res {
                    Ok(event) => {
                        if !handle_chain_event(
                            event,
                            &state,
                            &mut session.subs,
                            &mut sent_dsproofs,
                            &out_tx,
                            client_ip,
                        ) {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!(
                            ip = %client_ip,
                            skipped,
                            "WebSocket event receiver lagged; resyncing subscriptions"
                        );
                        if !resync_after_lag(
                            &state,
                            &mut session.subs,
                            &mut sent_dsproofs,
                            &out_tx,
                            client_ip,
                        ) {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }

            // Incoming WebSocket frame from wallet client.
            incoming = ws_stream.next() => {
                let Some(frame_res) = incoming else {
                    break;
                };
                let frame = match frame_res {
                    Ok(f) => f,
                    Err(err) => {
                        debug!(ip = %client_ip, error = %err, "WebSocket receive error");
                        break;
                    }
                };
                last_activity = Instant::now();

                match frame {
                    Message::Text(text) => {
                        if let Err(retry_after) = state.rate_limiter.check_rpc(client_ip, 1) {
                            state.metrics.inc_rate_limited();
                            state.metrics.inc_rpc_errors();
                            consecutive_rate_limits += 1;
                            let err_resp = JsonRpcResponse::err(
                                Value::Null,
                                rpc_code::RATE_LIMITED,
                                format!("rate limit exceeded; retry after {retry_after}s"),
                            );
                            if !enqueue_json(&out_tx, &err_resp, client_ip) {
                                break;
                            }
                            if consecutive_rate_limits >= WS_MAX_CONSECUTIVE_RATE_LIMITS {
                                warn!(ip = %client_ip, "disconnecting abusive WebSocket client after repeated rate-limit violations");
                                let _ = out_tx.try_send(Message::Close(None));
                                break;
                            }
                            continue;
                        }

                        let parsed = match parse_payload(text.as_bytes()) {
                            Ok(v) => v,
                            Err(err_resp) => {
                                state.metrics.inc_rpc_errors();
                                if !enqueue_json(&out_tx, &err_resp, client_ip) {
                                    break;
                                }
                                continue;
                            }
                        };

                        let req_count = payload_request_count(&parsed);
                        if req_count > 1 && req_count <= state.config.max_batch_size {
                            let extra = (req_count - 1) as u32;
                            if let Err(retry_after) = state.rate_limiter.check_rpc(client_ip, extra) {
                                state.metrics.inc_rate_limited();
                                state.metrics.inc_rpc_errors();
                                consecutive_rate_limits += 1;
                                let err_resp = JsonRpcResponse::err(
                                    Value::Null,
                                    rpc_code::RATE_LIMITED,
                                    format!("rate limit exceeded; retry after {retry_after}s"),
                                );
                                if !enqueue_json(&out_tx, &err_resp, client_ip) {
                                    break;
                                }
                                if consecutive_rate_limits >= WS_MAX_CONSECUTIVE_RATE_LIMITS {
                                    let _ = out_tx.try_send(Message::Close(None));
                                    break;
                                }
                                continue;
                            }
                        }

                        consecutive_rate_limits = 0;
                        let was_dsproof_sub = session.subs.dsproofs;

                        let output = dispatch_value(
                            &rpc_env,
                            Transport::WebSocket,
                            client_ip,
                            Some(&mut session.subs),
                            parsed,
                        )
                        .await;

                        // Record active DSProofs already returned in initial subscribe response.
                        if !was_dsproof_sub && session.subs.dsproofs {
                            for p in state.mempool.dsproofs() {
                                sent_dsproofs.insert((
                                    p.outpoint,
                                    p.original_txid,
                                    p.conflicting_txid,
                                ));
                            }
                        }

                        let ok = match output {
                            DispatchOutput::Single { response, .. } => {
                                enqueue_json(&out_tx, &response, client_ip)
                            }
                            DispatchOutput::Batch(responses) => {
                                enqueue_json(&out_tx, &responses, client_ip)
                            }
                            DispatchOutput::NoContent => true,
                        };
                        if !ok {
                            break;
                        }
                    }
                    Message::Ping(data) => {
                        if !enqueue_msg(&out_tx, Message::Pong(data), client_ip) {
                            break;
                        }
                    }
                    Message::Pong(_) => {}
                    Message::Close(_) => break,
                    Message::Binary(_) => {
                        state.metrics.inc_rpc_errors();
                        let err_resp = JsonRpcResponse::err(
                            Value::Null,
                            rpc_code::INVALID_REQUEST,
                            "binary WebSocket frames are not supported; send UTF-8 JSON text",
                        );
                        if !enqueue_json(&out_tx, &err_resp, client_ip) {
                            break;
                        }
                    }
                }
            }
        }
    }

    drop(out_tx);
    let _ = writer_task.await;
    debug!(ip = %client_ip, "WebSocket client disconnected");
}

async fn wait_for_shutdown(shutdown: &mut Option<watch::Receiver<bool>>) {
    match shutdown {
        Some(rx) => {
            if *rx.borrow() {
                return;
            }
            while rx.changed().await.is_ok() {
                if *rx.borrow() {
                    return;
                }
            }
            std::future::pending::<()>().await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Push a serialized JSON frame onto the bounded outbound queue.
/// Returns `false` if the queue is full (slow consumer) or closed, signaling immediate disconnect.
fn enqueue_json<T: Serialize>(tx: &mpsc::Sender<Message>, payload: &T, client_ip: IpAddr) -> bool {
    match serde_json::to_string(payload) {
        Ok(text) => enqueue_msg(tx, Message::Text(text.into()), client_ip),
        Err(err) => {
            warn!(ip = %client_ip, error = %err, "failed to serialize outbound WebSocket message");
            false
        }
    }
}

fn enqueue_msg(tx: &mpsc::Sender<Message>, msg: Message, client_ip: IpAddr) -> bool {
    match tx.try_send(msg) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(_)) => {
            warn!(
                ip = %client_ip,
                queue_cap = WS_OUTBOUND_QUEUE_CAP,
                "slow WebSocket consumer exceeded outbound buffer; disconnecting"
            );
            false
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

fn handle_chain_event(
    event: ChainEvent,
    state: &AppState,
    subs: &mut ConnectionSubs,
    sent_dsproofs: &mut HashSet<(String, String, String)>,
    out_tx: &mpsc::Sender<Message>,
    client_ip: IpAddr,
) -> bool {
    match event {
        ChainEvent::NewTip(header) => {
            if subs.headers {
                let notif =
                    JsonRpcNotification::new("blockchain.headers.subscribe", json!([header]));
                return enqueue_json(out_tx, &notif, client_ip);
            }
            true
        }
        ChainEvent::AddressesChanged(addrs) => {
            if subs.addresses.is_empty() {
                return true;
            }
            for addr in addrs {
                let Some(last_status) = subs.addresses.get_mut(&addr) else {
                    continue;
                };
                match compute_address_status(&state.store, &state.mempool, &addr) {
                    Ok(new_status) => {
                        if *last_status != new_status {
                            *last_status = new_status.clone();
                            let notif = JsonRpcNotification::new(
                                "blockchain.address.subscribe",
                                json!([hex::encode(addr), new_status]),
                            );
                            if !enqueue_json(out_tx, &notif, client_ip) {
                                return false;
                            }
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "failed computing address status for push notification");
                    }
                }
            }
            true
        }
        ChainEvent::NewDsProof(proof) => {
            if subs.dsproofs {
                let key = (
                    proof.outpoint.clone(),
                    proof.original_txid.clone(),
                    proof.conflicting_txid.clone(),
                );
                if sent_dsproofs.insert(key) {
                    let notif =
                        JsonRpcNotification::new("blockchain.dsproof.subscribe", json!([proof]));
                    return enqueue_json(out_tx, &notif, client_ip);
                }
            }
            true
        }
        ChainEvent::Reorg { .. } => {
            // SyncEngine emits NewTip and AddressesChanged alongside Reorg.
            true
        }
    }
}

fn resync_after_lag(
    state: &AppState,
    subs: &mut ConnectionSubs,
    sent_dsproofs: &mut HashSet<(String, String, String)>,
    out_tx: &mpsc::Sender<Message>,
    client_ip: IpAddr,
) -> bool {
    if subs.headers {
        if let Ok(Some(tip)) = state.store.tip() {
            let notif =
                JsonRpcNotification::new("blockchain.headers.subscribe", json!([tip.to_summary()]));
            if !enqueue_json(out_tx, &notif, client_ip) {
                return false;
            }
        }
    }

    let addr_keys: Vec<_> = subs.addresses.keys().copied().collect();
    for addr in addr_keys {
        if let Ok(new_status) = compute_address_status(&state.store, &state.mempool, &addr) {
            if let Some(last_status) = subs.addresses.get_mut(&addr) {
                if *last_status != new_status {
                    *last_status = new_status.clone();
                    let notif = JsonRpcNotification::new(
                        "blockchain.address.subscribe",
                        json!([hex::encode(addr), new_status]),
                    );
                    if !enqueue_json(out_tx, &notif, client_ip) {
                        return false;
                    }
                }
            }
        }
    }

    if subs.dsproofs {
        for proof in state.mempool.dsproofs() {
            let key = (
                proof.outpoint.clone(),
                proof.original_txid.clone(),
                proof.conflicting_txid.clone(),
            );
            if sent_dsproofs.insert(key) {
                let notif =
                    JsonRpcNotification::new("blockchain.dsproof.subscribe", json!([proof]));
                if !enqueue_json(out_tx, &notif, client_ip) {
                    return false;
                }
            }
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::Request;
    use scruple::crypto::Hash32;
    use scruple::rpc::ChainInfo;
    use std::net::Ipv4Addr;
    use tower::ServiceExt;

    use crate::rpc_client::{
        NodeBlockResponse, NodeDsProofItem, NodeHeadersResponse, NodeMempoolResponse,
        NodeTxResponse,
    };
    use crate::types::{BroadcastResult, BumpResult, HeaderSummary};

    struct MockRpc;

    #[async_trait]
    impl NodeRpc for MockRpc {
        async fn info(&self) -> AppResult<ChainInfo> {
            Err(AppError::NodeUnavailable("mock".into()))
        }
        async fn get_headers(&self, _: u64, _: usize) -> AppResult<NodeHeadersResponse> {
            Err(AppError::NodeUnavailable("mock".into()))
        }
        async fn get_block_by_height(&self, _: u64) -> AppResult<NodeBlockResponse> {
            Err(AppError::NodeUnavailable("mock".into()))
        }
        async fn get_block_by_hash(&self, _: &Hash32) -> AppResult<NodeBlockResponse> {
            Err(AppError::NodeUnavailable("mock".into()))
        }
        async fn mempool(&self) -> AppResult<NodeMempoolResponse> {
            Err(AppError::NodeUnavailable("mock".into()))
        }
        async fn get_tx(&self, _: &Hash32) -> AppResult<NodeTxResponse> {
            Err(AppError::NodeUnavailable("mock".into()))
        }
        async fn dsproofs(&self) -> AppResult<Vec<NodeDsProofItem>> {
            Ok(Vec::new())
        }
        async fn submit_tx(&self, _: &str, _: bool) -> AppResult<BroadcastResult> {
            Err(AppError::NodeUnavailable("mock".into()))
        }
        async fn bump_tx(&self, _: &str) -> AppResult<BumpResult> {
            Err(AppError::NodeUnavailable("mock".into()))
        }
    }

    fn test_state(rate_limit_burst: u32) -> AppState {
        let cfg = Config {
            rate_limit_burst,
            rate_limit_rps: 0.1,
            cors_origin: "*".to_string(),
            ..Config::default()
        };
        let rpc: Arc<dyn NodeRpc> = Arc::new(MockRpc);
        let store = Arc::new(IndexStore::open_in_memory().unwrap());
        let mempool = Arc::new(MempoolState::new());
        let events = EventBus::new(64);
        let sync = Arc::new(SyncEngine::new(
            Arc::clone(&rpc),
            Arc::clone(&store),
            Arc::clone(&mempool),
            events.clone(),
            cfg.clone(),
        ));
        let rate_limiter = Arc::new(RateLimiter::new(&cfg));
        let metrics = Arc::new(Metrics::new());
        AppState {
            config: Arc::new(cfg),
            rpc,
            store,
            mempool,
            sync,
            events,
            rate_limiter,
            metrics,
        }
    }

    #[tokio::test]
    async fn http_rpc_cors_health_metrics_and_rate_limiting() {
        let state = test_state(2);
        let router = build_router(state);

        // 1. OPTIONS CORS preflight succeeds with Access-Control-Allow-Origin: *
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/")
                    .header("origin", "chrome-extension://abcdef")
                    .header("access-control-request-method", "POST")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );

        // 2. POST / server.ping succeeds (consumes token 1 of 2).
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"server.ping"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["id"], json!(1));
        assert_eq!(parsed["result"], Value::Null);

        // 3. Notification returns 204 No Content (consumes token 2 of 2).
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"jsonrpc":"2.0","method":"server.ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        // 4. Third request hits per-IP rate limit -> HTTP 429 + Retry-After + JSON-RPC -32003.
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":2,"method":"server.ping"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(RETRY_AFTER));
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["error"]["code"], json!(rpc_code::RATE_LIMITED));

        // 5. GET /health returns 503 degraded before initial sync completes.
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let health: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(health["status"], json!("degraded"));
        assert_eq!(health["network"], json!("mainnet"));

        // 6. GET /metrics returns Prometheus text exposition format.
        let resp = router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .starts_with("text/plain; version=0.0.4"));
        let body = axum::body::to_bytes(resp.into_body(), 256 * 1024)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(text.contains("scruple_electrum_requests_total{method=\"server.ping\"} 2"));
        assert!(text.contains("scruple_electrum_rate_limited_total 1"));
    }

    #[test]
    fn slow_ws_consumer_triggers_immediate_disconnect_without_blocking() {
        let state = test_state(10);
        let mut subs = ConnectionSubs {
            headers: true,
            ..ConnectionSubs::default()
        };
        let mut sent_ds = HashSet::new();
        let (tx, _rx) = mpsc::channel::<Message>(1);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let header = HeaderSummary {
            height: 1,
            hash: "00".repeat(32),
            prev_hash: "00".repeat(32),
            merkle_root: "00".repeat(32),
            timestamp: 100,
            target_bits: 0x1e0fffff,
            target_bits_hex: "0x1e0fffff".to_string(),
            nonce: 0,
            hex: "00".repeat(85),
        };

        // First push fills bounded queue (cap=1) -> returns true.
        assert!(handle_chain_event(
            ChainEvent::NewTip(header.clone()),
            &state,
            &mut subs,
            &mut sent_ds,
            &tx,
            ip,
        ));
        // Second push overflows bounded queue -> returns false (disconnect slow consumer immediately).
        assert!(!handle_chain_event(
            ChainEvent::NewTip(header),
            &state,
            &mut subs,
            &mut sent_ds,
            &tx,
            ip,
        ));
    }
}
