//! JSON-RPC 2.0 request parsing, batch dispatch, and Scruple Electrum method handlers.
//!
//! Owned by the `server` builder.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use scruple::crypto::Hash32;
use scruple::p2p::MAX_TX_BUMP_LEN;
use scruple::params::{MAX_TX_SIZE, MIN_RELAY_FEE_PER_BYTE};
use scruple::types::Transaction;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tracing::warn;

use crate::config::Config;
use crate::error::{rpc_code, AppError, AppResult};
use crate::mempool::{verify_bump_for_broadcast, verify_tx_for_broadcast, MempoolState};
use crate::metrics::Metrics;
use crate::ratelimit::RateLimiter;
use crate::rpc_client::NodeRpc;
use crate::store::IndexStore;
use crate::types::{
    compute_status_hash, format_bech32m, format_outpoint_str, parse_address_or_hash,
    parse_hash32_hex, AddressBalance, AddressHistoryPage, HeaderSummary, HeadersChunkResponse,
    HistoryItem, MempoolItem, MempoolTxEntry, ServerFeatures, UtxoItem, VerboseTransaction,
    VerboseTxInput, VerboseTxOutput, DEFAULT_HISTORY_LIMIT, MAX_HEADERS_CHUNK, MAX_HISTORY_LIMIT,
    PROTOCOL_MAX, SERVER_SOFTWARE,
};

/// Upper bound on raw hex length accepted for `TxBump` bundles before binary decode.
const MAX_BUMP_HEX_LEN: usize = MAX_TX_BUMP_LEN * 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JsonRpcErrorObject {
    pub code: i32,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcErrorObject>,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcErrorObject {
                code,
                message: message.into(),
            }),
        }
    }

    pub fn from_app_error(id: Value, err: &AppError) -> Self {
        Self::err(id, err.rpc_code(), err.rpc_message())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JsonRpcNotification {
    pub jsonrpc: &'static str,
    pub method: String,
    pub params: Value,
}

impl JsonRpcNotification {
    pub fn new(method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            method: method.into(),
            params,
        }
    }
}

/// Transport over which a JSON-RPC request arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Http,
    WebSocket,
}

/// Per-WebSocket subscription state (addresses map to their last sent status hash).
#[derive(Debug, Default)]
pub struct ConnectionSubs {
    pub headers: bool,
    pub dsproofs: bool,
    pub addresses: HashMap<Hash32, Option<String>>,
}

impl ConnectionSubs {
    pub fn total_count(&self) -> usize {
        usize::from(self.headers) + usize::from(self.dsproofs) + self.addresses.len()
    }
}

/// Decoupled execution environment for JSON-RPC method dispatch.
#[derive(Clone)]
pub struct RpcEnv {
    pub config: Arc<Config>,
    pub rpc: Arc<dyn NodeRpc>,
    pub store: Arc<IndexStore>,
    pub mempool: Arc<MempoolState>,
    pub rate_limiter: Arc<RateLimiter>,
    pub metrics: Arc<Metrics>,
}

/// Outcome of dispatching a single JSON-RPC request, batch, or notification payload.
#[derive(Debug, Clone, PartialEq)]
pub enum DispatchOutput {
    Single {
        response: JsonRpcResponse,
        rate_limit_retry_after: Option<u64>,
    },
    Batch(Vec<JsonRpcResponse>),
    NoContent,
}

/// Parse raw UTF-8 JSON bytes into a [`serde_json::Value`], returning a JSON-RPC `-32700` parse
/// error response on malformed JSON.
pub fn parse_payload(raw: &[u8]) -> Result<Value, JsonRpcResponse> {
    serde_json::from_slice::<Value>(raw)
        .map_err(|_| JsonRpcResponse::err(Value::Null, rpc_code::PARSE_ERROR, "parse error"))
}

/// Parse and dispatch a raw JSON-RPC 2.0 payload (single object or batch array).
pub async fn dispatch_payload(
    env: &RpcEnv,
    transport: Transport,
    client_ip: IpAddr,
    subs: Option<&mut ConnectionSubs>,
    raw: &[u8],
) -> DispatchOutput {
    match parse_payload(raw) {
        Ok(value) => dispatch_value(env, transport, client_ip, subs, value).await,
        Err(err_resp) => {
            env.metrics.inc_rpc_errors();
            DispatchOutput::Single {
                response: err_resp,
                rate_limit_retry_after: None,
            }
        }
    }
}

/// Dispatch an already-parsed JSON-RPC 2.0 [`Value`] (object or batch array).
pub async fn dispatch_value(
    env: &RpcEnv,
    transport: Transport,
    client_ip: IpAddr,
    mut subs: Option<&mut ConnectionSubs>,
    value: Value,
) -> DispatchOutput {
    match value {
        Value::Object(obj) => {
            let (resp, retry_after) =
                dispatch_object(env, transport, client_ip, subs.as_deref_mut(), obj).await;
            match resp {
                Some(response) => DispatchOutput::Single {
                    response,
                    rate_limit_retry_after: retry_after,
                },
                None => DispatchOutput::NoContent,
            }
        }
        Value::Array(items) => {
            if items.is_empty() {
                env.metrics.inc_rpc_errors();
                return DispatchOutput::Single {
                    response: JsonRpcResponse::err(
                        Value::Null,
                        rpc_code::INVALID_REQUEST,
                        "empty batch request",
                    ),
                    rate_limit_retry_after: None,
                };
            }
            if items.len() > env.config.max_batch_size {
                env.metrics.inc_rpc_errors();
                return DispatchOutput::Single {
                    response: JsonRpcResponse::err(
                        Value::Null,
                        rpc_code::LIMIT_EXCEEDED,
                        format!(
                            "batch size {} exceeds maximum {}",
                            items.len(),
                            env.config.max_batch_size
                        ),
                    ),
                    rate_limit_retry_after: None,
                };
            }

            let mut responses = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Object(obj) => {
                        let (maybe_resp, _retry) =
                            dispatch_object(env, transport, client_ip, subs.as_deref_mut(), obj)
                                .await;
                        if let Some(resp) = maybe_resp {
                            responses.push(resp);
                        }
                    }
                    _ => {
                        env.metrics.inc_rpc_errors();
                        responses.push(JsonRpcResponse::err(
                            Value::Null,
                            rpc_code::INVALID_REQUEST,
                            "invalid request in batch: expected JSON object",
                        ));
                    }
                }
            }

            if responses.is_empty() {
                DispatchOutput::NoContent
            } else {
                DispatchOutput::Batch(responses)
            }
        }
        _ => {
            env.metrics.inc_rpc_errors();
            DispatchOutput::Single {
                response: JsonRpcResponse::err(
                    Value::Null,
                    rpc_code::INVALID_REQUEST,
                    "invalid JSON-RPC 2.0 request: expected object or array",
                ),
                rate_limit_retry_after: None,
            }
        }
    }
}

/// Extract the batch item count from a parsed payload (returns 1 for non-arrays).
pub fn payload_request_count(val: &Value) -> usize {
    match val {
        Value::Array(arr) => arr.len().max(1),
        _ => 1,
    }
}

/// Validate and dispatch a single JSON-RPC 2.0 object.
/// Returns `(Option<JsonRpcResponse>, Option<retry_after_secs>)`.
async fn dispatch_object(
    env: &RpcEnv,
    transport: Transport,
    client_ip: IpAddr,
    subs: Option<&mut ConnectionSubs>,
    mut obj: Map<String, Value>,
) -> (Option<JsonRpcResponse>, Option<u64>) {
    // Distinguish omitted "id" (notification) from explicit `"id": null` (request).
    let has_id = obj.contains_key("id");
    let id_val = obj.remove("id").unwrap_or(Value::Null);

    // JSON-RPC 2.0 §4: id MUST be String, Number, or Null if present.
    if has_id && !matches!(id_val, Value::Null | Value::String(_) | Value::Number(_)) {
        env.metrics.inc_rpc_errors();
        return (
            Some(JsonRpcResponse::err(
                Value::Null,
                rpc_code::INVALID_REQUEST,
                "invalid JSON-RPC id type",
            )),
            None,
        );
    }

    let version_ok = obj
        .get("jsonrpc")
        .and_then(Value::as_str)
        .map(|v| v == "2.0")
        .unwrap_or(false);
    if !version_ok {
        env.metrics.inc_rpc_errors();
        return (
            Some(JsonRpcResponse::err(
                if has_id { id_val } else { Value::Null },
                rpc_code::INVALID_REQUEST,
                "missing or unsupported jsonrpc version (expected \"2.0\")",
            )),
            None,
        );
    }

    let Some(method) = obj.remove("method").and_then(|v| match v {
        Value::String(s) if !s.is_empty() => Some(s),
        _ => None,
    }) else {
        env.metrics.inc_rpc_errors();
        return (
            Some(JsonRpcResponse::err(
                if has_id { id_val } else { Value::Null },
                rpc_code::INVALID_REQUEST,
                "missing or invalid method name",
            )),
            None,
        );
    };

    let params = obj.remove("params").unwrap_or(Value::Null);
    env.metrics.record_request(&method);

    let outcome = execute_method(env, transport, client_ip, subs, &method, &params).await;

    // Notifications produce no response, though side-effects (e.g. ping/unsubscribe) still ran.
    if !has_id {
        if outcome.is_err() {
            env.metrics.inc_rpc_errors();
        }
        return (None, None);
    }

    match outcome {
        Ok(result) => (Some(JsonRpcResponse::ok(id_val, result)), None),
        Err((err, retry_after)) => {
            env.metrics.inc_rpc_errors();
            if matches!(
                err,
                AppError::Storage(_) | AppError::Internal(_) | AppError::Io(_) | AppError::Rpc(_)
            ) {
                warn!(method = %method, error = %err, "internal/upstream RPC handler error");
            }
            (
                Some(JsonRpcResponse::from_app_error(id_val, &err)),
                retry_after,
            )
        }
    }
}

type MethodResult = Result<Value, (AppError, Option<u64>)>;

fn map_err(err: AppError) -> (AppError, Option<u64>) {
    (err, None)
}

async fn execute_method(
    env: &RpcEnv,
    transport: Transport,
    client_ip: IpAddr,
    subs: Option<&mut ConnectionSubs>,
    method: &str,
    params: &Value,
) -> MethodResult {
    let view = ParamsView::new(params).map_err(map_err)?;

    match method {
        "server.version" => handle_server_version(&view).map_err(map_err),
        "server.ping" => handle_server_ping(&view).map_err(map_err),
        "server.features" => handle_server_features(env, &view).map_err(map_err),

        "blockchain.headers.subscribe" => {
            handle_headers_subscribe(env, transport, subs, &view).map_err(map_err)
        }
        "blockchain.block.header" => handle_block_header(env, &view).map_err(map_err),
        "blockchain.block.headers" => handle_block_headers(env, &view).map_err(map_err),

        "blockchain.address.subscribe" => {
            handle_address_subscribe(env, transport, subs, &view).map_err(map_err)
        }
        "blockchain.address.unsubscribe" => {
            handle_address_unsubscribe(env, transport, subs, &view).map_err(map_err)
        }
        "blockchain.address.get_balance" => handle_address_get_balance(env, &view).map_err(map_err),
        "blockchain.address.listunspent" => handle_address_listunspent(env, &view).map_err(map_err),
        "blockchain.address.get_history" => handle_address_get_history(env, &view).map_err(map_err),
        "blockchain.address.get_mempool" => handle_address_get_mempool(env, &view).map_err(map_err),

        "blockchain.transaction.get" => handle_transaction_get(env, &view).map_err(map_err),
        "blockchain.transaction.get_merkle" => {
            handle_transaction_get_merkle(env, &view).map_err(map_err)
        }
        "blockchain.transaction.broadcast" => {
            handle_transaction_broadcast(env, client_ip, &view).await
        }
        "blockchain.transaction.bump" => handle_transaction_bump(env, client_ip, &view).await,

        "blockchain.estimatefee" => handle_estimate_fee(env, &view).map_err(map_err),
        "mempool.get_fee_histogram" => handle_fee_histogram(env, &view).map_err(map_err),

        "blockchain.dsproof.list" => handle_dsproof_list(env, &view).map_err(map_err),
        "blockchain.dsproof.subscribe" => {
            handle_dsproof_subscribe(env, transport, subs, &view).map_err(map_err)
        }

        _ => Err(map_err(AppError::MethodNotFound(format!(
            "method '{method}' not found"
        )))),
    }
}

// ---------------------------------------------------------------------------
// Positional & named parameter extraction helpers
// ---------------------------------------------------------------------------

enum ParamsView<'a> {
    Empty,
    Positional(&'a [Value]),
    Named(&'a Map<String, Value>),
}

impl<'a> ParamsView<'a> {
    fn new(v: &'a Value) -> AppResult<Self> {
        match v {
            Value::Null => Ok(Self::Empty),
            Value::Array(arr) => Ok(Self::Positional(arr)),
            Value::Object(map) => Ok(Self::Named(map)),
            _ => Err(AppError::InvalidParams(
                "params must be an array, object, or null".into(),
            )),
        }
    }

    fn ensure_max_positional(&self, max: usize) -> AppResult<()> {
        if let Self::Positional(arr) = self {
            if arr.len() > max {
                return Err(AppError::InvalidParams(format!(
                    "expected at most {max} parameters, got {}",
                    arr.len()
                )));
            }
        }
        Ok(())
    }

    fn get(&self, index: usize, names: &[&str]) -> Option<&'a Value> {
        match self {
            Self::Empty => None,
            Self::Positional(arr) => arr.get(index),
            Self::Named(map) => names.iter().find_map(|k| map.get(*k)),
        }
    }

    fn req_str(&self, index: usize, names: &[&str], label: &str) -> AppResult<&'a str> {
        let val = self.get(index, names).ok_or_else(|| {
            AppError::InvalidParams(format!("missing required parameter '{label}'"))
        })?;
        val.as_str()
            .ok_or_else(|| AppError::InvalidParams(format!("parameter '{label}' must be a string")))
    }

    fn opt_str(&self, index: usize, names: &[&str], label: &str) -> AppResult<Option<&'a str>> {
        match self.get(index, names) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v.as_str().map(Some).ok_or_else(|| {
                AppError::InvalidParams(format!("parameter '{label}' must be a string"))
            }),
        }
    }

    fn req_u64(&self, index: usize, names: &[&str], label: &str) -> AppResult<u64> {
        let val = self.get(index, names).ok_or_else(|| {
            AppError::InvalidParams(format!("missing required parameter '{label}'"))
        })?;
        val.as_u64().ok_or_else(|| {
            AppError::InvalidParams(format!(
                "parameter '{label}' must be a non-negative integer"
            ))
        })
    }

    fn opt_u64(&self, index: usize, names: &[&str], label: &str) -> AppResult<Option<u64>> {
        match self.get(index, names) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v.as_u64().map(Some).ok_or_else(|| {
                AppError::InvalidParams(format!(
                    "parameter '{label}' must be a non-negative integer"
                ))
            }),
        }
    }

    fn req_usize(&self, index: usize, names: &[&str], label: &str) -> AppResult<usize> {
        let raw = self.req_u64(index, names, label)?;
        usize::try_from(raw)
            .map_err(|_| AppError::InvalidParams(format!("parameter '{label}' out of range")))
    }

    fn opt_usize(&self, index: usize, names: &[&str], label: &str) -> AppResult<Option<usize>> {
        match self.opt_u64(index, names, label)? {
            None => Ok(None),
            Some(raw) => usize::try_from(raw)
                .map(Some)
                .map_err(|_| AppError::InvalidParams(format!("parameter '{label}' out of range"))),
        }
    }

    fn opt_u32(&self, index: usize, names: &[&str], label: &str) -> AppResult<Option<u32>> {
        match self.opt_u64(index, names, label)? {
            None => Ok(None),
            Some(raw) => u32::try_from(raw)
                .map(Some)
                .map_err(|_| AppError::InvalidParams(format!("parameter '{label}' out of range"))),
        }
    }

    fn opt_bool(&self, index: usize, names: &[&str], label: &str) -> AppResult<Option<bool>> {
        match self.get(index, names) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v.as_bool().map(Some).ok_or_else(|| {
                AppError::InvalidParams(format!("parameter '{label}' must be a boolean"))
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Shared domain helpers (also used by WebSocket push notifications)
// ---------------------------------------------------------------------------

/// Compute the canonical Electrum status hash (`scruple-electrum-status-v1`) for `addr_hash`
/// combining confirmed history from `IndexStore` and unconfirmed history from `MempoolState`.
pub fn compute_address_status(
    store: &IndexStore,
    mempool: &MempoolState,
    addr_hash: &Hash32,
) -> AppResult<Option<String>> {
    let mut items = store.get_address_status_items(addr_hash)?;
    items.extend(mempool.address_status_items(addr_hash));
    Ok(compute_status_hash(&items))
}

/// Compute the signed net delta in grains that a mempool transaction contributes to `addr_hash`.
pub fn compute_mempool_net_delta(entry: &MempoolTxEntry, addr_hash: &Hash32) -> i64 {
    let incoming: i128 = entry
        .tx
        .outputs
        .iter()
        .filter(|o| o.addr_hash == *addr_hash)
        .map(|o| o.amount as i128)
        .sum();
    let outgoing: i128 = entry
        .spent_utxos
        .iter()
        .filter(|u| u.addr_hash == *addr_hash)
        .map(|u| u.amount as i128)
        .sum();
    (incoming - outgoing).clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

// ---------------------------------------------------------------------------
// Method handlers (`PROTOCOL.md` §5)
// ---------------------------------------------------------------------------

fn handle_server_version(params: &ParamsView<'_>) -> AppResult<Value> {
    params.ensure_max_positional(2)?;
    let _client_name = params.opt_str(0, &["client_name", "client"], "client_name")?;
    // Allow string or [min, max] array for protocol_version (standard Electrum convention).
    if let Some(pv) = params.get(1, &["protocol_version", "version"]) {
        match pv {
            Value::Null | Value::String(_) => {}
            Value::Array(arr) if arr.len() <= 2 && arr.iter().all(|v| v.is_string()) => {}
            _ => {
                return Err(AppError::InvalidParams(
                    "parameter 'protocol_version' must be a string or [min, max] string array"
                        .into(),
                ));
            }
        }
    }
    Ok(json!([SERVER_SOFTWARE, PROTOCOL_MAX]))
}

fn handle_server_ping(params: &ParamsView<'_>) -> AppResult<Value> {
    params.ensure_max_positional(0)?;
    Ok(Value::Null)
}

fn handle_server_features(env: &RpcEnv, params: &ParamsView<'_>) -> AppResult<Value> {
    params.ensure_max_positional(0)?;
    let genesis_hash = env.store.genesis_hash()?.ok_or_else(|| {
        AppError::NodeUnavailable("initial sync incomplete: genesis block not yet indexed".into())
    })?;
    let features = ServerFeatures::build(
        &env.config.network_params(),
        genesis_hash,
        env.config.max_batch_size,
        env.config.max_subs_per_conn,
    );
    serde_json::to_value(features)
        .map_err(|e| AppError::Internal(format!("serialize server.features: {e}")))
}

fn require_ws_subs(
    transport: Transport,
    subs: Option<&mut ConnectionSubs>,
) -> AppResult<&mut ConnectionSubs> {
    if transport != Transport::WebSocket {
        return Err(AppError::InvalidRequest(
            "subscription methods require WebSocket (/ws)".into(),
        ));
    }
    subs.ok_or_else(|| {
        AppError::InvalidRequest("subscription state unavailable for this transport".into())
    })
}

fn handle_headers_subscribe(
    env: &RpcEnv,
    transport: Transport,
    subs: Option<&mut ConnectionSubs>,
    params: &ParamsView<'_>,
) -> AppResult<Value> {
    params.ensure_max_positional(0)?;
    let subs = require_ws_subs(transport, subs)?;
    let tip = env.store.tip()?.ok_or_else(|| {
        AppError::NodeUnavailable("initial sync incomplete: no headers indexed".into())
    })?;

    if !subs.headers {
        if subs.total_count() >= env.config.max_subs_per_conn {
            return Err(AppError::LimitExceeded(format!(
                "maximum subscriptions per connection ({}) reached",
                env.config.max_subs_per_conn
            )));
        }
        subs.headers = true;
        env.metrics.add_subscriptions(1);
    }

    let summary: HeaderSummary = tip.to_summary();
    serde_json::to_value(summary)
        .map_err(|e| AppError::Internal(format!("serialize header summary: {e}")))
}

fn handle_block_header(env: &RpcEnv, params: &ParamsView<'_>) -> AppResult<Value> {
    params.ensure_max_positional(1)?;
    let height = params.req_u64(0, &["height", "block_height"], "height")?;
    let header = env
        .store
        .get_header(height)?
        .ok_or_else(|| AppError::NotFound(format!("block header at height {height} not found")))?;
    serde_json::to_value(header.to_summary())
        .map_err(|e| AppError::Internal(format!("serialize header summary: {e}")))
}

fn handle_block_headers(env: &RpcEnv, params: &ParamsView<'_>) -> AppResult<Value> {
    params.ensure_max_positional(2)?;
    let start_height = params.req_u64(0, &["start_height", "from_height"], "start_height")?;
    let requested = params.req_usize(1, &["count"], "count")?;
    let count = requested.min(MAX_HEADERS_CHUNK);

    let stored = if count == 0 {
        Vec::new()
    } else {
        env.store.get_headers_range(start_height, count)?
    };

    let mut raw_hex = String::with_capacity(stored.len() * 170);
    let mut summaries = Vec::with_capacity(stored.len());
    for h in stored {
        let summary = h.to_summary();
        raw_hex.push_str(&summary.hex);
        summaries.push(summary);
    }

    let resp = HeadersChunkResponse {
        count: summaries.len(),
        max: MAX_HEADERS_CHUNK,
        hex: raw_hex,
        headers: summaries,
    };
    serde_json::to_value(resp)
        .map_err(|e| AppError::Internal(format!("serialize headers chunk: {e}")))
}

fn handle_address_subscribe(
    env: &RpcEnv,
    transport: Transport,
    subs: Option<&mut ConnectionSubs>,
    params: &ParamsView<'_>,
) -> AppResult<Value> {
    params.ensure_max_positional(1)?;
    let subs = require_ws_subs(transport, subs)?;
    let addr_str = params.req_str(0, &["address", "addr", "addr_hash"], "address")?;
    let addr_hash = parse_address_or_hash(addr_str, env.config.network)?;

    let status = compute_address_status(&env.store, &env.mempool, &addr_hash)?;

    let already_subbed = subs.addresses.contains_key(&addr_hash);
    if !already_subbed {
        if subs.total_count() >= env.config.max_subs_per_conn {
            return Err(AppError::LimitExceeded(format!(
                "maximum subscriptions per connection ({}) reached",
                env.config.max_subs_per_conn
            )));
        }
        env.metrics.add_subscriptions(1);
    }
    subs.addresses.insert(addr_hash, status.clone());

    Ok(match status {
        Some(h) => Value::String(h),
        None => Value::Null,
    })
}

fn handle_address_unsubscribe(
    env: &RpcEnv,
    transport: Transport,
    subs: Option<&mut ConnectionSubs>,
    params: &ParamsView<'_>,
) -> AppResult<Value> {
    params.ensure_max_positional(1)?;
    let subs = require_ws_subs(transport, subs)?;
    let addr_str = params.req_str(0, &["address", "addr", "addr_hash"], "address")?;
    let addr_hash = parse_address_or_hash(addr_str, env.config.network)?;

    let removed = subs.addresses.remove(&addr_hash).is_some();
    if removed {
        env.metrics.sub_subscriptions(1);
    }
    Ok(Value::Bool(removed))
}

fn handle_address_get_balance(env: &RpcEnv, params: &ParamsView<'_>) -> AppResult<Value> {
    params.ensure_max_positional(1)?;
    let addr_str = params.req_str(0, &["address", "addr", "addr_hash"], "address")?;
    let addr_hash = parse_address_or_hash(addr_str, env.config.network)?;

    let tip_height = env.store.height()?.unwrap_or(0);
    let maturity = env.config.network_params().coinbase_maturity;
    let utxos = env.store.list_unspent(&addr_hash)?;

    let mut confirmed_mature: u64 = 0;
    let mut confirmed_immature: u64 = 0;
    for u in &utxos {
        if u.is_mature(tip_height, maturity) {
            confirmed_mature = confirmed_mature.saturating_add(u.amount);
        } else {
            confirmed_immature = confirmed_immature.saturating_add(u.amount);
        }
    }
    let confirmed = confirmed_mature.saturating_add(confirmed_immature);
    let unconfirmed = env.mempool.address_unconfirmed_delta(&addr_hash);

    let balance = AddressBalance {
        confirmed,
        confirmed_mature,
        confirmed_immature,
        unconfirmed,
    };
    serde_json::to_value(balance)
        .map_err(|e| AppError::Internal(format!("serialize address balance: {e}")))
}

fn handle_address_listunspent(env: &RpcEnv, params: &ParamsView<'_>) -> AppResult<Value> {
    params.ensure_max_positional(1)?;
    let addr_str = params.req_str(0, &["address", "addr", "addr_hash"], "address")?;
    let addr_hash = parse_address_or_hash(addr_str, env.config.network)?;

    let tip_height = env.store.height()?.unwrap_or(0);
    let maturity = env.config.network_params().coinbase_maturity;
    let mut utxos = env.store.list_unspent(&addr_hash)?;
    utxos.sort_by_key(|u| (u.outpoint.height, u.outpoint.tx_index, u.outpoint.out_index));

    let items: Vec<UtxoItem> = utxos
        .into_iter()
        .map(|u| UtxoItem {
            tx_hash: hex::encode(u.txid),
            height: u.outpoint.height,
            tx_index: u.outpoint.tx_index,
            out_index: u.outpoint.out_index,
            outpoint: format_outpoint_str(&u.outpoint),
            value: u.amount,
            addr_version: u.addr_version,
            is_coinbase: u.is_coinbase,
            mature: u.is_mature(tip_height, maturity),
            spent_in_mempool: env.mempool.is_outpoint_spent(&u.outpoint),
        })
        .collect();

    serde_json::to_value(items).map_err(|e| AppError::Internal(format!("serialize utxo list: {e}")))
}

fn handle_address_get_history(env: &RpcEnv, params: &ParamsView<'_>) -> AppResult<Value> {
    params.ensure_max_positional(3)?;
    let addr_str = params.req_str(0, &["address", "addr", "addr_hash"], "address")?;
    let addr_hash = parse_address_or_hash(addr_str, env.config.network)?;
    let offset = params.opt_usize(1, &["offset"], "offset")?.unwrap_or(0);
    let limit = params
        .opt_usize(2, &["limit"], "limit")?
        .unwrap_or(DEFAULT_HISTORY_LIMIT);

    if limit == 0 || limit > MAX_HISTORY_LIMIT {
        return Err(AppError::InvalidParams(format!(
            "parameter 'limit' must be between 1 and {MAX_HISTORY_LIMIT}"
        )));
    }

    let mut mempool_entries = env.mempool.address_entries(&addr_hash);
    mempool_entries.sort_by_key(|a| a.txid);
    let mempool_len = mempool_entries.len();

    let mut items = Vec::with_capacity(limit.min(mempool_len + 64));

    let (conf_offset, conf_limit) = if offset < mempool_len {
        let end = offset.saturating_add(limit).min(mempool_len);
        for entry in &mempool_entries[offset..end] {
            items.push(HistoryItem {
                tx_hash: hex::encode(entry.txid),
                height: -1,
                tx_index: None,
                timestamp: Some(entry.first_seen),
                fee: Some(entry.fee),
                net_delta: compute_mempool_net_delta(entry, &addr_hash),
                is_coinbase: false,
            });
        }
        (0, limit.saturating_sub(items.len()))
    } else {
        (offset - mempool_len, limit)
    };

    let (confirmed_records, confirmed_total) =
        env.store
            .get_address_history(&addr_hash, conf_offset, conf_limit)?;

    for rec in confirmed_records {
        items.push(HistoryItem {
            tx_hash: hex::encode(rec.txid),
            height: rec.height as i64,
            tx_index: Some(rec.tx_index),
            timestamp: Some(rec.timestamp),
            fee: if rec.is_coinbase { None } else { Some(rec.fee) },
            net_delta: rec.net_delta,
            is_coinbase: rec.is_coinbase,
        });
    }

    let total = mempool_len.saturating_add(confirmed_total);
    let has_more = offset.saturating_add(items.len()) < total;

    let page = AddressHistoryPage {
        items,
        total,
        offset,
        limit,
        has_more,
    };
    serde_json::to_value(page)
        .map_err(|e| AppError::Internal(format!("serialize address history: {e}")))
}

fn handle_address_get_mempool(env: &RpcEnv, params: &ParamsView<'_>) -> AppResult<Value> {
    params.ensure_max_positional(1)?;
    let addr_str = params.req_str(0, &["address", "addr", "addr_hash"], "address")?;
    let addr_hash = parse_address_or_hash(addr_str, env.config.network)?;

    let mut entries = env.mempool.address_entries(&addr_hash);
    entries.sort_by_key(|a| a.txid);

    let items: Vec<MempoolItem> = entries
        .into_iter()
        .map(|entry| MempoolItem {
            tx_hash: hex::encode(entry.txid),
            height: -1,
            fee: entry.fee,
            bytes: entry.bytes,
            fee_per_byte: entry.fee_per_byte,
            net_delta: compute_mempool_net_delta(&entry, &addr_hash),
            double_spend_detected: env.mempool.has_dsproof_for_tx(&entry.txid),
        })
        .collect();

    serde_json::to_value(items)
        .map_err(|e| AppError::Internal(format!("serialize address mempool: {e}")))
}

fn handle_transaction_get(env: &RpcEnv, params: &ParamsView<'_>) -> AppResult<Value> {
    params.ensure_max_positional(2)?;
    let tx_hash_str = params.req_str(0, &["tx_hash", "txid"], "tx_hash")?;
    let verbose = params
        .opt_bool(1, &["verbose"], "verbose")?
        .unwrap_or(false);
    let txid = parse_hash32_hex(tx_hash_str)?;
    let network = env.config.network;

    // 1. Confirmed transaction lookup in IndexStore.
    if let Some(raw_bytes) = env.store.get_tx_raw(&txid)? {
        if !verbose {
            return Ok(Value::String(hex::encode(&raw_bytes)));
        }
        let meta = env.store.get_tx_meta(&txid)?.ok_or_else(|| {
            AppError::Internal(format!(
                "missing tx metadata for stored raw tx {}",
                hex::encode(txid)
            ))
        })?;
        let tx = Transaction::from_bytes(&raw_bytes).map_err(|e| {
            AppError::Internal(format!(
                "failed decoding stored tx {}: {e}",
                hex::encode(txid)
            ))
        })?;

        let mut inputs = Vec::with_capacity(tx.inputs.len());
        for op in &tx.inputs {
            let resolved = env
                .store
                .get_tx_by_position(op.height, op.tx_index)?
                .and_then(|(_, prev_tx)| prev_tx.outputs.get(op.out_index as usize).cloned());
            inputs.push(VerboseTxInput {
                height: op.height,
                tx_index: op.tx_index,
                out_index: op.out_index,
                outpoint: format_outpoint_str(op),
                amount: resolved.as_ref().map(|o| o.amount),
                addr_version: resolved.as_ref().map(|o| o.addr_version),
                addr_hash: resolved.as_ref().map(|o| hex::encode(o.addr_hash)),
                address: resolved
                    .as_ref()
                    .map(|o| format_bech32m(network, o.addr_version, &o.addr_hash)),
            });
        }

        let outputs: Vec<VerboseTxOutput> = tx
            .outputs
            .iter()
            .enumerate()
            .map(|(idx, o)| VerboseTxOutput {
                index: idx as u32,
                amount: o.amount,
                addr_version: o.addr_version,
                addr_hash: hex::encode(o.addr_hash),
                address: format_bech32m(network, o.addr_version, &o.addr_hash),
            })
            .collect();

        let tip_height = env.store.height()?.unwrap_or(meta.height);
        let confirmations = tip_height.saturating_sub(meta.height).saturating_add(1);
        let (fee, fee_per_byte) = if meta.is_coinbase {
            (None, None)
        } else {
            (
                Some(meta.fee),
                Some(meta.fee as f64 / (meta.bytes.max(1) as f64)),
            )
        };

        let verbose_tx = VerboseTransaction {
            txid: hex::encode(meta.txid),
            wtxid: hex::encode(meta.wtxid),
            status: "confirmed".to_string(),
            confirmations,
            block_height: Some(meta.height),
            block_hash: Some(hex::encode(meta.block_hash)),
            tx_index: Some(meta.tx_index),
            timestamp: Some(meta.timestamp),
            is_coinbase: meta.is_coinbase,
            bytes: meta.bytes as usize,
            fee,
            fee_per_byte,
            double_spend_detected: false,
            inputs,
            outputs,
            hex: hex::encode(&raw_bytes),
        };
        return serde_json::to_value(verbose_tx)
            .map_err(|e| AppError::Internal(format!("serialize confirmed tx: {e}")));
    }

    // 2. Unconfirmed mempool transaction lookup in MempoolState.
    if let Some(entry) = env.mempool.get_tx(&txid) {
        if !verbose {
            return Ok(Value::String(hex::encode(&entry.raw_bytes)));
        }

        let spent_by_op: HashMap<_, _> =
            entry.spent_utxos.iter().map(|u| (u.outpoint, u)).collect();

        let mut inputs = Vec::with_capacity(entry.tx.inputs.len());
        for op in &entry.tx.inputs {
            if let Some(u) = spent_by_op.get(op) {
                inputs.push(VerboseTxInput {
                    height: op.height,
                    tx_index: op.tx_index,
                    out_index: op.out_index,
                    outpoint: format_outpoint_str(op),
                    amount: Some(u.amount),
                    addr_version: Some(u.addr_version),
                    addr_hash: Some(hex::encode(u.addr_hash)),
                    address: Some(format_bech32m(network, u.addr_version, &u.addr_hash)),
                });
            } else {
                let resolved = env
                    .store
                    .get_tx_by_position(op.height, op.tx_index)?
                    .and_then(|(_, prev_tx)| prev_tx.outputs.get(op.out_index as usize).cloned());
                inputs.push(VerboseTxInput {
                    height: op.height,
                    tx_index: op.tx_index,
                    out_index: op.out_index,
                    outpoint: format_outpoint_str(op),
                    amount: resolved.as_ref().map(|o| o.amount),
                    addr_version: resolved.as_ref().map(|o| o.addr_version),
                    addr_hash: resolved.as_ref().map(|o| hex::encode(o.addr_hash)),
                    address: resolved
                        .as_ref()
                        .map(|o| format_bech32m(network, o.addr_version, &o.addr_hash)),
                });
            }
        }

        let outputs: Vec<VerboseTxOutput> = entry
            .tx
            .outputs
            .iter()
            .enumerate()
            .map(|(idx, o)| VerboseTxOutput {
                index: idx as u32,
                amount: o.amount,
                addr_version: o.addr_version,
                addr_hash: hex::encode(o.addr_hash),
                address: format_bech32m(network, o.addr_version, &o.addr_hash),
            })
            .collect();

        let verbose_tx = VerboseTransaction {
            txid: hex::encode(entry.txid),
            wtxid: hex::encode(entry.wtxid),
            status: "mempool".to_string(),
            confirmations: 0,
            block_height: None,
            block_hash: None,
            tx_index: None,
            timestamp: Some(entry.first_seen),
            is_coinbase: false,
            bytes: entry.bytes,
            fee: Some(entry.fee),
            fee_per_byte: Some(entry.fee_per_byte),
            double_spend_detected: env.mempool.has_dsproof_for_tx(&entry.txid),
            inputs,
            outputs,
            hex: hex::encode(&entry.raw_bytes),
        };
        return serde_json::to_value(verbose_tx)
            .map_err(|e| AppError::Internal(format!("serialize mempool tx: {e}")));
    }

    Err(AppError::NotFound(format!(
        "transaction {} not found",
        hex::encode(txid)
    )))
}

fn handle_transaction_get_merkle(env: &RpcEnv, params: &ParamsView<'_>) -> AppResult<Value> {
    params.ensure_max_positional(2)?;
    let tx_hash_str = params.req_str(0, &["tx_hash", "txid"], "tx_hash")?;
    let expected_height = params.opt_u64(1, &["height", "block_height"], "height")?;
    let txid = parse_hash32_hex(tx_hash_str)?;

    let proof = env.store.get_merkle_proof(&txid)?.ok_or_else(|| {
        AppError::NotFound(format!(
            "confirmed transaction {} not found",
            hex::encode(txid)
        ))
    })?;

    if let Some(h) = expected_height {
        if proof.block_height != h {
            return Err(AppError::NotFound(format!(
                "transaction {} not found at height {h}",
                hex::encode(txid)
            )));
        }
    }

    serde_json::to_value(proof)
        .map_err(|e| AppError::Internal(format!("serialize merkle proof: {e}")))
}

async fn handle_transaction_broadcast(
    env: &RpcEnv,
    client_ip: IpAddr,
    params: &ParamsView<'_>,
) -> MethodResult {
    params.ensure_max_positional(2).map_err(map_err)?;
    let tx_hex = params
        .req_str(0, &["tx_hex", "raw_tx", "hex"], "tx_hex")
        .map_err(map_err)?
        .trim();
    let fast_fluff = params
        .opt_bool(1, &["fast_fluff"], "fast_fluff")
        .map_err(map_err)?
        .unwrap_or(false);

    if let Err(retry_after) = env.rate_limiter.check_broadcast(client_ip) {
        env.metrics.inc_rate_limited();
        return Err((
            AppError::RateLimited(format!(
                "broadcast rate limit exceeded; retry after {retry_after}s"
            )),
            Some(retry_after),
        ));
    }

    if tx_hex.is_empty() || tx_hex.len() > MAX_TX_SIZE * 2 {
        env.metrics.inc_broadcast_rejected();
        return Err(map_err(AppError::BroadcastRejected(format!(
            "transaction hex length {} out of bounds (max {} bytes)",
            tx_hex.len(),
            MAX_TX_SIZE
        ))));
    }

    let raw_tx = match hex::decode(tx_hex) {
        Ok(b) => b,
        Err(_) => {
            env.metrics.inc_broadcast_rejected();
            return Err(map_err(AppError::BroadcastRejected(
                "invalid hex encoding for transaction".into(),
            )));
        }
    };

    // Offload SQIsign Round-3 signature verification to Tokio's blocking thread pool.
    let store = Arc::clone(&env.store);
    let network_params = env.config.network_params();
    let raw_for_verify = raw_tx.clone();
    let verify_result = tokio::task::spawn_blocking(move || {
        verify_tx_for_broadcast(&raw_for_verify, &store, &network_params)
    })
    .await
    .map_err(|e| {
        env.metrics.inc_broadcast_rejected();
        map_err(AppError::Internal(format!(
            "broadcast pre-verification task failed: {e}"
        )))
    })?;

    if let Err(err) = verify_result {
        env.metrics.inc_broadcast_rejected();
        return Err(map_err(err));
    }

    let canonical_hex = hex::encode(&raw_tx);
    match env.rpc.submit_tx(&canonical_hex, fast_fluff).await {
        Ok(res) => {
            env.metrics.inc_broadcasts();
            serde_json::to_value(res).map_err(|e| {
                map_err(AppError::Internal(format!(
                    "serialize broadcast result: {e}"
                )))
            })
        }
        Err(err) => {
            env.metrics.inc_broadcast_rejected();
            Err(map_err(err))
        }
    }
}

async fn handle_transaction_bump(
    env: &RpcEnv,
    client_ip: IpAddr,
    params: &ParamsView<'_>,
) -> MethodResult {
    params.ensure_max_positional(1).map_err(map_err)?;
    let bump_hex = params
        .req_str(0, &["bump_hex", "raw_bump", "hex"], "bump_hex")
        .map_err(map_err)?
        .trim();

    if let Err(retry_after) = env.rate_limiter.check_broadcast(client_ip) {
        env.metrics.inc_rate_limited();
        return Err((
            AppError::RateLimited(format!(
                "broadcast rate limit exceeded; retry after {retry_after}s"
            )),
            Some(retry_after),
        ));
    }

    if bump_hex.is_empty() || bump_hex.len() > MAX_BUMP_HEX_LEN {
        env.metrics.inc_broadcast_rejected();
        return Err(map_err(AppError::BroadcastRejected(
            "RBF bump payload size out of bounds".into(),
        )));
    }

    let raw_bump = match hex::decode(bump_hex) {
        Ok(b) => b,
        Err(_) => {
            env.metrics.inc_broadcast_rejected();
            return Err(map_err(AppError::BroadcastRejected(
                "invalid hex encoding for TxBump".into(),
            )));
        }
    };

    // Offload SQIsign & FSS-RBF shrink-proof verification to Tokio's blocking thread pool.
    let store = Arc::clone(&env.store);
    let mempool = Arc::clone(&env.mempool);
    let network_params = env.config.network_params();
    let raw_for_verify = raw_bump.clone();
    let verify_result = tokio::task::spawn_blocking(move || {
        verify_bump_for_broadcast(&raw_for_verify, &store, &mempool, &network_params)
    })
    .await
    .map_err(|e| {
        env.metrics.inc_broadcast_rejected();
        map_err(AppError::Internal(format!(
            "RBF bump pre-verification task failed: {e}"
        )))
    })?;

    if let Err(err) = verify_result {
        env.metrics.inc_broadcast_rejected();
        return Err(map_err(err));
    }

    let canonical_hex = hex::encode(&raw_bump);
    match env.rpc.bump_tx(&canonical_hex).await {
        Ok(res) => {
            env.metrics.inc_broadcasts();
            serde_json::to_value(res)
                .map_err(|e| map_err(AppError::Internal(format!("serialize bump result: {e}"))))
        }
        Err(err) => {
            env.metrics.inc_broadcast_rejected();
            Err(map_err(err))
        }
    }
}

fn handle_estimate_fee(env: &RpcEnv, params: &ParamsView<'_>) -> AppResult<Value> {
    params.ensure_max_positional(1)?;
    let target_blocks = params
        .opt_u32(0, &["target_blocks", "blocks"], "target_blocks")?
        .unwrap_or(1)
        .clamp(1, 100);
    let est = env
        .mempool
        .estimate_fee(target_blocks)
        .max(MIN_RELAY_FEE_PER_BYTE as f64);
    Ok(json!(est))
}

fn handle_fee_histogram(env: &RpcEnv, params: &ParamsView<'_>) -> AppResult<Value> {
    params.ensure_max_positional(0)?;
    let hist = env.mempool.fee_histogram();
    serde_json::to_value(hist)
        .map_err(|e| AppError::Internal(format!("serialize fee histogram: {e}")))
}

fn handle_dsproof_list(env: &RpcEnv, params: &ParamsView<'_>) -> AppResult<Value> {
    params.ensure_max_positional(0)?;
    let proofs = env.mempool.dsproofs();
    serde_json::to_value(proofs).map_err(|e| AppError::Internal(format!("serialize dsproofs: {e}")))
}

fn handle_dsproof_subscribe(
    env: &RpcEnv,
    transport: Transport,
    subs: Option<&mut ConnectionSubs>,
    params: &ParamsView<'_>,
) -> AppResult<Value> {
    params.ensure_max_positional(0)?;
    let subs = require_ws_subs(transport, subs)?;

    if !subs.dsproofs {
        if subs.total_count() >= env.config.max_subs_per_conn {
            return Err(AppError::LimitExceeded(format!(
                "maximum subscriptions per connection ({}) reached",
                env.config.max_subs_per_conn
            )));
        }
        subs.dsproofs = true;
        env.metrics.add_subscriptions(1);
    }

    let proofs = env.mempool.dsproofs();
    serde_json::to_value(proofs).map_err(|e| AppError::Internal(format!("serialize dsproofs: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use scruple::rpc::ChainInfo;
    use std::net::Ipv4Addr;

    use crate::rpc_client::{
        NodeBlockResponse, NodeDsProofItem, NodeHeadersResponse, NodeMempoolResponse,
        NodeTxResponse,
    };
    use crate::types::{BroadcastResult, BumpResult};

    struct DummyRpc;

    #[async_trait]
    impl NodeRpc for DummyRpc {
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

    fn test_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    fn make_env(max_batch_size: usize, max_subs: usize) -> RpcEnv {
        let cfg = Config {
            max_batch_size,
            max_subs_per_conn: max_subs,
            broadcast_burst: 1,
            broadcast_rps: 0.1,
            ..Config::default()
        };
        let store = IndexStore::open_in_memory().expect("in-memory redb store");
        let rate_limiter = Arc::new(RateLimiter::new(&cfg));
        RpcEnv {
            config: Arc::new(cfg),
            rpc: Arc::new(DummyRpc),
            store: Arc::new(store),
            mempool: Arc::new(MempoolState::new()),
            rate_limiter,
            metrics: Arc::new(Metrics::new()),
        }
    }

    #[test]
    fn params_view_supports_positional_named_and_null() {
        let pos = json!(["abc", 42, true]);
        let pv = ParamsView::new(&pos).unwrap();
        assert_eq!(pv.req_str(0, &["address"], "address").unwrap(), "abc");
        assert_eq!(pv.req_u64(1, &["height"], "height").unwrap(), 42);
        assert_eq!(pv.opt_bool(2, &["verbose"], "verbose").unwrap(), Some(true));

        let named = json!({"addr_hash": "deadbeef", "block_height": 7, "verbose": false});
        let nv = ParamsView::new(&named).unwrap();
        assert_eq!(
            nv.req_str(0, &["address", "addr_hash"], "address").unwrap(),
            "deadbeef"
        );
        assert_eq!(
            nv.req_u64(1, &["height", "block_height"], "height")
                .unwrap(),
            7
        );
        assert_eq!(
            nv.opt_bool(2, &["verbose"], "verbose").unwrap(),
            Some(false)
        );

        let empty = Value::Null;
        let ev = ParamsView::new(&empty).unwrap();
        assert_eq!(ev.opt_u64(0, &["height"], "height").unwrap(), None);

        let bad = json!(12345);
        assert!(ParamsView::new(&bad).is_err());
    }

    #[test]
    fn parse_payload_rejects_malformed_json_with_parse_error() {
        let err = parse_payload(b"{not valid json").unwrap_err();
        assert_eq!(err.error.as_ref().unwrap().code, rpc_code::PARSE_ERROR);
        assert_eq!(err.id, Value::Null);
    }

    #[tokio::test]
    async fn server_methods_batching_notifications_and_error_codes() {
        let env = make_env(3, 5);

        // Single server.ping & server.version (positional + named).
        let req =
            br#"{"jsonrpc":"2.0","id":1,"method":"server.version","params":["wallet/1.0","1.0"]}"#;
        let out = dispatch_payload(&env, Transport::Http, test_ip(), None, req).await;
        match out {
            DispatchOutput::Single { response, .. } => {
                assert_eq!(response.id, json!(1));
                assert_eq!(
                    response.result,
                    Some(json!([SERVER_SOFTWARE, PROTOCOL_MAX]))
                );
                assert!(response.error.is_none());
            }
            other => panic!("unexpected output: {other:?}"),
        }

        // Named params for server.version.
        let named_req = br#"{"jsonrpc":"2.0","id":"v2","method":"server.version","params":{"client_name":"ext"}}"#;
        let out = dispatch_payload(&env, Transport::Http, test_ip(), None, named_req).await;
        match out {
            DispatchOutput::Single { response, .. } => {
                assert_eq!(response.id, json!("v2"));
                assert_eq!(
                    response.result,
                    Some(json!([SERVER_SOFTWARE, PROTOCOL_MAX]))
                );
            }
            other => panic!("unexpected output: {other:?}"),
        }

        // Notification (omitted id) returns NoContent.
        let notif = br#"{"jsonrpc":"2.0","method":"server.ping","params":[]}"#;
        let out = dispatch_payload(&env, Transport::Http, test_ip(), None, notif).await;
        assert_eq!(out, DispatchOutput::NoContent);

        // Explicit `"id": null` is NOT a notification; must return a response.
        let null_id = br#"{"jsonrpc":"2.0","id":null,"method":"server.ping"}"#;
        let out = dispatch_payload(&env, Transport::Http, test_ip(), None, null_id).await;
        match out {
            DispatchOutput::Single { response, .. } => {
                assert_eq!(response.id, Value::Null);
                assert_eq!(response.result, Some(Value::Null));
            }
            other => panic!("unexpected output: {other:?}"),
        }

        // Empty batch rejected with -32600.
        let out = dispatch_payload(&env, Transport::Http, test_ip(), None, b"[]").await;
        match out {
            DispatchOutput::Single { response, .. } => {
                assert_eq!(response.error.unwrap().code, rpc_code::INVALID_REQUEST);
            }
            other => panic!("unexpected output: {other:?}"),
        }

        // Oversized batch (> 3) rejected with -32004.
        let big_batch = br#"[
            {"jsonrpc":"2.0","id":1,"method":"server.ping"},
            {"jsonrpc":"2.0","id":2,"method":"server.ping"},
            {"jsonrpc":"2.0","id":3,"method":"server.ping"},
            {"jsonrpc":"2.0","id":4,"method":"server.ping"}
        ]"#;
        let out = dispatch_payload(&env, Transport::Http, test_ip(), None, big_batch).await;
        match out {
            DispatchOutput::Single { response, .. } => {
                assert_eq!(response.error.unwrap().code, rpc_code::LIMIT_EXCEEDED);
            }
            other => panic!("unexpected output: {other:?}"),
        }

        // Valid mixed batch: ping + unknown method + notification (omitted from responses).
        let mixed_batch = br#"[
            {"jsonrpc":"2.0","id":10,"method":"server.ping"},
            {"jsonrpc":"2.0","id":11,"method":"no.such.method"},
            {"jsonrpc":"2.0","method":"server.ping"}
        ]"#;
        let out = dispatch_payload(&env, Transport::Http, test_ip(), None, mixed_batch).await;
        match out {
            DispatchOutput::Batch(resps) => {
                assert_eq!(resps.len(), 2);
                assert_eq!(resps[0].id, json!(10));
                assert_eq!(resps[0].result, Some(Value::Null));
                assert_eq!(resps[1].id, json!(11));
                assert_eq!(
                    resps[1].error.as_ref().unwrap().code,
                    rpc_code::METHOD_NOT_FOUND
                );
            }
            other => panic!("unexpected output: {other:?}"),
        }

        // Subscription over HTTP rejected with -32600.
        let sub_http = br#"{"jsonrpc":"2.0","id":99,"method":"blockchain.headers.subscribe"}"#;
        let out = dispatch_payload(&env, Transport::Http, test_ip(), None, sub_http).await;
        match out {
            DispatchOutput::Single { response, .. } => {
                assert_eq!(response.error.unwrap().code, rpc_code::INVALID_REQUEST);
            }
            other => panic!("unexpected output: {other:?}"),
        }

        // Invalid history limit (> 1000 or 0) rejected with -32602.
        let addr_hex = "aa".repeat(32);
        let bad_limit = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "blockchain.address.get_history",
            "params": [addr_hex, 0, 1001]
        });
        let out = dispatch_value(&env, Transport::Http, test_ip(), None, bad_limit).await;
        match out {
            DispatchOutput::Single { response, .. } => {
                assert_eq!(response.error.unwrap().code, rpc_code::INVALID_PARAMS);
            }
            other => panic!("unexpected output: {other:?}"),
        }

        // Broadcast rate limiting returns -32003 and retry_after.
        let bad_bcast = br#"{"jsonrpc":"2.0","id":20,"method":"blockchain.transaction.broadcast","params":["zzzz"]}"#;
        let out1 = dispatch_payload(&env, Transport::Http, test_ip(), None, bad_bcast).await;
        match out1 {
            DispatchOutput::Single { response, .. } => {
                assert_eq!(response.error.unwrap().code, rpc_code::BROADCAST_REJECTED);
            }
            other => panic!("unexpected output: {other:?}"),
        }
        // Second broadcast immediately exhausts burst=1 -> -32003 + retry_after.
        let out2 = dispatch_payload(&env, Transport::Http, test_ip(), None, bad_bcast).await;
        match out2 {
            DispatchOutput::Single {
                response,
                rate_limit_retry_after,
            } => {
                assert_eq!(response.error.unwrap().code, rpc_code::RATE_LIMITED);
                assert!(rate_limit_retry_after.unwrap_or(0) >= 1);
            }
            other => panic!("unexpected output: {other:?}"),
        }
    }

    #[tokio::test]
    async fn full_blockchain_address_tx_merkle_mempool_and_dsproof_methods() {
        use scruple::chain::genesis_block;
        use scruple::params::{Network, NetworkParams, BLOCK_REWARD};
        use scruple::types::{Block, BlockHeader, OutPoint, Output, TxAuth};

        use crate::types::{
            verify_merkle_proof, DsProofInfo, MerkleProof, StoredUtxo, VerboseTransaction,
        };

        let env = make_env(100, 2);
        let params = NetworkParams::for_network(Network::Mainnet);
        let genesis = genesis_block(&params);
        let genesis_hash = genesis.header.block_hash();
        env.store.apply_block(0, &genesis).unwrap();

        let alice = [0x11; 32];
        let bob = [0x22; 32];
        let alice_hex = hex::encode(alice);
        let alice_b32 = format_bech32m(Network::Mainnet, 1, &alice);
        let alice_testnet = format_bech32m(Network::Testnet, 1, &alice);

        // Block 1: coinbase to Alice (100_000_000 grains, immature until height >= 24).
        let cb1 = Transaction::new_coinbase(1, alice, BLOCK_REWARD);
        let cb1_txid = cb1.txid();
        let b1 = Block {
            header: BlockHeader {
                version: 1,
                prev_hash: genesis_hash,
                merkle_root: Block::compute_merkle_root(std::slice::from_ref(&cb1)),
                timestamp: genesis.header.timestamp + 300,
                target_bits: params.initial_target_bits,
                nonce: 1,
            },
            transactions: vec![cb1.clone()],
        };
        let b1_hash = b1.header.block_hash();
        env.store.apply_block(1, &b1).unwrap();

        // Block 2: coinbase to Bob + spend tx from Alice -> Bob (50M) + Alice change (49.999M).
        let cb2 = Transaction::new_coinbase(2, bob, BLOCK_REWARD);
        let spend_tx = Transaction {
            coinbase_height: None,
            inputs: vec![OutPoint {
                height: 1,
                tx_index: 0,
                out_index: 0,
            }],
            outputs: vec![
                Output::new_v1(alice, 49_999_000),
                Output::new_v1(bob, 50_000_000),
            ],
            auth: vec![TxAuth::single_sig([0xaa; 83], [0xbb; 176])],
        };
        let spend_txid = spend_tx.txid();
        let b2_txs = vec![cb2, spend_tx.clone()];
        let b2 = Block {
            header: BlockHeader {
                version: 1,
                prev_hash: b1_hash,
                merkle_root: Block::compute_merkle_root(&b2_txs),
                timestamp: b1.header.timestamp + 300,
                target_bits: params.initial_target_bits,
                nonce: 2,
            },
            transactions: b2_txs,
        };
        env.store.apply_block(2, &b2).unwrap();

        // Add a mempool transaction spending Bob's 50M confirmed output + active DSProof.
        let mem_tx = Transaction {
            coinbase_height: None,
            inputs: vec![OutPoint {
                height: 2,
                tx_index: 1,
                out_index: 1,
            }],
            outputs: vec![Output::new_v1(alice, 49_998_000)],
            auth: vec![TxAuth::single_sig([0xcc; 83], [0xdd; 176])],
        };
        let mem_raw = mem_tx.to_bytes();
        let mem_txid = mem_tx.txid();
        let mem_entry = MempoolTxEntry {
            txid: mem_txid,
            wtxid: mem_tx.wtxid(),
            tx: mem_tx.clone(),
            raw_bytes: mem_raw.clone(),
            fee: 2_000,
            bytes: mem_raw.len(),
            fee_per_byte: 2_000.0 / mem_raw.len() as f64,
            spent_utxos: vec![StoredUtxo {
                outpoint: OutPoint {
                    height: 2,
                    tx_index: 1,
                    out_index: 1,
                },
                txid: spend_txid,
                addr_version: 1,
                addr_hash: bob,
                amount: 50_000_000,
                is_coinbase: false,
            }],
            affected_addresses: vec![alice, bob],
            first_seen: 1_700_000_000,
        };
        let dsproof = DsProofInfo {
            outpoint: "2:1:1".to_string(),
            original_txid: hex::encode(mem_txid),
            conflicting_txid: hex::encode([0xee; 32]),
            affected_addresses: vec![hex::encode(bob)],
        };
        env.mempool
            .update_from_snapshot(vec![mem_entry], vec![dsproof.clone()]);

        // 1. server.features
        let res = dispatch_value(
            &env,
            Transport::Http,
            test_ip(),
            None,
            json!({"jsonrpc":"2.0","id":1,"method":"server.features"}),
        )
        .await;
        let features: ServerFeatures = match res {
            DispatchOutput::Single { response, .. } => {
                serde_json::from_value(response.result.unwrap()).unwrap()
            }
            _ => unreachable!(),
        };
        assert_eq!(features.network, "mainnet");
        assert_eq!(features.genesis_hash, hex::encode(genesis_hash));

        // 2. blockchain.block.header & blockchain.block.headers
        let res = dispatch_value(
            &env,
            Transport::Http,
            test_ip(),
            None,
            json!({"jsonrpc":"2.0","id":2,"method":"blockchain.block.headers","params":{"start_height":0,"count":5000}}),
        )
        .await;
        let chunk: HeadersChunkResponse = match res {
            DispatchOutput::Single { response, .. } => {
                serde_json::from_value(response.result.unwrap()).unwrap()
            }
            _ => unreachable!(),
        };
        assert_eq!(chunk.count, 3);
        assert_eq!(chunk.max, MAX_HEADERS_CHUNK);
        assert_eq!(chunk.hex.len(), 3 * 170);

        // 3. Wrong-network Bech32m address returns -32006.
        let res = dispatch_value(
            &env,
            Transport::Http,
            test_ip(),
            None,
            json!({"jsonrpc":"2.0","id":3,"method":"blockchain.address.get_balance","params":[alice_testnet]}),
        )
        .await;
        match res {
            DispatchOutput::Single { response, .. } => {
                assert_eq!(response.error.unwrap().code, rpc_code::INVALID_ADDRESS);
            }
            _ => unreachable!(),
        }

        // 4. blockchain.address.get_balance (Bech32m input)
        let res = dispatch_value(
            &env,
            Transport::Http,
            test_ip(),
            None,
            json!({"jsonrpc":"2.0","id":4,"method":"blockchain.address.get_balance","params":[alice_b32]}),
        )
        .await;
        let bal: AddressBalance = match res {
            DispatchOutput::Single { response, .. } => {
                serde_json::from_value(response.result.unwrap()).unwrap()
            }
            _ => unreachable!(),
        };
        assert_eq!(bal.confirmed, 49_999_000);
        assert_eq!(bal.confirmed_mature, 49_999_000);
        assert_eq!(bal.confirmed_immature, 0);
        assert_eq!(bal.unconfirmed, 49_998_000);

        // 5. blockchain.address.listunspent (Bob has immature coinbase + mempool-spent 50M UTXO)
        let res = dispatch_value(
            &env,
            Transport::Http,
            test_ip(),
            None,
            json!({"jsonrpc":"2.0","id":5,"method":"blockchain.address.listunspent","params":[hex::encode(bob)]}),
        )
        .await;
        let utxos: Vec<UtxoItem> = match res {
            DispatchOutput::Single { response, .. } => {
                serde_json::from_value(response.result.unwrap()).unwrap()
            }
            _ => unreachable!(),
        };
        assert_eq!(utxos.len(), 2);
        assert!(utxos[0].is_coinbase && !utxos[0].mature && !utxos[0].spent_in_mempool);
        assert!(!utxos[1].is_coinbase && utxos[1].mature && utxos[1].spent_in_mempool);

        // 6. blockchain.address.get_history (mempool first, then confirmed newest-first + pagination)
        let res = dispatch_value(
            &env,
            Transport::Http,
            test_ip(),
            None,
            json!({"jsonrpc":"2.0","id":6,"method":"blockchain.address.get_history","params":[alice_hex, 0, 2]}),
        )
        .await;
        let page: AddressHistoryPage = match res {
            DispatchOutput::Single { response, .. } => {
                serde_json::from_value(response.result.unwrap()).unwrap()
            }
            _ => unreachable!(),
        };
        assert_eq!(page.total, 3); // mem_tx + spend_tx + cb1
        assert_eq!(page.items.len(), 2);
        assert!(page.has_more);
        assert_eq!(page.items[0].height, -1);
        assert_eq!(page.items[0].tx_hash, hex::encode(mem_txid));
        assert_eq!(page.items[1].height, 2);
        assert_eq!(page.items[1].tx_hash, hex::encode(spend_txid));

        // 7. blockchain.transaction.get verbose for confirmed AND mempool (with double_spend_detected)
        let res = dispatch_value(
            &env,
            Transport::Http,
            test_ip(),
            None,
            json!({"jsonrpc":"2.0","id":7,"method":"blockchain.transaction.get","params":[hex::encode(spend_txid), true]}),
        )
        .await;
        let v_conf: VerboseTransaction = match res {
            DispatchOutput::Single { response, .. } => {
                serde_json::from_value(response.result.unwrap()).unwrap()
            }
            _ => unreachable!(),
        };
        assert_eq!(v_conf.status, "confirmed");
        assert_eq!(v_conf.confirmations, 1);
        assert_eq!(v_conf.fee, Some(1_000));
        assert_eq!(v_conf.inputs[0].amount, Some(BLOCK_REWARD));
        assert_eq!(
            v_conf.inputs[0].addr_hash.as_deref(),
            Some(alice_hex.as_str())
        );

        let res = dispatch_value(
            &env,
            Transport::Http,
            test_ip(),
            None,
            json!({"jsonrpc":"2.0","id":8,"method":"blockchain.transaction.get","params":{"tx_hash": hex::encode(mem_txid), "verbose": true}}),
        )
        .await;
        let v_mem: VerboseTransaction = match res {
            DispatchOutput::Single { response, .. } => {
                serde_json::from_value(response.result.unwrap()).unwrap()
            }
            _ => unreachable!(),
        };
        assert_eq!(v_mem.status, "mempool");
        assert_eq!(v_mem.confirmations, 0);
        assert!(v_mem.double_spend_detected);

        // 8. blockchain.transaction.get_merkle verified against block 2 header merkle root
        let res = dispatch_value(
            &env,
            Transport::Http,
            test_ip(),
            None,
            json!({"jsonrpc":"2.0","id":9,"method":"blockchain.transaction.get_merkle","params":[hex::encode(spend_txid), 2]}),
        )
        .await;
        let proof: MerkleProof = match res {
            DispatchOutput::Single { response, .. } => {
                serde_json::from_value(response.result.unwrap()).unwrap()
            }
            _ => unreachable!(),
        };
        assert!(verify_merkle_proof(
            &spend_txid,
            &proof,
            &b2.header.merkle_root
        ));

        // Mismatched height returns -32001.
        let res = dispatch_value(
            &env,
            Transport::Http,
            test_ip(),
            None,
            json!({"jsonrpc":"2.0","id":10,"method":"blockchain.transaction.get_merkle","params":[hex::encode(cb1_txid), 99]}),
        )
        .await;
        match res {
            DispatchOutput::Single { response, .. } => {
                assert_eq!(response.error.unwrap().code, rpc_code::NOT_FOUND);
            }
            _ => unreachable!(),
        }

        // 9. WebSocket subscriptions, idempotency, cap (-32004), and unsubscribe
        let mut subs = ConnectionSubs::default();
        let res = dispatch_value(
            &env,
            Transport::WebSocket,
            test_ip(),
            Some(&mut subs),
            json!({"jsonrpc":"2.0","id":11,"method":"blockchain.headers.subscribe"}),
        )
        .await;
        assert!(matches!(res, DispatchOutput::Single { response, .. } if response.error.is_none()));
        assert_eq!(subs.total_count(), 1);

        let res = dispatch_value(
            &env,
            Transport::WebSocket,
            test_ip(),
            Some(&mut subs),
            json!({"jsonrpc":"2.0","id":12,"method":"blockchain.address.subscribe","params":[alice_b32]}),
        )
        .await;
        assert!(
            matches!(res, DispatchOutput::Single { response, .. } if response.result.as_ref().and_then(Value::as_str).map(|s| s.len() == 64).unwrap_or(false))
        );
        assert_eq!(subs.total_count(), 2);

        // Re-subscribing to same address is idempotent even at cap=2.
        let res = dispatch_value(
            &env,
            Transport::WebSocket,
            test_ip(),
            Some(&mut subs),
            json!({"jsonrpc":"2.0","id":13,"method":"blockchain.address.subscribe","params":[alice_hex]}),
        )
        .await;
        assert!(matches!(res, DispatchOutput::Single { response, .. } if response.error.is_none()));

        // Third distinct subscription exceeds max_subs_per_conn=2 -> -32004.
        let res = dispatch_value(
            &env,
            Transport::WebSocket,
            test_ip(),
            Some(&mut subs),
            json!({"jsonrpc":"2.0","id":14,"method":"blockchain.dsproof.subscribe"}),
        )
        .await;
        match res {
            DispatchOutput::Single { response, .. } => {
                assert_eq!(response.error.unwrap().code, rpc_code::LIMIT_EXCEEDED);
            }
            _ => unreachable!(),
        }

        // Unsubscribe frees slot, then dsproof.subscribe succeeds.
        let res = dispatch_value(
            &env,
            Transport::WebSocket,
            test_ip(),
            Some(&mut subs),
            json!({"jsonrpc":"2.0","id":15,"method":"blockchain.address.unsubscribe","params":[alice_hex]}),
        )
        .await;
        assert!(
            matches!(res, DispatchOutput::Single { response, .. } if response.result == Some(Value::Bool(true)))
        );
        assert_eq!(subs.total_count(), 1);

        let res = dispatch_value(
            &env,
            Transport::WebSocket,
            test_ip(),
            Some(&mut subs),
            json!({"jsonrpc":"2.0","id":16,"method":"blockchain.dsproof.subscribe"}),
        )
        .await;
        assert!(matches!(res, DispatchOutput::Single { response, .. } if response.error.is_none()));
        assert_eq!(subs.total_count(), 2);

        // 10. Fee estimation & histogram & dsproof.list
        let res = dispatch_value(
            &env,
            Transport::Http,
            test_ip(),
            None,
            json!({"jsonrpc":"2.0","id":17,"method":"blockchain.estimatefee","params":[1]}),
        )
        .await;
        match res {
            DispatchOutput::Single { response, .. } => {
                assert!(response.result.unwrap().as_f64().unwrap() >= 1.0);
            }
            _ => unreachable!(),
        }
        let res = dispatch_value(
            &env,
            Transport::Http,
            test_ip(),
            None,
            json!({"jsonrpc":"2.0","id":18,"method":"blockchain.dsproof.list"}),
        )
        .await;
        match res {
            DispatchOutput::Single { response, .. } => {
                let list: Vec<DsProofInfo> =
                    serde_json::from_value(response.result.unwrap()).unwrap();
                assert_eq!(list, vec![dsproof]);
            }
            _ => unreachable!(),
        }
    }
}
