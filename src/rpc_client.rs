use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::RwLock;
use scruple::crypto::Hash32;
use scruple::rpc::{
    read_rpc_cookie_file, resolve_rpc_client_auth, ChainInfo, RpcRequest, RpcResponse,
    RPC_COOKIE_FILENAME, RPC_TOKEN_ENV,
};
use scruple::types::{Block, OutPoint, Transaction};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::config::Config;
use crate::error::{AppError, AppResult};
use crate::types::{parse_hash32_hex, parse_outpoint_str, BroadcastResult, BumpResult};

/// Maximum HTTP response payload accepted from the local Scruple node (8 MiB, plenty for
/// hex-encoded 1 MB blocks + JSON overhead).
const MAX_NODE_RPC_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum HTTP header block bytes accepted from the node.
const MAX_NODE_RPC_HEADER_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Node RPC DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct NodeHeaderItem {
    pub height: u64,
    pub hash: Hash32,
    pub prev_hash: Hash32,
    pub merkle_root: Hash32,
    pub timestamp: u64,
    pub target_bits: u32,
    pub nonce: u64,
    pub tx_count: u32,
    pub bytes: u32,
}

#[derive(Debug, Clone)]
pub struct NodeHeadersResponse {
    pub tip_height: u64,
    pub headers: Vec<NodeHeaderItem>,
}

#[derive(Debug, Clone)]
pub struct NodeBlockResponse {
    pub height: Option<u64>,
    pub hash: Hash32,
    pub block: Block,
    pub raw_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct NodeMempoolEntry {
    pub txid: Hash32,
    pub fee: u64,
    pub bytes: usize,
    pub fee_per_byte: f64,
    pub inputs: usize,
    pub outputs: usize,
}

#[derive(Debug, Clone)]
pub struct NodeMempoolResponse {
    pub count: usize,
    pub bytes: usize,
    pub txs: Vec<NodeMempoolEntry>,
}

#[derive(Debug, Clone)]
pub struct NodeTxResponse {
    pub txid: Hash32,
    pub wtxid: Hash32,
    pub in_mempool: bool,
    pub confirmations: u64,
    pub block_height: Option<u64>,
    pub block_hash: Option<Hash32>,
    pub tx_index: Option<u32>,
    pub timestamp: Option<u64>,
    pub is_coinbase: bool,
    pub bytes: usize,
    pub fee: Option<u64>,
    pub fee_per_byte: Option<f64>,
    pub double_spend_detected: bool,
    pub raw_bytes: Vec<u8>,
    pub tx: Transaction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeDsProofItem {
    pub outpoint: OutPoint,
    pub original_txid: Hash32,
    pub conflicting_txid: Hash32,
}

// ---------------------------------------------------------------------------
// Async NodeRpc trait (object-safe for mocking in syncer & server tests)
// ---------------------------------------------------------------------------

#[async_trait]
pub trait NodeRpc: Send + Sync {
    async fn info(&self) -> AppResult<ChainInfo>;
    async fn get_headers(&self, from_height: u64, count: usize) -> AppResult<NodeHeadersResponse>;
    async fn get_block_by_height(&self, height: u64) -> AppResult<NodeBlockResponse>;
    async fn get_block_by_hash(&self, hash: &Hash32) -> AppResult<NodeBlockResponse>;
    async fn mempool(&self) -> AppResult<NodeMempoolResponse>;
    async fn get_tx(&self, txid: &Hash32) -> AppResult<NodeTxResponse>;
    async fn dsproofs(&self) -> AppResult<Vec<NodeDsProofItem>>;
    async fn submit_tx(&self, tx_hex: &str, fast_fluff: bool) -> AppResult<BroadcastResult>;
    async fn bump_tx(&self, bump_hex: &str) -> AppResult<BumpResult>;
}

// ---------------------------------------------------------------------------
// Pure-Rust Tokio HTTP/1.1 Scruple RPC client
// ---------------------------------------------------------------------------

pub struct ScrupleRpcClient {
    endpoint: String,
    timeout: Duration,
    cookie_path: Option<PathBuf>,
    token: RwLock<Option<String>>,
}

impl ScrupleRpcClient {
    /// Construct a client from [`Config`], resolving authentication in the standard Scruple
    /// priority order: `--node-cookie` -> `$SCRUPLE_RPC_TOKEN` -> `<node_data_dir>/.cookie`.
    ///
    /// If `<node_data_dir>/.cookie` does not exist yet at startup, the path is remembered so the
    /// client will automatically load it as soon as the node writes it.
    pub fn from_config(config: &Config) -> AppResult<Self> {
        let endpoint = normalize_endpoint(&config.effective_node_rpc());
        let env_token = std::env::var(RPC_TOKEN_ENV).ok();

        let (initial_token, cookie_path) = if config.node_cookie.is_some()
            || env_token
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
        {
            let fallback_dir = config
                .node_data_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("."));
            let resolved = resolve_rpc_client_auth(
                config.node_cookie.as_deref(),
                env_token.as_deref(),
                &fallback_dir,
            )
            .map_err(AppError::Config)?;
            (Some(resolved.token), resolved.cookie_path)
        } else if let Some(ref node_dir) = config.node_data_dir {
            let path = node_dir.join(RPC_COOKIE_FILENAME);
            match read_rpc_cookie_file(&path) {
                Ok(tok) => (Some(tok), Some(path)),
                Err(err) => {
                    warn!(
                        path = %path.display(),
                        error = %err,
                        "node .cookie not readable yet; will auto-load on first RPC call"
                    );
                    (None, Some(path))
                }
            }
        } else {
            (None, None)
        };

        Ok(Self {
            endpoint,
            timeout: config.rpc_timeout(),
            cookie_path,
            token: RwLock::new(initial_token),
        })
    }

    /// Construct a client directly (primarily for tests or programmatic embedding).
    pub fn new(
        endpoint: impl Into<String>,
        timeout: Duration,
        token: Option<String>,
        cookie_path: Option<PathBuf>,
    ) -> Self {
        Self {
            endpoint: normalize_endpoint(&endpoint.into()),
            timeout,
            cookie_path,
            token: RwLock::new(token),
        }
    }

    /// Return the normalized `host:port` endpoint string.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn current_token(&self) -> Option<String> {
        let existing = self.token.read().clone();
        if existing.is_some() {
            return existing;
        }
        // Lazy initial load if `.cookie` appeared after startup.
        if let Some(ref path) = self.cookie_path {
            if let Ok(fresh) = read_rpc_cookie_file(path) {
                *self.token.write() = Some(fresh.clone());
                return Some(fresh);
            }
        }
        None
    }

    fn reload_cookie(&self) -> Result<bool, String> {
        let Some(ref path) = self.cookie_path else {
            return Ok(false);
        };
        let fresh = read_rpc_cookie_file(path)?;
        let mut guard = self.token.write();
        if guard.as_deref() != Some(fresh.as_str()) {
            debug!(path = %path.display(), "reloaded rotated Scruple node RPC cookie");
            *guard = Some(fresh);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn call_raw(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> AppResult<serde_json::Value> {
        // Up to 2 attempts: initial call + 1 retry if HTTP 401 triggered a `.cookie` reload.
        for attempt in 0..2 {
            let token = self.current_token();
            match self.send_once(method, &params, token.as_deref()).await {
                Ok(val) => return Ok(val),
                Err(AppError::RpcUnauthorized(msg)) if attempt == 0 => {
                    match self.reload_cookie() {
                        Ok(true) => continue,
                        Ok(false) => return Err(AppError::RpcUnauthorized(msg)),
                        Err(reload_err) => {
                            return Err(AppError::RpcUnauthorized(format!(
                                "{msg} (cookie reload failed: {reload_err})"
                            )));
                        }
                    }
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!("loop always returns on attempt 0 or 1")
    }

    async fn send_once(
        &self,
        method: &str,
        params: &serde_json::Value,
        token: Option<&str>,
    ) -> AppResult<serde_json::Value> {
        let req = RpcRequest {
            method: method.to_string(),
            params: params.clone(),
        };
        let body = serde_json::to_string(&req)
            .map_err(|e| AppError::Internal(format!("serialize RPC request: {e}")))?;

        let auth_header = match token {
            Some(tok) => format!("X-Scruple-Cookie: {}\r\n", tok.trim()),
            None => String::new(),
        };
        let http_req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.endpoint,
            auth_header,
            body.len(),
            body
        );

        let fut = async {
            let mut stream = TcpStream::connect(&self.endpoint).await.map_err(|e| {
                AppError::Rpc(format!(
                    "failed to connect to Scruple node at {}: {e}",
                    self.endpoint
                ))
            })?;
            stream
                .write_all(http_req.as_bytes())
                .await
                .map_err(|e| AppError::Rpc(format!("failed to write RPC request: {e}")))?;
            stream
                .flush()
                .await
                .map_err(|e| AppError::Rpc(format!("failed to flush RPC request: {e}")))?;

            let (status_code, raw_body) = read_http_response(&mut stream).await?;
            Ok::<(u16, Vec<u8>), AppError>((status_code, raw_body))
        };

        let (status_code, raw_body) = timeout(self.timeout, fut).await.map_err(|_| {
            AppError::Rpc(format!(
                "RPC call '{method}' to {} timed out after {:?}",
                self.endpoint, self.timeout
            ))
        })??;

        let parsed: RpcResponse = serde_json::from_slice(&raw_body).map_err(|e| {
            AppError::Rpc(format!(
                "invalid JSON in node RPC response (HTTP {status_code}) for '{method}': {e}"
            ))
        })?;

        if status_code == 401 {
            return Err(AppError::RpcUnauthorized(
                parsed
                    .error
                    .unwrap_or_else(|| "unauthorized: invalid RPC cookie".to_string()),
            ));
        }

        if parsed.ok {
            return Ok(parsed.result.unwrap_or(serde_json::Value::Null));
        }

        let err_msg = parsed
            .error
            .unwrap_or_else(|| format!("RPC method '{method}' failed (HTTP {status_code})"));
        let lower = err_msg.to_ascii_lowercase();
        if lower.contains("unauthorized") {
            Err(AppError::RpcUnauthorized(err_msg))
        } else if lower.contains("not found") || lower.contains("has been pruned") {
            Err(AppError::RpcNotFound(err_msg))
        } else {
            Err(AppError::RpcRejected(err_msg))
        }
    }
}

fn normalize_endpoint(raw: &str) -> String {
    raw.trim()
        .strip_prefix("http://")
        .unwrap_or(raw.trim())
        .trim_end_matches('/')
        .to_string()
}

/// Read an HTTP/1.1 response from `stream` with strict header & body size bounds.
async fn read_http_response(stream: &mut TcpStream) -> AppResult<(u16, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_NODE_RPC_HEADER_BYTES {
            return Err(AppError::Rpc(
                "node RPC response headers exceeded limit".into(),
            ));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| AppError::Rpc(format!("failed reading RPC response headers: {e}")))?;
        if n == 0 {
            return Err(AppError::Rpc(
                "unexpected EOF while reading RPC response headers".into(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| AppError::Rpc("non-UTF-8 HTTP response headers from node".into()))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| AppError::Rpc("empty HTTP status line from node".into()))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| AppError::Rpc(format!("malformed HTTP status line: {status_line:?}")))?;

    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                let len = v.trim().parse::<usize>().map_err(|_| {
                    AppError::Rpc(format!("invalid Content-Length from node: {:?}", v.trim()))
                })?;
                if len > MAX_NODE_RPC_RESPONSE_BYTES {
                    return Err(AppError::Rpc(format!(
                        "node RPC response body ({len} B) exceeds limit ({MAX_NODE_RPC_RESPONSE_BYTES} B)"
                    )));
                }
                content_length = Some(len);
            }
        }
    }

    let mut body = buf.split_off(header_end + 4);
    if let Some(expected) = content_length {
        if body.len() > expected {
            body.truncate(expected);
            return Ok((status_code, body));
        }
        body.reserve(expected.saturating_sub(body.len()));
        while body.len() < expected {
            let to_read = (expected - body.len()).min(tmp.len());
            let n = stream
                .read(&mut tmp[..to_read])
                .await
                .map_err(|e| AppError::Rpc(format!("failed reading RPC response body: {e}")))?;
            if n == 0 {
                return Err(AppError::Rpc(format!(
                    "unexpected EOF reading RPC response body (got {} of {expected} bytes)",
                    body.len()
                )));
            }
            body.extend_from_slice(&tmp[..n]);
        }
    } else {
        loop {
            if body.len() > MAX_NODE_RPC_RESPONSE_BYTES {
                return Err(AppError::Rpc(
                    "node RPC response body exceeded limit".into(),
                ));
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| AppError::Rpc(format!("failed reading RPC response body: {e}")))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
    }

    Ok((status_code, body))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

// ---------------------------------------------------------------------------
// Wire deserialization helpers for node RPC responses
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RawHeaderItem {
    height: u64,
    hash: String,
    prev_hash: String,
    merkle_root: String,
    timestamp: u64,
    target_bits: String,
    nonce: u64,
    tx_count: u32,
    bytes: u32,
}

#[derive(Deserialize)]
struct RawHeadersResponse {
    tip_height: u64,
    headers: Vec<RawHeaderItem>,
}

#[derive(Deserialize)]
struct RawBlockResponse {
    height: Option<u64>,
    hash: String,
    raw_hex: String,
}

#[derive(Deserialize)]
struct RawMempoolEntry {
    txid: String,
    fee: u64,
    bytes: usize,
    fee_per_byte: f64,
    inputs: usize,
    outputs: usize,
}

#[derive(Deserialize)]
struct RawMempoolResponse {
    count: usize,
    bytes: usize,
    txs: Vec<RawMempoolEntry>,
}

#[derive(Deserialize)]
struct RawTxResponse {
    txid: String,
    wtxid: String,
    status: String,
    confirmations: u64,
    block_height: Option<u64>,
    block_hash: Option<String>,
    tx_index: Option<u32>,
    timestamp: Option<u64>,
    is_coinbase: bool,
    bytes: usize,
    fee: Option<u64>,
    fee_per_byte: Option<f64>,
    #[serde(default)]
    double_spend_detected: bool,
    raw_hex: String,
}

#[derive(Deserialize)]
struct RawDsProofItem {
    outpoint: String,
    original_txid: String,
    conflicting_txid: String,
}

fn parse_target_bits_hex(s: &str) -> AppResult<u32> {
    let clean = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    u32::from_str_radix(clean, 16)
        .map_err(|e| AppError::Rpc(format!("invalid target_bits {s:?} from node: {e}")))
}

fn decode_block_response(val: serde_json::Value) -> AppResult<NodeBlockResponse> {
    let raw: RawBlockResponse = serde_json::from_value(val)
        .map_err(|e| AppError::Rpc(format!("bad get_block response: {e}")))?;
    let hash = parse_hash32_hex(&raw.hash)
        .map_err(|e| AppError::Rpc(format!("bad block hash from node: {e}")))?;
    let raw_bytes = hex::decode(&raw.raw_hex)
        .map_err(|e| AppError::Rpc(format!("bad block raw_hex from node: {e}")))?;
    let block = Block::from_bytes(&raw_bytes)
        .map_err(|e| AppError::Rpc(format!("failed to decode block from node: {e}")))?;
    Ok(NodeBlockResponse {
        height: raw.height,
        hash,
        block,
        raw_bytes,
    })
}

#[async_trait]
impl NodeRpc for ScrupleRpcClient {
    async fn info(&self) -> AppResult<ChainInfo> {
        let val = self.call_raw("info", serde_json::json!({})).await?;
        serde_json::from_value(val).map_err(|e| AppError::Rpc(format!("bad info response: {e}")))
    }

    async fn get_headers(&self, from_height: u64, count: usize) -> AppResult<NodeHeadersResponse> {
        let val = self
            .call_raw(
                "get_headers",
                serde_json::json!({ "from_height": from_height, "count": count }),
            )
            .await?;
        let raw: RawHeadersResponse = serde_json::from_value(val)
            .map_err(|e| AppError::Rpc(format!("bad get_headers response: {e}")))?;
        let mut headers = Vec::with_capacity(raw.headers.len());
        for h in raw.headers {
            headers.push(NodeHeaderItem {
                height: h.height,
                hash: parse_hash32_hex(&h.hash)
                    .map_err(|e| AppError::Rpc(format!("bad header hash: {e}")))?,
                prev_hash: parse_hash32_hex(&h.prev_hash)
                    .map_err(|e| AppError::Rpc(format!("bad prev_hash: {e}")))?,
                merkle_root: parse_hash32_hex(&h.merkle_root)
                    .map_err(|e| AppError::Rpc(format!("bad merkle_root: {e}")))?,
                timestamp: h.timestamp,
                target_bits: parse_target_bits_hex(&h.target_bits)?,
                nonce: h.nonce,
                tx_count: h.tx_count,
                bytes: h.bytes,
            });
        }
        Ok(NodeHeadersResponse {
            tip_height: raw.tip_height,
            headers,
        })
    }

    async fn get_block_by_height(&self, height: u64) -> AppResult<NodeBlockResponse> {
        let val = self
            .call_raw(
                "get_block",
                serde_json::json!({ "height": height, "verbose": false }),
            )
            .await?;
        decode_block_response(val)
    }

    async fn get_block_by_hash(&self, hash: &Hash32) -> AppResult<NodeBlockResponse> {
        let val = self
            .call_raw(
                "get_block",
                serde_json::json!({ "hash": hex::encode(hash), "verbose": false }),
            )
            .await?;
        decode_block_response(val)
    }

    async fn mempool(&self) -> AppResult<NodeMempoolResponse> {
        let val = self.call_raw("mempool", serde_json::json!({})).await?;
        let raw: RawMempoolResponse = serde_json::from_value(val)
            .map_err(|e| AppError::Rpc(format!("bad mempool response: {e}")))?;
        let mut txs = Vec::with_capacity(raw.txs.len());
        for t in raw.txs {
            txs.push(NodeMempoolEntry {
                txid: parse_hash32_hex(&t.txid)
                    .map_err(|e| AppError::Rpc(format!("bad mempool txid: {e}")))?,
                fee: t.fee,
                bytes: t.bytes,
                fee_per_byte: t.fee_per_byte,
                inputs: t.inputs,
                outputs: t.outputs,
            });
        }
        Ok(NodeMempoolResponse {
            count: raw.count,
            bytes: raw.bytes,
            txs,
        })
    }

    async fn get_tx(&self, txid: &Hash32) -> AppResult<NodeTxResponse> {
        let val = self
            .call_raw("get_tx", serde_json::json!({ "txid": hex::encode(txid) }))
            .await?;
        let raw: RawTxResponse = serde_json::from_value(val)
            .map_err(|e| AppError::Rpc(format!("bad get_tx response: {e}")))?;
        let parsed_txid = parse_hash32_hex(&raw.txid)
            .map_err(|e| AppError::Rpc(format!("bad txid from node: {e}")))?;
        let wtxid = parse_hash32_hex(&raw.wtxid)
            .map_err(|e| AppError::Rpc(format!("bad wtxid from node: {e}")))?;
        let block_hash = match raw.block_hash {
            Some(ref h) => Some(
                parse_hash32_hex(h)
                    .map_err(|e| AppError::Rpc(format!("bad block_hash from node: {e}")))?,
            ),
            None => None,
        };
        let raw_bytes = hex::decode(&raw.raw_hex)
            .map_err(|e| AppError::Rpc(format!("bad tx raw_hex from node: {e}")))?;
        let tx = Transaction::from_bytes(&raw_bytes)
            .map_err(|e| AppError::Rpc(format!("failed to decode tx from node: {e}")))?;
        Ok(NodeTxResponse {
            txid: parsed_txid,
            wtxid,
            in_mempool: raw.status == "mempool",
            confirmations: raw.confirmations,
            block_height: raw.block_height,
            block_hash,
            tx_index: raw.tx_index,
            timestamp: raw.timestamp,
            is_coinbase: raw.is_coinbase,
            bytes: raw.bytes,
            fee: raw.fee,
            fee_per_byte: raw.fee_per_byte,
            double_spend_detected: raw.double_spend_detected,
            raw_bytes,
            tx,
        })
    }

    async fn dsproofs(&self) -> AppResult<Vec<NodeDsProofItem>> {
        let val = self.call_raw("dsproofs", serde_json::json!({})).await?;
        let raw: Vec<RawDsProofItem> = serde_json::from_value(val)
            .map_err(|e| AppError::Rpc(format!("bad dsproofs response: {e}")))?;
        let mut out = Vec::with_capacity(raw.len());
        for item in raw {
            out.push(NodeDsProofItem {
                outpoint: parse_outpoint_str(&item.outpoint)
                    .map_err(|e| AppError::Rpc(format!("bad dsproof outpoint: {e}")))?,
                original_txid: parse_hash32_hex(&item.original_txid)
                    .map_err(|e| AppError::Rpc(format!("bad dsproof original_txid: {e}")))?,
                conflicting_txid: parse_hash32_hex(&item.conflicting_txid)
                    .map_err(|e| AppError::Rpc(format!("bad dsproof conflicting_txid: {e}")))?,
            });
        }
        Ok(out)
    }

    async fn submit_tx(&self, tx_hex: &str, fast_fluff: bool) -> AppResult<BroadcastResult> {
        let val = self
            .call_raw(
                "submit_tx",
                serde_json::json!({ "tx_hex": tx_hex, "fast_fluff": fast_fluff }),
            )
            .await?;
        serde_json::from_value(val)
            .map_err(|e| AppError::Rpc(format!("bad submit_tx response: {e}")))
    }

    async fn bump_tx(&self, bump_hex: &str) -> AppResult<BumpResult> {
        let val = self
            .call_raw("bump_tx", serde_json::json!({ "bump_hex": bump_hex }))
            .await?;
        serde_json::from_value(val)
            .map_err(|e| AppError::Rpc(format!("bad bump_tx response: {e}")))
    }
}

/// Convenience helper for verifying that an explicit path points to a readable cookie file.
pub fn cookie_file_exists(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn cookie_auto_reload_recovers_from_401() {
        let dir = tempfile::tempdir().unwrap();
        let cookie_path = dir.path().join(".cookie");
        std::fs::write(&cookie_path, "fresh_cookie_token_1234567890abcdef\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req_buf = vec![0u8; 4096];
                let n = sock.read(&mut req_buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                if req_str.contains("X-Scruple-Cookie: fresh_cookie_token_1234567890abcdef") {
                    let body = serde_json::json!({
                        "ok": true,
                        "result": []
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                } else {
                    let body = serde_json::json!({
                        "ok": false,
                        "error": "unauthorized: missing or invalid RPC cookie"
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                }
            }
        });

        let client = ScrupleRpcClient::new(
            addr.to_string(),
            Duration::from_secs(5),
            Some("stale_cookie_token".to_string()),
            Some(cookie_path),
        );

        let proofs = client.dsproofs().await.unwrap();
        assert!(proofs.is_empty());
        server.await.unwrap();
    }
}
