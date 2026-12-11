//! End-to-end integration tests spinning up a REAL in-process `scruple` devnet node
//! (`ChainState` + `NodeContext` + `start_rpc_with_addr` with `.cookie` auth) connected to a
//! REAL `scruple-electrum` server (`IndexStore` + `ScrupleRpcClient` + `MempoolState` +
//! `EventBus` + `SyncEngine` + `server::serve_with_listener`) over real TCP HTTP/1.1 and
//! RFC 6455 WebSocket connections.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use scruple::chain::{genesis_block, ChainConfig, ChainState};
use scruple::crypto::{
    address_hash_from_pubkey, format_address_bech32m, generate_keypair_from_seed, sign_message,
};
use scruple::p2p::NodeContext;
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_SQISIGN_L1, BLOCK_REWARD, DUST_FLOOR,
    MIN_RELAY_FEE_PER_BYTE,
};
use scruple::pow::RandomXEngine;
use scruple::rpc::start_rpc_with_addr;
use scruple::types::{
    rbf_shrink_sighash, OutPoint, Output, RbfShrinkProof, Transaction, TxAuth, TxBump, Utxo,
};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;

use scruple_electrum::config::Config;
use scruple_electrum::error::rpc_code;
use scruple_electrum::mempool::MempoolState;
use scruple_electrum::metrics::Metrics;
use scruple_electrum::ratelimit::RateLimiter;
use scruple_electrum::rpc_client::{NodeRpc, ScrupleRpcClient};
use scruple_electrum::server::{self, AppState};
use scruple_electrum::store::IndexStore;
use scruple_electrum::sync::{EventBus, SyncEngine};
use scruple_electrum::types::{
    compute_status_hash, parse_hash32_hex, verify_merkle_proof, MerkleProof, StatusHistoryItem,
};

// ---------------------------------------------------------------------------
// Minimal pure-Rust HTTP/1.1 client for end-to-end TCP testing
// ---------------------------------------------------------------------------

struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to electrum HTTP server");

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .expect("write HTTP headers");
    if !body.is_empty() {
        stream.write_all(body).await.expect("write HTTP body");
    }
    stream.flush().await.expect("flush HTTP request");

    let mut raw = Vec::new();
    timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
        .await
        .expect("HTTP response timed out")
        .expect("read HTTP response");

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response missing header terminator");
    let header_str = std::str::from_utf8(&raw[..header_end]).expect("UTF-8 HTTP headers");
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().expect("HTTP status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric HTTP status code");

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let raw_body = &raw[header_end + 4..];
    let decoded_body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };

    HttpResponse {
        status,
        headers,
        body: decoded_body,
    }
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let len_str = std::str::from_utf8(&data[..pos]).expect("chunk len UTF-8");
        let len_hex = len_str.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(len_hex, 16).expect("chunk hex len");
        data = &data[pos + 2..];
        if len == 0 {
            break;
        }
        out.extend_from_slice(&data[..len]);
        data = &data[len + 2..];
    }
    out
}

async fn http_rpc(addr: SocketAddr, payload: &Value) -> (u16, HashMap<String, String>, Value) {
    let body = serde_json::to_vec(payload).expect("serialize JSON-RPC request");
    let resp = http_request(
        addr,
        "POST",
        "/",
        &[("Content-Type", "application/json")],
        &body,
    )
    .await;
    let json_val: Value = serde_json::from_slice(&resp.body).unwrap_or_else(|e| {
        panic!(
            "invalid JSON-RPC HTTP response (status {}): {e}; body={}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        )
    });
    (resp.status, resp.headers, json_val)
}

async fn http_rpc_ok(addr: SocketAddr, id: u64, method: &str, params: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    let (status, _hdrs, val) = http_rpc(addr, &req).await;
    assert_eq!(status, 200, "unexpected HTTP status for {method}: {val}");
    assert!(
        val.get("error").is_none(),
        "unexpected JSON-RPC error for {method}: {val}"
    );
    val["result"].clone()
}

// ---------------------------------------------------------------------------
// Minimal pure-Rust RFC 6455 WebSocket client for end-to-end TCP testing
// ---------------------------------------------------------------------------

struct TestWsClient {
    stream: TcpStream,
    read_buf: Vec<u8>,
    pending_notifications: VecDeque<Value>,
}

impl TestWsClient {
    async fn connect(addr: SocketAddr, path: &str) -> Self {
        let mut stream = TcpStream::connect(addr)
            .await
            .expect("connect to electrum WS server");
        let handshake = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(handshake.as_bytes())
            .await
            .expect("write WS handshake");
        stream.flush().await.expect("flush WS handshake");

        let mut buf = Vec::with_capacity(512);
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = timeout(Duration::from_secs(5), stream.read(&mut tmp))
                .await
                .expect("WS handshake timed out")
                .expect("read WS handshake");
            assert!(n > 0, "unexpected EOF during WS handshake");
            buf.extend_from_slice(&tmp[..n]);
        };

        let header_str = std::str::from_utf8(&buf[..header_end]).expect("UTF-8 WS headers");
        assert!(
            header_str.starts_with("HTTP/1.1 101 "),
            "expected 101 Switching Protocols, got: {header_str}"
        );
        let leftover = buf.split_off(header_end + 4);
        Self {
            stream,
            read_buf: leftover,
            pending_notifications: VecDeque::new(),
        }
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) {
        let mask: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0f)); // FIN=1
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len <= 65_535 {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).await.expect("write WS frame");
        self.stream.flush().await.expect("flush WS frame");
    }

    async fn send_text(&mut self, text: &str) {
        self.send_frame(0x1, text.as_bytes()).await;
    }

    async fn read_exact_buffered(
        &mut self,
        n: usize,
        deadline: Instant,
    ) -> Result<Vec<u8>, String> {
        let mut tmp = [0u8; 4096];
        while self.read_buf.len() < n {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("WebSocket read timed out".into());
            }
            let read_n = timeout(rem, self.stream.read(&mut tmp))
                .await
                .map_err(|_| "WebSocket read timed out".to_string())?
                .map_err(|e| format!("WebSocket read error: {e}"))?;
            if read_n == 0 {
                return Err("WebSocket closed by peer".into());
            }
            self.read_buf.extend_from_slice(&tmp[..read_n]);
        }
        let rest = self.read_buf.split_off(n);
        let out = std::mem::replace(&mut self.read_buf, rest);
        Ok(out)
    }

    async fn recv_text_until(&mut self, deadline: Instant) -> Result<String, String> {
        let mut message_buf = Vec::new();
        loop {
            let hdr = self.read_exact_buffered(2, deadline).await?;
            let fin = (hdr[0] & 0x80) != 0;
            let opcode = hdr[0] & 0x0f;
            let masked = (hdr[1] & 0x80) != 0;
            let len_code = hdr[1] & 0x7f;

            let payload_len: usize = if len_code < 126 {
                len_code as usize
            } else if len_code == 126 {
                let ext = self.read_exact_buffered(2, deadline).await?;
                u16::from_be_bytes([ext[0], ext[1]]) as usize
            } else {
                let ext = self.read_exact_buffered(8, deadline).await?;
                u64::from_be_bytes(ext.try_into().unwrap()) as usize
            };

            let mask = if masked {
                let m = self.read_exact_buffered(4, deadline).await?;
                Some([m[0], m[1], m[2], m[3]])
            } else {
                None
            };

            let mut payload = self.read_exact_buffered(payload_len, deadline).await?;
            if let Some(m) = mask {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i % 4];
                }
            }

            match opcode {
                0x9 => {
                    // Ping -> reply with Pong automatically.
                    self.send_frame(0xA, &payload).await;
                }
                0xA => {} // Pong -> ignore.
                0x8 => return Err("received WebSocket Close frame".into()),
                0x1 | 0x0 => {
                    message_buf.extend_from_slice(&payload);
                    if fin {
                        return String::from_utf8(message_buf)
                            .map_err(|e| format!("invalid UTF-8 WS text frame: {e}"));
                    }
                }
                other => return Err(format!("unexpected WS opcode {other}")),
            }
        }
    }

    async fn rpc_call(&mut self, id: u64, method: &str, params: Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        self.send_text(&req.to_string()).await;

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = self
                .recv_text_until(deadline)
                .await
                .unwrap_or_else(|e| panic!("WS rpc_call({method}) failed: {e}"));
            let val: Value = serde_json::from_str(&text).expect("parse WS JSON frame");
            if val.get("id").is_none() {
                // Push notification arrived before our RPC response; queue it for later.
                self.pending_notifications.push_back(val);
                continue;
            }
            assert_eq!(val["id"], json!(id), "unexpected WS response id: {val}");
            return val;
        }
    }

    async fn rpc_ok(&mut self, id: u64, method: &str, params: Value) -> Value {
        let val = self.rpc_call(id, method, params).await;
        assert!(
            val.get("error").is_none(),
            "unexpected WS RPC error for {method}: {val}"
        );
        val["result"].clone()
    }

    async fn wait_for_notification<F>(&mut self, wait: Duration, mut pred: F) -> Value
    where
        F: FnMut(&Value) -> bool,
    {
        if let Some(pos) = self.pending_notifications.iter().position(&mut pred) {
            return self.pending_notifications.remove(pos).unwrap();
        }
        let deadline = Instant::now() + wait;
        loop {
            let text = self
                .recv_text_until(deadline)
                .await
                .expect("timed out waiting for expected WS notification");
            let val: Value = serde_json::from_str(&text).expect("parse WS notification JSON");
            if pred(&val) {
                return val;
            }
            self.pending_notifications.push_back(val);
        }
    }
}

// ---------------------------------------------------------------------------
// Transaction signing helpers (real SQIsign Round-3)
// ---------------------------------------------------------------------------

fn sign_single_sig_tx(
    sk: &[u8],
    pk: [u8; 83],
    spent_utxos: &[(OutPoint, Utxo)],
    mut outputs: Vec<Output>,
) -> Transaction {
    let mut pairs = spent_utxos.to_vec();
    pairs.sort_by_key(|(op, _)| *op);
    outputs.sort();

    let inputs: Vec<OutPoint> = pairs.iter().map(|(op, _)| *op).collect();
    let utxos: Vec<Utxo> = pairs.iter().map(|(_, u)| u.clone()).collect();

    let mut tx = Transaction {
        coinbase_height: None,
        inputs,
        outputs,
        auth: vec![TxAuth::single_sig(pk, [0u8; 176])],
    };
    let digest = tx.sighash(&utxos);
    let sig = sign_message(sk, &digest).expect("SQIsign sign_message");
    tx.auth = vec![TxAuth::single_sig(pk, sig)];
    tx
}

async fn wait_for_health_ok(addr: SocketAddr, min_height: u64) -> Value {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let resp = http_request(addr, "GET", "/health", &[], &[]).await;
        if resp.status == 200 {
            let val: Value = serde_json::from_slice(&resp.body).expect("parse /health JSON");
            if val["status"] == "ok"
                && val["synced"] == true
                && val["height"].as_u64().unwrap_or(0) >= min_height
            {
                return val;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for /health ok at height >= {min_height}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_until<F, Fut>(wait: Duration, desc: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for condition: {desc}");
}

// ---------------------------------------------------------------------------
// Integration Test 1: Full End-to-End Real Devnet Node + Real Electrum Server
// ---------------------------------------------------------------------------

#[tokio::test]
async fn end_to_end_real_devnet_node_http_ws_broadcast_rbf_merkle_dsproof_and_reorg() {
    let devnet_params = NetworkParams::for_network(Network::Devnet);
    let expected_genesis_hash = genesis_block(&devnet_params).header.block_hash();
    let expected_genesis_hex = hex::encode(expected_genesis_hash);

    // 1. Start a REAL disk-backed Scruple devnet node in a temp directory with `.cookie` auth.
    let node_dir = tempfile::tempdir().expect("temp node dir");
    let electrum_dir = tempfile::tempdir().expect("temp electrum dir");

    let mut pow = RandomXEngine::new();
    let chain = ChainState::open_with_config(
        devnet_params,
        node_dir.path(),
        ChainConfig {
            prune_keep_blocks: None,
            txindex: true,
        },
        &mut pow,
    )
    .expect("open real Scruple devnet ChainState");

    let node_ctx = NodeContext::new(chain, "127.0.0.1:0".to_string(), Vec::new());
    let (node_rpc_addr, _cookie) =
        start_rpc_with_addr(Arc::clone(&node_ctx), "127.0.0.1:0", node_dir.path())
            .expect("start real Scruple RPC server");

    // 2. Start a REAL scruple-electrum server pointed at the real node via `.cookie` auto-load.
    let electrum_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind electrum ephemeral port");
    let electrum_addr = electrum_listener.local_addr().expect("electrum local_addr");

    let config = Config {
        network: Network::Devnet,
        listen: electrum_addr,
        node_rpc: Some(node_rpc_addr.to_string()),
        node_data_dir: Some(node_dir.path().to_path_buf()),
        node_cookie: None, // auto-load from <node_data_dir>/.cookie!
        data_dir: electrum_dir.path().to_path_buf(),
        poll_interval_ms: 80,
        rpc_timeout_secs: 10,
        max_connections: 128,
        max_conns_per_ip: 16,
        max_subs_per_conn: 100,
        max_batch_size: 50,
        max_request_bytes: 1_048_576,
        rate_limit_rps: 500.0,
        rate_limit_burst: 500,
        broadcast_rps: 50.0,
        broadcast_burst: 50,
        trust_proxy: false,
        cors_origin: "*".to_string(),
        log_level: "warn".to_string(),
        server_banner: "scruple-electrum-it".to_string(),
    };
    config.validate().expect("valid test config");

    let store = Arc::new(IndexStore::open(&config.index_db_path()).expect("open IndexStore"));
    let rpc_client: Arc<dyn NodeRpc> =
        Arc::new(ScrupleRpcClient::from_config(&config).expect("init ScrupleRpcClient"));
    let mempool = Arc::new(MempoolState::new());
    let events = EventBus::new(256);
    let rate_limiter = Arc::new(RateLimiter::new(&config));
    let metrics = Arc::new(Metrics::new());

    let sync_engine = Arc::new(SyncEngine::new(
        Arc::clone(&rpc_client),
        Arc::clone(&store),
        Arc::clone(&mempool),
        events.clone(),
        config.clone(),
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sync_task = tokio::spawn(Arc::clone(&sync_engine).run(shutdown_rx.clone()));

    let app_state = AppState {
        config: Arc::new(config),
        rpc: rpc_client,
        store: Arc::clone(&store),
        mempool: Arc::clone(&mempool),
        sync: Arc::clone(&sync_engine),
        events,
        rate_limiter,
        metrics,
    };
    let server_task = tokio::spawn(server::serve_with_listener(
        electrum_listener,
        app_state,
        shutdown_rx.clone(),
    ));

    // =========================================================================
    // PHASE 1: /health, /metrics, CORS preflight, server.*, batching, errors
    // =========================================================================
    let health = wait_for_health_ok(electrum_addr, 0).await;
    assert_eq!(health["network"], "devnet");
    assert_eq!(health["height"], 0);
    assert_eq!(health["tip_hash"], expected_genesis_hex);

    // CORS preflight OPTIONS /
    let cors_resp = http_request(
        electrum_addr,
        "OPTIONS",
        "/",
        &[
            ("Origin", "chrome-extension://scruple-wallet-test"),
            ("Access-Control-Request-Method", "POST"),
            ("Access-Control-Request-Headers", "content-type"),
        ],
        &[],
    )
    .await;
    assert_eq!(cors_resp.status, 200);
    assert_eq!(
        cors_resp
            .headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("*")
    );

    // server.version (positional + named), server.ping, server.features
    let ver = http_rpc_ok(
        electrum_addr,
        1,
        "server.version",
        json!(["scruple-mobile/1.0", "1.0"]),
    )
    .await;
    assert_eq!(ver[1], "1.0");
    assert!(ver[0].as_str().unwrap().starts_with("scruple-electrum/"));

    let ver_named = http_rpc_ok(
        electrum_addr,
        2,
        "server.version",
        json!({"client_name": "scruple-ext", "protocol_version": ["1.0", "1.0"]}),
    )
    .await;
    assert_eq!(ver_named, ver);

    assert_eq!(
        http_rpc_ok(electrum_addr, 3, "server.ping", json!([])).await,
        Value::Null
    );

    let features = http_rpc_ok(electrum_addr, 4, "server.features", json!([])).await;
    assert_eq!(features["network"], "devnet");
    assert_eq!(features["genesis_hash"], expected_genesis_hex);
    assert_eq!(features["hash_function"], "blake3");
    assert_eq!(
        features["coinbase_maturity"],
        devnet_params.coinbase_maturity
    );
    assert_eq!(features["block_reward"], BLOCK_REWARD);
    assert_eq!(features["dust_floor"], DUST_FLOOR);
    assert_eq!(features["min_relay_fee_per_byte"], MIN_RELAY_FEE_PER_BYTE);
    assert_eq!(features["max_batch_size"], 50);
    assert_eq!(features["max_subscriptions"], 100);

    // JSON-RPC 2.0 batching (two requests + one notification -> 2 responses)
    let batch_req = json!([
        {"jsonrpc": "2.0", "id": 10, "method": "server.ping", "params": []},
        {"jsonrpc": "2.0", "method": "server.ping", "params": []},
        {"jsonrpc": "2.0", "id": 11, "method": "blockchain.block.header", "params": [0]}
    ]);
    let (batch_status, _, batch_val) = http_rpc(electrum_addr, &batch_req).await;
    assert_eq!(batch_status, 200);
    let batch_arr = batch_val.as_array().expect("batch array response");
    assert_eq!(batch_arr.len(), 2);
    assert_eq!(batch_arr[0]["id"], 10);
    assert_eq!(batch_arr[0]["result"], Value::Null);
    assert_eq!(batch_arr[1]["id"], 11);
    assert_eq!(batch_arr[1]["result"]["hash"], expected_genesis_hex);

    // Subscription method over HTTP MUST be rejected with -32600.
    let (_, _, sub_err) = http_rpc(
        electrum_addr,
        &json!({"jsonrpc":"2.0","id":12,"method":"blockchain.headers.subscribe","params":[]}),
    )
    .await;
    assert_eq!(sub_err["error"]["code"], rpc_code::INVALID_REQUEST);

    // Mainnet Bech32m address on devnet server MUST be rejected with -32006.
    let mainnet_addr =
        format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &[0x99; 32]);
    let (_, _, net_err) = http_rpc(
        electrum_addr,
        &json!({"jsonrpc":"2.0","id":13,"method":"blockchain.address.get_balance","params":[mainnet_addr]}),
    )
    .await;
    assert_eq!(net_err["error"]["code"], rpc_code::INVALID_ADDRESS);

    // GET /metrics
    let metrics_resp = http_request(electrum_addr, "GET", "/metrics", &[], &[]).await;
    assert_eq!(metrics_resp.status, 200);
    assert!(metrics_resp
        .headers
        .get("content-type")
        .is_some_and(|v| v.starts_with("text/plain; version=0.0.4")));
    let metrics_text = String::from_utf8(metrics_resp.body).expect("UTF-8 metrics");
    assert!(metrics_text.contains("scruple_electrum_height 0"));
    assert!(metrics_text.contains("scruple_electrum_synced 1"));
    assert!(metrics_text.contains("scruple_electrum_requests_total{method=\"server.features\"} 1"));
    assert!(metrics_text.contains("scruple_electrum_sync_errors_total 0"));

    // =========================================================================
    // PHASE 2: Real SQIsign keys, WS subscriptions, mine 3 real devnet blocks
    // =========================================================================
    let (alice_pk, alice_sk) = generate_keypair_from_seed([0x11; 32]);
    let (bob_pk, _bob_sk) = generate_keypair_from_seed([0x22; 32]);
    let (charlie_pk, _charlie_sk) = generate_keypair_from_seed([0x33; 32]);
    let (dave_pk, _dave_sk) = generate_keypair_from_seed([0x44; 32]);

    let alice_hash = address_hash_from_pubkey(&alice_pk);
    let bob_hash = address_hash_from_pubkey(&bob_pk);
    let charlie_hash = address_hash_from_pubkey(&charlie_pk);
    let dave_hash = address_hash_from_pubkey(&dave_pk);

    let alice_hex = hex::encode(alice_hash);
    let bob_hex = hex::encode(bob_hash);
    let dave_hex = hex::encode(dave_hash);
    let alice_b32 = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &alice_hash);

    let mut ws = TestWsClient::connect(electrum_addr, "/ws").await;

    let init_tip = ws
        .rpc_ok(100, "blockchain.headers.subscribe", json!([]))
        .await;
    assert_eq!(init_tip["height"], 0);
    assert_eq!(init_tip["hash"], expected_genesis_hex);

    // Subscribe Alice via Bech32m `dxsl1...` and Bob via canonical 64-hex `addr_hash`.
    assert_eq!(
        ws.rpc_ok(101, "blockchain.address.subscribe", json!([alice_b32]))
            .await,
        Value::Null
    );
    assert_eq!(
        ws.rpc_ok(102, "blockchain.address.subscribe", json!([bob_hex]))
            .await,
        Value::Null
    );

    // Mine 3 real devnet blocks paying coinbase to Alice (heights 1, 2, 3).
    let mut mined_blocks = Vec::new();
    for expected_h in 1..=3u64 {
        let (blk, h, _hashes) = node_ctx
            .chain
            .lock()
            .unwrap()
            .mine_one_block(alice_hash, &mut pow)
            .expect("mine devnet block");
        assert_eq!(h, expected_h);
        mined_blocks.push(blk);
    }
    let block3_hash_hex = hex::encode(mined_blocks[2].header.block_hash());

    // WS MUST push live tip header notification for height 3 AND live status notification for Alice!
    let tip_notif = ws
        .wait_for_notification(Duration::from_secs(10), |v| {
            v["method"] == "blockchain.headers.subscribe"
                && v["params"][0]["height"].as_u64() == Some(3)
        })
        .await;
    assert_eq!(tip_notif["params"][0]["hash"], block3_hash_hex);
    assert_eq!(tip_notif["params"][0]["hex"].as_str().unwrap().len(), 170);

    let expected_alice_status_h3 = compute_status_hash(&[
        StatusHistoryItem {
            txid: mined_blocks[0].transactions[0].txid(),
            height: 1,
        },
        StatusHistoryItem {
            txid: mined_blocks[1].transactions[0].txid(),
            height: 2,
        },
        StatusHistoryItem {
            txid: mined_blocks[2].transactions[0].txid(),
            height: 3,
        },
    ])
    .unwrap();

    let alice_notif = ws
        .wait_for_notification(Duration::from_secs(10), |v| {
            v["method"] == "blockchain.address.subscribe"
                && v["params"][0] == alice_hex
                && v["params"][1] == expected_alice_status_h3
        })
        .await;
    assert_eq!(alice_notif["params"][0], alice_hex);
    assert_eq!(alice_notif["params"][1], expected_alice_status_h3);

    // Check blockchain.block.headers chunk
    let hdr_chunk = http_rpc_ok(
        electrum_addr,
        20,
        "blockchain.block.headers",
        json!([0, 10]),
    )
    .await;
    assert_eq!(hdr_chunk["count"], 4);
    assert_eq!(hdr_chunk["max"], 2000);
    assert_eq!(hdr_chunk["hex"].as_str().unwrap().len(), 4 * 170);
    assert_eq!(hdr_chunk["headers"].as_array().unwrap().len(), 4);

    // Check Alice's confirmed mature (blocks 1 & 2) vs immature (block 3) balance
    let alice_bal = http_rpc_ok(
        electrum_addr,
        21,
        "blockchain.address.get_balance",
        json!([alice_b32]),
    )
    .await;
    assert_eq!(alice_bal["confirmed"], 3 * BLOCK_REWARD);
    assert_eq!(alice_bal["confirmed_mature"], 2 * BLOCK_REWARD);
    assert_eq!(alice_bal["confirmed_immature"], BLOCK_REWARD);
    assert_eq!(alice_bal["unconfirmed"], 0);

    let alice_utxos = http_rpc_ok(
        electrum_addr,
        22,
        "blockchain.address.listunspent",
        json!([alice_hex]),
    )
    .await;
    let utxo_arr = alice_utxos.as_array().unwrap();
    assert_eq!(utxo_arr.len(), 3);
    assert_eq!(utxo_arr[0]["outpoint"], "1:0:0");
    assert_eq!(utxo_arr[0]["mature"], true);
    assert_eq!(utxo_arr[0]["spent_in_mempool"], false);
    assert_eq!(utxo_arr[1]["outpoint"], "2:0:0");
    assert_eq!(utxo_arr[1]["mature"], true);
    assert_eq!(utxo_arr[2]["outpoint"], "3:0:0");
    assert_eq!(utxo_arr[2]["mature"], false);

    // =========================================================================
    // PHASE 3: Off-node broadcast pre-verification, fast_fluff, mempool, confirm, Merkle
    // =========================================================================
    let op1 = OutPoint {
        height: 1,
        tx_index: 0,
        out_index: 0,
    };
    let utxo1 = Utxo {
        txid: mined_blocks[0].transactions[0].txid(),
        output: Output::new_v1(alice_hash, BLOCK_REWARD),
        is_coinbase: true,
    };
    let op3_immature = OutPoint {
        height: 3,
        tx_index: 0,
        out_index: 0,
    };
    let utxo3_immature = Utxo {
        txid: mined_blocks[2].transactions[0].txid(),
        output: Output::new_v1(alice_hash, BLOCK_REWARD),
        is_coinbase: true,
    };

    // 3a. Reject malformed hex locally.
    let (_, _, bad_hex) = http_rpc(
        electrum_addr,
        &json!({"jsonrpc":"2.0","id":30,"method":"blockchain.transaction.broadcast","params":["zzzz-not-hex"]}),
    )
    .await;
    assert_eq!(bad_hex["error"]["code"], rpc_code::BROADCAST_REJECTED);

    // 3b. Reject dust output locally.
    let dust_tx = sign_single_sig_tx(
        &alice_sk,
        alice_pk,
        &[(op1, utxo1.clone())],
        vec![
            Output::new_v1(bob_hash, DUST_FLOOR - 1),
            Output::new_v1(alice_hash, BLOCK_REWARD - DUST_FLOOR - 1_000),
        ],
    );
    let (_, _, dust_res) = http_rpc(
        electrum_addr,
        &json!({"jsonrpc":"2.0","id":31,"method":"blockchain.transaction.broadcast","params":[hex::encode(dust_tx.to_bytes())]}),
    )
    .await;
    assert_eq!(dust_res["error"]["code"], rpc_code::BROADCAST_REJECTED);

    // 3c. Reject immature coinbase spend locally.
    let immature_tx = sign_single_sig_tx(
        &alice_sk,
        alice_pk,
        &[(op3_immature, utxo3_immature.clone())],
        vec![
            Output::new_v1(bob_hash, 10_000_000),
            Output::new_v1(alice_hash, BLOCK_REWARD - 10_001_000),
        ],
    );
    let (_, _, immature_res) = http_rpc(
        electrum_addr,
        &json!({"jsonrpc":"2.0","id":32,"method":"blockchain.transaction.broadcast","params":[hex::encode(immature_tx.to_bytes())]}),
    )
    .await;
    assert_eq!(immature_res["error"]["code"], rpc_code::BROADCAST_REJECTED);

    // 3d. Reject corrupted SQIsign signature locally.
    let valid_tx1 = sign_single_sig_tx(
        &alice_sk,
        alice_pk,
        &[(op1, utxo1.clone())],
        vec![
            Output::new_v1(bob_hash, 40_000_000),
            Output::new_v1(alice_hash, 59_999_000),
        ],
    );
    let mut bad_sig_tx = valid_tx1.clone();
    if let TxAuth::SingleSig { ref mut sig, .. } = bad_sig_tx.auth[0] {
        sig[0] ^= 0xff;
    }
    let (_, _, bad_sig_res) = http_rpc(
        electrum_addr,
        &json!({"jsonrpc":"2.0","id":33,"method":"blockchain.transaction.broadcast","params":[hex::encode(bad_sig_tx.to_bytes())]}),
    )
    .await;
    assert_eq!(bad_sig_res["error"]["code"], rpc_code::BROADCAST_REJECTED);
    assert_eq!(node_ctx.chain.lock().unwrap().mempool_len(), 0);

    // 3e. Broadcast VALID signed SQIsign tx1 with fast_fluff = true.
    let tx1_bytes = valid_tx1.to_bytes();
    let tx1_hex = hex::encode(&tx1_bytes);
    let tx1_id = valid_tx1.txid();
    let tx1_id_hex = hex::encode(tx1_id);

    let bcast_res = http_rpc_ok(
        electrum_addr,
        34,
        "blockchain.transaction.broadcast",
        json!([tx1_hex, true]),
    )
    .await;
    assert_eq!(bcast_res["txid"], tx1_id_hex);
    assert_eq!(bcast_res["fee"], 1_000);
    assert_eq!(bcast_res["bytes"], tx1_bytes.len());
    assert_eq!(bcast_res["fast_fluff"], true);

    // WS MUST push address status updates for BOTH Alice and Bob when mempool syncs!
    let bob_mempool_status = compute_status_hash(&[StatusHistoryItem {
        txid: tx1_id,
        height: -1,
    }])
    .unwrap();
    let bob_mp_notif = ws
        .wait_for_notification(Duration::from_secs(10), |v| {
            v["method"] == "blockchain.address.subscribe"
                && v["params"][0] == bob_hex
                && v["params"][1] == bob_mempool_status
        })
        .await;
    assert_eq!(bob_mp_notif["params"][1], bob_mempool_status);

    // Verify get_mempool, get_balance (unconfirmed), listunspent (spent_in_mempool),
    // transaction.get (raw + verbose), estimatefee, and mempool.get_fee_histogram.
    let bob_mp = http_rpc_ok(
        electrum_addr,
        35,
        "blockchain.address.get_mempool",
        json!([bob_hex]),
    )
    .await;
    assert_eq!(bob_mp.as_array().unwrap().len(), 1);
    assert_eq!(bob_mp[0]["tx_hash"], tx1_id_hex);
    assert_eq!(bob_mp[0]["height"], -1);
    assert_eq!(bob_mp[0]["fee"], 1_000);
    assert_eq!(bob_mp[0]["net_delta"], 40_000_000);
    assert_eq!(bob_mp[0]["double_spend_detected"], false);

    let alice_bal_mp = http_rpc_ok(
        electrum_addr,
        36,
        "blockchain.address.get_balance",
        json!([alice_hex]),
    )
    .await;
    assert_eq!(alice_bal_mp["confirmed"], 3 * BLOCK_REWARD);
    assert_eq!(alice_bal_mp["unconfirmed"], -40_001_000);

    let bob_bal_mp = http_rpc_ok(
        electrum_addr,
        37,
        "blockchain.address.get_balance",
        json!([bob_hex]),
    )
    .await;
    assert_eq!(bob_bal_mp["confirmed"], 0);
    assert_eq!(bob_bal_mp["unconfirmed"], 40_000_000);

    let alice_utxos_mp = http_rpc_ok(
        electrum_addr,
        38,
        "blockchain.address.listunspent",
        json!([alice_hex]),
    )
    .await;
    assert_eq!(alice_utxos_mp[0]["outpoint"], "1:0:0");
    assert_eq!(alice_utxos_mp[0]["spent_in_mempool"], true);
    assert_eq!(alice_utxos_mp[1]["spent_in_mempool"], false);

    let raw_mp_tx = http_rpc_ok(
        electrum_addr,
        39,
        "blockchain.transaction.get",
        json!([tx1_id_hex, false]),
    )
    .await;
    assert_eq!(raw_mp_tx, tx1_hex);

    let verbose_mp_tx = http_rpc_ok(
        electrum_addr,
        40,
        "blockchain.transaction.get",
        json!({"tx_hash": tx1_id_hex, "verbose": true}),
    )
    .await;
    assert_eq!(verbose_mp_tx["status"], "mempool");
    assert_eq!(verbose_mp_tx["confirmations"], 0);
    assert_eq!(verbose_mp_tx["fee"], 1_000);
    assert_eq!(verbose_mp_tx["double_spend_detected"], false);
    assert_eq!(verbose_mp_tx["inputs"][0]["outpoint"], "1:0:0");
    assert_eq!(verbose_mp_tx["inputs"][0]["amount"], BLOCK_REWARD);
    assert_eq!(verbose_mp_tx["inputs"][0]["address"], alice_b32);
    assert_eq!(verbose_mp_tx["outputs"].as_array().unwrap().len(), 2);

    let est_fee = http_rpc_ok(electrum_addr, 41, "blockchain.estimatefee", json!([1])).await;
    assert!(est_fee.as_f64().unwrap() >= MIN_RELAY_FEE_PER_BYTE as f64);

    let hist = http_rpc_ok(electrum_addr, 42, "mempool.get_fee_histogram", json!([])).await;
    assert!(!hist.as_array().unwrap().is_empty());

    // 3f. Mine block 4 on the real node (confirming tx1!).
    let (block4, h4, _) = node_ctx
        .chain
        .lock()
        .unwrap()
        .mine_one_block(charlie_hash, &mut pow)
        .expect("mine block 4");
    assert_eq!(h4, 4);
    assert!(block4.transactions.iter().any(|t| t.txid() == tx1_id));

    let tip4_notif = ws
        .wait_for_notification(Duration::from_secs(10), |v| {
            v["method"] == "blockchain.headers.subscribe"
                && v["params"][0]["height"].as_u64() == Some(4)
        })
        .await;
    assert_eq!(
        tip4_notif["params"][0]["hash"],
        hex::encode(block4.header.block_hash())
    );

    // Wait for Bob's confirmed status hash notification.
    let bob_conf_status = compute_status_hash(&[StatusHistoryItem {
        txid: tx1_id,
        height: 4,
    }])
    .unwrap();
    ws.wait_for_notification(Duration::from_secs(10), |v| {
        v["method"] == "blockchain.address.subscribe"
            && v["params"][0] == bob_hex
            && v["params"][1] == bob_conf_status
    })
    .await;

    // Verify confirmed balance, listunspent, paginated get_history, and cryptographic Merkle proof!
    let bob_bal_conf = http_rpc_ok(
        electrum_addr,
        43,
        "blockchain.address.get_balance",
        json!([bob_hex]),
    )
    .await;
    assert_eq!(bob_bal_conf["confirmed"], 40_000_000);
    assert_eq!(bob_bal_conf["confirmed_mature"], 40_000_000);
    assert_eq!(bob_bal_conf["confirmed_immature"], 0);
    assert_eq!(bob_bal_conf["unconfirmed"], 0);

    // Paginated history for Alice: 4 txs total (tx1@h4, cb3@h3, cb2@h2, cb1@h1), newest-first.
    let hist_p1 = http_rpc_ok(
        electrum_addr,
        44,
        "blockchain.address.get_history",
        json!([alice_hex, 0, 2]),
    )
    .await;
    assert_eq!(hist_p1["total"], 4);
    assert_eq!(hist_p1["has_more"], true);
    assert_eq!(hist_p1["items"].as_array().unwrap().len(), 2);
    assert_eq!(hist_p1["items"][0]["tx_hash"], tx1_id_hex);
    assert_eq!(hist_p1["items"][0]["height"], 4);
    assert_eq!(hist_p1["items"][0]["net_delta"], -40_001_000);
    assert_eq!(hist_p1["items"][1]["height"], 3);

    let hist_p2 = http_rpc_ok(
        electrum_addr,
        45,
        "blockchain.address.get_history",
        json!({"address": alice_hex, "offset": 2, "limit": 2}),
    )
    .await;
    assert_eq!(hist_p2["total"], 4);
    assert_eq!(hist_p2["has_more"], false);
    assert_eq!(hist_p2["items"][0]["height"], 2);
    assert_eq!(hist_p2["items"][1]["height"], 1);

    // Cryptographic verification of dual-root Merkle proof against block 4 header.merkle_root!
    let merkle_val = http_rpc_ok(
        electrum_addr,
        46,
        "blockchain.transaction.get_merkle",
        json!([tx1_id_hex, 4]),
    )
    .await;
    let proof: MerkleProof = serde_json::from_value(merkle_val).expect("parse MerkleProof");
    assert_eq!(proof.block_height, 4);
    assert_eq!(proof.pos, 1);
    assert!(
        verify_merkle_proof(&tx1_id, &proof, &block4.header.merkle_root),
        "SPV dual-root Merkle proof MUST verify against block 4 header.merkle_root"
    );

    // =========================================================================
    // PHASE 4: Real Ownership-Proven FSS-RBF `blockchain.transaction.bump`
    // =========================================================================
    let op2 = OutPoint {
        height: 2,
        tx_index: 0,
        out_index: 0,
    };
    let utxo2 = Utxo {
        txid: mined_blocks[1].transactions[0].txid(),
        output: Output::new_v1(alice_hash, BLOCK_REWARD),
        is_coinbase: true,
    };

    let tx_low = sign_single_sig_tx(
        &alice_sk,
        alice_pk,
        &[(op2, utxo2.clone())],
        vec![
            Output::new_v1(bob_hash, 20_000_000),
            Output::new_v1(alice_hash, 79_999_000),
        ],
    );
    let tx_low_id = tx_low.txid();
    let tx_low_hex = hex::encode(tx_low_id);

    http_rpc_ok(
        electrum_addr,
        50,
        "blockchain.transaction.broadcast",
        json!([hex::encode(tx_low.to_bytes()), false]),
    )
    .await;

    // Wait until scruple-electrum mirrors tx_low in MempoolState.
    wait_until(Duration::from_secs(10), "tx_low in mempool", || {
        let mp = Arc::clone(&mempool);
        async move { mp.contains_tx(&tx_low_id) }
    })
    .await;

    // Build FSS-RBF replacement shrinking Alice's own change output by 4,000 grains (fee 1,000 -> 5,000).
    let tx_high = sign_single_sig_tx(
        &alice_sk,
        alice_pk,
        &[(op2, utxo2.clone())],
        vec![
            Output::new_v1(bob_hash, 20_000_000),
            Output::new_v1(alice_hash, 79_995_000),
        ],
    );
    let tx_high_id = tx_high.txid();
    let tx_high_hex = hex::encode(tx_high_id);

    // 4a. Missing shrink proof MUST be rejected locally (-32002) without replacing tx_low!
    let unauth_bump = TxBump {
        tx: tx_high.clone(),
        shrink_proofs: vec![],
    };
    let (_, _, unauth_bump_res) = http_rpc(
        electrum_addr,
        &json!({"jsonrpc":"2.0","id":51,"method":"blockchain.transaction.bump","params":[hex::encode(unauth_bump.to_bytes())]}),
    )
    .await;
    assert_eq!(
        unauth_bump_res["error"]["code"],
        rpc_code::BROADCAST_REJECTED
    );

    // 4b. Valid Ownership-Proven FSS-RBF TxBump with Alice's SQIsign shrink proof succeeds!
    let shrink_digest = rbf_shrink_sighash(&tx_low_id, &tx_high_id);
    let shrink_sig = sign_message(&alice_sk, &shrink_digest).expect("sign RBF shrink proof");
    let valid_bump = TxBump {
        tx: tx_high.clone(),
        shrink_proofs: vec![RbfShrinkProof {
            old_txid: tx_low_id,
            auth: TxAuth::single_sig(alice_pk, shrink_sig),
        }],
    };
    let bump_res = http_rpc_ok(
        electrum_addr,
        52,
        "blockchain.transaction.bump",
        json!([hex::encode(valid_bump.to_bytes())]),
    )
    .await;
    assert_eq!(bump_res["txid"], tx_high_hex);
    assert_eq!(bump_res["fee"], 5_000);
    assert_eq!(bump_res["replaced_txids"], json!([tx_low_hex]));

    // Wait for mempool mirror to reflect replacement (tx_high present, tx_low evicted).
    wait_until(
        Duration::from_secs(10),
        "tx_high replaces tx_low in mempool",
        || {
            let mp = Arc::clone(&mempool);
            async move { mp.contains_tx(&tx_high_id) && !mp.contains_tx(&tx_low_id) }
        },
    )
    .await;

    // Mine block 5 and confirm tx_high!
    let (block5, h5, _) = node_ctx
        .chain
        .lock()
        .unwrap()
        .mine_one_block(charlie_hash, &mut pow)
        .expect("mine block 5");
    assert_eq!(h5, 5);
    assert!(block5.transactions.iter().any(|t| t.txid() == tx_high_id));

    ws.wait_for_notification(Duration::from_secs(10), |v| {
        v["method"] == "blockchain.headers.subscribe"
            && v["params"][0]["height"].as_u64() == Some(5)
    })
    .await;

    let tx_high_verbose = http_rpc_ok(
        electrum_addr,
        53,
        "blockchain.transaction.get",
        json!([tx_high_hex, true]),
    )
    .await;
    assert_eq!(tx_high_verbose["status"], "confirmed");
    assert_eq!(tx_high_verbose["block_height"], 5);
    assert_eq!(tx_high_verbose["fee"], 5_000);

    // =========================================================================
    // PHASE 5: Real 0-Conf Double-Spend Proof (DSProof) + WS push notification
    // =========================================================================
    let init_dsproofs = ws
        .rpc_ok(103, "blockchain.dsproof.subscribe", json!([]))
        .await;
    assert_eq!(init_dsproofs, json!([]));

    // Height-3 coinbase (3:0:0) is now mature at tip height 5 (5 + 1 >= 3 + 2).
    let tx_ds_orig = sign_single_sig_tx(
        &alice_sk,
        alice_pk,
        &[(op3_immature, utxo3_immature.clone())],
        vec![
            Output::new_v1(bob_hash, 10_000_000),
            Output::new_v1(alice_hash, 89_999_000),
        ],
    );
    let tx_ds_orig_id = tx_ds_orig.txid();
    let tx_ds_orig_hex = hex::encode(tx_ds_orig_id);

    http_rpc_ok(
        electrum_addr,
        60,
        "blockchain.transaction.broadcast",
        json!([hex::encode(tx_ds_orig.to_bytes()), true]),
    )
    .await;

    wait_until(Duration::from_secs(10), "tx_ds_orig in mempool", || {
        let mp = Arc::clone(&mempool);
        async move { mp.contains_tx(&tx_ds_orig_id) }
    })
    .await;

    // Broadcast a valid-sig conflicting unauthorized double-spend of 3:0:0 paying Charlie instead!
    let tx_ds_conflict = sign_single_sig_tx(
        &alice_sk,
        alice_pk,
        &[(op3_immature, utxo3_immature)],
        vec![
            Output::new_v1(charlie_hash, 10_000_000),
            Output::new_v1(alice_hash, 89_998_000),
        ],
    );
    let tx_ds_conflict_hex = hex::encode(tx_ds_conflict.txid());

    let (_, _, ds_err) = http_rpc(
        electrum_addr,
        &json!({
            "jsonrpc": "2.0",
            "id": 61,
            "method": "blockchain.transaction.broadcast",
            "params": [hex::encode(tx_ds_conflict.to_bytes()), false]
        }),
    )
    .await;
    assert_eq!(ds_err["error"]["code"], rpc_code::BROADCAST_REJECTED);

    // WS MUST push live `blockchain.dsproof.subscribe` fraud proof notification!
    let dsp_notif = ws
        .wait_for_notification(Duration::from_secs(10), |v| {
            v["method"] == "blockchain.dsproof.subscribe" && v["params"][0]["outpoint"] == "3:0:0"
        })
        .await;
    assert_eq!(dsp_notif["params"][0]["original_txid"], tx_ds_orig_hex);
    assert_eq!(
        dsp_notif["params"][0]["conflicting_txid"],
        tx_ds_conflict_hex
    );

    // Verify `blockchain.dsproof.list` and `double_spend_detected: true` on mempool + tx.get.
    let dsp_list = http_rpc_ok(electrum_addr, 62, "blockchain.dsproof.list", json!([])).await;
    assert_eq!(dsp_list.as_array().unwrap().len(), 1);
    assert_eq!(dsp_list[0]["outpoint"], "3:0:0");
    assert_eq!(dsp_list[0]["original_txid"], tx_ds_orig_hex);
    assert_eq!(dsp_list[0]["conflicting_txid"], tx_ds_conflict_hex);

    let bob_mp_ds = http_rpc_ok(
        electrum_addr,
        63,
        "blockchain.address.get_mempool",
        json!([bob_hex]),
    )
    .await;
    assert_eq!(bob_mp_ds[0]["tx_hash"], tx_ds_orig_hex);
    assert_eq!(bob_mp_ds[0]["double_spend_detected"], true);

    let tx_ds_verbose = http_rpc_ok(
        electrum_addr,
        64,
        "blockchain.transaction.get",
        json!([tx_ds_orig_hex, true]),
    )
    .await;
    assert_eq!(tx_ds_verbose["double_spend_detected"], true);

    // =========================================================================
    // PHASE 6: Real Multi-Block Chain Reorg on the Real Scruple Node over WS!
    // =========================================================================
    // Subscribe Dave before triggering a competing heavier fork branching from height 3.
    assert_eq!(
        ws.rpc_ok(104, "blockchain.address.subscribe", json!([dave_hex]))
            .await,
        Value::Null
    );

    // Build a competing branch from height 3 (blocks 4', 5', 6', ... until heavier than tip 5).
    let mut fork_chain = ChainState::new_in_memory(devnet_params);
    for blk in &mined_blocks {
        fork_chain
            .add_block(blk.clone(), &mut pow)
            .expect("replay common prefix 1..=3 on fork chain");
    }

    let mut fork_blocks = Vec::new();
    let mut fork_tip_height = 3u64;
    let mut became_tip = false;
    for _ in 0..5 {
        let (fblk, fh, _) = fork_chain
            .mine_one_block(dave_hash, &mut pow)
            .expect("mine competing fork block");
        fork_blocks.push(fblk.clone());
        let (accepted_h, is_new_tip) = node_ctx
            .chain
            .lock()
            .unwrap()
            .add_block(fblk, &mut pow)
            .expect("submit competing fork block to real node");
        assert_eq!(accepted_h, fh);
        fork_tip_height = accepted_h;
        if is_new_tip {
            became_tip = true;
            break;
        }
    }
    assert!(
        became_tip && fork_tip_height >= 6,
        "competing fork must trigger real node reorg (tip_height={fork_tip_height})"
    );
    let expected_fork_tip_hex = hex::encode(fork_blocks.last().unwrap().header.block_hash());
    let expected_fork_b4_hex = hex::encode(fork_blocks[0].header.block_hash());
    assert_ne!(
        expected_fork_b4_hex,
        hex::encode(block4.header.block_hash()),
        "fork block 4 must differ from rolled-back block 4"
    );

    // WS MUST push live tip header for the new fork tip AND updated address statuses!
    let reorg_tip_notif = ws
        .wait_for_notification(Duration::from_secs(10), |v| {
            v["method"] == "blockchain.headers.subscribe"
                && v["params"][0]["height"].as_u64() == Some(fork_tip_height)
                && v["params"][0]["hash"] == expected_fork_tip_hex
        })
        .await;
    assert_eq!(reorg_tip_notif["params"][0]["hash"], expected_fork_tip_hex);

    // Dave's address status MUST transition from null -> non-null via live WS push!
    let dave_notif = ws
        .wait_for_notification(Duration::from_secs(10), |v| {
            v["method"] == "blockchain.address.subscribe"
                && v["params"][0] == dave_hex
                && v["params"][1].is_string()
        })
        .await;
    assert_eq!(dave_notif["params"][1].as_str().unwrap().len(), 64);

    // Verify rolled-back block 4 was replaced by fork block 4' and Dave received all fork coinbases.
    let hdr4 = http_rpc_ok(electrum_addr, 70, "blockchain.block.header", json!([4])).await;
    assert_eq!(hdr4["hash"], expected_fork_b4_hex);

    let dave_bal = http_rpc_ok(
        electrum_addr,
        71,
        "blockchain.address.get_balance",
        json!([dave_hex]),
    )
    .await;
    assert_eq!(
        dave_bal["confirmed"],
        (fork_blocks.len() as u64) * BLOCK_REWARD
    );
    assert!(sync_engine.status().reorg_count >= 1);

    // Verify unsubscribe works cleanly (true first time, false second time).
    assert_eq!(
        ws.rpc_ok(105, "blockchain.address.unsubscribe", json!([dave_hex]))
            .await,
        json!(true)
    );
    assert_eq!(
        ws.rpc_ok(106, "blockchain.address.unsubscribe", json!([dave_hex]))
            .await,
        json!(false)
    );

    // Verify /health and /metrics reflect synced tip height and real request counters.
    let final_health = wait_for_health_ok(electrum_addr, fork_tip_height).await;
    assert_eq!(final_health["tip_hash"], expected_fork_tip_hex);
    assert_eq!(
        parse_hash32_hex(final_health["tip_hash"].as_str().unwrap()).unwrap(),
        fork_blocks.last().unwrap().header.block_hash()
    );

    // =========================================================================
    // PHASE 7: Graceful Shutdown
    // =========================================================================
    drop(ws);
    let _ = shutdown_tx.send(true);
    timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server shutdown timed out")
        .expect("server task panicked")
        .expect("server exited cleanly");
    timeout(Duration::from_secs(5), sync_task)
        .await
        .expect("sync engine shutdown timed out")
        .expect("sync task panicked");
    node_ctx.shutdown();
}

// ---------------------------------------------------------------------------
// Integration Test 2: HTTP 429 Rate Limiting, X-Forwarded-For Trust, & Sync Error Metrics
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_rate_limiting_trust_proxy_and_sync_error_metrics() {
    // Point at a guaranteed-unreachable local port so SyncEngine records real sync errors.
    let unused_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_node_addr = unused_listener.local_addr().unwrap();
    drop(unused_listener);

    let electrum_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let electrum_addr = electrum_listener.local_addr().unwrap();

    let cfg = Config {
        network: Network::Devnet,
        listen: electrum_addr,
        node_rpc: Some(dead_node_addr.to_string()),
        poll_interval_ms: 60,
        rpc_timeout_secs: 1,
        rate_limit_rps: 0.2,
        rate_limit_burst: 2,
        trust_proxy: false,
        ..Config::default()
    };

    let store = Arc::new(IndexStore::open_in_memory().expect("in-memory store"));
    let rpc: Arc<dyn NodeRpc> =
        Arc::new(ScrupleRpcClient::from_config(&cfg).expect("init RPC client"));
    let mempool = Arc::new(MempoolState::new());
    let events = EventBus::new(32);
    let rate_limiter = Arc::new(RateLimiter::new(&cfg));
    let metrics = Arc::new(Metrics::new());
    let sync = Arc::new(SyncEngine::new(
        Arc::clone(&rpc),
        Arc::clone(&store),
        Arc::clone(&mempool),
        events.clone(),
        cfg.clone(),
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sync_task = tokio::spawn(Arc::clone(&sync).run(shutdown_rx.clone()));
    let state = AppState {
        config: Arc::new(cfg),
        rpc,
        store,
        mempool,
        sync: Arc::clone(&sync),
        events,
        rate_limiter,
        metrics,
    };
    let server_task = tokio::spawn(server::serve_with_listener(
        electrum_listener,
        state,
        shutdown_rx,
    ));

    let ping_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server.ping",
        "params": []
    }))
    .unwrap();

    // First 2 requests consume burst=2 and succeed.
    for _ in 0..2 {
        let resp = http_request(
            electrum_addr,
            "POST",
            "/",
            &[("Content-Type", "application/json")],
            &ping_body,
        )
        .await;
        assert_eq!(resp.status, 200);
    }

    // 3rd request MUST return HTTP 429 + Retry-After + JSON-RPC error -32003.
    // Also attach a spoofed X-Forwarded-For header to prove it is IGNORED when trust_proxy=false.
    let resp_429 = http_request(
        electrum_addr,
        "POST",
        "/",
        &[
            ("Content-Type", "application/json"),
            ("X-Forwarded-For", "203.0.113.99"),
        ],
        &ping_body,
    )
    .await;
    assert_eq!(resp_429.status, 429);
    let retry_after: u64 = resp_429
        .headers
        .get("retry-after")
        .expect("Retry-After header on 429")
        .parse()
        .expect("numeric Retry-After");
    assert!(retry_after >= 1);
    let err_json: Value = serde_json::from_slice(&resp_429.body).expect("429 JSON body");
    assert_eq!(err_json["error"]["code"], rpc_code::RATE_LIMITED);

    // Wait for SyncEngine to record at least one upstream error and verify /health + /metrics.
    wait_until(Duration::from_secs(5), "sync error recorded", || {
        let s = Arc::clone(&sync);
        async move { s.total_errors() >= 1 }
    })
    .await;

    let health_resp = http_request(electrum_addr, "GET", "/health", &[], &[]).await;
    assert_eq!(health_resp.status, 503);
    let health_json: Value = serde_json::from_slice(&health_resp.body).unwrap();
    assert_eq!(health_json["status"], "degraded");

    let metrics_resp = http_request(electrum_addr, "GET", "/metrics", &[], &[]).await;
    assert_eq!(metrics_resp.status, 200);
    let metrics_text = String::from_utf8(metrics_resp.body).unwrap();
    assert!(metrics_text.contains("scruple_electrum_rate_limited_total 1"));
    assert!(
        !metrics_text.contains("scruple_electrum_sync_errors_total 0\n"),
        "expected non-zero scruple_electrum_sync_errors_total in /metrics:\n{metrics_text}"
    );

    let _ = shutdown_tx.send(true);
    let _ = timeout(Duration::from_secs(5), server_task).await;
    let _ = timeout(Duration::from_secs(5), sync_task).await;
}
