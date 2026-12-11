# scruple-electrum

[![CI](https://github.com/scruple-money/scruple-electrum/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/scruple-money/scruple-electrum/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org/)
[![Release](https://img.shields.io/github/v/release/scruple-money/scruple-electrum)](https://github.com/scruple-money/scruple-electrum/releases)

A pure-Rust, production-grade **Electrum indexer and JSON-RPC 2.0 / WebSocket server** for **[Scruple (XSL / ℈)](https://scruple.money)** mobile wallets (iOS / Android) and browser extensions.

[Protocol Specification](./PROTOCOL.md) · [Production Deployment](./deploy/) · [Contributing](./CONTRIBUTING.md) · [Security Policy](./SECURITY.md) · [Changelog](./CHANGELOG.md)

Built directly on Scruple's native cryptographic primitives (**SQIsign Round-3**, **BLAKE3**, **compact positional `OutPoint`s**, **dual-root Merkle trees**, **Ownership-Proven FSS-RBF**, and **0-conf DSProofs**), `scruple-electrum` maintains an independent `redb` ACID index so your full node stays isolated behind `127.0.0.1` while serving thousands of light wallets at sub-millisecond latency.

---

## Architecture

```text
  Mobile Wallets (iOS/Android)      Browser Extensions / Web Wallets
               \                                  /
                \  wss://electrum.example/ws     /  https://electrum.example/
                 v                              v
        +------------------------------------------------+
        |         Caddy / Reverse Proxy (TLS)            |
        |   Auto HTTPS, X-Forwarded-For, /metrics ACL    |
        +-----------------------+------------------------+
                                | http://127.0.0.1:50001
                                v
        +------------------------------------------------+
        |               scruple-electrum                 |
        |  - Axum HTTP + WebSocket JSON-RPC 2.0 Server   |
        |  - Per-IP Rate Limits & Broadcast Pre-Verify   |
        |    (off-node SQIsign sig verification!)        |
        |  - Persistent ACID Index (redb: index.redb)    |
        |  - Live Mempool, Fee Histogram & DSProof Cache |
        +-----------------------+------------------------+
                                | http://127.0.0.1:18332 (.cookie auth)
                                v
        +------------------------------------------------+
        |           Local Scruple Full Node              |
        |         (scruple --network mainnet)            |
        +------------------------------------------------+
```

---

## Features

- **Zero-modification full node integration**: Connects to an unmodified local `scruple` node over HTTP JSON-RPC with automatic `.cookie` reload on node restarts.
- **Sub-millisecond persistent `redb` ACID index**: Indexes headers, UTXOs, per-address UTXO sets, paginated newest-first address history, transaction metadata/raw bytes, dual-root Merkle proofs, and per-block undo logs for atomic multi-block reorg rollback.
- **Fast HD wallet sync**: Deterministic BLAKE3 status hashes (`scruple-electrum-status-v1`) let mobile wallets check 100+ derived addresses in a single WebSocket batch.
- **Full Scruple feature parity**:
  - Single-sig (`v1`, `xsl1p...`) and native M-of-N multisig (`v2`, `xsl1z...`) addresses, plus raw 64-hex `addr_hash` and legacy `xsl1:`/`xsl2:` inputs.
  - Mature vs. immature coinbase balance breakdown and `spent_in_mempool` UTXO flags.
  - SPV dual-root Merkle proofs (`tx_branch` + `wt_root`) verifiable against 85-byte Scruple headers.
  - Ownership-Proven FSS-RBF fee bumping (`blockchain.transaction.bump`) and Dandelion++ `fast_fluff` broadcasting.
  - Real-time 0-conf double-spend fraud proof alerts (`blockchain.dsproof.subscribe`).
- **Hardened for public internet exposure**:
  - Off-node SQIsign signature, UTXO, dust, and standardness pre-verification before forwarding transactions to the Scruple node.
  - Separate per-IP token-bucket rate limits for general queries vs. transaction broadcasts/bumps.
  - Bounded connection counts, bounded per-connection subscriptions, bounded JSON-RPC batch sizes, bounded WebSocket outbound queues (slow clients cannot OOM the server), and Prometheus `/metrics`.

---

## Protocol Specification

See **[PROTOCOL.md](./PROTOCOL.md)** for the complete JSON-RPC 2.0 wire specification, status-hash algorithm, SPV dual-root Merkle proof verification steps, method reference, and error codes.

---

## Building from Source

Requires **Rust 1.88+** (edition 2021) and a C/C++ build toolchain (`cmake`, `g++` or `clang`, `pkg-config`) to compile `scruple`'s native `randomx-rs` and `sqisign-rs` bindings. No sibling `scruple` checkout is required — `Cargo.toml` fetches the pinned `scruple` release tag directly from GitHub:

```bash
git clone https://github.com/scruple-money/scruple-electrum.git
cd scruple-electrum
cargo build --release
```

The release binary is produced at `target/release/scruple-electrum` (LTO + stripped).

### Building with Docker

```bash
docker build -f deploy/Dockerfile -t scruple-electrum:latest .
```

---

## Quick Start

1. Start your local Scruple node (unpruned recommended for full historical indexing):

```bash
scruple node --network mainnet --data-dir /var/lib/scruple
```

2. Start `scruple-electrum` pointing at the local node:

```bash
./target/release/scruple-electrum \
  --network mainnet \
  --listen 127.0.0.1:50001 \
  --node-rpc 127.0.0.1:18332 \
  --node-data-dir /var/lib/scruple \
  --data-dir /var/lib/scruple-electrum
```

3. Verify health and query the server:

```bash
# Readiness / sync status
curl -s http://127.0.0.1:50001/health | jq .

# JSON-RPC 2.0 over HTTP POST /
curl -s http://127.0.0.1:50001/ \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"server.features","params":[]}' | jq .

# Prometheus metrics
curl -s http://127.0.0.1:50001/metrics
```

---

## CLI & Environment Configuration

Every CLI flag can also be set via environment variable (CLI flags take precedence):

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--network` | `SCRUPLE_ELECTRUM_NETWORK` | `mainnet` | Active network (`mainnet`, `testnet`, `devnet`) |
| `--listen` | `SCRUPLE_ELECTRUM_LISTEN` | `127.0.0.1:50001` | HTTP/WebSocket bind address |
| `--node-rpc` | `SCRUPLE_ELECTRUM_NODE_RPC` | `127.0.0.1:18332` (`28332` testnet) | Upstream Scruple node JSON-RPC endpoint |
| `--node-data-dir` | `SCRUPLE_ELECTRUM_NODE_DATA_DIR` | *(none)* | Scruple node data dir for auto-reloading `.cookie` |
| `--node-cookie` | `SCRUPLE_ELECTRUM_NODE_COOKIE` | *(none)* | Explicit `.cookie` path or literal token (also checks `$SCRUPLE_RPC_TOKEN`) |
| `--data-dir` | `SCRUPLE_ELECTRUM_DATA_DIR` | `./data-electrum` | Directory for persistent `index.redb` |
| `--poll-interval-ms` | `SCRUPLE_ELECTRUM_POLL_INTERVAL_MS` | `1000` | Node sync/mempool poll interval (min `50` ms) |
| `--rpc-timeout-secs` | `SCRUPLE_ELECTRUM_RPC_TIMEOUT_SECS` | `15` | Timeout for upstream node RPC calls |
| `--max-connections` | `SCRUPLE_ELECTRUM_MAX_CONNECTIONS` | `2048` | Global concurrent connection cap |
| `--max-conns-per-ip` | `SCRUPLE_ELECTRUM_MAX_CONNS_PER_IP` | `32` | Max concurrent WebSocket connections per client IP |
| `--max-subs-per-conn` | `SCRUPLE_ELECTRUM_MAX_SUBS_PER_CONN` | `1000` | Max active subscriptions per WebSocket connection |
| `--max-batch-size` | `SCRUPLE_ELECTRUM_MAX_BATCH_SIZE` | `100` | Max JSON-RPC requests in a single batch array |
| `--max-request-bytes` | `SCRUPLE_ELECTRUM_MAX_REQUEST_BYTES` | `1048576` | Max HTTP body / WebSocket message size (bytes) |
| `--rate-limit-rps` | `SCRUPLE_ELECTRUM_RATE_LIMIT_RPS` | `50.0` | Sustained per-IP JSON-RPC requests/sec |
| `--rate-limit-burst` | `SCRUPLE_ELECTRUM_RATE_LIMIT_BURST` | `100` | Per-IP JSON-RPC token bucket burst |
| `--broadcast-rps` | `SCRUPLE_ELECTRUM_BROADCAST_RPS` | `2.0` | Sustained per-IP `broadcast` / `bump` requests/sec |
| `--broadcast-burst` | `SCRUPLE_ELECTRUM_BROADCAST_BURST` | `5` | Per-IP `broadcast` / `bump` burst |
| `--trust-proxy` | `SCRUPLE_ELECTRUM_TRUST_PROXY` | `false` | Trust `X-Forwarded-For` / `X-Real-IP` from reverse proxy |
| `--cors-origin` | `SCRUPLE_ELECTRUM_CORS_ORIGIN` | `*` | Allowed CORS origins (`*` or comma-separated list) |
| `--log-level` | `SCRUPLE_ELECTRUM_LOG_LEVEL` | `info` | `tracing` log filter (e.g. `info`, `scruple_electrum=debug`) |
| `--server-banner` | `SCRUPLE_ELECTRUM_BANNER` | `scruple-electrum` | Human-readable server banner |

---

## Production Deployment

Ready-to-use deployment templates live in **[deploy/](./deploy/)**:

- **[deploy/Caddyfile](./deploy/Caddyfile)** — Automatic TLS (`wss://` + `https://`), `X-Forwarded-For` forwarding, security headers, and `/metrics` restricted to localhost/private subnets.
- **[deploy/scruple-electrum.service](./deploy/scruple-electrum.service)** — Hardened `systemd` unit (`ProtectSystem=strict`, `NoNewPrivileges=true`, `PrivateTmp=true`, `LimitNOFILE=65536`).
- **[deploy/Dockerfile](./deploy/Dockerfile)** & **[deploy/docker-compose.yml](./deploy/docker-compose.yml)** — Multi-stage non-root container build and stack example.

### Security Model & Operations Notes

1. **Always terminate TLS in front of `scruple-electrum`** (Caddy/nginx) and keep `--listen 127.0.0.1:50001`. Only enable `--trust-proxy` when `--listen` is bound to loopback or a firewalled private interface behind your reverse proxy.
2. **Keep Scruple node RPC bound to `127.0.0.1`** with mode `0600` `.cookie` permissions. `scruple-electrum` automatically reloads `.cookie` on HTTP 401 when the node restarts.
3. **Restrict `/metrics`**: The sample `Caddyfile` denies public internet access to `/metrics` so Prometheus can scrape it privately without exposing operational telemetry.
4. **Broadcast DoS isolation**: Invalid or malformed transactions/bumps are rejected inside `scruple-electrum` (including full SQIsign verification in `spawn_blocking` worker threads) before touching the Scruple node's lock or mempool.

---

## Testing & Verification

```bash
# Run all unit tests + live in-process Scruple devnet integration tests
cargo test

# Lint & formatting checks (matches CI)
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
```

---

## Contributing, Security & Changelog

- **Contributing:** See [CONTRIBUTING.md](./CONTRIBUTING.md) and our [Code of Conduct](./CODE_OF_CONDUCT.md).
- **Security:** Please report vulnerabilities privately via GitHub Security Advisories — see [SECURITY.md](./SECURITY.md).
- **Changelog:** Release history and notable changes are tracked in [CHANGELOG.md](./CHANGELOG.md).

---

## License

[MIT](./LICENSE)
