# Changelog

All notable changes to **`scruple-electrum`** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-11

Initial public open-source release of `scruple-electrum`, a pure-Rust Electrum indexer and JSON-RPC 2.0 / WebSocket server for **[Scruple (`XSL` / `℈`)](https://scruple.money)** mobile wallets and browser extensions.

### Added
- **Normative Wire Specification (`PROTOCOL.md`):**
  - Complete Scruple Electrum Protocol v1.0 specification covering HTTP (`POST /`), WebSocket (`GET /ws`), JSON-RPC 2.0 batching, `/health` readiness, Prometheus `/metrics`, deterministic BLAKE3 address status hashes (`scruple-electrum-status-v1`), SPV dual-root Merkle proof verification, Ownership-Proven FSS-RBF bumps, and 0-conf DSProof alerts.
- **Persistent ACID `redb` Indexer (`src/store.rs`, `src/sync.rs`):**
  - Indexes 85-byte Scruple headers, active UTXOs, per-address UTXO sets, newest-first paginated address history, raw transactions, dual-root Merkle branches, and per-block undo logs for atomic multi-block reorganization rollback.
  - Zero-modification upstream integration with `scruple` (`v0.0.6`) over `.cookie`-authenticated HTTP JSON-RPC with automatic `.cookie` reload on HTTP 401.
- **Full Scruple Protocol Parity (`src/types.rs`, `src/protocol.rs`, `src/mempool.rs`):**
  - Supports v1 single-sig (`xsl1p...`), v2 native M-of-N multisig (`xsl1z...`), raw 64-hex `addr_hash`, and legacy `xsl1:`/`xsl2:` address formats with strict network validation (`mainnet`, `testnet`, `devnet`).
  - Confirmed mature vs. immature coinbase balances, `spent_in_mempool` UTXO flags, live mempool fee histograms, Dandelion++ `fast_fluff` broadcasting, `blockchain.transaction.bump` (FSS-RBF), and real-time WebSocket subscriptions (`headers`, `address`, `dsproof`).
- **End-to-End Integration Test Suite (`tests/integration.rs`):**
  - 36 automated unit and live in-process `scruple` devnet integration tests verifying HTTP/WebSocket JSON-RPC, batching, SPV Merkle proofs, subscriptions, RBF fee bumps, multi-block reorgs, broadcast pre-verification, rate limiting, and `.cookie` reload.

### Security
- **Public Internet Hardening (`src/server.rs`, `src/ratelimit.rs`, `src/mempool.rs`):**
  - Off-node SQIsign Round-3 signature, UTXO, dust-floor, and standardness pre-verification executed on `spawn_blocking` worker threads before forwarding broadcasts or RBF bumps to the local Scruple node.
  - Independent per-IP token-bucket rate limiters for general JSON-RPC queries vs. `broadcast`/`bump` operations, with opt-in `--trust-proxy` header handling.
  - Strict caps on global connections, per-IP WebSocket connections, per-connection subscriptions, JSON-RPC batch sizes, payload sizes, and bounded WebSocket outbound queues to prevent slow-client OOM.
- **Supply-Chain & Policy Files (`deny.toml`, `SECURITY.md`):**
  - Added `cargo-deny` advisory, license, ban, and source verification rules and GitHub Private Vulnerability Reporting guidelines.

### Deployment & Infrastructure
- **Standalone Packaging & Operations (`Cargo.toml`, `deploy/`):**
  - Pinned `scruple` dependency directly to `https://github.com/scruple-money/scruple.git` (`tag = "v0.0.6"`) for standalone builds, CI, and container builds.
  - Multi-stage non-root `deploy/Dockerfile` (`debian:bookworm-slim`), `deploy/docker-compose.yml`, hardened `deploy/scruple-electrum.service` systemd unit, and TLS-terminating `deploy/Caddyfile` with `/metrics` access control.

[Unreleased]: https://github.com/scruple-money/scruple-electrum/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/scruple-money/scruple-electrum/releases/tag/v0.1.0
