# Contributing to scruple-electrum

Thank you for your interest in contributing to **`scruple-electrum`**, the pure-Rust Electrum indexer and JSON-RPC 2.0 / WebSocket server for **[Scruple (`XSL` / `℈`)](https://scruple.money)**.

Because mobile wallets and browser extensions rely on `scruple-electrum` for balances, UTXOs, SPV dual-root Merkle proofs, and transaction broadcasting, contributions follow strict reliability, protocol-compatibility, and security standards.

---

## Guiding Principles

1. **Zero panics on untrusted input:** No malformed HTTP body, WebSocket frame, JSON-RPC batch, address string, or raw transaction hex may ever trigger a `panic!`, `unwrap()`, `expect()`, or integer overflow.
2. **Bounded resources & DoS resilience:** Every connection count, WebSocket outbound queue, subscription table, batch array, request payload, and rate-limiter table must remain strictly bounded. Heavy cryptographic work (SQIsign Round-3 pre-verification) must stay off the async runtime in `spawn_blocking` tasks.
3. **ACID indexing & exact reorg parity:** Block application and rollback in `src/store.rs` must be atomic in `redb` so any reorg depth leaves balances, UTXOs, history, and status hashes identical to a fresh sync from genesis.
4. **Protocol stability:** The wire protocol in [`PROTOCOL.md`](PROTOCOL.md) is the contract for third-party mobile wallets and browser extensions. Preserve backwards compatibility and document every protocol detail.
5. **Minimal dependency surface:** Every new crate in `Cargo.toml` expands the supply-chain attack surface. Avoid unnecessary dependencies and ensure all additions comply with [`deny.toml`](deny.toml) (`cargo deny check`).

---

## Codebase Map

| Path | Responsibility | Sensitivity |
| --- | --- | --- |
| [`PROTOCOL.md`](PROTOCOL.md) | Normative JSON-RPC 2.0 / WebSocket wire specification | **API Contract** |
| [`src/config.rs`](src/config.rs) | CLI flags, environment variables, and startup validation | Medium |
| [`src/types.rs`](src/types.rs) | Address parsing, `scruple-electrum-status-v1` hash, SPV Merkle proofs | **Integrity-critical** |
| [`src/store.rs`](src/store.rs) | Persistent `redb` ACID tables, UTXOs, history pagination, undo logs | **State-critical** |
| [`src/sync.rs`](src/sync.rs) | Node polling, block/mempool sync, atomic reorg rollback, event bus | **State-critical** |
| [`src/mempool.rs`](src/mempool.rs) | Live mempool state, fee histogram, DSProof cache, off-node SQIsign broadcast pre-verify | **Security-critical** |
| [`src/protocol.rs`](src/protocol.rs) | JSON-RPC 2.0 method dispatch, parameter validation, batch handling | **Security-critical** |
| [`src/server.rs`](src/server.rs) | Axum HTTP/WS server, connection/subscription caps, CORS, `/health`, `/metrics` | **Security-critical** |
| [`src/ratelimit.rs`](src/ratelimit.rs) | Per-IP token-bucket query and broadcast rate limiters | **Security-critical** |
| [`src/rpc_client.rs`](src/rpc_client.rs) | Upstream Scruple node JSON-RPC client with `.cookie` auto-reload | **Security-critical** |
| [`src/metrics.rs`](src/metrics.rs) | Prometheus text-exposition metrics registry | Low |
| [`tests/integration.rs`](tests/integration.rs) | End-to-end tests against a real in-process `scruple` devnet node | Verification |
| [`deploy/`](deploy/) | Production Dockerfile, Docker Compose, Caddyfile, and systemd unit | Operations |

---

## Development Setup

### Prerequisites

- **Rust toolchain:** Stable Rust 1.88+ (edition 2021) with `rustfmt` and `clippy`.
- **C/C++ build toolchain:** Required to compile `scruple`'s native `randomx-rs` and `sqisign-rs` bindings (`cmake`, `g++` or `clang`, `pkg-config`).
  - Debian / Ubuntu: `sudo apt-get install -y cmake g++ pkg-config`
  - Arch Linux: `sudo pacman -S cmake gcc pkgconf`
  - macOS: `brew install cmake` (with Xcode Command Line Tools)

### Building & Testing

`scruple-electrum` is standalone — cloning this repository is sufficient (`Cargo.toml` pulls the pinned `scruple` release tag directly from GitHub).

```bash
# Clone and build
git clone https://github.com/scruple-money/scruple-electrum.git
cd scruple-electrum
cargo build --release

# Run all unit tests + live in-process devnet integration tests
cargo test

# Run the full suite with release optimizations (faster RandomX & SQIsign crypto)
cargo test --release

# Run only unit tests or only end-to-end live devnet integration tests
cargo test --lib
cargo test --test integration

# Check formatting and lints (matches CI)
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
```

If you have [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) installed, also run:

```bash
cargo deny check
```

---

## Submitting a Pull Request

1. **Discuss large changes first:** Open an issue before starting major architectural or protocol changes. (For security vulnerabilities, **never** open a public issue — see [`SECURITY.md`](SECURITY.md).)
2. **Keep PRs focused and atomic:** One logical change per PR. Avoid mixing formatting-only changes with behavioral changes.
3. **Write thorough tests:**
   - Bug fixes **must** include a regression test that fails before the fix and passes after.
   - Server, protocol, rate-limit, and reorg changes should include adversarial or end-to-end coverage in [`tests/integration.rs`](tests/integration.rs).
4. **Pass all local checks:** Ensure `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` all pass with zero warnings.
5. **Commit messages:** Use clear, imperative subjects (e.g., `fix(sync): rewind mempool conflict index after multi-block reorg`, `feat(protocol): add fee_histogram cache header`). Explain *why* in the commit body, not just *what*.

### Protocol Change Checklist

If your PR adds, modifies, or deprecates any JSON-RPC method, parameter, notification, or error code:

- [ ] Update [`PROTOCOL.md`](PROTOCOL.md) with exact request/response schemas, parameter types (positional and named), and error codes.
- [ ] Preserve backwards compatibility with existing `1.0` clients (or bump `SERVER_PROTOCOL_MAX` / version negotiation in `src/types.rs` when introducing new capabilities).
- [ ] Verify both HTTP (`POST /`) and WebSocket (`GET /ws`) transports, including JSON-RPC batch behavior and error handling.
- [ ] Add end-to-end test coverage in [`tests/integration.rs`](tests/integration.rs).
- [ ] Document the change under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md).

---

## Code of Conduct

All participants are expected to uphold our [Code of Conduct](CODE_OF_CONDUCT.md).
