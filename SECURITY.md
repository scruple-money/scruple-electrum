# Security Policy

`scruple-electrum` is public-facing financial infrastructure that sits between untrusted internet wallet clients and a local Scruple (`XSL` / `℈`) full node. We take every security report seriously and treat denial-of-service, verification bypass, indexing integrity, and credential-boundary vulnerabilities with the highest priority.

---

## Reporting a Vulnerability

**Do NOT open a public GitHub issue, pull request, or discussion for any security vulnerability.**

Please report security vulnerabilities exclusively through **GitHub Private Vulnerability Reporting**:

1. Go to the **Security** tab of [`scruple-money/scruple-electrum`](https://github.com/scruple-money/scruple-electrum/security/advisories/new).
2. Click **"Report a vulnerability"** to open a private security advisory directly with the maintainers.

*(For consensus, cryptography, P2P, or full-node wallet vulnerabilities in the Scruple node itself, report them to [`scruple-money/scruple`](https://github.com/scruple-money/scruple/security/advisories/new).)*

### What to Include in a Report

To help us reproduce, triage, and patch the issue as quickly as possible, please include:

- **Affected component(s):** e.g., HTTP/WebSocket server (`src/server.rs`), JSON-RPC dispatcher (`src/protocol.rs`), broadcast SQIsign pre-verification & mempool (`src/mempool.rs`), rate limiting (`src/ratelimit.rs`), ACID `redb` store & undo logs (`src/store.rs`), chain sync & reorg handler (`src/sync.rs`), upstream RPC client (`src/rpc_client.rs`), or deployment configs (`deploy/`).
- **Version & environment:** Commit hash or release tag, target OS/architecture, network (`mainnet`, `testnet`, `devnet`), and relevant CLI flags (especially `--trust-proxy` and `--cors-origin`).
- **Impact assessment:** What an attacker can achieve (e.g., server crash/OOM, CPU exhaustion, rate-limit bypass, SQIsign pre-verify bypass, corrupted balances/UTXOs/SPV proofs, client-IP spoofing, or upstream RPC credential exposure).
- **Reproduction steps or PoC:** Minimal test case, JSON-RPC / WebSocket payload, or reorg scenario.

---

## Scope & Severity Classification

| Severity | Scope & Examples |
| --- | --- |
| **Critical** | Remote code execution; upstream `.cookie` / `$SCRUPLE_RPC_TOKEN` credential disclosure or arbitrary RPC smuggling to the local Scruple node; silent UTXO, balance, or SPV dual-root Merkle proof corruption that misleads light wallets into accepting invalid payments or losing funds. |
| **High** | Remote server crash, panic, or unbounded memory/FD/CPU exhaustion (DoS) via HTTP or WebSocket (e.g., slow-client queue OOM, JSON-RPC batch bombs, subscription flooding); per-IP query or broadcast rate-limit bypass; off-node SQIsign pre-verification bypass allowing malformed/forged transactions or RBF bumps to hammer the upstream node; chain reorganization rollback failures leaving phantom or missing UTXOs; `--trust-proxy` (`X-Forwarded-For` / `X-Real-IP`) spoofing or CORS policy bypass. |
| **Medium** | Mempool fee-histogram manipulation, DSProof alert suppression or spoofing, stale status hashes causing missed wallet notifications, or inaccurate Prometheus `/metrics` accounting. |
| **Low** | Non-exploitable edge cases, minor error-message discrepancies, or localhost-only operational quirks. |

---

## Response Timeline & Disclosure Process

- **Acknowledgment:** Within **48 hours** of receiving a report.
- **Initial triage & severity assessment:** Within **5 business days**.
- **Remediation & coordinated disclosure:**
  - For **Critical** and **High** issues, we will coordinate a fix, regression test, and release before public disclosure.
  - For remotely exploitable issues affecting public Electrum servers, we may observe a brief upgrade window so server operators can deploy patched binaries before full exploit details are published.
  - Once resolved, we will publish a GitHub Security Advisory (and request a CVE where appropriate) crediting the reporter, unless anonymity is requested.

---

## Supported Versions

During the `0.1.x` release series, only the latest release and the `main` branch receive security fixes:

| Version | Supported |
| --- | --- |
| `0.1.x` (latest) / `main` | Yes |
| Older snapshots | No |

---

## Maintainer Release Signing Key

Official release tags and `SHA256SUMS.txt.asc` signatures are signed with the following GPG key:

- **Maintainer:** Barry Deen (`barrydeen@protonmail.com`)
- **Key ID:** `017B5EE0BF31899A`
- **Fingerprint:** `5D25 3CCE 56A9 C4D7 71F0 7181 017B 5EE0 BF31 899A`

---

## Safe Harbor

We support good-faith security research. If you test strictly against local `devnet` instances or your own isolated servers, avoid disrupting public `testnet` or `mainnet` Electrum servers, do not attempt to access other users' data or funds, and report findings privately through GitHub Private Vulnerability Reporting, we will treat your research as authorized and will not pursue legal action.

---

## Operational Security for Server Operators

- **Terminate TLS at a reverse proxy:** Keep `--listen 127.0.0.1:50001` behind Caddy or nginx with TLS (`https://` / `wss://`).
- **Protect `--trust-proxy`:** Never enable `--trust-proxy` when `scruple-electrum` is directly reachable from untrusted networks, or attackers can forge `X-Forwarded-For` / `X-Real-IP` headers to bypass per-IP rate limits and connection caps.
- **Isolate the upstream Scruple node:** Keep Scruple node JSON-RPC bound to `127.0.0.1` with mode `0600` `.cookie` permissions, and mount the node data directory read-only (`:ro` in Docker or `ReadOnlyPaths=` in systemd).
- **Restrict `/metrics`:** Block public internet access to `/metrics` at your reverse proxy (as configured in [`deploy/Caddyfile`](deploy/Caddyfile)).
- **Scope `--cors-origin` when possible:** Restrict allowed origins if your deployment only serves specific web wallet origins.
