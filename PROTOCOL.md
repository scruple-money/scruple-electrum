# Scruple Electrum Protocol Specification (v1.0)

`scruple-electrum` is a pure-Rust Electrum-style blockchain indexer and JSON-RPC 2.0 server tailored for **Scruple (XSL / ℈)** mobile wallets (iOS / Android) and browser extensions.

---

## 1. Transports & Endpoints

All RPC endpoints speak **JSON-RPC 2.0** (`"jsonrpc": "2.0"`), including **JSON-RPC batch arrays** (up to `max_batch_size`, default `100` requests per batch).

| Endpoint | Transport | Purpose |
| :--- | :--- | :--- |
| `GET /ws` | WebSocket (text frames) | **Recommended** for wallets & extensions. Supports all query methods, batch calls, and real-time push subscriptions. |
| `POST /` | HTTP/1.1 (`application/json`) | Stateless request/response (single or batch). Subscription methods are rejected on HTTP. Full CORS headers for browser extensions. |
| `GET /health` | HTTP/1.1 (`application/json`) | Readiness/liveness probe returning sync status, indexed height, node height, and tip hash. |
| `GET /metrics` | HTTP/1.1 (`text/plain; version=0.0.4`) | Prometheus text exposition format metrics. |

### JSON-RPC 2.0 Framing

Request (positional array or named object `params` — positional arrays are canonical and always supported; named objects are also accepted where noted):

```json
{"jsonrpc":"2.0","id":1,"method":"blockchain.address.get_balance","params":["<address_or_hash>"]}
```

Response (success):

```json
{"jsonrpc":"2.0","id":1,"result":{"confirmed":100000000,"confirmed_mature":100000000,"confirmed_immature":0,"unconfirmed":0}}
```

Response (error):

```json
{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"invalid address"}}
```

Push notification (WebSocket only, no `"id"`):

```json
{"jsonrpc":"2.0","method":"blockchain.address.subscribe","params":["<addr_hash_hex>","<status_hash_or_null>"]}
```

### CORS & Rate-Limit Headers (HTTP)

- Browser extensions may call `POST /` directly. `Access-Control-Allow-Origin` is controlled by `--cors-origin` (default `*`).
- When HTTP rate limits are exceeded, the server responds with HTTP `429 Too Many Requests` (and JSON-RPC error `-32003`) along with `Retry-After` seconds.
- On WebSocket, rate-limited requests receive a JSON-RPC error response with code `-32003` without tearing down the socket unless abusive flooding continues.

---

## 2. Address Identifier Format

Scruple has no Script VM; every output locks funds to `(addr_version: u8, addr_hash: [u8; 32])`, where:
- **v1 (Single-sig SQIsign Level 1)**: `addr_hash = BLAKE3("scruple-addr-v1" || pubkey[83])`
- **v2 (M-of-N Multisig SQIsign Level 1)**: `addr_hash = BLAKE3("scruple-addr-v2" || threshold[1] || n[1] || pk_0[83] || ... || pk_{n-1}[83])` with pubkeys strictly sorted ascending.

### Accepted Address Inputs

All `blockchain.address.*` methods accept **any** of the following for the `address` parameter:

1. **Canonical 64-char hex `addr_hash`** (recommended for compact batching and privacy-neutral wire identifiers): e.g. `"a3f0...91c2"` (32 bytes, case-insensitive on input, normalized to lowercase).
2. **BIP-350 Bech32m Scruple address** matching the server's active network:
   - Mainnet: `xsl1...` (`xsl1p...` for v1, `xsl1z...` for v2)
   - Testnet: `txsl1...`
   - Devnet: `dxsl1...`
   - Passing a Bech32m address for a different network returns error `-32006` (`Invalid address or network mismatch`).
3. **Legacy unchecksummed hex address**: `xsl1:<64-hex>` or `xsl2:<64-hex>`.

> **Canonical Subscription Key:** Regardless of which input format was passed to `blockchain.address.subscribe`, push notifications **always** emit the normalized 64-char lowercase hex `addr_hash` as `params[0]`.

---

## 3. Address Status Hash (Fast HD Wallet Sync)

To sync 100+ HD wallet addresses in a single WebSocket batch without downloading full histories, `blockchain.address.subscribe` returns a deterministic 32-byte **status hash** (64-char lowercase hex) or `null` if the address has never appeared in any confirmed block or mempool transaction.

### Exact Formula (`scruple-electrum-status-v1`)

1. Collect every transaction touching `addr_hash` (as a confirmed output, confirmed spent input, mempool output, or mempool spent input):
   - Confirmed transactions at block height `h >= 0` have entry `(txid, height = h)`.
   - Unconfirmed mempool transactions have entry `(txid, height = -1)`. *(Note: in Scruple, positional `OutPoint(height, tx_index, out_index)` means mempool transactions can only spend confirmed UTXOs, so `-1` unambiguously marks every unconfirmed transaction and never collides with genesis height `0`.)*
2. Deduplicate identical `(txid, height)` pairs.
3. If the set is empty, return `null`.
4. Sort entries deterministically:
   - Confirmed entries (`height >= 0`) first, ordered by `(height ASC, txid_bytes ASC)`.
   - Unconfirmed entries (`height < 0`) after all confirmed entries, ordered by `(height DESC, txid_bytes ASC)`.
5. Compute a single BLAKE3 hash:
   ```text
   hasher = BLAKE3::new()
   hasher.update(b"scruple-electrum-status-v1")
   for (txid, height) in sorted_entries:
       hasher.update(format!("{}:{}\n", hex_lower(txid), height).as_bytes())
   status = hex_lower(hasher.finalize())
   ```

A wallet stores the last known `status` per derived address. On reconnect, it batches `blockchain.address.subscribe` for its active addresses; only addresses whose returned `status` differs from the cached value need `get_balance`, `listunspent`, or `get_history`.

---

## 4. Dual-Root Merkle Proof Verification

Scruple block headers (fixed **85 bytes**) commit to **both** non-malleable `txid`s and full-witness `wtxid`s via `Block::compute_merkle_root`:

```text
leaf_hash(h)      = BLAKE3("scruple-merkle-leaf" || h[32])
node_hash(l, r)   = BLAKE3("scruple-merkle-node" || l[32] || r[32])
tx_root           = merkle_root([txid_0,  txid_1,  ..., txid_{k-1}])
wt_root           = merkle_root([wtxid_0, wtxid_1, ..., wtxid_{k-1}])
header.merkle_root = BLAKE3("scruple-block-root-v1" || tx_root[32] || wt_root[32])
```

When a Merkle level has an odd number of nodes, the final node is duplicated as its own right sibling (`node_hash(last, last)`).

`blockchain.transaction.get_merkle` returns:

```json
{
  "block_height": 1234,
  "pos": 3,
  "tx_branch": ["<64-hex sibling at level 0>", "<64-hex sibling at level 1>"],
  "wt_root": "<64-hex witness merkle root>"
}
```

### SPV Client Verification Steps

Given `txid` (32 bytes), `proof = { block_height, pos, tx_branch, wt_root }`, and trusted block header `header` at `block_height`:

1. Set `cur = BLAKE3("scruple-merkle-leaf" || txid)`.
2. For `i = 0 .. tx_branch.len()`:
   - Let `sib = hex_decode(tx_branch[i])` (32 bytes).
   - If `(pos >> i) & 1 == 0`: `cur = BLAKE3("scruple-merkle-node" || cur || sib)`
   - Else: `cur = BLAKE3("scruple-merkle-node" || sib || cur)`
3. Compute `computed_root = BLAKE3("scruple-block-root-v1" || cur || hex_decode(wt_root))`.
4. Verify `computed_root == header.merkle_root`.

Note: Because `tx_branch[0]` is already leaf-hashed (`BLAKE3("scruple-merkle-leaf" || sibling_txid)`), step 2 applies `node_hash` uniformly at every level, including for a single-transaction coinbase block where `tx_branch` is `[]` and `cur == tx_root`.

---

## 5. RPC Methods

### 5.1 Server Methods

#### `server.version`
Negotiate client/server version.
- **Params:** `[client_name?: string, protocol_version?: string]` (both optional)
- **Result:** `[server_software: string, negotiated_protocol: string]`
  - Example: `["scruple-electrum/0.1.0", "1.0"]`

#### `server.ping`
Keepalive / latency probe.
- **Params:** `[]`
- **Result:** `null`

#### `server.features`
Return network consensus parameters, genesis hash, and server policy limits.
- **Params:** `[]`
- **Result:**
  ```json
  {
    "server_version": "scruple-electrum/0.1.0",
    "protocol_min": "1.0",
    "protocol_max": "1.0",
    "network": "mainnet",
    "genesis_hash": "<64-hex>",
    "hash_function": "blake3",
    "coinbase_maturity": 24,
    "block_reward": 100000000,
    "dust_floor": 5000,
    "min_relay_fee_per_byte": 1,
    "max_tx_size": 100000,
    "max_standard_tx_outputs": 64,
    "max_batch_size": 100,
    "max_subscriptions": 1000
  }
  ```

---

### 5.2 Block Header Methods

Each `HeaderSummary` object has the shape:

```json
{
  "height": 42,
  "hash": "<64-hex BLAKE3 header hash>",
  "prev_hash": "<64-hex>",
  "merkle_root": "<64-hex>",
  "timestamp": 1796434200,
  "target_bits": 504365055,
  "target_bits_hex": "0x1e0fffff",
  "nonce": 12345678,
  "hex": "<170-hex = 85 raw header bytes>"
}
```

#### `blockchain.headers.subscribe` *(WebSocket only)*
Subscribe to new chain tips (including reorgs).
- **Params:** `[]`
- **Result:** Current tip `HeaderSummary`.
- **Notification:** `{"jsonrpc":"2.0","method":"blockchain.headers.subscribe","params":[<HeaderSummary>]}`

#### `blockchain.block.header`
Fetch a single block header by height.
- **Params:** `[height: u64]`
- **Result:** `HeaderSummary`

#### `blockchain.block.headers`
Fetch a contiguous chunk of block headers for SPV header sync.
- **Params:** `[start_height: u64, count: usize]` (`count` capped at `2000`)
- **Result:**
  ```json
  {
    "count": 100,
    "max": 2000,
    "hex": "<concatenated 85-byte raw headers in lowercase hex>",
    "headers": [<HeaderSummary>, ...]
  }
  ```

---

### 5.3 Address Methods

#### `blockchain.address.subscribe` *(WebSocket only)*
Subscribe to confirmed and mempool activity for an address.
- **Params:** `[address: string]` (64-hex `addr_hash`, Bech32m, or legacy)
- **Result:** `status_hash: string | null` (see Section 3)
- **Notification:** `{"jsonrpc":"2.0","method":"blockchain.address.subscribe","params":["<64-hex addr_hash>","<status_hash_or_null>"]}`

#### `blockchain.address.unsubscribe` *(WebSocket only)*
Remove an active address subscription on the current WebSocket connection.
- **Params:** `[address: string]`
- **Result:** `bool` (`true` if previously subscribed, `false` otherwise)

#### `blockchain.address.get_balance`
Return confirmed (mature + immature coinbase) and unconfirmed balance in **grains** (`1 XSL = 100,000,000 grains`).
- **Params:** `[address: string]`
- **Result:**
  ```json
  {
    "confirmed": 200000000,
    "confirmed_mature": 100000000,
    "confirmed_immature": 100000000,
    "unconfirmed": -50000000
  }
  ```
  - `confirmed_mature`: sum of spendable confirmed UTXOs (non-coinbase, or coinbase with `tip_height + 1 >= utxo.height + coinbase_maturity`).
  - `confirmed_immature`: sum of confirmed coinbase UTXOs not yet mature.
  - `confirmed`: `confirmed_mature + confirmed_immature`.
  - `unconfirmed`: signed net mempool delta (`incoming_mempool_outputs - confirmed_utxos_spent_in_mempool`).

#### `blockchain.address.listunspent`
List all confirmed UTXOs owned by an address, annotated with coinbase maturity and mempool spend status.
- **Params:** `[address: string]`
- **Result:** Array of `UtxoItem` sorted by `(height ASC, tx_index ASC, out_index ASC)`:
  ```json
  [
    {
      "tx_hash": "<64-hex>",
      "height": 100,
      "tx_index": 1,
      "out_index": 0,
      "outpoint": "100:1:0",
      "value": 50000000,
      "addr_version": 1,
      "is_coinbase": false,
      "mature": true,
      "spent_in_mempool": false
    }
  ]
  ```

#### `blockchain.address.get_history`
Paginated transaction history for an address, ordered **newest-first** (unconfirmed mempool transactions first sorted by `tx_hash ASC`, followed by confirmed transactions ordered by `height DESC, tx_index DESC`).
- **Params:** `[address: string, offset?: usize, limit?: usize]` (defaults: `offset = 0`, `limit = 100`, max `limit = 1000`)
- **Result:**
  ```json
  {
    "items": [
      {
        "tx_hash": "<64-hex>",
        "height": 100,
        "tx_index": 1,
        "timestamp": 1796451600,
        "fee": 500,
        "net_delta": 50000000,
        "is_coinbase": false
      }
    ],
    "total": 42,
    "offset": 0,
    "limit": 100,
    "has_more": false
  }
  ```

#### `blockchain.address.get_mempool`
Return unconfirmed mempool transactions touching an address.
- **Params:** `[address: string]`
- **Result:** Array of `MempoolItem`:
  ```json
  [
    {
      "tx_hash": "<64-hex>",
      "height": -1,
      "fee": 400,
      "bytes": 341,
      "fee_per_byte": 1.173,
      "net_delta": -50000400,
      "double_spend_detected": false
    }
  ]
  ```

---

### 5.4 Transaction Methods

#### `blockchain.transaction.get`
Retrieve a confirmed or mempool transaction in raw hex or decoded verbose form.
- **Params:** `[tx_hash: string, verbose?: bool]` (default `verbose = false`)
- **Result (`verbose = false`):** Raw serialized transaction hex string (`"<hex>"`).
- **Result (`verbose = true`):**
  ```json
  {
    "txid": "<64-hex>",
    "wtxid": "<64-hex>",
    "status": "confirmed",
    "confirmations": 12,
    "block_height": 100,
    "block_hash": "<64-hex>",
    "tx_index": 1,
    "timestamp": 1796451600,
    "is_coinbase": false,
    "bytes": 341,
    "fee": 500,
    "fee_per_byte": 1.466,
    "double_spend_detected": false,
    "inputs": [
      {
        "height": 50,
        "tx_index": 0,
        "out_index": 0,
        "outpoint": "50:0:0",
        "amount": 100000000,
        "addr_version": 1,
        "addr_hash": "<64-hex>",
        "address": "xsl1p..."
      }
    ],
    "outputs": [
      {
        "index": 0,
        "amount": 99999500,
        "addr_version": 1,
        "addr_hash": "<64-hex>",
        "address": "xsl1p..."
      }
    ],
    "hex": "<raw-hex>"
  }
  ```

#### `blockchain.transaction.get_merkle`
Return the Scruple dual-root Merkle inclusion proof for a confirmed transaction (see Section 4).
- **Params:** `[tx_hash: string, height?: u64]` (`height` optional; if supplied, verified against the transaction's indexed height)
- **Result:**
  ```json
  {
    "block_height": 100,
    "pos": 1,
    "tx_branch": ["<64-hex>"],
    "wt_root": "<64-hex>"
  }
  ```

#### `blockchain.transaction.broadcast`
Locally pre-validate (canonical decode, structural/sorting rules, UTXO existence, fee/dust checks, SQIsign hint & signature verification) and broadcast a signed transaction to the Scruple node.
- **Params:** `[tx_hex: string, fast_fluff?: bool]` (default `fast_fluff = false`; when `true`, requests immediate Dandelion++ fluff relay for 0-conf POS)
- **Result:**
  ```json
  {
    "txid": "<64-hex>",
    "fee": 500,
    "bytes": 341,
    "fast_fluff": false
  }
  ```

#### `blockchain.transaction.bump`
Locally pre-validate and broadcast a Scruple **Ownership-Proven FSS-RBF** `TxBump` bundle (replacement transaction + optional output-ownership shrink proofs).
- **Params:** `[bump_hex: string]`
- **Result:**
  ```json
  {
    "txid": "<64-hex>",
    "fee": 1200,
    "bytes": 341,
    "replaced_txids": ["<64-hex>"]
  }
  ```

---

### 5.5 Fee Estimation & Mempool Methods

#### `blockchain.estimatefee`
Estimate the fee rate in **grains per byte** required to confirm within `target_blocks`.
- **Params:** `[target_blocks?: u32]` (default `1`, clamped to `1..=100`)
- **Result:** `f64` (grains per serialized byte; always `>= MIN_RELAY_FEE_PER_BYTE` = `1.0`)

#### `mempool.get_fee_histogram`
Return a fee-rate histogram of the current mempool sorted from highest fee rate to lowest.
- **Params:** `[]`
- **Result:** Array of `[fee_rate_grains_per_byte: f64, cumulative_bin_bytes: u64]` pairs:
  ```json
  [[10.0, 2048], [2.0, 14500], [1.0, 52000]]
  ```

---

### 5.6 0-Conf Double-Spend Proof (DSProof) Methods

#### `blockchain.dsproof.list`
List all active 0-conf double-spend fraud proofs currently tracked by the node.
- **Params:** `[]`
- **Result:** Array of `DsProofInfo`:
  ```json
  [
    {
      "outpoint": "100:1:0",
      "original_txid": "<64-hex>",
      "conflicting_txid": "<64-hex>",
      "affected_addresses": ["<64-hex>"]
    }
  ]
  ```

#### `blockchain.dsproof.subscribe` *(WebSocket only)*
Subscribe to real-time 0-conf double-spend fraud proof alerts.
- **Params:** `[]`
- **Result:** Current active `Vec<DsProofInfo>` (same shape as `blockchain.dsproof.list`).
- **Notification:** `{"jsonrpc":"2.0","method":"blockchain.dsproof.subscribe","params":[<DsProofInfo>]}`

---

## 6. Error Codes

| Code | Meaning |
| :--- | :--- |
| `-32700` | Parse error (invalid JSON) |
| `-32600` | Invalid JSON-RPC 2.0 request (or subscription called over HTTP) |
| `-32601` | Method not found |
| `-32602` | Invalid method parameters |
| `-32603` | Internal server error |
| `-32001` | Resource not found (header, block, transaction, or merkle proof) |
| `-32002` | Transaction or RBF bump rejected (failed validation or node policy) |
| `-32003` | Rate limit exceeded |
| `-32004` | Server limit exceeded (batch size or max subscriptions per connection) |
| `-32005` | Upstream Scruple node unavailable or initial sync incomplete |
| `-32006` | Invalid Scruple address or network mismatch |
