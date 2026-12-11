use std::cmp::Ordering;

use scruple::crypto::{
    blake3_domain, format_address_bech32m, merkle_root, parse_address_for_network, Hash32,
};
use scruple::params::{
    Network, NetworkParams, BLOCK_REWARD, DUST_FLOOR, MAX_STANDARD_TX_OUTPUTS, MAX_TX_SIZE,
    MIN_RELAY_FEE_PER_BYTE,
};
use scruple::types::{BlockHeader, OutPoint, Transaction};
use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};

/// Server software identifier returned by `server.version` and `server.features`.
pub const SERVER_SOFTWARE: &str = concat!("scruple-electrum/", env!("CARGO_PKG_VERSION"));
/// Minimum supported Scruple Electrum protocol version.
pub const PROTOCOL_MIN: &str = "1.0";
/// Maximum supported Scruple Electrum protocol version.
pub const PROTOCOL_MAX: &str = "1.0";
/// Maximum headers returned by `blockchain.block.headers` in a single request.
pub const MAX_HEADERS_CHUNK: usize = 2_000;
/// Default page size for `blockchain.address.get_history`.
pub const DEFAULT_HISTORY_LIMIT: usize = 100;
/// Maximum page size for `blockchain.address.get_history`.
pub const MAX_HISTORY_LIMIT: usize = 1_000;

/// Domain tag for deterministic Electrum address status hashing (`PROTOCOL.md` §3).
pub const STATUS_HASH_DOMAIN: &[u8] = b"scruple-electrum-status-v1";

// ---------------------------------------------------------------------------
// Parsing & formatting helpers
// ---------------------------------------------------------------------------

/// Parse a 64-character hex string into a 32-byte hash.
pub fn parse_hash32_hex(input: &str) -> AppResult<Hash32> {
    let trimmed = input.trim();
    if trimmed.len() != 64 {
        return Err(AppError::InvalidParams(format!(
            "expected 64-char hex hash, got {} chars",
            trimmed.len()
        )));
    }
    let raw = hex::decode(trimmed)
        .map_err(|e| AppError::InvalidParams(format!("invalid hex hash: {e}")))?;
    raw.try_into()
        .map_err(|_| AppError::InvalidParams("hash must be exactly 32 bytes".into()))
}

/// Parse an address identifier accepted by `blockchain.address.*` methods:
/// - 64-char hex `addr_hash` (case-insensitive)
/// - Network-scoped BIP-350 Bech32m address (`xsl1...`, `txsl1...`, `dxsl1...`)
/// - Legacy unchecksummed hex address (`xsl1:<64-hex>`, `xsl2:<64-hex>`)
pub fn parse_address_or_hash(input: &str, network: Network) -> AppResult<Hash32> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidAddress("address cannot be empty".into()));
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let raw = hex::decode(trimmed)
            .map_err(|e| AppError::InvalidAddress(format!("invalid hex addr_hash: {e}")))?;
        let hash: Hash32 = raw
            .try_into()
            .map_err(|_| AppError::InvalidAddress("addr_hash must be 32 bytes".into()))?;
        return Ok(hash);
    }
    let (_ver, hash, _is_legacy) =
        parse_address_for_network(trimmed, network).map_err(AppError::InvalidAddress)?;
    Ok(hash)
}

/// Format an `OutPoint` in Scruple's canonical `"height:tx_index:out_index"` notation.
pub fn format_outpoint_str(op: &OutPoint) -> String {
    format!("{}:{}:{}", op.height, op.tx_index, op.out_index)
}

/// Parse Scruple's `"height:tx_index:out_index"` outpoint string.
pub fn parse_outpoint_str(s: &str) -> AppResult<OutPoint> {
    let mut parts = s.trim().split(':');
    let h = parts
        .next()
        .ok_or_else(|| AppError::InvalidParams(format!("invalid outpoint {s:?}")))?
        .parse::<u64>()
        .map_err(|_| AppError::InvalidParams(format!("invalid outpoint height in {s:?}")))?;
    let tx_index = parts
        .next()
        .ok_or_else(|| AppError::InvalidParams(format!("invalid outpoint {s:?}")))?
        .parse::<u32>()
        .map_err(|_| AppError::InvalidParams(format!("invalid outpoint tx_index in {s:?}")))?;
    let out_index = parts
        .next()
        .ok_or_else(|| AppError::InvalidParams(format!("invalid outpoint {s:?}")))?
        .parse::<u32>()
        .map_err(|_| AppError::InvalidParams(format!("invalid outpoint out_index in {s:?}")))?;
    if parts.next().is_some() {
        return Err(AppError::InvalidParams(format!(
            "trailing components in outpoint {s:?}"
        )));
    }
    Ok(OutPoint {
        height: h,
        tx_index,
        out_index,
    })
}

/// Return the canonical network name string (`"mainnet"`, `"testnet"`, `"devnet"`).
pub fn network_name(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Devnet => "devnet",
    }
}

/// Format an output address in canonical network-scoped Bech32m.
pub fn format_bech32m(network: Network, addr_version: u8, addr_hash: &Hash32) -> String {
    format_address_bech32m(network, addr_version, addr_hash)
}

// ---------------------------------------------------------------------------
// Electrum status hash (`PROTOCOL.md` §3)
// ---------------------------------------------------------------------------

/// Single `(txid, height)` history element fed into [`compute_status_hash`].
///
/// Confirmed transactions use `height >= 0` (`block_height as i64`).
/// Unconfirmed mempool transactions use `height = -1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatusHistoryItem {
    pub txid: Hash32,
    pub height: i64,
}

fn cmp_status_item(a: &StatusHistoryItem, b: &StatusHistoryItem) -> Ordering {
    let a_unconf = a.height < 0;
    let b_unconf = b.height < 0;
    match (a_unconf, b_unconf) {
        (false, true) => Ordering::Less,
        (true, false) => Ordering::Greater,
        (false, false) => a.height.cmp(&b.height).then_with(|| a.txid.cmp(&b.txid)),
        (true, true) => b.height.cmp(&a.height).then_with(|| a.txid.cmp(&b.txid)),
    }
}

/// Compute the canonical Electrum address status hash (`scruple-electrum-status-v1`).
///
/// Returns `None` (`null` in JSON) if the address has no confirmed or mempool history.
pub fn compute_status_hash(entries: &[StatusHistoryItem]) -> Option<String> {
    if entries.is_empty() {
        return None;
    }
    let mut sorted = entries.to_vec();
    sorted.sort_by(cmp_status_item);
    sorted.dedup();

    let mut hasher = blake3::Hasher::new();
    hasher.update(STATUS_HASH_DOMAIN);
    for item in &sorted {
        let line = format!("{}:{}\n", hex::encode(item.txid), item.height);
        hasher.update(line.as_bytes());
    }
    Some(hex::encode(hasher.finalize().as_bytes()))
}

// ---------------------------------------------------------------------------
// Dual-root Merkle proof (`PROTOCOL.md` §4)
// ---------------------------------------------------------------------------

/// Scruple dual-root Merkle inclusion proof returned by `blockchain.transaction.get_merkle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    pub block_height: u64,
    pub pos: u32,
    pub tx_branch: Vec<String>,
    pub wt_root: String,
}

/// Build a Scruple dual-root Merkle proof for `txids[pos]` from the block's `txids` and `wtxids`.
pub fn compute_merkle_proof_from_hashes(
    block_height: u64,
    txids: &[Hash32],
    wtxids: &[Hash32],
    pos: usize,
) -> Option<MerkleProof> {
    if txids.is_empty() || txids.len() != wtxids.len() || pos >= txids.len() {
        return None;
    }
    let mut level: Vec<Hash32> = txids
        .iter()
        .map(|leaf| blake3_domain(b"scruple-merkle-leaf", leaf))
        .collect();
    let mut idx = pos;
    let mut branch: Vec<String> = Vec::new();

    while level.len() > 1 {
        let sib_idx = if idx.is_multiple_of(2) {
            (idx + 1).min(level.len() - 1)
        } else {
            idx - 1
        };
        branch.push(hex::encode(level[sib_idx]));

        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"scruple-merkle-node");
            hasher.update(&left);
            hasher.update(&right);
            next.push(*hasher.finalize().as_bytes());
        }
        level = next;
        idx /= 2;
    }

    let wt_root = merkle_root(wtxids);
    Some(MerkleProof {
        block_height,
        pos: pos as u32,
        tx_branch: branch,
        wt_root: hex::encode(wt_root),
    })
}

/// Build a Scruple dual-root Merkle proof directly from a block's transactions.
pub fn compute_tx_merkle_proof(
    block_height: u64,
    txs: &[Transaction],
    pos: usize,
) -> Option<MerkleProof> {
    let txids: Vec<Hash32> = txs.iter().map(Transaction::txid).collect();
    let wtxids: Vec<Hash32> = txs.iter().map(Transaction::wtxid).collect();
    compute_merkle_proof_from_hashes(block_height, &txids, &wtxids, pos)
}

/// Verify a Scruple dual-root [`MerkleProof`] against `header.merkle_root`.
pub fn verify_merkle_proof(
    txid: &Hash32,
    proof: &MerkleProof,
    expected_merkle_root: &Hash32,
) -> bool {
    let Ok(wt_root) = parse_hash32_hex(&proof.wt_root) else {
        return false;
    };
    let mut cur = blake3_domain(b"scruple-merkle-leaf", txid);
    for (level_idx, sib_hex) in proof.tx_branch.iter().enumerate() {
        let Ok(sib) = parse_hash32_hex(sib_hex) else {
            return false;
        };
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"scruple-merkle-node");
        if level_idx < 32 && ((proof.pos >> level_idx) & 1) == 0 {
            hasher.update(&cur);
            hasher.update(&sib);
        } else {
            hasher.update(&sib);
            hasher.update(&cur);
        }
        cur = *hasher.finalize().as_bytes();
    }
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(&cur);
    combined[32..].copy_from_slice(&wt_root);
    let computed_root = blake3_domain(b"scruple-block-root-v1", &combined);
    computed_root == *expected_merkle_root
}

// ---------------------------------------------------------------------------
// Internal storage & indexer records
// ---------------------------------------------------------------------------

/// Persisted block header record in `IndexStore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredHeader {
    pub height: u64,
    pub hash: Hash32,
    pub header: BlockHeader,
    pub tx_count: u32,
    pub block_bytes: u32,
}

impl StoredHeader {
    /// Convert to the public JSON-RPC [`HeaderSummary`] DTO.
    pub fn to_summary(&self) -> HeaderSummary {
        HeaderSummary {
            height: self.height,
            hash: hex::encode(self.hash),
            prev_hash: hex::encode(self.header.prev_hash),
            merkle_root: hex::encode(self.header.merkle_root),
            timestamp: self.header.timestamp,
            target_bits: self.header.target_bits,
            target_bits_hex: format!("0x{:08x}", self.header.target_bits),
            nonce: self.header.nonce,
            hex: hex::encode(self.header.to_bytes()),
        }
    }
}

/// Confirmed UTXO record persisted in `IndexStore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredUtxo {
    pub outpoint: OutPoint,
    pub txid: Hash32,
    pub addr_version: u8,
    pub addr_hash: Hash32,
    pub amount: u64,
    pub is_coinbase: bool,
}

impl StoredUtxo {
    /// Whether this UTXO is spendable at the next block given `tip_height` and `coinbase_maturity`.
    pub fn is_mature(&self, tip_height: u64, coinbase_maturity: u64) -> bool {
        !self.is_coinbase
            || tip_height.saturating_add(1)
                >= self.outpoint.height.saturating_add(coinbase_maturity)
    }

    /// Convert to the `scruple::types::Utxo` struct required by `Transaction::sighash`.
    pub fn to_core_utxo(&self) -> scruple::types::Utxo {
        scruple::types::Utxo {
            txid: self.txid,
            output: scruple::types::Output::new(self.addr_version, self.addr_hash, self.amount),
            is_coinbase: self.is_coinbase,
        }
    }
}

/// Confirmed transaction metadata persisted in `IndexStore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredTxMeta {
    pub txid: Hash32,
    pub wtxid: Hash32,
    pub height: u64,
    pub tx_index: u32,
    pub block_hash: Hash32,
    pub timestamp: u64,
    pub fee: u64,
    pub bytes: u32,
    pub is_coinbase: bool,
}

/// Confirmed per-address history record persisted in `IndexStore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmedHistoryRecord {
    pub height: u64,
    pub tx_index: u32,
    pub txid: Hash32,
    pub timestamp: u64,
    pub fee: u64,
    pub net_delta: i64,
    pub is_coinbase: bool,
}

/// Tracked in-memory mempool transaction entry maintained by `MempoolState`.
#[derive(Debug, Clone)]
pub struct MempoolTxEntry {
    pub txid: Hash32,
    pub wtxid: Hash32,
    pub tx: Transaction,
    pub raw_bytes: Vec<u8>,
    pub fee: u64,
    pub bytes: usize,
    pub fee_per_byte: f64,
    pub spent_utxos: Vec<StoredUtxo>,
    pub affected_addresses: Vec<Hash32>,
    pub first_seen: u64,
}

// ---------------------------------------------------------------------------
// Public JSON-RPC DTOs (`PROTOCOL.md` §5)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderSummary {
    pub height: u64,
    pub hash: String,
    pub prev_hash: String,
    pub merkle_root: String,
    pub timestamp: u64,
    pub target_bits: u32,
    pub target_bits_hex: String,
    pub nonce: u64,
    pub hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadersChunkResponse {
    pub count: usize,
    pub max: usize,
    pub hex: String,
    pub headers: Vec<HeaderSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressBalance {
    pub confirmed: u64,
    pub confirmed_mature: u64,
    pub confirmed_immature: u64,
    pub unconfirmed: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoItem {
    pub tx_hash: String,
    pub height: u64,
    pub tx_index: u32,
    pub out_index: u32,
    pub outpoint: String,
    pub value: u64,
    pub addr_version: u8,
    pub is_coinbase: bool,
    pub mature: bool,
    pub spent_in_mempool: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryItem {
    pub tx_hash: String,
    pub height: i64,
    pub tx_index: Option<u32>,
    pub timestamp: Option<u64>,
    pub fee: Option<u64>,
    pub net_delta: i64,
    pub is_coinbase: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressHistoryPage {
    pub items: Vec<HistoryItem>,
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
    pub has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MempoolItem {
    pub tx_hash: String,
    pub height: i64,
    pub fee: u64,
    pub bytes: usize,
    pub fee_per_byte: f64,
    pub net_delta: i64,
    pub double_spend_detected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerboseTxInput {
    pub height: u64,
    pub tx_index: u32,
    pub out_index: u32,
    pub outpoint: String,
    pub amount: Option<u64>,
    pub addr_version: Option<u8>,
    pub addr_hash: Option<String>,
    pub address: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerboseTxOutput {
    pub index: u32,
    pub amount: u64,
    pub addr_version: u8,
    pub addr_hash: String,
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerboseTransaction {
    pub txid: String,
    pub wtxid: String,
    pub status: String,
    pub confirmations: u64,
    pub block_height: Option<u64>,
    pub block_hash: Option<String>,
    pub tx_index: Option<u32>,
    pub timestamp: Option<u64>,
    pub is_coinbase: bool,
    pub bytes: usize,
    pub fee: Option<u64>,
    pub fee_per_byte: Option<f64>,
    pub double_spend_detected: bool,
    pub inputs: Vec<VerboseTxInput>,
    pub outputs: Vec<VerboseTxOutput>,
    pub hex: String,
}

/// Fee histogram bin serialized as `[fee_rate_grains_per_byte, bin_bytes]`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FeeHistogramBin(pub f64, pub u64);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsProofInfo {
    pub outpoint: String,
    pub original_txid: String,
    pub conflicting_txid: String,
    pub affected_addresses: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BroadcastResult {
    pub txid: String,
    pub fee: u64,
    pub bytes: usize,
    pub fast_fluff: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BumpResult {
    pub txid: String,
    pub fee: u64,
    pub bytes: usize,
    pub replaced_txids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerFeatures {
    pub server_version: String,
    pub protocol_min: String,
    pub protocol_max: String,
    pub network: String,
    pub genesis_hash: String,
    pub hash_function: String,
    pub coinbase_maturity: u64,
    pub block_reward: u64,
    pub dust_floor: u64,
    pub min_relay_fee_per_byte: u64,
    pub max_tx_size: usize,
    pub max_standard_tx_outputs: usize,
    pub max_batch_size: usize,
    pub max_subscriptions: usize,
}

impl ServerFeatures {
    pub fn build(
        params: &NetworkParams,
        genesis_hash: Hash32,
        max_batch_size: usize,
        max_subscriptions: usize,
    ) -> Self {
        Self {
            server_version: SERVER_SOFTWARE.to_string(),
            protocol_min: PROTOCOL_MIN.to_string(),
            protocol_max: PROTOCOL_MAX.to_string(),
            network: network_name(params.network).to_string(),
            genesis_hash: hex::encode(genesis_hash),
            hash_function: "blake3".to_string(),
            coinbase_maturity: params.coinbase_maturity,
            block_reward: BLOCK_REWARD,
            dust_floor: DUST_FLOOR,
            min_relay_fee_per_byte: MIN_RELAY_FEE_PER_BYTE,
            max_tx_size: MAX_TX_SIZE,
            max_standard_tx_outputs: MAX_STANDARD_TX_OUTPUTS,
            max_batch_size,
            max_subscriptions,
        }
    }
}

/// Real-time chain & mempool events pushed from `SyncEngine` to WebSocket subscribers.
#[derive(Debug, Clone)]
pub enum ChainEvent {
    NewTip(HeaderSummary),
    AddressesChanged(Vec<Hash32>),
    NewDsProof(DsProofInfo),
    Reorg {
        old_height: u64,
        new_height: u64,
        common_height: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::crypto::{format_address, format_address_bech32m};
    use scruple::params::{ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1};
    use scruple::types::{Block, Output, TxAuth};

    #[test]
    fn parse_address_or_hash_accepts_hex_bech32m_and_legacy() {
        let hash = [0xab; 32];
        let hex_lower = hex::encode(hash);
        let hex_upper = hex_lower.to_ascii_uppercase();
        assert_eq!(
            parse_address_or_hash(&hex_lower, Network::Mainnet).unwrap(),
            hash
        );
        assert_eq!(
            parse_address_or_hash(&hex_upper, Network::Mainnet).unwrap(),
            hash
        );

        let b32 = format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &hash);
        assert_eq!(parse_address_or_hash(&b32, Network::Mainnet).unwrap(), hash);
        assert!(parse_address_or_hash(&b32, Network::Testnet).is_err());

        let legacy = format_address(ADDR_VERSION_MULTISIG_SQISIGN_L1, &hash);
        assert_eq!(
            parse_address_or_hash(&legacy, Network::Mainnet).unwrap(),
            hash
        );

        assert!(parse_address_or_hash("", Network::Mainnet).is_err());
        assert!(parse_address_or_hash("deadbeef", Network::Mainnet).is_err());
    }

    #[test]
    fn status_hash_is_deterministic_and_empty_is_none() {
        assert_eq!(compute_status_hash(&[]), None);

        let tx_a = [0x01; 32];
        let tx_b = [0x02; 32];
        let tx_m = [0x03; 32];

        let items1 = vec![
            StatusHistoryItem {
                txid: tx_m,
                height: -1,
            },
            StatusHistoryItem {
                txid: tx_b,
                height: 10,
            },
            StatusHistoryItem {
                txid: tx_a,
                height: 5,
            },
            StatusHistoryItem {
                txid: tx_a,
                height: 5,
            }, // duplicate ignored
        ];
        let items2 = vec![
            StatusHistoryItem {
                txid: tx_a,
                height: 5,
            },
            StatusHistoryItem {
                txid: tx_b,
                height: 10,
            },
            StatusHistoryItem {
                txid: tx_m,
                height: -1,
            },
        ];
        let h1 = compute_status_hash(&items1).unwrap();
        let h2 = compute_status_hash(&items2).unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);

        let items3 = vec![
            StatusHistoryItem {
                txid: tx_a,
                height: 5,
            },
            StatusHistoryItem {
                txid: tx_b,
                height: 10,
            },
        ];
        assert_ne!(h1, compute_status_hash(&items3).unwrap());
    }

    #[test]
    fn dual_root_merkle_proof_verifies_for_all_block_sizes() {
        for count in [1usize, 2, 3, 4, 5, 7, 8] {
            let mut txs = Vec::with_capacity(count);
            txs.push(Transaction::new_coinbase(10, [0x11; 32], BLOCK_REWARD));
            for i in 1..count {
                txs.push(Transaction {
                    coinbase_height: None,
                    inputs: vec![OutPoint {
                        height: 1,
                        tx_index: 0,
                        out_index: i as u32,
                    }],
                    outputs: vec![Output::new_v1([i as u8; 32], 50_000)],
                    auth: vec![TxAuth::single_sig([i as u8; 83], [0x55; 176])],
                });
            }
            let expected_root = Block::compute_merkle_root(&txs);
            for (pos, tx) in txs.iter().enumerate() {
                let proof = compute_tx_merkle_proof(10, &txs, pos).unwrap();
                assert_eq!(proof.block_height, 10);
                assert_eq!(proof.pos, pos as u32);
                assert!(
                    verify_merkle_proof(&tx.txid(), &proof, &expected_root),
                    "proof failed for count={count} pos={pos}"
                );
                let mut bad_txid = tx.txid();
                bad_txid[0] ^= 0xff;
                assert!(!verify_merkle_proof(&bad_txid, &proof, &expected_root));
            }
        }
    }

    #[test]
    fn outpoint_roundtrip() {
        let op = OutPoint {
            height: 42,
            tx_index: 3,
            out_index: 1,
        };
        let s = format_outpoint_str(&op);
        assert_eq!(s, "42:3:1");
        assert_eq!(parse_outpoint_str(&s).unwrap(), op);
        assert!(parse_outpoint_str("42:3").is_err());
        assert!(parse_outpoint_str("42:3:1:0").is_err());
    }
}
