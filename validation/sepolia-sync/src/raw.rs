//! Independent reads for the flow sections: hand-built JSON-RPC requests
//! (`Provider::raw_request`, JSON in / JSON out) and hand-decoded ABI words,
//! sharing nothing with the crate's `sol!` bindings or decoders. Every crate
//! answer in sections 9–14 is compared with one of these.
//!
//! The calldata structs below are this harness's own declarations, written
//! from the upstream v1.0.2 sources (`ProofLibV2.sol`, `IPoolVault.sol`,
//! `IPrivacyPoolRelay.sol`), not the crate's `v2::abi`.

use std::borrow::Cow;

use alloy::primitives::{keccak256, Address as A, B256, U256};
use alloy::providers::Provider;
use alloy::transports::TransportError;
use anyhow::{anyhow, bail, Context};
use serde_json::{json, Value};

/// The BN254 scalar field modulus p.
pub const P: U256 = alloy::primitives::uint!(
    21888242871839275222246405745257275088548364400416034343698204186575808495617_U256
);

pub fn sel(sig: &str) -> [u8; 4] {
    let h = keccak256(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

pub fn topic(sig: &str) -> B256 {
    keccak256(sig.as_bytes())
}

pub fn w_u(x: U256) -> [u8; 32] {
    x.to_be_bytes()
}

pub fn w_a(a: A) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a.as_slice());
    w
}

/// `selector(sig) ‖ words`.
pub fn cd(sig: &str, words: &[[u8; 32]]) -> Vec<u8> {
    let mut out = sel(sig).to_vec();
    for w in words {
        out.extend_from_slice(w);
    }
    out
}

pub fn hex0x(b: &[u8]) -> String {
    format!("0x{}", alloy::hex::encode(b))
}

pub fn unhex(s: &str) -> anyhow::Result<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    alloy::hex::decode(s).with_context(|| format!("hex {s:.40}"))
}

pub fn qty(v: &Value) -> anyhow::Result<u64> {
    let s = v
        .as_str()
        .ok_or_else(|| anyhow!("quantity is not a string: {v}"))?;
    u64::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).with_context(|| format!("qty {s}"))
}

pub fn qty_u256(v: &Value) -> anyhow::Result<U256> {
    let s = v
        .as_str()
        .ok_or_else(|| anyhow!("quantity is not a string: {v}"))?;
    U256::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).with_context(|| format!("qty {s}"))
}

pub fn addr(v: &Value) -> anyhow::Result<A> {
    let s = v
        .as_str()
        .ok_or_else(|| anyhow!("address is not a string: {v}"))?;
    s.parse().with_context(|| format!("address {s}"))
}

pub fn b256(v: &Value) -> anyhow::Result<B256> {
    let s = v
        .as_str()
        .ok_or_else(|| anyhow!("bytes32 is not a string: {v}"))?;
    s.parse().with_context(|| format!("bytes32 {s}"))
}

fn tag(block: Option<u64>) -> Value {
    match block {
        Some(b) => json!(format!("{b:#x}")),
        None => json!("latest"),
    }
}

// --- eth_call ------------------------------------------------------------------

/// A reverted `eth_call`: the error payload as the node sent it.
pub struct Reverted {
    pub message: String,
    /// `error.data` as hex bytes, when it is a hex string.
    pub data: Option<Vec<u8>>,
    /// The transport error itself (for `gates::revert_from_rpc_error`).
    pub error: TransportError,
}

pub enum Out {
    Ok(Vec<u8>),
    Reverted(Reverted),
}

impl Out {
    pub fn ok(self) -> anyhow::Result<Vec<u8>> {
        match self {
            Out::Ok(v) => Ok(v),
            Out::Reverted(r) => bail!(
                "reverted: {} (data {:?})",
                r.message,
                r.data.map(|d| hex0x(&d))
            ),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Call {
    pub from: Option<A>,
    pub to: A,
    pub value: U256,
    pub data: Vec<u8>,
    /// The `eth_call` state-override object (third parameter).
    pub overrides: Option<Value>,
}

impl Call {
    pub fn to(to: A, data: Vec<u8>) -> Self {
        Call {
            to,
            data,
            ..Default::default()
        }
    }
    pub fn from(mut self, from: A) -> Self {
        self.from = Some(from);
        self
    }
    pub fn value(mut self, value: U256) -> Self {
        self.value = value;
        self
    }
    pub fn overrides(mut self, o: Value) -> Self {
        self.overrides = Some(o);
        self
    }
}

/// `eth_call` at `block` (`None`: latest). A revert (JSON-RPC error code 3, or
/// a message mentioning "revert") is `Out::Reverted`; any other error is an
/// error.
pub async fn call<P: Provider>(p: &P, c: &Call, block: Option<u64>) -> anyhow::Result<Out> {
    let mut tx = json!({ "to": c.to.to_string(), "data": hex0x(&c.data) });
    if let Some(f) = c.from {
        tx["from"] = json!(f.to_string());
    }
    if !c.value.is_zero() {
        tx["value"] = json!(format!("{:#x}", c.value));
    }
    let mut params = vec![tx, tag(block)];
    if let Some(o) = &c.overrides {
        params.push(o.clone());
    }
    match p
        .raw_request::<_, Value>(Cow::Borrowed("eth_call"), params)
        .await
    {
        Ok(v) => Ok(Out::Ok(unhex(
            v.as_str().ok_or_else(|| anyhow!("eth_call result {v}"))?,
        )?)),
        Err(e) => {
            let Some(payload) = e.as_error_resp() else {
                bail!("eth_call transport error: {e}");
            };
            let (code, message) = (payload.code, payload.message.to_string());
            if code != 3 && !message.to_ascii_lowercase().contains("revert") {
                bail!("eth_call error {code}: {message}");
            }
            let data = payload
                .data
                .as_ref()
                .and_then(|raw| serde_json::from_str::<Value>(raw.get()).ok())
                .and_then(|v| v.as_str().map(str::to_owned))
                .and_then(|s| unhex(&s).ok());
            Ok(Out::Reverted(Reverted {
                message,
                data,
                error: e,
            }))
        }
    }
}

/// `eth_call` that must succeed; returns the return data.
pub async fn view<P: Provider>(
    p: &P,
    to: A,
    data: Vec<u8>,
    block: Option<u64>,
) -> anyhow::Result<Vec<u8>> {
    call(p, &Call::to(to, data), block).await?.ok()
}

pub async fn code<P: Provider>(p: &P, a: A, block: Option<u64>) -> anyhow::Result<Vec<u8>> {
    let v: Value = p
        .raw_request(Cow::Borrowed("eth_getCode"), (a.to_string(), tag(block)))
        .await?;
    unhex(v.as_str().ok_or_else(|| anyhow!("eth_getCode {v}"))?)
}

pub async fn storage<P: Provider>(
    p: &P,
    a: A,
    slot: B256,
    block: Option<u64>,
) -> anyhow::Result<[u8; 32]> {
    let v: Value = p
        .raw_request(
            Cow::Borrowed("eth_getStorageAt"),
            (a.to_string(), slot.to_string(), tag(block)),
        )
        .await?;
    let b = unhex(v.as_str().ok_or_else(|| anyhow!("eth_getStorageAt {v}"))?)?;
    let mut w = [0u8; 32];
    if b.len() > 32 {
        bail!("storage word of {} bytes", b.len());
    }
    w[32 - b.len()..].copy_from_slice(&b);
    Ok(w)
}

pub async fn tx<P: Provider>(p: &P, hash: B256) -> anyhow::Result<Value> {
    let v: Value = p
        .raw_request(
            Cow::Borrowed("eth_getTransactionByHash"),
            (hash.to_string(),),
        )
        .await?;
    if v.is_null() {
        bail!("tx {hash} not found");
    }
    Ok(v)
}

pub async fn receipt<P: Provider>(p: &P, hash: B256) -> anyhow::Result<Value> {
    let v: Value = p
        .raw_request(
            Cow::Borrowed("eth_getTransactionReceipt"),
            (hash.to_string(),),
        )
        .await?;
    if v.is_null() {
        bail!("receipt {hash} not found");
    }
    Ok(v)
}

/// `eth_getBlockByNumber(tag, false)`: (number, timestamp).
pub async fn block<P: Provider>(p: &P, tag: &str) -> anyhow::Result<(u64, u64)> {
    let v: Value = p
        .raw_request(
            Cow::Borrowed("eth_getBlockByNumber"),
            (tag.to_string(), false),
        )
        .await?;
    Ok((qty(&v["number"])?, qty(&v["timestamp"])?))
}

pub async fn block_ts<P: Provider>(p: &P, n: u64) -> anyhow::Result<u64> {
    Ok(block(p, &format!("{n:#x}")).await?.1)
}

// --- ABI words -------------------------------------------------------------------

pub fn word(d: &[u8], i: usize) -> anyhow::Result<[u8; 32]> {
    d.get(32 * i..32 * i + 32)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| anyhow!("no word {i} in {} bytes", d.len()))
}

pub fn u_at(d: &[u8], i: usize) -> anyhow::Result<U256> {
    Ok(U256::from_be_bytes(word(d, i)?))
}

pub fn a_at(d: &[u8], i: usize) -> anyhow::Result<A> {
    let w = word(d, i)?;
    if w[..12] != [0; 12] {
        bail!("word {i} is not an address");
    }
    Ok(A::from_slice(&w[12..]))
}

pub fn bool_at(d: &[u8], i: usize) -> anyhow::Result<bool> {
    match u_at(d, i)? {
        x if x == U256::ZERO => Ok(false),
        x if x == U256::from(1) => Ok(true),
        x => bail!("word {i} = {x} is not a bool"),
    }
}

/// The dynamic `bytes` / `string` whose head is word `i`.
pub fn dyn_bytes(d: &[u8], i: usize) -> anyhow::Result<Vec<u8>> {
    let off: usize = u_at(d, i)?.try_into()?;
    let len: usize = U256::from_be_bytes(
        d.get(off..off + 32)
            .and_then(|s| <[u8; 32]>::try_from(s).ok())
            .ok_or_else(|| anyhow!("bad offset {off}"))?,
    )
    .try_into()?;
    d.get(off + 32..off + 32 + len)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| anyhow!("bad length {len}"))
}

/// Field element from a 32-byte word (must be below p).
pub fn field(w: [u8; 32]) -> anyhow::Result<privacy_pools::Field> {
    if U256::from_be_bytes(w) >= P {
        bail!("word is not below p");
    }
    Ok(privacy_pools::Field::from_bytes_be(&w))
}

pub fn field_u(x: U256) -> anyhow::Result<privacy_pools::Field> {
    field(x.to_be_bytes())
}

// --- logs ------------------------------------------------------------------------

/// A receipt log, decoded by hand from the JSON.
#[derive(Clone, Debug)]
pub struct RawLog {
    pub address: A,
    pub topics: Vec<B256>,
    pub data: Vec<u8>,
    pub block: u64,
    pub index: u64,
    pub tx: B256,
    pub ts: Option<u64>,
    pub removed: bool,
}

pub fn raw_logs(receipt: &Value) -> anyhow::Result<Vec<RawLog>> {
    receipt["logs"]
        .as_array()
        .ok_or_else(|| anyhow!("receipt has no logs array"))?
        .iter()
        .map(|l| {
            Ok(RawLog {
                address: addr(&l["address"])?,
                topics: l["topics"]
                    .as_array()
                    .ok_or_else(|| anyhow!("log topics"))?
                    .iter()
                    .map(b256)
                    .collect::<anyhow::Result<_>>()?,
                data: unhex(l["data"].as_str().unwrap_or("0x"))?,
                block: qty(&l["blockNumber"])?,
                index: qty(&l["logIndex"])?,
                tx: b256(&l["transactionHash"])?,
                ts: l.get("blockTimestamp").and_then(|t| qty(t).ok()),
                removed: l["removed"].as_bool().unwrap_or(false),
            })
        })
        .collect()
}

/// Dynamic `uint256[]` whose head is word `i` of `d`.
pub fn dyn_u256s(d: &[u8], i: usize) -> anyhow::Result<Vec<U256>> {
    let off: usize = u_at(d, i)?.try_into()?;
    let tail = d.get(off..).ok_or_else(|| anyhow!("bad offset {off}"))?;
    let len: usize = u_at(tail, 0)?.try_into()?;
    (0..len).map(|k| u_at(tail, 1 + k)).collect()
}

/// The topic-0 hashes of the events this harness decodes by hand.
pub struct Topics {
    pub deposited_pool: B256,
    pub deposited_entrypoint: B256,
    pub transacted: B256,
    pub ragequit: B256,
    pub relayed: B256,
    pub relayed_batch: B256,
}

impl Topics {
    pub fn new() -> Self {
        Topics {
            deposited_pool: topic("Deposited(uint256,address,uint256,address)"),
            deposited_entrypoint: topic("Deposited(address,address,uint256,uint256)"),
            transacted: topic("Transacted(uint256[],uint256[],address,uint256,address)"),
            ragequit: topic("Ragequit(address,address,uint256,uint256,uint256,uint256)"),
            relayed: topic("Relayed(address,address,uint256,address,uint256,uint256)"),
            relayed_batch: topic(
                "RelayedBatch(address,address,uint256,address,uint256,uint256,uint256)",
            ),
        }
    }
}

pub fn topic_addr(t: &B256) -> A {
    A::from_slice(&t.0[12..])
}

// --- calldata (own declarations from the upstream sources) -------------------------

pub mod sol {
    alloy::sol! {
        #[derive(Debug)]
        struct XTransactProof { uint256[2] pA; uint256[2][2] pB; uint256[2] pC; uint256[][] pubSignals; }
        #[derive(Debug)]
        struct XTransactParams { address processor; bytes data; }
        #[derive(Debug)]
        struct XNoteData { bytes32 hint; bytes data; }
        #[derive(Debug)]
        struct XDepositProof { uint256[2] pA; uint256[2][2] pB; uint256[2] pC; uint256[4] pubSignals; }
        #[derive(Debug)]
        struct XRagequitProof { uint256[2] pA; uint256[2][2] pB; uint256[2] pC; uint256[7] pubSignals; }
        #[derive(Debug)]
        struct XPayoutRouting { address recipient; address feeRecipient; uint256 feeAmount; uint256 nativeGas; }

        function transact(XTransactProof _proof, XTransactParams _transactParams, XNoteData[] _noteData);
        function relay(XTransactProof _proof, XTransactParams _transactParams, XNoteData[] _noteData);
        function relayBatch(XTransactProof[] _proofs, XTransactParams[] _transactParams, XNoteData[][] _noteData);
        function deposit(XDepositProof _proof, XNoteData _noteData, bytes _aspCiphertext);
        function ragequit(XRagequitProof _proof);
    }
}

/// `keccak256(abi.encode(params, noteData)) % p`, the transact context, by
/// this harness's own encoding.
pub fn context(params: &sol::XTransactParams, notes: &[sol::XNoteData]) -> U256 {
    use alloy::sol_types::SolValue;
    let enc = (params.clone(), notes.to_vec()).abi_encode_params();
    U256::from_be_bytes(keccak256(enc).0) % P
}

/// `keccak256(abi.encode(noteData)) % p`, the deposit context.
pub fn deposit_context(note: &sol::XNoteData) -> U256 {
    use alloy::sol_types::SolValue;
    let enc = (note.clone(),).abi_encode_params();
    U256::from_be_bytes(keccak256(enc).0) % P
}

/// Whether runtime `code` has a `PUSH4 selector` immediately followed by `EQ`
/// (or `DUPn EQ`), skipping push data — this harness's own dispatcher scan.
pub fn dispatches(code: &[u8], selector: [u8; 4]) -> bool {
    let mut i = 0;
    while i < code.len() {
        let op = code[i];
        if (0x60..=0x7f).contains(&op) {
            let n = (op - 0x5f) as usize;
            if op == 0x63 && code.get(i + 1..i + 5) == Some(&selector[..]) {
                let next = code.get(i + 5).copied();
                let eq = next == Some(0x14)
                    || (matches!(next, Some(0x80..=0x8f)) && code.get(i + 6) == Some(&0x14));
                if eq {
                    return true;
                }
            }
            i += 1 + n;
        } else {
            i += 1;
        }
    }
    false
}

pub async fn balance<P: Provider>(p: &P, a: A, block: Option<u64>) -> anyhow::Result<U256> {
    let v: Value = p
        .raw_request(Cow::Borrowed("eth_getBalance"), (a.to_string(), tag(block)))
        .await?;
    qty_u256(&v)
}

/// `eth_call` state override giving `who` 100 ETH (no transaction is sent).
pub fn funded(who: A) -> Value {
    json!({ who.to_string(): { "balance": "0x56bc75e2d63100000" } })
}

/// The OpenZeppelin `PausableUpgradeable` ERC-7201 slot
/// (`keccak256(abi.encode(uint256(keccak256("openzeppelin.storage.Pausable")) - 1)) & ~0xff`).
pub fn pausable_slot() -> B256 {
    let inner = U256::from_be_bytes(keccak256("openzeppelin.storage.Pausable").0) - U256::from(1);
    let mut h = keccak256(inner.to_be_bytes::<32>()).0;
    h[31] = 0;
    B256::from(h)
}

/// `eth_call` state override that pauses `pool` (its `_paused` flag set).
pub fn paused_override(pool: A, extra: Option<A>) -> Value {
    let mut o = json!({
        pool.to_string(): { "stateDiff": { pausable_slot().to_string(): format!("{:#066x}", 1) } }
    });
    if let Some(who) = extra {
        o[who.to_string()] = json!({ "balance": "0x56bc75e2d63100000" });
    }
    o
}
