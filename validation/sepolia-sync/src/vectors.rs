//! Recorded raw `eth_getLogs` objects with independently decoded fields
//! (`fixtures/live_log_vectors.json`, collected from Tenderly and 0xrpc,
//! identical), turned into the `Event` / `LogMeta` the syncer must produce.

use anyhow::{anyhow, Context, Result};
use privacy_pools::v2::{Event, LogMeta, LogPosition};
use privacy_pools::{Address, Field};
use serde_json::Value;

pub const JSON: &str = include_str!("../fixtures/live_log_vectors.json");

pub struct VectorLog {
    pub vector: String,
    pub event_name: String,
    pub raw: Value,
    pub decoded: Value,
}

pub fn load() -> Result<Vec<VectorLog>> {
    let v: Value = serde_json::from_str(JSON)?;
    let vectors = v["vectors"]
        .as_object()
        .ok_or_else(|| anyhow!("no vectors"))?;
    let mut out = Vec::new();
    for (name, vec) in vectors {
        for l in vec["logs"].as_array().into_iter().flatten() {
            out.push(VectorLog {
                vector: name.clone(),
                event_name: l["event"].as_str().unwrap_or_default().to_string(),
                raw: l["raw"].clone(),
                decoded: l["decoded"].clone(),
            });
        }
    }
    Ok(out)
}

/// The log metadata, read straight from the raw JSON.
pub fn meta(raw: &Value) -> Result<LogMeta> {
    let tx: [u8; 32] = bytes(raw, "transactionHash")?
        .try_into()
        .map_err(|_| anyhow!("tx hash length"))?;
    Ok(LogMeta {
        position: LogPosition {
            block: quantity(raw, "blockNumber")?,
            log_index: quantity(raw, "logIndex")?,
        },
        tx_hash: tx,
        block_timestamp: Some(quantity(raw, "blockTimestamp")?),
    })
}

/// The event the syncer must decode this log to (`None` for events it does
/// not track: Entrypoint.Deposited, LabelRegistered, Relayed, RelayedBatch,
/// VerifierConfigured).
pub fn expected_event(name: &str, d: &Value) -> Result<Option<Event>> {
    Ok(Some(match name {
        "LeavesInserted" => Event::LeavesInserted {
            leaves: fields(d, "newLeaves")?,
            root: field(d, "root")?,
            start_index: number(d, "startIndex")? as u64,
        },
        "Note" => Event::Note {
            hint: bytes(d, "hint")?
                .try_into()
                .map_err(|_| anyhow!("hint length"))?,
            data: bytes(d, "data")?,
        },
        "PoolVault.Deposited" => Event::Deposited {
            commitment: field(d, "outputCommitment")?,
            asset: address(d, "asset")?,
            value: number(d, "depositedValue")?,
        },
        "Transacted" => Event::Transacted {
            commitments: fields(d, "outputCommitments")?,
            nullifiers: fields(d, "nullifierHashes")?,
            asset: address(d, "asset")?,
            withdrawn: number(d, "withdrawnValue")?,
            caller: address(d, "caller")?,
        },
        "Ragequit" => Event::Ragequit {
            ragequitter: address(d, "ragequitter")?,
            asset: address(d, "asset")?,
            value: number(d, "value")?,
            commitment: field(d, "commitment")?,
            nullifier: field(d, "nullifierHash")?,
            label: field(d, "label")?,
        },
        "LeafInserted" => Event::KeystoreLeafInserted {
            leaf: field(d, "leaf")?,
            root: field(d, "root")?,
            index: number(d, "leafIndex")? as u64,
        },
        "LeafUpdated" => Event::KeystoreLeafUpdated {
            leaf: field(d, "leaf")?,
            root: field(d, "root")?,
            index: number(d, "leafIndex")? as u64,
        },
        "AuthPolicySet" => Event::AuthPolicy {
            account: address(d, "account")?,
            auth_digest: field(d, "authDigest")?,
            nullifying_key_hash: Some(field(d, "nullifyingKeyHash")?),
        },
        "AuthPolicyUpdated" => Event::AuthPolicy {
            account: address(d, "account")?,
            auth_digest: field(d, "authDigest")?,
            nullifying_key_hash: None,
        },
        "RootSuperseded" => Event::KeystoreRootSuperseded {
            old_root: field(d, "oldRoot")?,
            new_root: field(d, "newRoot")?,
            valid_until: number(d, "oldRootValidUntil")? as u64,
        },
        "ViewingKeySet" => Event::ViewingKeySet {
            account: address(d, "account")?,
            viewing_key: bytes(d, "newViewingKey")?
                .try_into()
                .map_err(|_| anyhow!("viewing key length"))?,
        },
        "ASPRootUpdated" => Event::AspRootUpdated {
            root: field(d, "root")?,
            ipfs_cid: bytes(d, "ipfsCID")?,
        },
        _ => return Ok(None),
    }))
}

fn str_of<'a>(d: &'a Value, k: &str) -> Result<&'a str> {
    d[k].as_str().ok_or_else(|| anyhow!("missing string {k}"))
}

fn field(d: &Value, k: &str) -> Result<Field> {
    Field::from_decimal(str_of(d, k)?).with_context(|| format!("field {k}"))
}

fn fields(d: &Value, k: &str) -> Result<Vec<Field>> {
    d[k].as_array()
        .ok_or_else(|| anyhow!("missing array {k}"))?
        .iter()
        .map(|x| {
            Field::from_decimal(x.as_str().ok_or_else(|| anyhow!("{k} item"))?)
                .map_err(anyhow::Error::from)
        })
        .collect()
}

fn address(d: &Value, k: &str) -> Result<Address> {
    Address::from_hex(str_of(d, k)?).with_context(|| format!("address {k}"))
}

/// A decimal string or a JSON number.
fn number(d: &Value, k: &str) -> Result<u128> {
    match &d[k] {
        Value::Number(n) => n.as_u64().map(u128::from).ok_or_else(|| anyhow!("{k}")),
        Value::String(s) => s.parse().with_context(|| format!("number {k}")),
        _ => Err(anyhow!("missing number {k}")),
    }
}

fn bytes(d: &Value, k: &str) -> Result<Vec<u8>> {
    alloy::hex::decode(str_of(d, k)?).with_context(|| format!("hex {k}"))
}

fn quantity(d: &Value, k: &str) -> Result<u64> {
    let s = str_of(d, k)?;
    u64::from_str_radix(s.trim_start_matches("0x"), 16).with_context(|| format!("quantity {k}"))
}
