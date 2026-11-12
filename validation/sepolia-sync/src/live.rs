//! Shared context and helpers of the flow sections (9–14).

use alloy::primitives::{Address as A, B256, U256};
use alloy::providers::Provider;
use alloy::rpc::types::Log;
use anyhow::{anyhow, Context};
use privacy_pools::v2::flow::FlowError;
use privacy_pools::v2::{
    ChainEvent, ChainLogs, Deployment, KeystoreTree, StateActivity, StateTree, Syncer,
};
use U256 as U;

use crate::overlay::Overlay;
use crate::raw::{self, RawLog, Topics};
use crate::report::Report;

/// Everything sections 9–14 read from: the verified scan of sections 1–2
/// (trees anchored with `verify_trees` at `head`) and the live provider.
pub struct Ctx<'a, P> {
    pub p: &'a P,
    pub syncer: &'a Syncer,
    pub d: Deployment,
    pub logs: &'a ChainLogs,
    pub state: &'a StateTree,
    pub keystore: &'a KeystoreTree,
    pub activity: &'a StateActivity,
    pub head: u64,
    pub head_ts: u64,
    pub topics: Topics,
    /// Local code / storage substitutions for positive controls (empty
    /// outside their scopes; see `overlay.rs`).
    pub overlay: &'a Overlay,
}

/// A live transaction: its fields and receipt, as JSON-RPC returned them.
pub struct LiveTx {
    pub hash: B256,
    pub from: A,
    pub to: A,
    pub value: U256,
    pub input: Vec<u8>,
    pub block: u64,
    pub success: bool,
    /// The receipt's logs, decoded by hand from the JSON.
    pub raw: Vec<RawLog>,
    /// The same logs as alloy `Log`s (what a wallet hands the crate).
    pub logs: Vec<Log>,
    /// The block header's timestamp (`eth_getBlockByNumber`).
    pub ts: u64,
}

impl<P: Provider> Ctx<'_, P> {
    pub async fn fetch(&self, hash: B256) -> anyhow::Result<LiveTx> {
        let tx = raw::tx(self.p, hash).await?;
        let receipt = raw::receipt(self.p, hash).await?;
        let block = raw::qty(&receipt["blockNumber"])?;
        let logs: Vec<Log> = serde_json::from_value(receipt["logs"].clone())
            .with_context(|| format!("{hash}: receipt logs"))?;
        let ts = raw::block_ts(self.p, block).await?;
        let raw_logs = raw::raw_logs(&receipt)?;
        // The receipt's own log metadata must describe this tx and block.
        for l in &raw_logs {
            if l.tx != hash || l.block != block || l.removed || l.ts.is_some_and(|t| t != ts) {
                anyhow::bail!("{hash}: receipt log {} has foreign metadata", l.index);
            }
        }
        Ok(LiveTx {
            hash,
            from: raw::addr(&tx["from"])?,
            to: raw::addr(&tx["to"])?,
            value: raw::qty_u256(&tx["value"])?,
            input: raw::unhex(tx["input"].as_str().ok_or_else(|| anyhow!("tx input"))?)?,
            block,
            success: raw::qty(&receipt["status"])? == 1,
            raw: raw_logs,
            logs,
            ts,
        })
    }

    /// The receipt's logs through `Syncer::decode_logs`, with the header
    /// timestamp filled in where the log has none (as `Syncer::scan` does).
    pub fn events(&self, t: &LiveTx) -> privacy_pools::Result<Vec<ChainEvent>> {
        let mut events = self.syncer.decode_logs(&t.logs)?;
        for e in &mut events {
            e.meta.block_timestamp.get_or_insert(t.ts);
        }
        Ok(events)
    }

    /// The scanned event (getLogs) at a receipt event's position.
    pub fn scanned(&self, e: &ChainEvent) -> Option<&ChainEvent> {
        let all = self.logs.events();
        all.binary_search_by_key(&e.meta.position, |x| x.meta.position)
            .ok()
            .map(|i| &all[i])
    }
}

/// A row from a list of problems (PASS when empty).
pub fn problems(rep: &mut Report, name: impl Into<String>, bad: &[String], ok_detail: String) {
    let ok = bad.is_empty();
    rep.check(
        name,
        ok,
        if ok {
            ok_detail
        } else {
            format!("{} problem(s): {}", bad.len(), bad.join("; "))
        },
    );
}

pub fn fe(e: &FlowError) -> String {
    format!("{e:?}")
}

pub fn h(hash: B256) -> String {
    let s = hash.to_string();
    format!("{}…{}", &s[..10], &s[s.len() - 4..])
}

/// A crate fixture (read-only), relative to `crates/privacy-pools/tests/fixtures/v2/flow`.
pub fn fixture(rel: &str) -> anyhow::Result<Vec<u8>> {
    let path = format!(
        "{}/../../crates/privacy-pools/tests/fixtures/v2/flow/{rel}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).with_context(|| format!("read {path}"))
}

/// A crate artifact (read-only), relative to `crates/privacy-pools/artifacts/v2`.
pub fn artifact(rel: &str) -> anyhow::Result<Vec<u8>> {
    let path = format!(
        "{}/../../crates/privacy-pools/artifacts/v2/{rel}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).with_context(|| format!("read {path}"))
}

/// `n` evenly spaced items, always including the first and the last.
pub fn spread<T: Clone>(v: &[T], n: usize) -> Vec<T> {
    if v.len() <= n {
        return v.to_vec();
    }
    (0..n)
        .map(|i| v[i * (v.len() - 1) / (n - 1)].clone())
        .collect()
}

/// The ceremony verifier rendered from the crate's vkey for `circuit_name`
/// (crate fixture `gates/ceremony_verifiers.json`, runtime code).
pub fn ceremony_code(circuit_name: &str) -> anyhow::Result<Vec<u8>> {
    let v: serde_json::Value = serde_json::from_slice(&fixture("gates/ceremony_verifiers.json")?)?;
    raw::unhex(
        v["runtime_code"][circuit_name]
            .as_str()
            .ok_or_else(|| anyhow!("no ceremony code for {circuit_name}"))?,
    )
}

/// A `Groth16Proof` from on-chain proof words (snarkjs Solidity order: `pB`
/// limbs are `[c1, c0]`), and whether all three points are on BN254 (G2 also
/// in its subgroup) — an independent check that this coordinate order is
/// the right one: swapped limbs would not be a curve point.
pub fn groth16(
    pa: &[U; 2],
    pb: &[[U; 2]; 2],
    pc: &[U; 2],
    signals: &[U],
) -> anyhow::Result<(privacy_pools::Groth16Proof, bool)> {
    use ark_bn254::{Fq, Fq2, Fr, G1Affine, G2Affine};
    use std::str::FromStr;
    let fq = |x: &U| -> anyhow::Result<Fq> {
        Fq::from_str(&x.to_string()).map_err(|_| anyhow!("{x} is not a base-field element"))
    };
    let a = G1Affine::new_unchecked(fq(&pa[0])?, fq(&pa[1])?);
    let b = G2Affine::new_unchecked(
        Fq2::new(fq(&pb[0][1])?, fq(&pb[0][0])?),
        Fq2::new(fq(&pb[1][1])?, fq(&pb[1][0])?),
    );
    let c = G1Affine::new_unchecked(fq(&pc[0])?, fq(&pc[1])?);
    let on_curve = a.is_on_curve()
        && c.is_on_curve()
        && b.is_on_curve()
        && b.is_in_correct_subgroup_assuming_on_curve();
    let public_signals = signals
        .iter()
        .map(|x| {
            if *x >= raw::P {
                anyhow::bail!("signal {x} is not below p");
            }
            Fr::from_str(&x.to_string()).map_err(|_| anyhow!("signal {x}"))
        })
        .collect::<anyhow::Result<_>>()?;
    Ok((
        privacy_pools::Groth16Proof {
            proof: ark_groth16::Proof { a, b, c },
            public_signals,
        },
        on_curve,
    ))
}
