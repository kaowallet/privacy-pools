//! "Everything not on the README's list is Sepolia's code and state at the fork block", checked
//! rather than argued, at both ends of the run:
//!
//! - [`fresh_fork`] (first, before BEFORE): `anvil_dumpState` serializes the fork's **local**
//!   layer: what anvil wrote at genesis and every `anvil_set*` cheat, not the state it merely
//!   read from upstream. It must hold nothing but anvil's own genesis dev accounts (10 000 ETH
//!   each, no storage, code and nonce = Sepolia's), and every account in it must otherwise equal
//!   Sepolia. So no cheat came before the run, including on state only an `eth_call` reads.
//! - [`prestate`] (last): every transaction the run mined, from `FORK_BLOCK + 1` to the head, is
//!   traced with `prestateTracer`. Each account's and storage slot's **first-seen** value (its
//!   value before the first transaction that touched it) must equal Sepolia's at the fork block
//!   (read-only `eth_getCode` / `eth_getBalance` / `eth_getTransactionCount` /
//!   `eth_getStorageAt`), unless a cheat the harness recorded ([`Anvil::cheats`]) wrote exactly
//!   that value there. The recorded cheats must themselves be the documented ones: code only at
//!   the 27 live verifier addresses (each its circuit's ceremony runtime), storage only on USDC,
//!   balances only of fresh EOAs (no code, nonce or balance on Sepolia).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use alloy::primitives::{Address, Bytes, B256, U256};
use alloy::providers::Provider;
use anyhow::{anyhow, ensure, Context, Result};
use futures::stream::{self, StreamExt, TryStreamExt};
use serde::Deserialize;

use super::live::{ceremony_artifact, Live};
use super::{Anvil, Cheat, Upstream, USDC};
use crate::actors::{Actor, ANVIL_KEYS};
use crate::lifecycle::flow_api::{check, count};

/// anvil's genesis balance for its dev accounts (`--balance` default, 10 000 ETH).
const ANVIL_DEV_BALANCE: u128 = 10_000 * 10u128.pow(18);

/// Upstream reads in flight at once.
const PARALLEL: usize = 12;

/// One account as `anvil_dumpState` serializes it.
#[derive(Debug, Deserialize)]
struct DumpedAccount {
    balance: U256,
    nonce: serde_json::Value,
    code: Bytes,
    #[serde(default)]
    storage: BTreeMap<B256, U256>,
}

/// One account's pre-state as `prestateTracer` reports it (absent fields: zero / empty).
#[derive(Debug, Deserialize)]
struct PreAccount {
    #[serde(default)]
    balance: U256,
    #[serde(default)]
    nonce: u64,
    #[serde(default)]
    code: Bytes,
    #[serde(default)]
    storage: BTreeMap<B256, U256>,
}

/// A nonce as a JSON number or a hex string.
fn json_u64(v: &serde_json::Value) -> Result<u64> {
    match v {
        serde_json::Value::Number(n) => n.as_u64().ok_or_else(|| anyhow!("nonce {n}")),
        serde_json::Value::String(s) => u64::from_str_radix(s.trim_start_matches("0x"), 16)
            .with_context(|| format!("nonce {s}")),
        _ => Err(anyhow!("nonce {v}")),
    }
}

/// The accounts in the fork's local layer (`anvil_dumpState`, gzip-compressed JSON).
async fn dumped_accounts(anvil: &Anvil) -> Result<BTreeMap<Address, DumpedAccount>> {
    let gz: Bytes = anvil
        .provider
        .raw_request("anvil_dumpState".into(), ())
        .await
        .context("anvil_dumpState")?;
    let mut json = Vec::new();
    flate2::read::GzDecoder::new(gz.as_ref())
        .read_to_end(&mut json)
        .context("anvil_dumpState: not gzip")?;
    let state: serde_json::Value = serde_json::from_slice(&json)?;
    serde_json::from_value(state["accounts"].clone()).context("anvil_dumpState accounts")
}

/// What one upstream read is for.
#[derive(Clone, Copy, Debug)]
enum Lookup {
    Code(Address),
    Balance(Address),
    Nonce(Address),
    Slot(Address, B256),
}

/// Its result.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Code(Bytes),
    Word(U256),
    Nonce(u64),
}

/// The reads, `PARALLEL` at a time, each retried (`Upstream`).
async fn read_all(up: &Upstream, reads: Vec<Lookup>) -> Result<Vec<(Lookup, Value)>> {
    stream::iter(reads)
        .map(|r| async move {
            let v = match r {
                Lookup::Code(a) => Value::Code(up.code(a).await?),
                Lookup::Balance(a) => Value::Word(up.balance(a).await?),
                Lookup::Nonce(a) => Value::Nonce(up.nonce(a).await?),
                Lookup::Slot(a, k) => Value::Word(up.storage(a, U256::from_be_bytes(k.0)).await?),
            };
            Ok::<_, anyhow::Error>((r, v))
        })
        .buffer_unordered(PARALLEL)
        .try_collect()
        .await
}

/// Refuse to run on a fork something already changed: the fork's local layer holds only anvil's
/// genesis dev accounts, and nothing in it differs from Sepolia but their 10 000 ETH (module docs).
/// Call first, before the run reads or writes anything.
pub async fn fresh_fork(anvil: &Anvil, up: &Upstream) -> Result<()> {
    let dumped = dumped_accounts(anvil).await?;
    let dev: BTreeSet<Address> = (0..ANVIL_KEYS.len())
        .map(|i| Actor::anvil("dev", i).map(|a| a.address()))
        .collect::<Result<_>>()?;
    let mut reads = Vec::new();
    for (a, acc) in &dumped {
        reads.extend([Lookup::Code(*a), Lookup::Nonce(*a)]);
        if dev.contains(a) {
            check!(
                acc.balance == U256::from(ANVIL_DEV_BALANCE) && acc.storage.is_empty(),
                "anvil dev account {a}: balance {} and {} storage slots on the fork: not anvil's genesis state",
                acc.balance,
                acc.storage.len()
            );
        } else {
            reads.push(Lookup::Balance(*a));
            reads.extend(acc.storage.keys().map(|k| Lookup::Slot(*a, *k)));
        }
    }
    let n_reads = reads.len();
    for (r, v) in read_all(up, reads).await? {
        let fork = match r {
            Lookup::Code(a) => Value::Code(dumped[&a].code.clone()),
            Lookup::Nonce(a) => Value::Nonce(json_u64(&dumped[&a].nonce)?),
            Lookup::Balance(a) => Value::Word(dumped[&a].balance),
            Lookup::Slot(a, k) => Value::Word(dumped[&a].storage[&k]),
        };
        ensure!(
            fork == v,
            "the fork was changed before the run: {r:?} is {fork:?} on the fork, {v:?} on Sepolia at block {} (start a fresh fork)",
            up.block
        );
    }
    count();
    // anvil 1.7 keeps only written state in this layer; any other account (a later anvil might
    // list what it read) was compared above like the rest.
    let others = dumped.keys().filter(|a| !dev.contains(*a)).count();
    println!(
        "  ✓ fresh fork: anvil_dumpState's local layer = anvil's {} genesis dev accounts (10 000 ETH each, no storage, code and nonce = Sepolia's; never used by the harness){}: no cheat before the run ({n_reads} upstream reads)",
        dumped.len() - others,
        if others == 0 {
            String::new()
        } else {
            format!(" + {others} accounts equal to Sepolia's")
        }
    );
    Ok(())
}

/// The prestate audit (module docs). Call last, after every transaction of the run.
pub async fn prestate(anvil: &Anvil, up: &Upstream, live: &Live) -> Result<()> {
    let p = &anvil.provider;
    let head = p.get_block_number().await?;

    // 1. First-seen values, over every transaction the run mined.
    let mut first: BTreeMap<Address, PreAccount> = BTreeMap::new();
    let mut slots: BTreeMap<(Address, B256), U256> = BTreeMap::new();
    let mut txs = 0usize;
    for b in up.block + 1..=head {
        let block: serde_json::Value = p
            .raw_request("eth_getBlockByNumber".into(), (format!("0x{b:x}"), false))
            .await?;
        let hashes = block["transactions"]
            .as_array()
            .ok_or_else(|| anyhow!("block {b}: no transactions array"))?;
        for h in hashes {
            let h: B256 = serde_json::from_value(h.clone())?;
            let pre: BTreeMap<Address, PreAccount> = p
                .raw_request(
                    "debug_traceTransaction".into(),
                    (h, serde_json::json!({ "tracer": "prestateTracer" })),
                )
                .await
                .with_context(|| format!("debug_traceTransaction {h} (prestateTracer)"))?;
            txs += 1;
            for (a, acc) in pre {
                for (k, v) in &acc.storage {
                    slots.entry((a, *k)).or_insert(*v);
                }
                first.entry(a).or_insert(acc);
            }
        }
    }
    check!(
        txs > 0 && !slots.is_empty(),
        "the audit traced {txs} transactions and {} slots: nothing to compare",
        slots.len()
    );

    // 2. The recorded cheats are the documented ones.
    let cheats = anvil.cheats();
    let verifier_codes: BTreeMap<Address, Bytes> = live
        .verifiers
        .iter()
        .map(|v| Ok((v.address, ceremony_artifact(v.circuit)?.0)))
        .collect::<Result<_>>()?;
    let mut code_cheats = BTreeSet::new();
    let mut balance_cheats = BTreeSet::new();
    let mut storage_cheats = 0usize;
    for c in &cheats {
        match c {
            Cheat::Code(a, code) => {
                ensure!(
                    verifier_codes.get(a) == Some(code),
                    "anvil_setCode at {a}: not a live verifier's ceremony runtime"
                );
                code_cheats.insert(*a);
            }
            Cheat::Storage(a, ..) => {
                ensure!(*a == USDC, "anvil_setStorageAt on {a}, not USDC");
                storage_cheats += 1;
            }
            Cheat::Balance(a, _) => {
                balance_cheats.insert(*a);
            }
        }
    }
    count();
    check!(
        code_cheats.len() == 27,
        "{} verifier addresses got code, expected 27",
        code_cheats.len()
    );
    let fresh_reads: Vec<Lookup> = balance_cheats
        .iter()
        .flat_map(|a| [Lookup::Code(*a), Lookup::Balance(*a), Lookup::Nonce(*a)])
        .collect();
    for (r, v) in read_all(up, fresh_reads).await? {
        let fresh = match &v {
            Value::Code(c) => c.is_empty(),
            Value::Word(w) => w.is_zero(),
            Value::Nonce(n) => *n == 0,
        };
        ensure!(
            fresh,
            "anvil_setBalance target: {r:?} = {v:?} on Sepolia, not a fresh EOA"
        );
    }
    count();
    let wrote = |c: &Cheat| cheats.contains(c);

    // 3. Compare each first-seen value with Sepolia at the fork block.
    let mut reads = Vec::new();
    for a in first.keys() {
        reads.extend([Lookup::Code(*a), Lookup::Balance(*a), Lookup::Nonce(*a)]);
    }
    reads.extend(slots.keys().map(|(a, k)| Lookup::Slot(*a, *k)));
    let n_reads = reads.len();
    let (mut code_diffs, mut balance_diffs, mut slot_diffs) = (Vec::new(), Vec::new(), Vec::new());
    for (r, v) in read_all(up, reads).await? {
        match (r, v) {
            (Lookup::Code(a), Value::Code(sepolia)) => {
                let fork = &first[&a].code;
                if *fork != sepolia {
                    ensure!(
                        wrote(&Cheat::Code(a, fork.clone())),
                        "{a}: the run's transactions first saw code ({} bytes) that is not Sepolia's ({} bytes) and no recorded cheat wrote",
                        fork.len(),
                        sepolia.len()
                    );
                    code_diffs.push(a);
                }
            }
            (Lookup::Balance(a), Value::Word(sepolia)) => {
                let fork = first[&a].balance;
                if fork != sepolia {
                    ensure!(
                        wrote(&Cheat::Balance(a, fork)),
                        "{a}: first-seen balance {fork} wei, Sepolia {sepolia}, and no recorded cheat wrote it"
                    );
                    balance_diffs.push((a, fork));
                }
            }
            (Lookup::Nonce(a), Value::Nonce(sepolia)) => {
                ensure!(
                    first[&a].nonce == sepolia,
                    "{a}: first-seen nonce {}, Sepolia {sepolia}",
                    first[&a].nonce
                );
            }
            (Lookup::Slot(a, k), Value::Word(sepolia)) => {
                let fork = slots[&(a, k)];
                if fork != sepolia {
                    ensure!(
                        wrote(&Cheat::Storage(a, k, fork)),
                        "{a} slot {k}: first-seen {fork}, Sepolia {sepolia}, and no recorded cheat wrote it"
                    );
                    slot_diffs.push((a, k, fork));
                }
            }
            (r, v) => return Err(anyhow!("audit: {r:?} answered {v:?}")),
        }
    }
    count();
    // The audit sees each kind of cheat (it is not vacuous): swapped verifiers the pool called,
    // the USDC balance slot, and the fresh EOAs that sent transactions.
    check!(
        !code_diffs.is_empty() && !slot_diffs.is_empty() && !balance_diffs.is_empty(),
        "the audit saw {} code, {} slot and {} balance differences: a cheat kind is missing",
        code_diffs.len(),
        slot_diffs.len(),
        balance_diffs.len()
    );
    println!(
        "  ✓ prestate audit: {txs} transactions in blocks {}..={head} traced (prestateTracer); {} accounts and {} storage slots first seen by them all equal Sepolia at block {} ({n_reads} upstream reads), except exactly the harness's recorded cheats: the code of {} swapped verifiers the pool called (ceremony runtime), {} USDC slot(s) ({}), the balances of {} fresh EOAs ({}). Cheats recorded: 27 verifier codes, {storage_cheats} USDC slot writes (balance-slot probe), {} fresh-EOA balances; nonces all Sepolia's",
        up.block + 1,
        first.len(),
        slots.len(),
        up.block,
        code_diffs.len(),
        slot_diffs.len(),
        slot_diffs
            .iter()
            .map(|(_, k, v)| format!("{}… = {v}", &k.to_string()[..10]))
            .collect::<Vec<_>>()
            .join(", "),
        balance_diffs.len(),
        balance_diffs
            .iter()
            .map(|(_, v)| format!("{} ETH", v / U256::from(10u128.pow(18))))
            .collect::<Vec<_>>()
            .join(" / "),
        balance_cheats.len()
    );
    Ok(())
}
