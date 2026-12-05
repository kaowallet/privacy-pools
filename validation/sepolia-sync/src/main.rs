//! Read-only live check of the Privacy Pools v2 sync stack and wallet-flow
//! layer (`v2::flow`) against Sepolia v9.
//!
//! 1. `Syncer::scan` every v2 log of `Deployment::SEPOLIA`, deploy block to a
//!    pinned head (chunked `eth_getLogs`, range-capped chunks bisected).
//! 2. Rebuild the state and keystore trees (every event root checked), anchor
//!    them with `Syncer::verify_trees` at the pinned block, probe the root
//!    validity reads, and compare against the recorded inventory.
//! 3. Incremental: scan `[deploy, mid]` then `[mid+1, head]`, continue the
//!    trees, and require the one-shot roots (plus overlap / dedup paths).
//! 4. `Deployment::from_pool_vault` must reproduce `Deployment::SEPOLIA`.
//! 5. Every `LeavesInserted` must hold exactly the commitment / nullifier
//!    leaves of its deposit / transact / ragequit (an independent pairing, and
//!    `ChainLogs::state_activity` against the verified tree); a sample is
//!    checked against `commitments()` / `spentNullifiers()` and keystore
//!    leaves against `nullifyingKeys()` / `viewingKeys()`.
//! 6. Discovery: `v2::discover` with a random account over every `Note`, a
//!    synthetic own note continuing the live tree (found, then spent), and
//!    the attacks anchoring stops (an invented deposit, a hidden spend).
//! 7. Decodes cross-checked against recorded raw logs.
//! 8. Regressions of fixed review findings (empty-tree verification,
//!    incremental anchoring, unset viewing keys).
//!
//! Sections 9–14 check the stage-4 flow layer on live data. Sepolia v9
//! cannot verify this crate's proofs (its verifiers predate the ceremony
//! keys), so nothing here proves or sends: proof-bearing flows run on anvil
//! (`validation/anvil-lifecycle-v2`). Every crate answer is compared with an
//! independent read — hand-built JSON-RPC and hand-decoded ABI words
//! (`raw.rs`), never the crate's bindings. Where Sepolia's answer is "no",
//! a positive control runs the same crate call on live state with a local
//! overlay (`overlay.rs`: overlaid code / storage answered locally, the
//! overlay sent as the `eth_call` state override):
//!
//! 9. Gates: `paused` (overlay: flag set → true), `params` (vs stage-3
//!    values), all 27 verifiers (address / selector vs raw reads and the
//!    recorded table, an own scan of the ceremony vkey constants in the live
//!    code: only gamma's 4 occur), `verifier_accepts_bundled_keys == false`
//!    and `check_verifier` → `VerifierKeyMismatch` for all 27 (overlay: each
//!    verifier's code := its ceremony verifier → true / Ok for all 27, wrong
//!    circuit → false), `keystore_supports_relayed_registration` /
//!    `keystore_eip712_domain_ok == false` (overlay: a synthetic
//!    implementation → true; the proxy is not what is read), both relays vs
//!    `SEPOLIA_RELAYS` / `SEPOLIA_RELAY_CODE_HASHES` plus non-relay
//!    refusals, `refresh_deployment`, `check_proof_roots`.
//! 10. Account: real registrations (leaf from the AuthPolicy hints in the
//!     verified tree), `keystore_status` / `confirm_keystore_status` with a
//!     throwaway key family → `ForeignKeys { Some(nkh) }`, an unregistered
//!     address → `Unregistered`; `plan_registration` and a rotation
//!     (`update_auth_policy_tx`) preflighted by `eth_call` against the live
//!     Keystore (and the reverts of their negative controls).
//! 11. Association set: `latest_association_set` at one block, the CID
//!     placeholder refused, the saved fixture set anchored to its historical
//!     root (and the real SDK's per-label verdicts), the live set from the
//!     dev ASP anchored to `latestASPRoot`, label membership for the lineage
//!     labels of recent live ragequits (deposit labels are private).
//! 12. Deposit: `validate_deposit` vs live configs and the fees real deposits
//!     paid, `match_deposit` on live receipts (native, USDC, 9-log USDT,
//!     latest), `abi::deposit_calldata` = their input byte-exact,
//!     `erc20_allowance` / `plan_approvals` vs live allowances (incl. the
//!     one-way Entrypoint → PoolVault allowance), the crate's ceremony-key
//!     deposit proof as an `eth_call` differential (live verifier →
//!     `InvalidDepositProof`; deposit verifier's code := the ceremony
//!     verifier → accepted; bent → refused), replays (a landed deposit OK at
//!     its parent / `CommitmentAlreadyUsed` at head, stale fee, no allowance).
//! 13. Transact / relayer: `verify_spend` on live receipts of every kind, the
//!     transact context of live proofs, `abi::transact_calldata` /
//!     `relay_calldata` = their input byte-exact, `verify_relayed` on live
//!     `Relayed` receipts, and `eth_call` revert probes decoded by
//!     `revert_from_rpc_error` / `decode_revert` / `revert_from_rpc_message`:
//!     every refusal up to and including the proof check, the ones after it
//!     with an always-true verifier stub, a live ragequit's.
//! 14. Notes: records of every live ragequit → anchoring, `apply_activity`,
//!     `Exited` / `ExitPending` by finality, balances, spendability, reorg
//!     rewind / readmit, `journal::reconcile`, transact spends → `Spent`,
//!     `match_ragequit` on live receipts, `abi::ragequit_calldata` = their
//!     input byte-exact.
//! 15. Read-only audit: every request sent was a read method.
//!
//! Only read-only JSON-RPC, enforced at the transport (`report::READ_METHODS`;
//! anything else is refused before the RPC — self-tested offline in section
//! 0): eth_chainId, eth_blockNumber, eth_getBlockByNumber, eth_getLogs,
//! eth_call (some with a state override: pause flag, balance, verifier code,
//! a storage word), eth_getCode, eth_getStorageAt, eth_getBalance,
//! eth_getTransactionByHash, eth_getTransactionReceipt. Plus one HTTPS GET of
//! the public association set from the dev ASP (`ASP_HTTP=0` skips it).
//! Never a transaction.
//!
//! `PIN_BLOCK` pins the scan, the trees and every read made at the head
//! (anchors, registry reads, the `eth_call` probes and replays); the flow
//! sections' gate / configuration / allowance reads are crate calls at
//! `latest`, each compared with a raw read at `latest`.
//!
//! ```text
//! cargo run --release                                        # Tenderly, 50k-block chunks
//! RPC_URL=https://… CHUNK_SIZE=10000 cargo run --release  # full history + state overrides
//! PIN_BLOCK=12118700 cargo run --release                     # scan to a fixed (past) block
//! ASP_HTTP=0 cargo run --release                             # no ASP request
//! ASP_URL=https://… cargo run --release                      # another ASP
//! ```

mod expect;
mod flow_account;
mod flow_asp;
mod flow_deposit;
mod flow_gates;
mod flow_notes;
mod flow_spend;
mod live;
mod overlay;
mod raw;
mod report;
mod vectors;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Instant;

use alloy::eips::BlockNumberOrTag;
use alloy::primitives::B256;
use alloy::providers::{Provider, ProviderBuilder};
use alloy::rpc::client::ClientBuilder;
use alloy::rpc::types::Log;
use alloy::signers::local::PrivateKeySigner;
use alloy::signers::SignerSync;
use alloy::transports::layers::RetryBackoffLayer;
use anyhow::{anyhow, bail, Context};
use futures::StreamExt;
use privacy_pools::v2::abi::IEntrypoint;
use privacy_pools::v2::{
    self, note, ChainEvent, ChainLogs, Deployment, Event, Keys, KeystoreTree, LogMeta, LogPosition,
    Note, NotePayload, SealEntropy, StateTree, Syncer, ValueWidth,
};
use privacy_pools::{from_alloy_address, to_alloy_address, verify_inclusion, Address, Field};

use overlay::{Overlay, OverlayLayer};
use report::{secs, CountLayer, Report, RpcStats};

const DEFAULT_RPC: &str = "https://sepolia.gateway.tenderly.co";
const SEPOLIA_CHAIN_ID: u64 = 11_155_111;
/// Blocks behind `latest` to pin the head at (reorg margin).
const CONFIRMATIONS: u64 = 12;
/// Concurrent `eth_call`s for the sampled reads.
const PARALLEL_CALLS: usize = 4;
/// Rate-limit retries (alloy `RetryBackoffLayer` with the crate's
/// `v2::ThrottleRetryPolicy`: rate limits only, never a range cap): attempts,
/// initial backoff (ms), compute units per second. Public RPCs throttle
/// bursts of `eth_call`s.
const RETRY: (u32, u64, u64) = (10, 1_000, 330);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let rpc = std::env::var("RPC_URL").unwrap_or_else(|_| DEFAULT_RPC.into());
    let chunk: u64 = match std::env::var("CHUNK_SIZE") {
        Ok(s) => s.parse().context("CHUNK_SIZE")?,
        Err(_) if rpc.contains("tenderly") => 50_000,
        Err(_) => 10_000,
    };
    let stats = RpcStats::default();
    let overlay = Overlay::default();
    // Outermost the overlay (empty: pass-through; set only inside the
    // positive-control scopes of sections 9 and 12), then retry, then the
    // counter + read-only guard: it sees every HTTP attempt and refuses any
    // method outside `report::READ_METHODS` before the transport.
    let client = ClientBuilder::default()
        .layer(OverlayLayer(overlay.clone()))
        .layer(RetryBackoffLayer::new_with_policy(
            RETRY.0,
            RETRY.1,
            RETRY.2,
            v2::ThrottleRetryPolicy,
        ))
        .layer(CountLayer(stats.clone()))
        .http(rpc.parse()?);
    let provider = ProviderBuilder::new().connect_client(client);

    println!("Privacy Pools v2 — Sepolia v9 live sync check (read-only)");
    println!("  rpc {rpc}, chunk {chunk} blocks");
    println!(
        "  read-only at the transport: only {} are sent; any other method is refused before the RPC",
        report::READ_METHODS.join(", ")
    );
    let started = Instant::now();
    let mut rep = Report::default();
    let result = run(&mut rep, &provider, &stats, &overlay, chunk).await;
    read_only_audit(&mut rep, &stats);
    let total = started.elapsed();

    println!("\n== Summary");
    for (what, d) in &rep.timings {
        println!("  {what:<44} {}", secs(*d));
    }
    println!("  {:<44} {}", "total", secs(total));
    println!("  JSON-RPC requests (ok / error responses, incl. reverts and retried rate limits):");
    for (method, (ok, err)) in stats.snapshot() {
        println!("    {method:<24} {ok:>6} / {err}");
    }
    let o = overlay.total();
    println!(
        "  overlay (positive controls): {} eth_getCode + {} eth_getStorageAt answered locally, {} eth_call sent with it as state override",
        o.code, o.storage, o.calls
    );
    let failed: Vec<_> = rep.failures().collect();
    let passed = rep.rows.len() - failed.len();
    if let Err(e) = &result {
        println!("\n  ABORTED: {e:#}");
    }
    for f in &failed {
        println!("  FAIL [{}] {} — {}", f.section, f.name, f.detail);
    }
    if failed.is_empty() && result.is_ok() {
        println!("\nPASS — {passed} checks passed in {}", secs(total));
        Ok(())
    } else {
        println!(
            "\nFAIL — {} of {} checks failed{}",
            failed.len(),
            rep.rows.len(),
            if result.is_err() { " (aborted)" } else { "" }
        );
        std::process::exit(1);
    }
}

async fn run<P: Provider>(
    rep: &mut Report,
    provider: &P,
    stats: &RpcStats,
    overlay: &Overlay,
    chunk: u64,
) -> anyhow::Result<()> {
    // --- 0. connect + pin --------------------------------------------------------
    rep.section("0. connect + pin head");
    let guard = report::guard_self_test().await;
    rep.check(
        "transport guard (offline self-test): eth_sendRawTransaction, eth_sendTransaction, eth_sign, eth_signTransaction, personal_sign, eth_estimateGas refused before the transport; a read passes",
        guard.is_ok(),
        guard.err().unwrap_or_default(),
    );

    let chain_id = provider.get_chain_id().await?;
    rep.eq("eth_chainId is Sepolia", chain_id, SEPOLIA_CHAIN_ID);
    if chain_id != SEPOLIA_CHAIN_ID {
        bail!("not Sepolia");
    }
    let latest = provider.get_block_number().await?;
    let head = match std::env::var("PIN_BLOCK") {
        Ok(s) => s.parse().context("PIN_BLOCK")?,
        Err(_) => latest - CONFIRMATIONS,
    };
    let head_ts = block_timestamp(provider, head).await?;
    rep.info(format!(
        "latest {latest}, pinned head {head} (ts {head_ts})"
    ));

    let d = Deployment::SEPOLIA;
    let mut syncer = Syncer::new(d);
    syncer.chunk_size = chunk;

    // --- 1. one-shot scan --------------------------------------------------------
    rep.section("1. one-shot scan (Syncer::scan, deploy block -> head)");
    let before = stats.get("eth_getLogs");
    let t = Instant::now();
    let logs = syncer
        .scan(provider, d.deploy_block, head)
        .await
        .context("one-shot scan")?;
    let scan_time = t.elapsed();
    let after = stats.get("eth_getLogs");
    rep.time("one-shot scan", scan_time);
    rep.info(format!(
        "{} events over {} blocks; eth_getLogs {} ok / {} error responses (bisected)",
        logs.events().len(),
        head - d.deploy_block + 1,
        after.0 - before.0,
        after.1 - before.1
    ));
    let ordered = logs
        .events()
        .windows(2)
        .all(|w| w[0].meta.position < w[1].meta.position);
    rep.check(
        "events strictly ordered by (block, logIndex), no duplicates",
        ordered,
        "",
    );
    let in_range = logs
        .events()
        .iter()
        .all(|e| (d.deploy_block..=head).contains(&e.meta.position.block));
    rep.check("every event within [deploy_block, head]", in_range, "");
    let no_ts = logs
        .events()
        .iter()
        .filter(|e| e.meta.block_timestamp.is_none())
        .count();
    rep.eq("events without blockTimestamp", no_ts, 0);

    // --- 2. trees + anchors + inventory -------------------------------------------
    rep.section("2. rebuild trees, verify on-chain, compare inventory");
    // Empty trees must be usable before anything is applied to them.
    guarded(
        rep,
        "LeanImt::default().size() == 0 (same as LeanImt::new())",
        || Ok(privacy_pools::LeanImt::default().size() == 0),
    );
    guarded(rep, "StateTree::new().size() == 0", || {
        Ok(StateTree::new().size() == 0)
    });
    guarded(rep, "KeystoreTree::new().size() == 0", || {
        Ok(KeystoreTree::new().size() == 0)
    });
    let t = Instant::now();
    let state = guarded(
        rep,
        "state_tree(): every LeavesInserted index + root reproduced",
        || logs.state_tree(),
    );
    let keystore = guarded(
        rep,
        "keystore_tree(): every LeafInserted / LeafUpdated root reproduced",
        || logs.keystore_tree(),
    );
    rep.time("tree rebuild (all events)", t.elapsed());
    let trees = state.zip(keystore);
    if let Some((state, keystore)) = &trees {
        rep.info(format!(
            "state: {} leaves, depth {}, root {}",
            state.size(),
            state.tree().depth(),
            dec(state.root())
        ));
        rep.info(format!(
            "keystore: {} leaves, depth {}, root {}",
            keystore.size(),
            keystore.tree().depth(),
            dec(keystore.root())
        ));
        let t = Instant::now();
        anchors(
            rep, provider, &syncer, &logs, state, keystore, head, head_ts,
        )
        .await?;
        rep.time("on-chain root checks", t.elapsed());
    } else {
        rep.check(
            "on-chain tree anchors (verify_trees, roots)",
            false,
            BLOCKED,
        );
    }
    inventory(rep, &logs);

    // --- 3. incremental ------------------------------------------------------------
    rep.section("3. incremental scan + continuation");
    if let Some((state, keystore)) = &trees {
        incremental(rep, provider, stats, &syncer, &logs, state, keystore, head).await?;
    } else {
        rep.check("incremental scan + tree continuation", false, BLOCKED);
    }

    // --- 4. deployment discovery -----------------------------------------------------
    rep.section("4. Deployment::from_pool_vault");
    let t = Instant::now();
    match Deployment::from_pool_vault(provider, d.pool_vault, d.entrypoint, d.deploy_block).await {
        Ok(found) => {
            rep.eq("keystore() = SEPOLIA.keystore", found.keystore, d.keystore);
            rep.eq(
                "aspRegistry() = SEPOLIA.asp_registry",
                found.asp_registry,
                d.asp_registry,
            );
            rep.eq("whole Deployment = SEPOLIA", found, d);
        }
        Err(e) => {
            rep.check("from_pool_vault", false, e.to_string());
        }
    }
    let pv = IEntrypoint::new(d.entrypoint, provider)
        .poolVault()
        .call()
        .await?;
    rep.eq(
        "Entrypoint.poolVault() = SEPOLIA.pool_vault",
        pv,
        d.pool_vault,
    );
    for &(name, asset, enabled, min, bps) in expect::ASSETS {
        let asset = to_alloy_address(Address::from_hex(asset)?);
        match syncer.asset_config(provider, asset).await {
            Ok(c) => {
                let got = (
                    c.enabled,
                    c.minAmount.to_string(),
                    c.vettingFeeBPS.to_string(),
                    c.maxRelayFee == alloy::primitives::U256::MAX,
                );
                rep.eq(
                    format!("asset_config({name}) (enabled, min, feeBPS, maxRelayFee=MAX)"),
                    got,
                    (enabled, min.to_string(), bps.to_string(), true),
                );
            }
            Err(e) => {
                rep.check(format!("asset_config({name})"), false, e.to_string());
            }
        }
    }
    rep.time("deployment reads", t.elapsed());

    // --- 5. leaves, timestamps, nullifiers, keystore accounts ------------------------
    rep.section("5. leaves vs commitments() / spentNullifiers() / keystore");
    let t = Instant::now();
    leaves(rep, provider, &syncer, &logs, trees.as_ref()).await?;
    rep.time("leaf + read checks", t.elapsed());

    // --- 6. discovery ------------------------------------------------------------------
    rep.section("6. discovery (random account, synthetic own note, attacks)");
    match trees.as_ref() {
        Some((state, _)) => discovery(rep, &logs, state, head)?,
        None => {
            rep.check("discovery", false, BLOCKED);
        }
    }

    // --- 7. decode vectors ---------------------------------------------------------------
    rep.section("7. decode cross-check vs recorded raw logs");
    decode_vectors(rep, &syncer, &logs)?;

    // --- 8. regressions -------------------------------------------------------------------
    rep.section("8. regressions of fixed review findings");
    regressions(rep, provider, &syncer, &logs, trees.as_ref(), head).await?;

    // --- 9–14. the stage-4 flow layer (v2::flow), live -------------------------------------
    let Some((state, keystore)) = trees.as_ref() else {
        rep.section("9–14. flow layer");
        rep.check("flow sections", false, BLOCKED);
        return Ok(());
    };
    let Some(activity) = rep.ok(
        "state_activity(verified tree) for the flow sections",
        logs.state_activity(state),
    ) else {
        return Ok(());
    };
    let ctx = live::Ctx {
        p: provider,
        syncer: &syncer,
        d,
        logs: &logs,
        state,
        keystore,
        activity: &activity,
        head,
        head_ts,
        topics: raw::Topics::new(),
        overlay,
    };
    let aborted = |rep: &mut Report, n: &str, e: anyhow::Error| {
        rep.check(
            format!("section {n} completed"),
            false,
            format!("aborted: {e:#}"),
        );
    };
    rep.section("9. flow gates (live): pause, params, verifiers, keystore, relays, roots");
    let t = Instant::now();
    if let Err(e) = flow_gates::run(rep, &ctx).await {
        aborted(rep, "9", e);
    }
    rep.time("9. flow gates", t.elapsed());
    rep.section("10. account (live): registrations, foreign keys, preflighted plans");
    let t = Instant::now();
    if let Err(e) = flow_account::run(rep, &ctx).await {
        aborted(rep, "10", e);
    }
    rep.time("10. account", t.elapsed());
    rep.section("11. association set (live): registry, fixture set, served set, labels");
    let t = Instant::now();
    let set = flow_asp::run(rep, &ctx).await.unwrap_or_else(|e| {
        aborted(rep, "11", e);
        None
    });
    rep.time("11. association set", t.elapsed());
    rep.section("12. deposit (live): configs, receipts, approvals, replays");
    let t = Instant::now();
    if let Err(e) = flow_deposit::run(rep, &ctx).await {
        aborted(rep, "12", e);
    }
    rep.time("12. deposit", t.elapsed());
    rep.section("13. transact / relayer (live): receipts, context, Relayed, revert probes");
    let t = Instant::now();
    if let Err(e) = flow_spend::run(rep, &ctx).await {
        aborted(rep, "13", e);
    }
    rep.time("13. transact / relayer", t.elapsed());
    rep.section("14. notes (live): ragequit records, status, balances, reorg, journal");
    let t = Instant::now();
    if let Err(e) = flow_notes::run(rep, &ctx, set.as_ref()).await {
        aborted(rep, "14", e);
    }
    rep.time("14. notes", t.elapsed());
    Ok(())
}

/// Every request the run sent is one of the read methods, and none was
/// refused by the guard (a refusal means some code tried to write).
fn read_only_audit(rep: &mut Report, stats: &RpcStats) {
    rep.section("15. read-only audit (transport counter)");
    let snap = stats.snapshot();
    let other: Vec<String> = snap
        .keys()
        .filter(|k| !report::READ_METHODS.contains(&k.as_str()))
        .cloned()
        .collect();
    rep.check(
        "every JSON-RPC request sent was a read method; nothing was refused by the guard",
        other.is_empty(),
        if other.is_empty() {
            format!("{} distinct methods, all reads", snap.len())
        } else {
            format!("unexpected: {}", other.join(", "))
        },
    );
}

// --- 8. regressions -------------------------------------------------------------------------

async fn regressions<P: Provider>(
    rep: &mut Report,
    provider: &P,
    syncer: &Syncer,
    logs: &ChainLogs,
    trees: Option<&(StateTree, KeystoreTree)>,
    head: u64,
) -> anyhow::Result<()> {
    // verify_trees used to skip empty trees: a log source returning nothing
    // passed. Empty trees must now be checked against the (non-empty) chain.
    let empty = syncer
        .verify_trees(provider, &StateTree::new(), &KeystoreTree::new(), head)
        .await;
    rep.check(
        format!("verify_trees(empty StateTree, empty KeystoreTree) at block {head} is rejected"),
        empty.is_err(),
        empty.err().map(|e| e.to_string()).unwrap_or_default(),
    );
    // One empty tree next to a correct one fails too.
    if let Some((state, keystore)) = trees {
        let r = syncer
            .verify_trees(provider, state, &KeystoreTree::new(), head)
            .await;
        rep.check(
            "verify_trees(correct state, empty keystore) is rejected",
            r.is_err(),
            r.err().map(|e| e.to_string()).unwrap_or_default(),
        );
        let r = syncer
            .verify_trees(provider, &StateTree::new(), keystore, head)
            .await;
        rep.check(
            "verify_trees(empty state, correct keystore) is rejected",
            r.is_err(),
            r.err().map(|e| e.to_string()).unwrap_or_default(),
        );
    }
    // Just before the first insert into either tree, both contracts are
    // deployed and empty: empty trees verify there.
    let first = logs
        .events()
        .iter()
        .find(|e| {
            matches!(
                e.event,
                Event::LeavesInserted { .. } | Event::KeystoreLeafInserted { .. }
            )
        })
        .map(|e| e.meta.position.block)
        .ok_or_else(|| anyhow!("no tree inserts"))?;
    let before = first - 1;
    rep.ok(
        format!("verify_trees(empty, empty) at block {before}, before the first insert"),
        syncer
            .verify_trees(provider, &StateTree::new(), &KeystoreTree::new(), before)
            .await,
    );

    // ChainLogs::viewing_key now reads a disabled (zero) key as unset, like
    // Syncer::viewing_key.
    let mut latest: HashMap<[u8; 20], [u8; 32]> = HashMap::new();
    for e in logs.events() {
        if let Event::ViewingKeySet {
            account,
            viewing_key,
        } = &e.event
        {
            latest.insert(account.0, *viewing_key);
        }
    }
    let disabled: Vec<Address> = latest
        .iter()
        .filter(|(_, k)| **k == [0; 32])
        .map(|(a, _)| Address(*a))
        .collect();
    rep.check(
        "ChainLogs::viewing_key() is None for every disabled (zero) key",
        disabled.iter().all(|a| logs.viewing_key(*a).is_none()),
        format!(
            "{} accounts set a viewing key, {} currently disabled",
            latest.len(),
            disabled.len()
        ),
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn anchors<P: Provider>(
    rep: &mut Report,
    provider: &P,
    syncer: &Syncer,
    logs: &ChainLogs,
    state: &StateTree,
    keystore: &KeystoreTree,
    head: u64,
    head_ts: u64,
) -> anyhow::Result<()> {
    rep.ok(
        format!("verify_trees(state, keystore) at block {head}"),
        syncer.verify_trees(provider, state, keystore, head).await,
    );
    let li_roots: Vec<(Field, u64)> = logs
        .events()
        .iter()
        .filter_map(|e| match &e.event {
            Event::LeavesInserted { root, .. } => Some((*root, e.meta.position.block)),
            _ => None,
        })
        .collect();
    rep.eq(
        "rebuilt state root = last LeavesInserted root",
        dec(state.root()),
        dec(li_roots.last().map(|r| r.0)),
    );
    let current = syncer.current_state_root(provider, Some(head)).await;
    rep.eq(
        "current_state_root(head) = rebuilt root",
        current.map(dec).map_err(|e| e.to_string()),
        Ok(dec(state.root())),
    );

    // Root ring: one slot per LeavesInserted, 16 slots.
    let mut ring_bad = Vec::new();
    for (k, (root, _)) in li_roots
        .iter()
        .rev()
        .take(expect::ROOT_HISTORY + 1)
        .enumerate()
    {
        let known = syncer
            .is_known_state_root(provider, *root, Some(head))
            .await?;
        if known != (k < expect::ROOT_HISTORY) {
            ring_bad.push(format!("#{k} from the end: known={known}"));
        }
    }
    rep.check(
        "is_known_state_root: last 16 LeavesInserted roots known, 17th not",
        ring_bad.is_empty(),
        ring_bad.join(", "),
    );
    let zero = syncer
        .is_known_state_root(provider, Field::ZERO, Some(head))
        .await?;
    rep.eq("is_known_state_root(0) is false", zero, false);
    let first_li_block = li_roots
        .first()
        .map(|r| r.1)
        .ok_or_else(|| anyhow!("no inserts"))?;
    let early = syncer
        .current_state_root(provider, Some(first_li_block - 1))
        .await;
    rep.eq(
        format!(
            "current_state_root(block {}) before the first insert is None",
            first_li_block - 1
        ),
        early.map(dec).map_err(|e| e.to_string()),
        Ok(dec(None)),
    );

    // Keystore: current root, and the superseded root's liveness window.
    let ks_current = syncer.current_keystore_root(provider, Some(head)).await;
    rep.eq(
        "current_keystore_root(head) = rebuilt root",
        ks_current.map(|r| dec(Some(r))).map_err(|e| e.to_string()),
        Ok(dec(keystore.root())),
    );
    if let Some(root) = keystore.root() {
        let known = syncer
            .is_known_keystore_root(provider, root, Some(head))
            .await?;
        rep.eq("is_known_keystore_root(current, head)", known, true);
    }
    let ks_ops: Vec<(Field, LogMeta)> =
        logs.events()
            .iter()
            .filter_map(|e| match &e.event {
                Event::KeystoreLeafInserted { root, .. }
                | Event::KeystoreLeafUpdated { root, .. } => Some((*root, e.meta)),
                _ => None,
            })
            .collect();
    if let [.., (prev, _), (_, last)] = ks_ops.as_slice() {
        let last_ts = last.block_timestamp.unwrap_or_default();
        let at_op = syncer
            .is_known_keystore_root(provider, *prev, Some(last.position.block))
            .await?;
        rep.eq(
            format!(
                "is_known_keystore_root(superseded root) at the superseding block {}",
                last.position.block
            ),
            at_op,
            true,
        );
        let want = head_ts < last_ts + expect::KEYSTORE_LIVENESS;
        let at_head = syncer
            .is_known_keystore_root(provider, *prev, Some(head))
            .await?;
        rep.eq(
            format!(
                "is_known_keystore_root(superseded root) at head ({}s after supersession, liveness {}s)",
                head_ts.saturating_sub(last_ts),
                expect::KEYSTORE_LIVENESS
            ),
            at_head,
            want,
        );
    }

    // ASP: latestASPRoot is the last ASPRootUpdated; None before the first.
    let asp: Vec<(Field, u64)> = logs
        .events()
        .iter()
        .filter_map(|e| match &e.event {
            Event::AspRootUpdated { root, .. } => Some((*root, e.meta.position.block)),
            _ => None,
        })
        .collect();
    let latest = syncer.latest_asp_root(provider, Some(head)).await;
    rep.eq(
        "latest_asp_root(head) = last ASPRootUpdated root",
        latest.map(dec).map_err(|e| e.to_string()),
        Ok(dec(asp.last().map(|a| a.0))),
    );
    if let Some(&(_, first_block)) = asp.first() {
        let none = syncer
            .latest_asp_root(provider, Some(first_block - 1))
            .await;
        rep.eq(
            format!(
                "latest_asp_root(block {}) before the first update is None",
                first_block - 1
            ),
            none.map(dec).map_err(|e| e.to_string()),
            Ok(dec(None)),
        );
        let last_in_block = asp.iter().rev().find(|a| a.1 == first_block).map(|a| a.0);
        let first = syncer.latest_asp_root(provider, Some(first_block)).await;
        rep.eq(
            format!("latest_asp_root(block {first_block}) = its ASPRootUpdated"),
            first.map(dec).map_err(|e| e.to_string()),
            Ok(dec(last_in_block)),
        );
    }
    Ok(())
}

// --- 2b. inventory ------------------------------------------------------------------------

fn inventory(rep: &mut Report, logs: &ChainLogs) {
    let pinned = subset(logs, |b| b <= expect::INVENTORY_BLOCK);
    let later = logs.events().len() - pinned.events().len();
    rep.info(format!(
        "{} events at or before inventory block {}, {later} after it",
        pinned.events().len(),
        expect::INVENTORY_BLOCK
    ));
    if later > 0 {
        let mut by_kind: BTreeMap<&str, usize> = BTreeMap::new();
        for e in &logs.events()[pinned.events().len()..] {
            *by_kind.entry(kind(&e.event)).or_default() += 1;
        }
        rep.info(format!("new since the inventory: {by_kind:?}"));
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for e in pinned.events() {
        *counts.entry(kind(&e.event)).or_default() += 1;
    }
    let got: Vec<(&str, usize)> = expect::EVENT_COUNTS
        .iter()
        .map(|(k, _)| (*k, counts.get(k).copied().unwrap_or(0)))
        .collect();
    rep.eq(
        "per-event log counts (inventory)",
        got,
        expect::EVENT_COUNTS.to_vec(),
    );

    let s = guarded(rep, "inventory-block state_tree()", || pinned.state_tree());
    let k = guarded(rep, "inventory-block keystore_tree()", || {
        pinned.keystore_tree()
    });
    if let (Some(s), Some(k)) = (s, k) {
        rep.eq(
            "state tree at inventory block (size, depth, root)",
            (s.size(), s.tree().depth(), dec(s.root())),
            (
                expect::STATE_SIZE,
                expect::STATE_DEPTH,
                expect::STATE_ROOT.into(),
            ),
        );
        rep.eq(
            "keystore tree at inventory block (size, depth, root)",
            (k.size(), k.tree().depth(), dec(k.root())),
            (
                expect::KEYSTORE_SIZE,
                expect::KEYSTORE_DEPTH,
                expect::KEYSTORE_ROOT.into(),
            ),
        );
        let leaf = k.tree().leaves().get(expect::UPDATED_INDEX).copied();
        rep.eq(
            "keystore leaf 501 is the rotated (LeafUpdated) leaf",
            dec(leaf),
            expect::UPDATED_LEAF.to_string(),
        );
    }
    let first_roots: Vec<String> = pinned
        .events()
        .iter()
        .filter_map(|e| match &e.event {
            Event::LeavesInserted { root, .. } => Some(root.to_decimal()),
            _ => None,
        })
        .take(5)
        .collect();
    rep.eq(
        "first 5 state roots",
        first_roots,
        expect::FIRST_STATE_ROOTS
            .iter()
            .map(|s| s.to_string())
            .collect(),
    );

    let asp: Vec<Field> = pinned
        .events()
        .iter()
        .filter_map(|e| match &e.event {
            Event::AspRootUpdated { root, .. } => Some(*root),
            _ => None,
        })
        .collect();
    rep.eq(
        "ASP roots (distinct, last)",
        (
            asp.iter().collect::<HashSet<_>>().len(),
            dec(asp.last().copied()),
        ),
        (
            expect::DISTINCT_ASP_ROOTS,
            expect::LATEST_ASP_ROOT.to_string(),
        ),
    );

    let mut hints = HashSet::new();
    let mut empty = 0;
    for (_, hint, data) in pinned.notes() {
        hints.insert(*hint);
        if data.is_empty() && *hint == [0; 32] {
            empty += 1;
        }
    }
    rep.eq(
        "Note logs (zero-hint empty, distinct hints)",
        (empty, hints.len()),
        (expect::EMPTY_NOTES, expect::DISTINCT_HINTS),
    );

    let mut shapes: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    let mut callers: HashMap<[u8; 20], usize> = HashMap::new();
    let mut zero_asset = 0;
    for e in pinned.events() {
        if let Event::Transacted {
            commitments,
            nullifiers,
            asset,
            caller,
            ..
        } = &e.event
        {
            *shapes
                .entry((nullifiers.len(), commitments.len()))
                .or_default() += 1;
            *callers.entry(caller.0).or_default() += 1;
            zero_asset += usize::from(*asset == Address::ZERO);
        }
    }
    rep.eq(
        "transact NxM shapes",
        shapes,
        expect::SHAPES.iter().copied().collect(),
    );
    rep.eq(
        "Transacted with asset address(0)",
        zero_asset,
        expect::ZERO_ASSET_TRANSACTS,
    );
    let mut known = 0;
    let mut got_callers = Vec::new();
    for &(a, _) in expect::CALLERS {
        let n = Address::from_hex(a)
            .ok()
            .and_then(|a| callers.get(&a.0).copied())
            .unwrap_or(0);
        known += n;
        got_callers.push((a, n));
    }
    let others = callers.values().sum::<usize>() - known;
    rep.eq(
        "Transacted.caller (relay2, relayer EOA, relay, others)",
        (got_callers, others),
        (expect::CALLERS.to_vec(), expect::OTHER_CALLERS),
    );

    let notes = note_stats(&pinned);
    rep.eq(
        "Notes per Transacted (== outputs, one fewer, more)",
        notes.vs_outputs,
        expect::NOTES_VS_OUTPUTS,
    );
    let deposit_ok = notes
        .deposit
        .keys()
        .all(|&l| l == 0 || l == 196 || (165..=172).contains(&l));
    rep.check(
        "deposit Note sizes: 165–172 B, plus 196 B and empty",
        deposit_ok
            && notes.deposit.get(&196).copied() == Some(expect::DEPOSIT_NOTES_196)
            && notes.deposit.get(&0).copied() == Some(expect::EMPTY_NOTES),
        format!("{:?}", notes.deposit),
    );
    let transact_ok = notes.transact.keys().all(|&l| [171, 195, 196].contains(&l));
    rep.check(
        "transact Note sizes: 195–196 B, plus 171 B",
        transact_ok && notes.transact.get(&171).copied() == Some(expect::TRANSACT_NOTES_171),
        format!("{:?}", notes.transact),
    );
    rep.eq(
        "Notes not followed by a deposit/transact in their tx",
        notes.other.values().sum::<usize>(),
        0,
    );
}

#[derive(Default)]
struct NoteStats {
    deposit: BTreeMap<usize, usize>,
    transact: BTreeMap<usize, usize>,
    other: BTreeMap<usize, usize>,
    /// Per Transacted: Notes == outputs, one fewer, more.
    vs_outputs: (usize, usize, usize),
}

/// Attribute each Note to the deposit / transact that follows it in its tx
/// (`LeavesInserted, Note…, Deposited|Transacted`).
fn note_stats(logs: &ChainLogs) -> NoteStats {
    let mut s = NoteStats::default();
    let mut pending: Vec<usize> = Vec::new();
    let mut tx = [0u8; 32];
    let flush = |pending: &mut Vec<usize>, into: &mut BTreeMap<usize, usize>| {
        for l in pending.drain(..) {
            *into.entry(l).or_default() += 1;
        }
    };
    for e in logs.events() {
        if e.meta.tx_hash != tx {
            flush(&mut pending, &mut s.other);
            tx = e.meta.tx_hash;
        }
        match &e.event {
            Event::Note { data, .. } => pending.push(data.len()),
            Event::LeavesInserted { .. } => flush(&mut pending, &mut s.other),
            Event::Deposited { .. } => flush(&mut pending, &mut s.deposit),
            Event::Transacted { commitments, .. } => {
                let (n, m) = (pending.len(), commitments.len());
                match n.cmp(&m) {
                    std::cmp::Ordering::Equal => s.vs_outputs.0 += 1,
                    std::cmp::Ordering::Less if n + 1 == m => s.vs_outputs.1 += 1,
                    _ => s.vs_outputs.2 += 1,
                }
                flush(&mut pending, &mut s.transact);
            }
            _ => {}
        }
    }
    flush(&mut pending, &mut s.other);
    s
}

// --- 3. incremental -------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn incremental<P: Provider>(
    rep: &mut Report,
    provider: &P,
    stats: &RpcStats,
    syncer: &Syncer,
    logs: &ChainLogs,
    state: &StateTree,
    keystore: &KeystoreTree,
    head: u64,
) -> anyhow::Result<()> {
    let d = syncer.deployment;
    // Split at the block of the median LeavesInserted, so the boundary block
    // has events and belongs to the first part.
    let li_blocks: Vec<u64> = logs
        .events()
        .iter()
        .filter(|e| matches!(e.event, Event::LeavesInserted { .. }))
        .map(|e| e.meta.position.block)
        .collect();
    let mid = li_blocks[li_blocks.len() / 2];
    rep.info(format!("split at block {mid}"));

    let before = stats.get("eth_getLogs");
    let t = Instant::now();
    let part1 = syncer.scan(provider, d.deploy_block, mid).await?;
    let t1 = t.elapsed();
    let t = Instant::now();
    let part2 = syncer.scan(provider, mid + 1, head).await?;
    let t2 = t.elapsed();
    let after = stats.get("eth_getLogs");
    rep.time(format!("scan [deploy, {mid}]"), t1);
    rep.time(format!("scan [{}, head]", mid + 1), t2);
    rep.info(format!(
        "{} + {} events; eth_getLogs {} ok / {} error responses",
        part1.events().len(),
        part2.events().len(),
        after.0 - before.0,
        after.1 - before.1
    ));
    let mid_events = part1
        .events()
        .iter()
        .filter(|e| e.meta.position.block == mid)
        .count();
    rep.check(
        "boundary block's events are in part 1 only",
        mid_events > 0
            && part1.events().iter().all(|e| e.meta.position.block <= mid)
            && part2.events().iter().all(|e| e.meta.position.block > mid),
        format!("{mid_events} events in block {mid}"),
    );
    let concatenated: Vec<&ChainEvent> = part1.events().iter().chain(part2.events()).collect();
    let one_shot: Vec<&ChainEvent> = logs.events().iter().collect();
    rep.check(
        "part1 ‖ part2 == one-shot events (every field)",
        concatenated == one_shot,
        format!("{} vs {}", concatenated.len(), one_shot.len()),
    );

    // Historical anchor at the split block.
    let (Some(mut st), Some(ks1)) = (
        rep.ok("part1.state_tree()", part1.state_tree()),
        rep.ok("part1.keystore_tree()", part1.keystore_tree()),
    ) else {
        bail!("part 1 trees failed");
    };
    rep.ok(
        format!("verify_trees(part-1 trees) at block {mid}"),
        syncer.verify_trees(provider, &st, &ks1, mid).await,
    );
    let stale = syncer.verify_trees(provider, &st, &ks1, head).await;
    rep.check(
        "verify_trees(part-1 trees) at head is rejected (negative control)",
        stale.is_err(),
        stale.err().map(|e| e.to_string()).unwrap_or_default(),
    );

    // State continuation.
    let mid_root = st.root();
    rep.ok("part2.apply_state(part-1 tree)", part2.apply_state(&mut st));
    rep.eq(
        "continued state tree = one-shot (size, root)",
        (st.size(), dec(st.root())),
        (state.size(), dec(state.root())),
    );
    // The second scan's activity, anchored to the continued tree, is the
    // one-shot activity restricted to blocks past the split.
    match (part2.state_activity(&st), logs.state_activity(state)) {
        (Ok(a2), Ok(all)) => {
            #[allow(clippy::type_complexity)]
            let tail = |m: &HashMap<Field, v2::Insertion>| {
                m.iter()
                    .filter(|(_, i)| i.meta.position.block > mid)
                    .map(|(k, i)| (*k, *i))
                    .collect::<HashMap<_, _>>()
            };
            rep.check(
                "part2.state_activity(continued tree) = one-shot activity past the split",
                a2.commitments == tail(&all.commitments) && a2.nullifiers == tail(&all.nullifiers),
                format!(
                    "{} commitments, {} nullifiers",
                    a2.commitments.len(),
                    a2.nullifiers.len()
                ),
            );
        }
        (a, b) => {
            rep.check(
                "part2.state_activity(continued tree)",
                false,
                format!("{:?} / {:?}", a.err(), b.err()),
            );
        }
    }

    // Keystore continuation (ChainLogs has no keystore counterpart of
    // apply_state, so apply part 2's events to the tree directly).
    let mut ks = ks1.clone();
    let mut ks_err = None;
    for e in part2.events() {
        let r = match &e.event {
            Event::KeystoreLeafInserted { leaf, root, index } => {
                ks.apply_leaf_inserted(*leaf, *root, *index)
            }
            Event::KeystoreLeafUpdated { leaf, root, index } => {
                ks.apply_leaf_updated(*leaf, *root, *index)
            }
            _ => Ok(()),
        };
        if let Err(e) = r {
            ks_err = Some(e.to_string());
            break;
        }
    }
    rep.eq(
        "continued keystore tree = one-shot (size, root, error)",
        (ks.size(), dec(ks.root()), ks_err),
        (keystore.size(), dec(keystore.root()), None),
    );

    // Overlapping continuation: re-apply a window that straddles the split
    // (already-applied inserts must be skipped, not re-inserted).
    let overlap_from = li_blocks[li_blocks.len() / 4];
    let overlap = subset(logs, |b| b >= overlap_from);
    let mut st2 = part1.state_tree()?;
    rep.ok(
        format!("apply_state over an overlapping window [{overlap_from}, head]"),
        overlap.apply_state(&mut st2),
    );
    rep.eq(
        "overlapping continuation = one-shot (size, root)",
        (st2.size(), dec(st2.root())),
        (state.size(), dec(state.root())),
    );
    let mut st3 = part1.state_tree()?;
    rep.ok(
        "apply_state with nothing new is a no-op",
        part1.apply_state(&mut st3),
    );
    rep.eq(
        "no-op continuation keeps the root",
        dec(st3.root()),
        dec(mid_root),
    );

    // Merging scans: extend dedups overlapping events by position.
    let mut merged = part1.clone();
    merged.extend(part2.events().iter().cloned());
    merged.extend(overlap.events().iter().cloned());
    merged.extend(part1.events().iter().cloned());
    rep.check(
        "ChainLogs::extend(part2, overlap, part1 again) == one-shot",
        merged.events() == logs.events(),
        format!("{} events", merged.events().len()),
    );

    // Negative controls: a lossy log source must fail loudly.
    let gap_at = logs
        .events()
        .iter()
        .position(|e| {
            matches!(e.event, Event::LeavesInserted { .. }) && e.meta.position.block > mid
        })
        .ok_or_else(|| anyhow!("no insert after mid"))?;
    let mut lossy = ChainLogs::new();
    lossy.extend(
        logs.events()
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != gap_at)
            .map(|(_, e)| e.clone()),
    );
    rep.check(
        "dropping one LeavesInserted: state_tree() fails",
        lossy.state_tree().is_err(),
        "",
    );
    let mut forged = ChainLogs::new();
    forged.extend(logs.events().iter().map(|e| match &e.event {
        Event::LeavesInserted {
            leaves,
            root,
            start_index,
        } if e.meta.position.block > mid && leaves.len() > 1 => ChainEvent {
            meta: e.meta,
            event: Event::LeavesInserted {
                leaves: leaves.iter().rev().copied().collect(),
                root: *root,
                start_index: *start_index,
            },
        },
        _ => e.clone(),
    }));
    let forged_err = forged.state_tree().err();
    rep.check(
        "reordered leaves under an unchanged root: state_tree() fails",
        forged_err.is_some(),
        forged_err.map(|e| e.to_string()).unwrap_or_default(),
    );
    Ok(())
}

// --- 5. leaves ----------------------------------------------------------------------------

#[derive(Default)]
struct LeafIndex {
    /// commitment -> (state leaf index, insertion timestamp)
    commitments: HashMap<Field, (usize, u64)>,
    /// nullifier -> (state leaf index, spend timestamp)
    nullifiers: HashMap<Field, (usize, u64)>,
    paired: usize,
    problems: Vec<String>,
}

/// Pair every deposit / transact / ragequit with its `LeavesInserted` (the
/// most recent unpaired one in the same tx) and require its leaves to be
/// exactly `P(TAG_C, c, ts)…` then `P(TAG_N, n, ts)…`, with `ts` the log's
/// block timestamp.
fn index_leaves(logs: &ChainLogs) -> privacy_pools::Result<LeafIndex> {
    let mut ix = LeafIndex::default();
    let mut pending: Option<(&[Field], usize, [u8; 32])> = None;
    for e in logs.events() {
        let ts = e.meta.block_timestamp.unwrap_or_default();
        let (commitments, nullifiers): (&[Field], &[Field]) = match &e.event {
            Event::LeavesInserted {
                leaves,
                start_index,
                ..
            } => {
                if let Some((_, at, _)) = pending {
                    ix.problems
                        .push(format!("unpaired LeavesInserted at index {at}"));
                }
                pending = Some((leaves, *start_index as usize, e.meta.tx_hash));
                continue;
            }
            Event::Deposited { commitment, .. } => (std::slice::from_ref(commitment), &[]),
            Event::Transacted {
                commitments,
                nullifiers,
                ..
            } => (commitments, nullifiers),
            Event::Ragequit { nullifier, .. } => (&[], std::slice::from_ref(nullifier)),
            _ => continue,
        };
        let Some((leaves, start, tx)) = pending.take() else {
            ix.problems.push(format!(
                "{} at {:?} without LeavesInserted",
                kind(&e.event),
                e.meta.position
            ));
            continue;
        };
        if tx != e.meta.tx_hash {
            ix.problems.push(format!(
                "{} at {:?} paired across txs",
                kind(&e.event),
                e.meta.position
            ));
        }
        let mut want = Vec::with_capacity(commitments.len() + nullifiers.len());
        for &c in commitments {
            want.push(note::commitment_leaf(c, ts)?);
        }
        for &n in nullifiers {
            want.push(note::nullifier_leaf(n, ts)?);
        }
        if want != leaves {
            ix.problems.push(format!(
                "{} at {:?}: leaves differ from P(TAG, value, ts)",
                kind(&e.event),
                e.meta.position
            ));
        }
        for (j, &c) in commitments.iter().enumerate() {
            if ix.commitments.insert(c, (start + j, ts)).is_some() {
                ix.problems
                    .push(format!("commitment inserted twice: {}", c.to_decimal()));
            }
        }
        for (i, &n) in nullifiers.iter().enumerate() {
            if ix
                .nullifiers
                .insert(n, (start + commitments.len() + i, ts))
                .is_some()
            {
                ix.problems
                    .push(format!("nullifier spent twice: {}", n.to_decimal()));
            }
        }
        ix.paired += 1;
    }
    if let Some((_, at, _)) = pending {
        ix.problems
            .push(format!("trailing unpaired LeavesInserted at index {at}"));
    }
    Ok(ix)
}

async fn leaves<P: Provider>(
    rep: &mut Report,
    provider: &P,
    syncer: &Syncer,
    logs: &ChainLogs,
    trees: Option<&(StateTree, KeystoreTree)>,
) -> anyhow::Result<()> {
    let t = Instant::now();
    let Some(ix) = rep.ok("pair every op with its LeavesInserted", index_leaves(logs)) else {
        return Ok(());
    };
    let inserts = logs
        .events()
        .iter()
        .filter(|e| matches!(e.event, Event::LeavesInserted { .. }))
        .count();
    rep.check(
        "every LeavesInserted = exactly its op's P(TAG_C,c,ts)… ‖ P(TAG_N,n,ts)… leaves",
        ix.problems.is_empty() && ix.paired == inserts,
        if ix.problems.is_empty() {
            format!(
                "{} ops, {} commitment + {} nullifier leaves",
                ix.paired,
                ix.commitments.len(),
                ix.nullifiers.len()
            )
        } else {
            format!("{} problems, first: {}", ix.problems.len(), ix.problems[0])
        },
    );
    if let Some((state, _)) = trees {
        rep.eq(
            "state tree size = commitment + nullifier leaves",
            state.size(),
            ix.commitments.len() + ix.nullifiers.len(),
        );
    }
    let Some((state, _)) = trees else {
        rep.check("state_activity(verified tree)", false, BLOCKED);
        return Ok(());
    };
    let Some(activity) = rep.ok(
        "state_activity(verified tree): every op anchored to its leaves",
        logs.state_activity(state),
    ) else {
        return Ok(());
    };
    let inserted = &activity.commitments;
    let spent = &activity.nullifiers;
    rep.eq(
        "state_activity() commitments / nullifiers = independent pairing",
        (inserted.len(), spent.len()),
        (ix.commitments.len(), ix.nullifiers.len()),
    );
    let mismatch = ix
        .commitments
        .iter()
        .filter(|(c, (i, ts))| {
            inserted
                .get(*c)
                .map(|x| (x.leaf_index as usize, x.timestamp))
                != Some((*i, *ts))
        })
        .count()
        + ix.nullifiers
            .iter()
            .filter(|(n, (i, ts))| {
                spent.get(*n).map(|x| (x.leaf_index as usize, x.timestamp)) != Some((*i, *ts))
            })
            .count();
    rep.eq(
        "state_activity() (leaf index, timestamp) = independent pairing",
        mismatch,
        0,
    );
    let mut rq_bad = 0;
    let mut rq = 0;
    for e in logs.events() {
        if let Event::Ragequit { commitment, .. } = &e.event {
            rq += 1;
            let ok = inserted
                .get(commitment)
                .is_some_and(|i| i.meta.position < e.meta.position);
            rq_bad += usize::from(!ok);
        }
    }
    rep.check(
        "every Ragequit exits a commitment inserted earlier",
        rq_bad == 0,
        format!("{rq} ragequits, {rq_bad} bad"),
    );
    rep.time(
        "in-memory leaf pairing (Poseidon over every leaf)",
        t.elapsed(),
    );

    // On-chain samples.
    let mut deposit_c = Vec::new();
    let mut transact_c = Vec::new();
    let mut transact_n = Vec::new();
    let mut ragequit_n = Vec::new();
    for e in logs.events() {
        match &e.event {
            Event::Deposited { commitment, .. } => deposit_c.push(*commitment),
            Event::Transacted {
                commitments,
                nullifiers,
                ..
            } => {
                transact_c.extend(commitments);
                transact_n.extend(nullifiers);
            }
            Event::Ragequit { nullifier, .. } => ragequit_n.push(*nullifier),
            _ => {}
        }
    }
    for (what, sample) in [
        ("Deposited", spread(&deposit_c, 24)),
        ("Transacted", spread(&transact_c, 24)),
    ] {
        let reads: Vec<_> = futures::stream::iter(sample.iter().copied())
            .map(|c| async move { (c, syncer.commitment_timestamp(provider, c).await) })
            .buffered(PARALLEL_CALLS)
            .collect()
            .await;
        let mut bad = Vec::new();
        for (c, read) in reads {
            let (idx, ts) = ix.commitments[&c];
            let chain_ts = match read {
                Ok(Some(t)) => t,
                other => {
                    bad.push(format!("{}: commitments() = {other:?}", short(c)));
                    continue;
                }
            };
            if chain_ts != ts {
                bad.push(format!(
                    "{}: commitments() {chain_ts} != block ts {ts}",
                    short(c)
                ));
            }
            let leaf = note::commitment_leaf(c, chain_ts)?;
            if state.tree().leaves().get(idx) != Some(&leaf) || state.position(leaf) != Some(idx) {
                bad.push(format!(
                    "{}: P(TAG, c, ts) not at state index {idx}",
                    short(c)
                ));
            }
            match state.proof(leaf)? {
                Some(p)
                    if Some(p.root) == state.root()
                        && verify_inclusion(p.root, p.leaf, p.index, &p.siblings)? => {}
                _ => bad.push(format!("{}: no valid membership proof", short(c))),
            }
        }
        rep.check(
            format!(
                "{what} commitments: commitments(c) = block ts, P(TAG, c, ts) at its LeavesInserted index, proof verifies"
            ),
            bad.is_empty(),
            if bad.is_empty() {
                format!("{} sampled of {}", sample.len(), if what == "Deposited" { deposit_c.len() } else { transact_c.len() })
            } else {
                bad.join("; ")
            },
        );
    }
    for (what, sample) in [
        ("Transacted", spread(&transact_n, 16)),
        ("Ragequit", spread(&ragequit_n, 8)),
    ] {
        let reads: Vec<_> = futures::stream::iter(sample.iter().copied())
            .map(|n| async move { (n, syncer.nullifier_spent_at(provider, n).await) })
            .buffered(PARALLEL_CALLS)
            .collect()
            .await;
        let mut bad = Vec::new();
        for (n, read) in reads {
            let (idx, ts) = ix.nullifiers[&n];
            match read {
                Ok(Some(t)) if t == ts => {}
                other => bad.push(format!(
                    "{}: spentNullifiers() = {other:?}, block ts {ts}",
                    short(n)
                )),
            }
            if spent.get(&n).map(|x| x.timestamp) != Some(ts) {
                bad.push(format!("{}: not in state_activity().nullifiers", short(n)));
            }
            if state.tree().leaves().get(idx) != Some(&note::nullifier_leaf(n, ts)?) {
                bad.push(format!("{}: P(TAG_N, n, ts) not at index {idx}", short(n)));
            }
        }
        rep.check(
            format!(
                "{what} nullifiers: spentNullifiers(n) = block ts, P(TAG_N, n, ts) at its index"
            ),
            bad.is_empty(),
            if bad.is_empty() {
                format!("{} sampled", sample.len())
            } else {
                bad.join("; ")
            },
        );
    }
    let random = Field::from_bytes_be(&rand::random::<[u8; 31]>());
    let c = syncer.commitment_timestamp(provider, random).await;
    let n = syncer.nullifier_spent_at(provider, random).await;
    rep.eq(
        "random value: commitments() and spentNullifiers() are None",
        (c.map_err(|e| e.to_string()), n.map_err(|e| e.to_string())),
        (Ok(None), Ok(None)),
    );

    // Keystore accounts: leaf = P(account, nullifyingKeys(account), last digest).
    let mut accounts: Vec<Address> = Vec::new();
    for e in logs.events() {
        if let Event::AuthPolicy { account, .. } = &e.event {
            if !accounts.contains(account) {
                accounts.push(*account);
            }
        }
    }
    let mut sample = spread(&accounts, 15);
    let rotated = Address::from_hex(expect::UPDATED_ACCOUNT)?;
    if !sample.contains(&rotated) {
        sample.push(rotated);
    }
    let reads: Vec<_> = futures::stream::iter(sample.iter().copied())
        .map(|a| async move {
            let alloy_a = to_alloy_address(a);
            (
                a,
                syncer.nullifying_key_hash(provider, alloy_a).await,
                syncer.viewing_key(provider, alloy_a).await,
            )
        })
        .buffered(PARALLEL_CALLS)
        .collect()
        .await;
    let leaves: Option<HashSet<Field>> =
        trees.map(|(_, keystore)| keystore.tree().leaves().iter().copied().collect());
    let mut bad = Vec::new();
    for (a, nk, vk) in reads {
        let tag = alloy::hex::encode(&a.0[..4]);
        let (Ok(Some(nk)), Some(digest)) = (&nk, logs.auth_digest(a)) else {
            bad.push(format!(
                "{tag}: nullifyingKeys = {nk:?}, logs digest = {:?}",
                logs.auth_digest(a)
            ));
            continue;
        };
        let leaf = note::keystore_leaf(a, *nk, digest)?;
        if leaves.as_ref().is_some_and(|l| !l.contains(&leaf)) {
            bad.push(format!(
                "{tag}: P(account, nkHash, authDigest) not a keystore leaf"
            ));
        }
        let from_logs = logs.viewing_key(a).filter(|k| *k != [0; 32]);
        match vk {
            Ok(k) if k == from_logs => {}
            other => bad.push(format!(
                "{tag}: viewingKeys() {other:?} != logs {from_logs:?}"
            )),
        }
    }
    rep.check(
        "keystore accounts: P(account, nullifyingKeys(), auth_digest()) is a leaf; viewingKeys() = viewing_key()",
        bad.is_empty(),
        if bad.is_empty() {
            format!("{} of {} accounts (incl. the rotated one)", sample.len(), accounts.len())
        } else {
            bad.join("; ")
        },
    );
    if trees.is_none() {
        rep.check(
            "tree-side leaf checks (index, position, proof, keystore membership)",
            false,
            BLOCKED,
        );
    }
    Ok(())
}

// --- 6. discovery --------------------------------------------------------------------------

fn discovery(
    rep: &mut Report,
    logs: &ChainLogs,
    state: &StateTree,
    head: u64,
) -> anyhow::Result<()> {
    let signer = PrivateKeySigner::random();
    let owner = from_alloy_address(signer.address());
    let sig = signer.sign_hash_sync(&B256::from(v2::secret_derivation_digest(owner)))?;
    let keys = Keys::from_signature(&sig.as_bytes(), owner, 0)?;

    let mut lengths: BTreeMap<usize, usize> = BTreeMap::new();
    for (_, _, data) in logs.notes() {
        *lengths.entry(data.len()).or_default() += 1;
    }
    let total: usize = lengths.values().sum();
    rep.info(format!(
        "Note data length histogram ({total} Notes): {lengths:?}"
    ));
    let stats = note_stats(logs);
    rep.info(format!("  deposit Notes:  {:?}", stats.deposit));
    rep.info(format!("  transact Notes: {:?}", stats.transact));

    let t = Instant::now();
    let activity = logs.state_activity(state)?;
    rep.time("state_activity() over every pool op", t.elapsed());
    let t = Instant::now();
    let found = v2::discover(&keys, owner, logs, &activity);
    let dt = t.elapsed();
    rep.time(format!("discover() over {total} Notes"), dt);
    rep.eq(
        "discover(random account) over every Note: Ok, 0 found",
        found.map(|f| f.len()).map_err(|e| e.to_string()),
        Ok(0),
    );
    let opened = logs
        .notes()
        .filter(|(_, _, d)| keys.open_note(d).is_some())
        .count();
    rep.eq(
        "open_note(random key) opens no Note (incl. empty ones)",
        opened,
        0,
    );

    // Positive control: a note sealed to this account, announced and inserted
    // after the head (synthetic events continuing the live tree), must be
    // found, then marked spent.
    let note = Note::deposit(
        owner,
        v2::NATIVE_ASSET,
        10_000_000_000_000_000,
        v2::secret_from_entropy(&random48()),
        v2::secret_from_entropy(&random48()),
    )?;
    let sealed = NotePayload::full(&note).seal(
        ValueWidth::Minimal,
        &keys.viewing_public_key(),
        &SealEntropy {
            ephemeral_secret: rand::random(),
            nonce: rand::random(),
            hint: rand::random(),
        },
    )?;
    let commitment = note.commitment()?;
    let nullifier = note::nullifier_hash(keys.nullifying_key(), commitment)?;
    let ts = 4_000_000_000;
    let meta = |block, log_index| LogMeta {
        position: LogPosition { block, log_index },
        tx_hash: [block as u8; 32],
        block_timestamp: Some(ts),
    };
    // What the chain would log for leaves `new` in block `block`.
    let mut tree = state.tree().clone();
    let mut inserted = |block, new: Vec<Field>| -> privacy_pools::Result<ChainEvent> {
        let start_index = tree.size() as u64;
        tree.insert_many(&new)?;
        Ok(ChainEvent {
            meta: meta(block, 0),
            event: Event::LeavesInserted {
                leaves: new,
                root: tree.root().unwrap(),
                start_index,
            },
        })
    };
    let deposit = [
        inserted(head + 1, vec![note::commitment_leaf(commitment, ts)?])?,
        ChainEvent {
            meta: meta(head + 1, 1),
            event: Event::Note {
                hint: sealed.hint,
                data: sealed.data.clone(),
            },
        },
        ChainEvent {
            meta: meta(head + 1, 2),
            event: Event::Deposited {
                commitment,
                asset: v2::NATIVE_ASSET,
                value: note.value,
            },
        },
    ];
    // A transact always creates a note too: its leaves are [outputs.., nullifiers..].
    let change = Field::from(0x5eed_c4a9_u64);
    let spend = [
        inserted(
            head + 2,
            vec![
                note::commitment_leaf(change, ts)?,
                note::nullifier_leaf(nullifier, ts)?,
            ],
        )?,
        ChainEvent {
            meta: meta(head + 2, 1),
            event: Event::Transacted {
                commitments: vec![change],
                nullifiers: vec![nullifier],
                asset: v2::NATIVE_ASSET,
                withdrawn: note.value,
                caller: Address::ZERO,
            },
        },
    ];
    let discover_in = |extra: &[ChainEvent]| -> privacy_pools::Result<Vec<v2::DiscoveredNote>> {
        let mut syn = logs.clone();
        syn.extend(extra.iter().cloned());
        let mut st = state.clone();
        syn.apply_state(&mut st)?;
        v2::discover(&keys, owner, &syn, &syn.state_activity(&st)?)
    };
    let found = discover_in(&deposit)?;
    rep.check(
        "positive control: own sealed + inserted note is discovered, unspent",
        found.len() == 1
            && found[0].note == note
            && found[0].spent.is_none()
            && found[0].inserted.leaf_index == state.size() as u64
            && found[0].inserted.timestamp == ts,
        format!("{} found", found.len()),
    );
    let both: Vec<ChainEvent> = deposit.iter().chain(&spend).cloned().collect();
    let found = discover_in(&both)?;
    rep.check(
        "positive control: its nullifier leaf + Transacted mark it spent",
        found.len() == 1 && found[0].spent.map(|s| s.leaf_index) == Some(state.size() as u64 + 2),
        "",
    );

    // Attacks anchoring stops. An invented note: Note + Deposited with no leaf
    // (the tree, and so verify_trees, is unchanged).
    let invented = discover_in(&deposit[1..]);
    rep.check(
        "attack: Note + Deposited without its leaf (invented note) is rejected",
        invented.is_err(),
        invented
            .map(|f| format!("{} found", f.len()))
            .unwrap_or_else(|e| e.to_string()),
    );
    // A hidden spend: the nullifier's LeavesInserted kept, its Transacted dropped.
    let hidden: Vec<ChainEvent> = deposit.iter().chain(&spend[..1]).cloned().collect();
    let hidden = discover_in(&hidden);
    rep.check(
        "attack: LeavesInserted without its Transacted (hidden spend) is rejected",
        hidden.is_err(),
        hidden
            .map(|f| format!("spent = {:?}", f.first().map(|d| d.spent.is_some())))
            .unwrap_or_else(|e| e.to_string()),
    );
    // A withheld announcement: the deposit's Note dropped (no root covers Note logs, but a
    // deposit always has one between its LeavesInserted and its Deposited).
    let unannounced = discover_in(&[deposit[0].clone(), deposit[2].clone()]);
    rep.check(
        "attack: a Deposited without its Note (withheld announcement) is rejected",
        unannounced.is_err(),
        unannounced
            .map(|f| format!("{} found", f.len()))
            .unwrap_or_else(|e| e.to_string()),
    );
    // A relabelled operation: the deposit served as a transact with no inputs (same leaf).
    let mut relabelled = deposit.clone();
    relabelled[2].event = Event::Transacted {
        commitments: vec![commitment],
        nullifiers: vec![],
        asset: v2::NATIVE_ASSET,
        withdrawn: 0,
        caller: Address::ZERO,
    };
    let relabelled = discover_in(&relabelled);
    rep.check(
        "attack: a deposit served as a Transacted without inputs is rejected",
        relabelled.is_err(),
        relabelled
            .map(|f| format!("{} found", f.len()))
            .unwrap_or_else(|e| e.to_string()),
    );
    // A forged timestamp on the body (the leaf binds the real one).
    let mut forged = deposit.clone();
    forged[2].meta.block_timestamp = Some(ts + 1);
    forged[0].meta.block_timestamp = Some(ts + 1);
    let forged = discover_in(&forged);
    rep.check(
        "attack: a forged block timestamp is rejected",
        forged.is_err(),
        forged
            .map(|f| format!("{} found", f.len()))
            .unwrap_or_else(|e| e.to_string()),
    );
    Ok(())
}

// --- 7. vectors ----------------------------------------------------------------------------

fn decode_vectors(rep: &mut Report, syncer: &Syncer, logs: &ChainLogs) -> anyhow::Result<()> {
    let vectors = vectors::load()?;
    let mut seen = HashSet::new();
    let (mut tracked, mut untracked, mut bad) = (0, 0, Vec::new());
    for v in &vectors {
        let meta = vectors::meta(&v.raw)?;
        if !seen.insert(meta.position) {
            continue;
        }
        let raw: Log = serde_json::from_value(v.raw.clone())
            .with_context(|| format!("{} {}: alloy Log", v.vector, v.event_name))?;
        let decoded = syncer.decode(&raw);
        let want = vectors::expected_event(&v.event_name, &v.decoded)
            .with_context(|| format!("{} {}", v.vector, v.event_name))?;
        let label = format!("{}/{}@{:?}", v.vector, v.event_name, meta.position);
        match (want, decoded) {
            (Some(event), Ok(Some(got))) => {
                tracked += 1;
                let want = ChainEvent { meta, event };
                if got != want {
                    bad.push(format!("{label}: decoded {got:?}"));
                }
                let scanned = logs
                    .events()
                    .binary_search_by_key(&meta.position, |e| e.meta.position)
                    .ok()
                    .map(|i| &logs.events()[i]);
                if scanned != Some(&want) {
                    bad.push(format!("{label}: scanned event differs: {scanned:?}"));
                }
            }
            (None, Ok(None)) => untracked += 1,
            (want, got) => bad.push(format!("{label}: want {want:?}, decoded {got:?}")),
        }
    }
    rep.check(
        "Syncer::decode(raw log) = recorded decode, and = the scanned event",
        bad.is_empty(),
        if bad.is_empty() {
            format!("{tracked} tracked logs matched, {untracked} untracked logs ignored")
        } else {
            bad.join("; ")
        },
    );
    Ok(())
}

// --- helpers --------------------------------------------------------------------------------

/// Detail for checks skipped because the library's tree types panicked.
const BLOCKED: &str = "blocked: the library's StateTree / KeystoreTree panicked (see above)";

/// Run a library call, turning a panic into a FAIL row (and `None`) instead of
/// aborting the whole run.
fn guarded<T>(
    rep: &mut Report,
    name: &str,
    f: impl FnOnce() -> privacy_pools::Result<T>,
) -> Option<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => rep.ok(name, r),
        Err(panic) => {
            let msg = panic
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "non-string panic".into());
            rep.check(name, false, format!("library panicked: {msg}"));
            None
        }
    }
}

async fn block_timestamp<P: Provider>(provider: &P, block: u64) -> anyhow::Result<u64> {
    Ok(provider
        .get_block_by_number(BlockNumberOrTag::Number(block))
        .await?
        .ok_or_else(|| anyhow!("block {block} not found"))?
        .header
        .timestamp)
}

fn subset(logs: &ChainLogs, keep: impl Fn(u64) -> bool) -> ChainLogs {
    let mut out = ChainLogs::new();
    out.extend(
        logs.events()
            .iter()
            .filter(|e| keep(e.meta.position.block))
            .cloned(),
    );
    out
}

fn kind(e: &Event) -> &'static str {
    match e {
        Event::LeavesInserted { .. } => "LeavesInserted",
        Event::Note { .. } => "Note",
        Event::Deposited { .. } => "Deposited",
        Event::Transacted { .. } => "Transacted",
        Event::Ragequit { .. } => "Ragequit",
        Event::KeystoreLeafInserted { .. } => "KeystoreLeafInserted",
        Event::KeystoreLeafUpdated { .. } => "KeystoreLeafUpdated",
        Event::AuthPolicy { .. } => "AuthPolicy",
        Event::KeystoreRootSuperseded { .. } => "KeystoreRootSuperseded",
        Event::ViewingKeySet { .. } => "ViewingKeySet",
        Event::AspRootUpdated { .. } => "AspRootUpdated",
    }
}

/// `n` evenly spaced items, always including the first and the last.
fn spread<T: Copy>(v: &[T], n: usize) -> Vec<T> {
    if v.len() <= n {
        return v.to_vec();
    }
    (0..n).map(|i| v[i * (v.len() - 1) / (n - 1)]).collect()
}

fn dec(f: Option<Field>) -> String {
    f.map(|f| f.to_decimal()).unwrap_or_else(|| "none".into())
}

fn short(f: Field) -> String {
    let s = f.to_decimal();
    if s.len() > 16 {
        format!("{}…{}", &s[..8], &s[s.len() - 6..])
    } else {
        s
    }
}

fn random48() -> [u8; 48] {
    let mut out = [0u8; 48];
    out[..32].copy_from_slice(&rand::random::<[u8; 32]>());
    out[32..].copy_from_slice(&rand::random::<[u8; 16]>());
    out
}
