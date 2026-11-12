//! The v2::flow scenarios on the Sepolia fork, through the crate's public API, against the live
//! v9 contracts and state (only the verifiers swapped). Kao and Dave are fresh throwaway
//! accounts; the harness plays the ASP (its own key for the deposits' ASP ciphertexts, the live
//! postman impersonated to publish), the relayer (a fresh EOA submitting through the **live**
//! `PrivacyPoolRelay` 0x7430cc…), and nothing else.
//!
//! | step | flow API | footprint asserted on the fork |
//! |---|---|---|
//! | sync | `Syncer::scan` deploy block → fork head over the fork (~1.2M blocks), `state_tree`, `keystore_tree`, `verify_trees` at the head — on the fork **and directly against Sepolia** at the pinned block | sizes, roots = the live `currentRoot`s; later syncs are incremental (`ChainLogs::apply_state`) |
//! | registration | `account::registration` (the local scenario, unchanged): `keystore_status`, `confirm_keystore_status`, `plan_registration` | `setAuthPolicy` then `setViewingKey` (next block) on the live Keystore; Kao and Dave appended at the live tree's end; `keystore_supports_relayed_registration` = false and `setAuthPolicyWithSig` reverts |
//! | deposits | `validate_deposit`, `prepare_deposit`, `plan_approvals` (`[x]`, `[0,x]`, `[]`), `PreparedDeposit::tx`, `match_deposit`, journal | native 0.8 ETH (resend → `CommitmentAlreadyUsed` → `Landed`); USDC 300 / 120 / 50 at the live 100 bps: exact log sequence with USDC's `Transfer`s, fee kept by the Entrypoint; Kao's 4 notes found among the live `Note`s + his 4 |
//! | ASP | `parse_leaves`, `AssociationSet::verify`, `parse_registry_cid`, `verify_ipfs_leaves`, `refresh_statuses`, `spendable`, `balances` | the live 27,930-leaf set verified, then live + 3 labels published by the live postman (stranger refused) |
//! | direct withdraw | `select_inputs` … `transact_tx`, `verify_spend`, journal | 1x1 with the live trees' real siblings; resend → `Landed`; a proof against the previous ASP root → `InvalidASPRoot` → `AspRootStale` |
//! | relayed withdraws | `relayer_info` (allowlist `SEPOLIA_RELAYS`), `check_relay_contract` (`SEPOLIA_RELAY_CODE_HASHES`), `validate_withdraw_quote`, `withdrawal_body`, `verify_relayed` | through the live relay: `Relayed`, ETH; USDC with `extraGas` (`Transfer`s pool → relay → payee / relayer) |
//! | transfers | `validate_transfer_quote`, `Delivery::Discoverable`, `transfer_body`, recipient `discover` | relayed 1x2 Kao → Dave (`processor` = relayer EOA, `amountOut` = fee); self-submitted 1x2 Dave → Kao (`amountOut` 0) |
//! | rotation | `rotation_tx` on the live keystore tree, journal `Rotated`, `keystore_root_valid` | `RootSuperseded`, `LeafUpdated`, `AuthPolicyUpdated`; old keys refused; a USDC spend with the rotated keys; the old root expires after 1200 s (`UnknownKeystoreRoot`) |
//! | ragequit | `ragequit_eligibility`, `prepare_ragequit`, `PreparedRagequit::{tx, match_receipt}`, journal | the never-approved USDC deposit; non-owner refused; `ExitPending` → `Exited` |
//! | final | records vs `commitments` / `spentNullifiers`, journals empty | pool ETH / USDC and Entrypoint USDC deltas = the flows' sums; the live tree prefixes untouched; every live contract's code unchanged |

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Instant;

use alloy::primitives::{keccak256, Address as AlloyAddress, B256, U256};
use alloy::providers::Provider;
use alloy::signers::SignerSync;
use alloy::sol_types::SolEvent;
use anyhow::{anyhow, bail, Result};
use privacy_pools::v2::abi::{self, IKeystore};
use privacy_pools::v2::flow::account::{
    confirm_keystore_status, keystore_root_valid, keystore_status, rotation_tx, viewing_key_status,
    DEFAULT_REVOCABLE_KEY_GAP,
};
use privacy_pools::v2::flow::deposit::{
    erc20_approve_calldata, plan_approvals, prepare_deposit, validate_deposit, DepositEntropy,
    PreparedDeposit,
};
use privacy_pools::v2::flow::journal::{self, OpOutcome, PendingOp};
use privacy_pools::v2::flow::ragequit::{prepare_ragequit, ragequit_eligibility};
use privacy_pools::v2::flow::relayer::{
    check_relay_contract, relay_fee_cap, relayer_info, transfer_body, transfer_quote_request,
    validate_transfer_quote, validate_withdraw_quote, verify_relayed, withdraw_quote_request,
    withdrawal_body, RelayResponse, RelayerDetails, RelayerInfo, TransferQuote, WithdrawIntent,
    WithdrawQuote, SEPOLIA_RELAYS, SEPOLIA_RELAY_CODE_HASHES,
};
use privacy_pools::v2::flow::transact::{
    direct_params, plan_transact, select_inputs, transact_inputs, transact_note_data, transact_tx,
    Delivery, RecipientSlots, Role, TransactKind, TRANSACT_NOTE_DATA_LEN,
};
use privacy_pools::v2::flow::{
    gates, notes, FlowError, KeystoreStatus, NoteStatus, TxRequest, ViewingKeyStatus,
};
use privacy_pools::v2::{
    discover, ChainLogs, Circuit, Deployment, InsertKind, NotePayload, PayoutRouting,
    SetAuthPolicy, StateTree, Syncer, TransactInputs, NATIVE_ASSET,
};
use privacy_pools::{from_alloy_address, to_alloy_address, Address, Field};

use super::asp::{self as fork_asp, LiveSet};
use super::live::{self, Live};
use super::{fresh_actor, Anvil, ForkConfig, Upstream, SEPOLIA_CHAIN_ID, USDC};
use crate::chain::{footprint, gas_cost, logs, Chain};
use crate::checks::{IMockERC20, KEYSTORE_ROOT_LIVENESS};
use crate::deployed::Deployed;
use crate::lifecycle::asp::MockAsp;
use crate::lifecycle::flow_api::relayer::{now_ms, HarnessRelayer, QUOTE_EXPIRATION_MS};
use crate::lifecycle::flow_api::spend::{
    check_spend_receipt, mismatched_inputs, SpendExpect, MARGIN_MS,
};
use crate::lifecycle::flow_api::wallet::Wallet;
use crate::lifecycle::flow_api::{
    account, check, count, deposit, entropy, seal_entropy, sync, u256, Flow, ETH,
};
use crate::lifecycle::ops::{self, RagequitPlan};
use crate::lifecycle::{Ctx, SyncCache, Synced};
use crate::proving::{FlowProver, Provers};

/// USDC has 6 decimals.
pub const USDC_UNIT: u128 = 1_000_000;

/// What the run tracks to check conservation at the end.
struct Ledger {
    pool_eth0: U256,
    pool_usdc0: U256,
    ep_usdc0: U256,
    /// Expected pool deltas (wei, USDC units) and the Entrypoint's USDC fee income.
    pool_eth: i128,
    pool_usdc: i128,
    ep_usdc: i128,
}

/// The fork run's state beyond `Ctx` / `Flow`.
struct Fork<'a> {
    anvil: &'a Anvil,
    live: &'a Live,
    /// The fork block (the live state's last block).
    fork_block: u64,
    live_set: LiveSet,
    /// The state / keystore leaves at the fork block (the live trees).
    live_state: Vec<Field>,
    live_keystore: Vec<Field>,
    ledger: Ledger,
}

fn usdc() -> Address {
    from_alloy_address(USDC)
}

/// Build the fork's `Ctx` / `Flow` (fresh throwaway actors, the live deployment, the harness
/// relayer on the live relay, an incremental sync cache) and run every scenario.
pub async fn run(
    cfg: &ForkConfig,
    anvil: &Anvil,
    up: &Upstream,
    live: &Live,
    provers: Provers,
) -> Result<()> {
    let d = live.deployment;
    let kao = Wallet::derive(fresh_actor("kao")?)?;
    let dave = Wallet::derive(fresh_actor("dave")?)?;
    let payee = fresh_actor("payee")?;
    let processor = fresh_actor("processor")?;
    let relayer = fresh_actor("relayer")?;
    let alice = fresh_actor("alice")?; // another key family, never registered
    let unused = fresh_actor("unused")?;
    let asp_operator = fresh_actor("asp")?;
    let p0 = &anvil.provider;
    for a in [
        &kao.actor,
        &dave.actor,
        &payee,
        &processor,
        &relayer,
        &alice,
        &unused,
    ] {
        check!(
            p0.get_code_at(a.address()).await?.is_empty()
                && p0.get_transaction_count(a.address()).await? == 0
                && p0.get_balance(a.address()).await?.is_zero(),
            "{}: the fresh address {} has state on Sepolia",
            a.name,
            a.address()
        );
    }
    for (a, eth) in [
        (&kao.actor, 100 * ETH),
        (&dave.actor, 10 * ETH),
        (&relayer, 10 * ETH),
    ] {
        anvil.set_balance(a.address(), u256(eth)).await?;
    }
    let chain = Chain::connect(
        &cfg.rpc,
        &[
            &kao.actor,
            &dave.actor,
            &payee,
            &processor,
            &relayer,
            &alice,
            &unused,
        ],
    )?;
    let deployed = Deployed {
        chain_id: SEPOLIA_CHAIN_ID,
        access_router: live.access_router,
        keystore: d.keystore,
        asp_registry: d.asp_registry,
        pool_vault: d.pool_vault,
        entrypoint: d.entrypoint,
        relay: SEPOLIA_RELAYS[0],
        postman: live.postman,
        mock_erc20: USDC,
        deploy_block: d.deploy_block,
    };
    check!(
        deployed.deployment() == d,
        "the fork Deployed is not Deployment::SEPOLIA"
    );
    let mut syncer = Syncer::new(d);
    syncer.chunk_size = cfg.chunk_size.max(1);
    let ctx = Ctx {
        rpc_url: cfg.rpc.clone(),
        chain: chain.clone(),
        deployed,
        syncer,
        provers,
        alice_keys: alice.v2_keys()?,
        bob_keys: unused.v2_keys()?,
        asp: MockAsp::new(asp_operator.v2_keys()?),
        deployer: unused.clone(),
        alice,
        relayer: relayer.clone(),
        recipient: unused.clone(),
        bob: unused,
        sync_cache: Some(Mutex::new(SyncCache {
            logs: ChainLogs::new(),
            state: StateTree::new(),
            next_block: d.deploy_block,
        })),
    };
    let mut f = Flow {
        chain,
        prover: FlowProver::open()?,
        kao,
        dave,
        payee,
        processor,
        relayer: HarnessRelayer {
            signer: relayer,
            relay: SEPOLIA_RELAYS[0],
            chain_id: SEPOLIA_CHAIN_ID,
            url: "http://localhost:8546".into(),
        },
        deposits: Vec::new(),
        gateway: Mutex::new(BTreeMap::new()),
    };

    println!("▶ sync: Syncer::scan of the live deployment over the fork");
    let t = Instant::now();
    let (live_state, live_keystore) = first_sync(&ctx, up, live).await?;
    println!("  ({:.1}s)", t.elapsed().as_secs_f64());
    println!("▶ the live association set");
    let live_set = fork_asp::verify_live_set(live)?;
    let erc = IMockERC20::new(USDC, &f.chain.provider);
    let ledger = Ledger {
        pool_eth0: f.chain.balance(d.pool_vault).await?,
        pool_usdc0: erc.balanceOf(d.pool_vault).call().await?,
        ep_usdc0: erc.balanceOf(d.entrypoint).call().await?,
        pool_eth: 0,
        pool_usdc: 0,
        ep_usdc: 0,
    };
    let mut k = Fork {
        anvil,
        live,
        fork_block: up.block,
        live_set,
        live_state,
        live_keystore,
        ledger,
    };
    let mut ctx = ctx;
    let steps: [(&str, Step); 9] = [
        ("1. registration on the live Keystore (account::registration)", Step::Registration),
        ("2. deposits: native 0.8 ETH (journal + resend), USDC 300 / 120 / 50 at the live 100 bps ([x] / [0,x] / [])", Step::Deposits),
        ("3. ASP: live set + the harness's labels, published by the live postman; statuses", Step::Asp),
        ("5. direct withdraw 0.25 ETH (transact_1x1 on the live trees) + resend + stale ASP root", Step::DirectWithdraw),
        ("6. relayed withdraws through the live PrivacyPoolRelay 0x7430cc: 0.1 ETH; 20 USDC with extraGas", Step::RelayedWithdraws),
        ("7. private transfers: relayed 0.2 ETH Kao → Dave (transact_1x2), self-submitted 0.05 ETH Dave → Kao", Step::Transfers),
        ("8. rotation on the live keystore, a spend with the rotated keys, the old root's liveness", Step::Rotation),
        ("9. ragequit of the never-approved USDC deposit", Step::Ragequit),
        ("final: wallets vs chain, conservation, live state untouched", Step::Final),
    ];
    for (title, step) in steps {
        println!("  ▷ {title}");
        let t = Instant::now();
        match step {
            Step::Registration => registration(&ctx, &mut f, &k).await?,
            Step::Deposits => deposits(&ctx, &mut f, &mut k).await?,
            Step::Asp => asp_statuses(&mut ctx, &mut f, &k).await?,
            Step::DirectWithdraw => direct_withdraw(&mut ctx, &mut f, &mut k).await?,
            Step::RelayedWithdraws => relayed_withdraws(&ctx, &mut f, &mut k).await?,
            Step::Transfers => transfers(&ctx, &mut f, &mut k).await?,
            Step::Rotation => rotation_then_spend(&ctx, &mut f, &mut k).await?,
            Step::Ragequit => ragequit(&ctx, &mut f, &mut k).await?,
            Step::Final => final_consistency(&ctx, &mut f, &k).await?,
        }
        println!("    ({:.1}s)", t.elapsed().as_secs_f64());
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Step {
    Registration,
    Deposits,
    Asp,
    DirectWithdraw,
    RelayedWithdraws,
    Transfers,
    Rotation,
    Ragequit,
    Final,
}

/// The first, full sync: `Syncer::scan` from the deploy block over the fork, both trees rebuilt
/// with every event root checked, anchored with `verify_trees` on the fork (`Ctx::sync`) **and**
/// directly against Sepolia at the pinned block. Returns the live trees' leaves.
async fn first_sync(ctx: &Ctx, up: &Upstream, live: &Live) -> Result<(Vec<Field>, Vec<Field>)> {
    let t = Instant::now();
    let s = sync(ctx).await?;
    let scan_s = t.elapsed().as_secs_f64();
    check!(
        s.head == up.block,
        "the first sync's head is not the fork block"
    );
    check!(
        s.state.root() == live.state_root && s.keystore.root() == Some(live.keystore_root),
        "the rebuilt trees' roots are not the live currentRoots"
    );
    up.verify_trees(&ctx.syncer, &s.state, &s.keystore)
        .await
        .map_err(|e| anyhow!("verify_trees directly against Sepolia at {}: {e}", up.block))?;
    count();
    check!(
        s.state.size() > 10_000 && s.keystore.size() > 500,
        "the live trees are smaller than expected: state {}, keystore {}",
        s.state.size(),
        s.keystore.size()
    );
    let a = &s.activity;
    println!(
        "  ✓ Syncer::scan {}..={} ({} blocks, chunk {}) over the fork: {} events in {scan_s:.1}s; state tree {} leaves (depth {}), keystore tree {} leaves (depth {}); verify_trees anchored on the fork AND directly on Sepolia at block {}; activity: {} commitments, {} nullifiers",
        ctx.deployed.deploy_block,
        s.head,
        s.head - ctx.deployed.deploy_block + 1,
        ctx.syncer.chunk_size,
        s.logs.events().len(),
        s.state.size(),
        s.state.tree().depth(),
        s.keystore.size(),
        s.keystore.tree().depth(),
        up.block,
        a.commitments.len(),
        a.nullifiers.len()
    );
    Ok((
        s.state.tree().leaves().to_vec(),
        s.keystore.tree().leaves().to_vec(),
    ))
}

async fn set(
    ctx: &Ctx,
    f: &Flow,
    k: &Fork<'_>,
) -> Result<privacy_pools::v2::flow::asp::AssociationSet> {
    fork_asp::fetch_set(ctx, f, &k.live_set).await
}

// --- 1. registration -------------------------------------------------------------------------

async fn registration(ctx: &Ctx, f: &mut Flow, k: &Fork<'_>) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let before = sync(ctx).await?.keystore.size();
    // The local scenario, unchanged: Kao, then Dave (setAuthPolicy, setViewingKey in the next
    // block, Registered{0}, viewing key Matches, resend AuthPolicyAlreadySet, ForeignKeys).
    account::registration(ctx, f).await?;
    let s = sync(ctx).await?;
    let kpos = s
        .keystore
        .position(f.kao.keys.keystore_leaf(f.kao.owner())?);
    let dpos = s
        .keystore
        .position(f.dave.keys.keystore_leaf(f.dave.owner())?);
    check!(
        before == k.live_keystore.len()
            && kpos == Some(before)
            && dpos == Some(before + 1)
            && s.keystore.size() == before + 2,
        "Kao / Dave are not appended to the live keystore tree (positions {kpos:?}, {dpos:?}, live size {before})"
    );
    // Relayed registration is unavailable on v9: the gate says so and the call reverts.
    check!(
        !ctx.syncer
            .keystore_supports_relayed_registration(&p)
            .await?,
        "keystore_supports_relayed_registration"
    );
    let now = ctx.chain.block_timestamp(s.head).await?;
    let policy = SetAuthPolicy {
        keystore: from_alloy_address(d.keystore),
        chain_id: d.chain_id,
        account: ctx.alice.addr(),
        auth_digest: ctx.alice_keys.auth_digest()?,
        nullifying_key_hash: ctx.alice_keys.nullifying_key_hash()?,
        deadline: now + 3600,
    };
    let sig = ctx
        .alice
        .signer
        .sign_hash_sync(&B256::from(policy.digest()))?
        .as_bytes();
    let call = abi::set_auth_policy_with_sig_calldata(&policy, &sig);
    let rev = f
        .chain
        .revert_data(
            f.relayer.signer.address(),
            d.keystore,
            call,
            U256::ZERO,
            None,
        )
        .await?;
    check!(
        rev.as_ref().is_some_and(|r| r.is_empty()),
        "setAuthPolicyWithSig on the live Keystore did not revert without data: {rev:?}"
    );
    println!(
        "  ✓ Kao / Dave appended to the live keystore tree at {before} / {}; setAuthPolicyWithSig (relayed registration) reverts on the live Keystore (no such function), as keystore_supports_relayed_registration = false says",
        before + 1
    );
    Ok(())
}

// --- 2. deposits -----------------------------------------------------------------------------

/// `anvil_setStorageAt` of `who`'s USDC balance: the `balanceOf` mapping slot found by probing
/// (`keccak256(abi.encode(who, slot))` for slot 0..32, kept only where `balanceOf` reads it).
async fn fund_usdc(anvil: &Anvil, f: &Flow, who: AlloyAddress, amount: U256) -> Result<u64> {
    let p = &f.chain.provider;
    let erc = IMockERC20::new(USDC, p);
    check!(
        erc.balanceOf(who).call().await?.is_zero(),
        "{who} already holds USDC"
    );
    for slot in 0u64..32 {
        let mut buf = [0u8; 64];
        buf[12..32].copy_from_slice(who.as_slice());
        buf[32..].copy_from_slice(&U256::from(slot).to_be_bytes::<32>());
        let key = U256::from_be_bytes(keccak256(buf).0);
        let old = p.get_storage_at(USDC, key).await?;
        anvil.set_storage(USDC, key, amount).await?;
        if erc.balanceOf(who).call().await? == amount {
            return Ok(slot);
        }
        anvil.set_storage(USDC, key, old).await?;
    }
    bail!("no USDC balance slot found")
}

async fn usdc_balances(f: &Flow, who: AlloyAddress, d: &Deployed) -> Result<(U256, U256, U256)> {
    let erc = IMockERC20::new(USDC, &f.chain.provider);
    Ok((
        erc.balanceOf(who).call().await?,
        erc.balanceOf(d.entrypoint).call().await?,
        erc.balanceOf(d.pool_vault).call().await?,
    ))
}

async fn deposits(ctx: &Ctx, f: &mut Flow, k: &mut Fork<'_>) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let native = to_alloy_address(NATIVE_ASSET);
    let ep = d.entrypoint;
    let asp_pk = ctx.asp.public_key();
    let live_size = sync(ctx).await?.state.size();
    check!(
        live_size == k.live_state.len(),
        "the state tree moved before the deposits"
    );

    // N1: 0.8 ETH, journaled, then resent.
    let cfg = ctx.syncer.asset_config(&p, native).await?;
    check!(
        cfg.enabled && cfg.vettingFeeBPS.is_zero() && relay_fee_cap(cfg.maxRelayFee).is_none(),
        "live ETH config {cfg:?}"
    );
    let value = ETH * 8 / 10;
    check!(
        validate_deposit(&cfg, value)? == u256(value),
        "ETH has no vetting fee on v9"
    );
    let n1 = prepare_deposit(
        &f.kao.keys,
        f.kao.owner(),
        NATIVE_ASSET,
        value,
        &cfg,
        &asp_pk,
        &DepositEntropy::from_bytes(&entropy()),
    )?;
    check!(
        n1.approvals(ep, U256::ZERO).is_empty()
            && plan_approvals(native, ep, U256::ZERO, n1.cost).is_empty(),
        "native deposit planned approvals"
    );
    let proof = f.prover.prove(&n1.inputs)?;
    let op = PendingOp::Deposit {
        commitment: n1.commitment()?,
        tx_hash: None,
    };
    f.kao.begin(op.clone())?;
    let s = sync(ctx).await?;
    check!(
        journal::reconcile(&op, &s.activity, &s.keystore) == OpOutcome::NotSeen,
        "deposit reconciled before broadcast"
    );
    let pool0 = f.chain.balance(d.pool_vault).await?;
    let (dep, tx, r) = deposit::send_deposit(ctx, f, "N1 (0.8 ETH)", &n1, &proof).await?;
    check!(
        f.chain.balance(d.pool_vault).await? == pool0 + u256(value),
        "the live pool did not receive 0.8 ETH"
    );
    let rev = f
        .expect_revert(
            ctx,
            "N1 resent",
            &f.kao.actor,
            &tx,
            "PoolVault_CommitmentAlreadyUsed",
        )
        .await?;
    check!(
        rev.may_have_landed(),
        "CommitmentAlreadyUsed is not may-have-landed"
    );
    let resent = f
        .chain
        .send_unchecked("N1 resent", &f.kao.actor, tx.to, tx.data.clone(), tx.value)
        .await?;
    check!(
        !resent.status() && logs(&resent).is_empty(),
        "the resent deposit did not revert cleanly"
    );
    let s = sync(ctx).await?;
    let landed = f.kao.expect_landed(&s, &op, r.transaction_hash.0)?;
    check!(landed == dep.block, "reconcile: landing block");
    check!(
        s.state.position(privacy_pools::v2::note::commitment_leaf(
            n1.commitment()?,
            ctx.receipt_timestamp(&r).await?
        )?) == Some(live_size),
        "N1's leaf is not appended at the live tree's end ({live_size})"
    );
    k.ledger.pool_eth += value as i128;
    println!("  ✓ N1 0.8 ETH into the live pool at leaf {live_size}: journal NotSeen → resend reverts CommitmentAlreadyUsed (mined, no logs) → reconcile Landed");
    f.deposits.push(dep);

    // USDC at the live 100 bps.
    let kao = f.kao.address();
    let slot = fund_usdc(k.anvil, f, kao, u256(1_000 * USDC_UNIT)).await?;
    let cfg = ctx.syncer.asset_config(&p, USDC).await?;
    check!(
        cfg.enabled && cfg.vettingFeeBPS == U256::from(100) && cfg.minAmount == U256::from(1),
        "live USDC config {cfg:?}"
    );
    println!("  · Kao funded with 1000 USDC (anvil_setStorageAt, balance mapping slot {slot})");
    // (name, value, allowance left before the deposit, expected approvals shape)
    let cases: [(&'static str, u128, U256, usize); 3] = [
        ("U1 (300 USDC)", 300 * USDC_UNIT, U256::ZERO, 1),
        ("U2 (120 USDC)", 120 * USDC_UNIT, u256(USDC_UNIT), 2),
        ("U3 (50 USDC)", 50 * USDC_UNIT, u256(500 * USDC_UNIT), 0),
    ];
    for (name, value, residual, n_approvals) in cases {
        if !residual.is_zero() {
            // Harness setup: an allowance an earlier dapp left behind.
            f.chain
                .send(
                    "set an allowance",
                    &f.kao.actor,
                    USDC,
                    erc20_approve_calldata(ep, residual),
                    U256::ZERO,
                )
                .await?;
        }
        let cost = validate_deposit(&cfg, value)?;
        let fee = value / 100;
        check!(cost == u256(value + fee), "{name}: cost at 100 bps");
        let prepared: PreparedDeposit = prepare_deposit(
            &f.kao.keys,
            f.kao.owner(),
            usdc(),
            value,
            &cfg,
            &asp_pk,
            &DepositEntropy::from_bytes(&entropy()),
        )?;
        check!(
            prepared.cost == cost && prepared.msg_value().is_zero(),
            "{name}: cost / value"
        );
        let proof = f.prover.prove(&prepared.inputs)?;
        check!(
            !prepared
                .clone()
                .refresh_cost(&ctx.syncer.asset_config(&p, USDC).await?, cost)?,
            "{name}: refresh_cost changed an unchanged cost"
        );
        let allowance = ctx.syncer.erc20_allowance(&p, USDC, kao, ep).await?;
        check!(allowance == residual, "{name}: allowance {allowance}");
        let approvals = prepared.approvals(ep, allowance);
        let expected: Vec<TxRequest> = match n_approvals {
            0 => vec![],
            1 => vec![TxRequest {
                to: USDC,
                value: U256::ZERO,
                data: erc20_approve_calldata(ep, cost),
            }],
            _ => vec![
                TxRequest {
                    to: USDC,
                    value: U256::ZERO,
                    data: erc20_approve_calldata(ep, U256::ZERO),
                },
                TxRequest {
                    to: USDC,
                    value: U256::ZERO,
                    data: erc20_approve_calldata(ep, cost),
                },
            ],
        };
        check!(
            approvals == expected && plan_approvals(USDC, ep, allowance, cost) == expected,
            "{name}: approvals {approvals:?}"
        );
        deposit::send_approvals(ctx, f, &approvals).await?;
        let before = usdc_balances(f, kao, &d).await?;
        let op = PendingOp::Deposit {
            commitment: prepared.commitment()?,
            tx_hash: None,
        };
        f.kao.begin(op.clone())?;
        let (dep, _tx, r) = deposit::send_deposit(ctx, f, name, &prepared, &proof).await?;
        let after = usdc_balances(f, kao, &d).await?;
        check!(
            after.0 == before.0 - cost
                && after.1 == before.1 + u256(fee)
                && after.2 == before.2 + u256(value),
            "{name}: USDC balances (Kao −cost, Entrypoint +fee, pool +value)"
        );
        let left = ctx.syncer.erc20_allowance(&p, USDC, kao, ep).await?;
        check!(
            left == (if n_approvals == 0 {
                residual - cost
            } else {
                U256::ZERO
            }),
            "{name}: allowance left {left}"
        );
        let s = sync(ctx).await?;
        f.kao.expect_landed(&s, &op, r.transaction_hash.0)?;
        k.ledger.pool_usdc += value as i128;
        k.ledger.ep_usdc += fee as i128;
        println!(
            "  ✓ {name}: approvals {} ({}), cost {} units (fee {fee} kept by the Entrypoint), footprint [Transfer kao→EP, Transfer EP→pool, LeavesInserted, Note, Deposited, Entrypoint.Deposited, LabelRegistered] on live USDC",
            approvals.len(),
            match n_approvals { 0 => "[]", 1 => "[x]", _ => "[0,x]" },
            cost
        );
        f.deposits.push(dep);
    }

    // Kao finds his four notes among the live ones (Pending: not in the live set); Dave none.
    let s = sync(ctx).await?;
    check!(
        f.kao.scan(&s, None, Some(s.head))? == 4,
        "Kao did not discover 4 notes"
    );
    check!(
        f.dave.scan(&s, None, Some(s.head))? == 0,
        "Dave discovered a note"
    );
    for dep in &f.deposits {
        check!(
            f.kao.status(dep.prepared.commitment()?)? == NoteStatus::Pending,
            "{} is not Pending before the ASP",
            dep.name
        );
    }
    // The Note events: the live ones (up to the fork block) plus exactly one per deposit of Kao's.
    let total = s.logs.notes().count();
    let live_notes = s
        .logs
        .notes()
        .filter(|(meta, ..)| meta.position.block <= k.fork_block)
        .count();
    check!(
        total == live_notes + f.deposits.len(),
        "{total} Note events: {live_notes} live + {} deposits expected",
        f.deposits.len()
    );
    println!(
        "  ✓ rescan: Kao discovers exactly his 4 deposits among {total} Note events ({live_notes} live + his 4; Pending); Dave none"
    );
    Ok(())
}

// --- 3. ASP ----------------------------------------------------------------------------------

async fn asp_statuses(ctx: &mut Ctx, f: &mut Flow, k: &Fork<'_>) -> Result<()> {
    // Before any harness publication: the live set at the live root, the placeholder CID refused.
    let live = set(ctx, f, k).await?;
    check!(
        live.root() == k.live.asp_root && live.len() == k.live_set.set.len(),
        "the served set before publishing is not the live set"
    );
    let s = sync(ctx).await?;
    f.kao.scan(&s, Some(&live), Some(s.head))?;
    for dep in &f.deposits {
        check!(
            f.kao.status(dep.prepared.commitment()?)? == NoteStatus::Pending,
            "{} is not Pending against the live set",
            dep.name
        );
    }
    // The harness ASP opens each LabelRegistered ciphertext and approves N1, U1, U2 (not U3).
    for (i, dep) in f.deposits.iter().enumerate() {
        let reg = ctx.asp.open_registration(&dep.ciphertext)?;
        check!(
            reg.label == dep.prepared.note.label
                && reg.commitment == dep.prepared.commitment()?
                && reg.token == dep.prepared.note.token
                && reg.value == dep.prepared.note.value,
            "{}: the ASP read another deposit",
            dep.name
        );
        if i < 3 {
            ctx.asp.approve(reg.label)?;
        }
    }
    let root = fork_asp::publish(ctx, f, k.anvil, k.live, &k.live_set).await?;
    let set = set(ctx, f, k).await?;
    check!(
        set.root() == root && set.len() == k.live_set.set.len() + 3,
        "published set"
    );
    // Every live leaf is still in the set (the live notes stay approved).
    check!(
        k.live_set
            .set
            .leaves()
            .iter()
            .all(|l| set.contains_leaf(*l)),
        "a live leaf is missing from the published set"
    );
    let s = sync(ctx).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let [n1, u1, u2, u3] = [0, 1, 2, 3].map(|i| f.deposits[i].prepared.commitment());
    let (n1, u1, u2, u3) = (n1?, u1?, u2?, u3?);
    check!(
        f.kao.status(n1)? == NoteStatus::Active
            && f.kao.status(u1)? == NoteStatus::Active
            && f.kao.status(u2)? == NoteStatus::Active
            && f.kao.status(u3)? == NoteStatus::Pending,
        "statuses after publishing"
    );
    f.kao.expect_spendable(&set, NATIVE_ASSET, &[n1])?;
    f.kao.expect_spendable(&set, usdc(), &[u1, u2])?;
    let b = f.kao.balances();
    check!(
        b[&NATIVE_ASSET].spendable == ETH * 8 / 10
            && b[&usdc()].spendable == 420 * USDC_UNIT
            && b[&usdc()].pending == 50 * USDC_UNIT,
        "balances {b:?}"
    );
    let proof = set
        .proof_for_label(f.deposits[0].prepared.note.label)?
        .ok_or_else(|| anyhow!("no ASP proof for N1"))?;
    println!(
        "  ✓ fetched as Kao (AspService::leaves_url, parse_leaves, AssociationSet::verify, IPFS CID path): {} leaves, N1's ASP proof {} siblings; N1 / U1 / U2 Active, U3 Pending; spendable 0.8 ETH + 420 USDC, pending 50 USDC",
        set.len(),
        proof.siblings.len()
    );
    Ok(())
}

// --- 5. direct withdraw ----------------------------------------------------------------------

/// The real paths behind a transact's Merkle proofs, for the report: siblings / tree depth.
fn depths(
    t: &TransactInputs,
    s: &Synced,
    set: &privacy_pools::v2::flow::asp::AssociationSet,
) -> String {
    format!(
        "siblings / depth: state {}/{} ({} leaves), keystore {}/{} ({} leaves), ASP {}/{} ({} leaves)",
        t.inputs[0].state_proof.siblings.len(),
        s.state.tree().depth(),
        s.state.size(),
        t.keystore_proof.siblings.len(),
        s.keystore.tree().depth(),
        s.keystore.size(),
        t.inputs[0].asp_proof.siblings.len(),
        set.tree().depth(),
        set.len()
    )
}

/// How many real siblings a LeanIMT of `size` leaves gives the leaf at `pos` (a node without a
/// right neighbour is promoted, so it has no sibling at that level), computed here independently
/// of the crate's `generate_proof`.
fn expected_siblings(size: usize, pos: usize) -> usize {
    let (mut n, mut i, mut count) = (size, pos, 0);
    while n > 1 {
        if (i ^ 1) < n {
            count += 1;
        }
        i >>= 1;
        n = n.div_ceil(2);
    }
    count
}

/// Each Merkle proof of a transact is a real path in the live trees: its leaf is in the tree the
/// wallet synced (anchored on-chain) or the set it verified (`latestASPRoot`), it recomputes the
/// root (`verify_inclusion`), and it has exactly the siblings a LeanIMT of that size gives that
/// position (no shortcut tree).
fn check_real_paths(
    t: &TransactInputs,
    s: &Synced,
    set: &privacy_pools::v2::flow::asp::AssociationSet,
) -> Result<()> {
    let real = |what: &str,
                proof: &privacy_pools::MerkleProof,
                root: Option<Field>,
                size: usize,
                pos: Option<usize>|
     -> Result<()> {
        let pos = pos.ok_or_else(|| anyhow!("{what}: leaf not in the tree"))?;
        check!(
            Some(proof.root) == root
                && privacy_pools::verify_inclusion(
                    proof.root,
                    proof.leaf,
                    proof.index,
                    &proof.siblings
                )?
                && proof.siblings.len() == expected_siblings(size, pos),
            "{what}: not a real path (position {pos} of {size}, {} siblings, expected {})",
            proof.siblings.len(),
            expected_siblings(size, pos)
        );
        Ok(())
    };
    for i in &t.inputs {
        real(
            "state proof",
            &i.state_proof,
            s.state.root(),
            s.state.size(),
            s.state.position(i.state_proof.leaf),
        )?;
        real(
            "ASP proof",
            &i.asp_proof,
            Some(set.root()),
            set.len(),
            set.leaves().iter().position(|l| *l == i.asp_proof.leaf),
        )?;
    }
    real(
        "keystore proof",
        &t.keystore_proof,
        s.keystore.root(),
        s.keystore.size(),
        s.keystore.position(t.keystore_proof.leaf),
    )?;
    Ok(())
}

async fn direct_withdraw(ctx: &mut Ctx, f: &mut Flow, k: &mut Fork<'_>) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let s = sync(ctx).await?;
    let set = set(ctx, f, k).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let kao = f.kao.owner();
    let n1 = f.deposits[0].prepared.note;
    let n1c = n1.commitment()?;
    let amount = ETH / 4;
    let inputs = select_inputs(
        &f.kao.spendable(&set, NATIVE_ASSET),
        amount,
        0,
        TransactKind::Withdraw,
    )?;
    check!(
        inputs.len() == 1 && inputs[0].note == n1,
        "select_inputs did not pick N1"
    );
    let plan = plan_transact(
        &inputs,
        amount,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut || entropy(),
    )?;
    check!(
        plan.circuit
            == (Circuit::Transact {
                inputs: 1,
                outputs: 1
            })
            && plan.outputs[0].role == Role::Change
            && plan.outputs[0].output.value == n1.value - amount,
        "1x1 withdraw plan"
    );
    let nd = transact_note_data(
        &plan,
        &f.kao.keys.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut || seal_entropy(),
    )?;
    let params = direct_params(kao);
    let tinputs = transact_inputs(
        &plan,
        &params,
        &nd,
        &f.kao.keys,
        &s.state,
        s.keystore.tree(),
        set.tree(),
    )?;
    check_real_paths(&tinputs, &s, &set)?;
    let paths = depths(&tinputs, &s, &set);
    let proof = f.prover.prove(&tinputs)?;
    ctx.syncer
        .check_proof_roots(
            &p,
            tinputs.state_root,
            tinputs.keystore_root,
            tinputs.asp_root,
        )
        .await?;
    count();
    let nullifiers = plan.nullifiers(f.kao.keys.nullifying_key())?;
    let op = PendingOp::Transact {
        nullifiers: nullifiers.clone(),
        commitments: plan.commitments()?,
        tx_hash: None,
    };
    f.kao.begin(op.clone())?;
    check!(
        f.kao.locked() == [n1c].into_iter().collect(),
        "locked() is not {{N1}}"
    );
    let tx = transact_tx(d.pool_vault, &proof, &plan, &params, &nd)?;
    f.expect_revert(
        ctx,
        "direct withdraw sent by a non-processor",
        &f.dave.actor,
        &tx,
        "PoolVault_InvalidProcessor",
    )
    .await?;
    let before = ctx.chain.balance(f.kao.address()).await?;
    let pool0 = ctx.chain.balance(d.pool_vault).await?;
    let r = f
        .send_tx(ctx, "direct withdraw 0.25 ETH", &f.kao.actor, &tx)
        .await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    check_spend_receipt(
        ctx,
        &SpendExpect {
            plan: &plan,
            note_data: &nd,
            nullifiers: &nullifiers,
            caller: f.kao.address(),
            relayed: None,
        },
        &r,
        ts,
    )?;
    check!(
        ctx.chain.balance(f.kao.address()).await? == before + u256(amount) - gas_cost(&r)
            && ctx.chain.balance(d.pool_vault).await? == pool0 - u256(amount),
        "Kao was not paid 0.25 ETH by the live pool"
    );
    check!(
        ctx.syncer.nullifier_spent_at(&p, nullifiers[0]).await? == Some(ts)
            && ctx
                .syncer
                .commitment_timestamp(&p, plan.commitments()?[0])
                .await?
                == Some(ts),
        "spentNullifiers / commitments after the withdraw"
    );
    k.ledger.pool_eth -= amount as i128;
    let rev = f
        .expect_revert(
            ctx,
            "direct withdraw resent",
            &f.kao.actor,
            &tx,
            "PoolVault_CommitmentAlreadyUsed",
        )
        .await?;
    check!(
        rev.may_have_landed(),
        "resend revert is not may-have-landed"
    );
    let resent = f
        .chain
        .send_unchecked(
            "direct withdraw resent",
            &f.kao.actor,
            tx.to,
            tx.data.clone(),
            U256::ZERO,
        )
        .await?;
    check!(!resent.status(), "the resent withdraw did not revert");
    let s = sync(ctx).await?;
    f.kao.expect_landed(&s, &op, r.transaction_hash.0)?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let change = plan.change_notes()[0];
    let cc = change.commitment()?;
    check!(
        f.kao.status(n1c)? == NoteStatus::Spent && f.kao.status(cc)? == NoteStatus::Active,
        "N1 Spent / change Active"
    );
    println!(
        "  ✓ 0.25 ETH withdrawn from the live pool: transact_1x1 over the live trees ({}), one 196-byte Note, routing (eoa, eoa, 0, 0); non-processor refused; resend → CommitmentAlreadyUsed → reconcile Landed; change 0.55 ETH Active",
        paths
    );

    // A proof against the current set, then the ASP publishes again: AspRootStale.
    let stale_plan = plan_transact(
        &f.kao.spendable(&set, NATIVE_ASSET),
        ETH / 100,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut || entropy(),
    )?;
    let stale_nd = transact_note_data(
        &stale_plan,
        &f.kao.keys.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut || seal_entropy(),
    )?;
    let stale_inputs = transact_inputs(
        &stale_plan,
        &params,
        &stale_nd,
        &f.kao.keys,
        &s.state,
        s.keystore.tree(),
        set.tree(),
    )?;
    let stale_proof = f.prover.prove(&stale_inputs)?;
    let stale_tx = transact_tx(d.pool_vault, &stale_proof, &stale_plan, &params, &stale_nd)?;
    ctx.asp.approve(Field::from(11_155_111_001u64))?;
    let root = fork_asp::publish(ctx, f, k.anvil, k.live, &k.live_set).await?;
    check!(
        matches!(
            ctx.syncer
                .check_proof_roots(
                    &p,
                    stale_inputs.state_root,
                    stale_inputs.keystore_root,
                    stale_inputs.asp_root
                )
                .await,
            Err(FlowError::AspRootStale)
        ),
        "check_proof_roots did not report AspRootStale"
    );
    let rev = f
        .expect_revert(
            ctx,
            "spend proven against the previous ASP root",
            &f.kao.actor,
            &stale_tx,
            "PoolVault_InvalidASPRoot",
        )
        .await?;
    check!(
        matches!(rev.flow_error(), Some(FlowError::AspRootStale)),
        "InvalidASPRoot → AspRootStale"
    );
    let set2 = fork_asp::fetch_set(ctx, f, &k.live_set).await?;
    check!(set2.root() == root, "next set");
    f.kao.scan(&s, Some(&set2), Some(s.head))?;
    check!(
        f.kao.status(cc)? == NoteStatus::Active,
        "change not Active under the next root"
    );
    println!("  ✓ next ASP root: a proof against the previous one → check_proof_roots AspRootStale, preflight InvalidASPRoot → flow_error AspRootStale");
    Ok(())
}

// --- 6. relayed withdraws --------------------------------------------------------------------

/// Onboard the harness relayer onto the live relay: `relayer_info` with the crate's Sepolia
/// allowlist, `check_relay_contract` with the crate's pinned live code hashes.
async fn onboard(ctx: &Ctx, f: &Flow) -> Result<RelayerInfo> {
    let d = &ctx.deployed;
    let p = &f.chain.provider;
    let deployment = d.deployment();
    let details = RelayerDetails::parse(&f.relayer.details_body(d, ETH / 1000))?;
    let info = relayer_info(&f.relayer.url, &details, &deployment, &SEPOLIA_RELAYS)?;
    check!(
        info.relay == SEPOLIA_RELAYS[0]
            && info.signer == f.relayer.signer.address()
            && info.chain_id == SEPOLIA_CHAIN_ID,
        "relayer_info {info:?}"
    );
    check!(
        relayer_info(&f.relayer.url, &details, &deployment, &[]).is_err()
            && relayer_info(
                &f.relayer.url,
                &details,
                &Deployment {
                    chain_id: 1,
                    ..deployment
                },
                &SEPOLIA_RELAYS
            )
            .is_err(),
        "relayer_info accepted a relay off the allowlist / another chain"
    );
    let rc = ctx.syncer.relay_contract_info(p, info.relay).await?;
    check_relay_contract(&rc, &deployment, &SEPOLIA_RELAY_CODE_HASHES)?;
    count();
    check!(
        check_relay_contract(&rc, &deployment, &[]).is_err()
            && check_relay_contract(
                &rc,
                &Deployment {
                    pool_vault: AlloyAddress::repeat_byte(0x11),
                    ..deployment
                },
                &SEPOLIA_RELAY_CODE_HASHES
            )
            .is_err(),
        "check_relay_contract accepted an unpinned hash / another pool"
    );
    Ok(info)
}

struct RelayedCase {
    what: &'static str,
    token: Address,
    amount: u128,
    fee: u128,
    user_max: u128,
    native_gas: u128,
}

async fn relayed_withdraws(ctx: &Ctx, f: &mut Flow, k: &mut Fork<'_>) -> Result<()> {
    let info = onboard(ctx, f).await?;
    for case in [
        RelayedCase {
            what: "relayed withdraw 0.1 ETH",
            token: NATIVE_ASSET,
            amount: ETH / 10,
            fee: ETH * 3 / 1000,
            user_max: ETH / 200,
            native_gas: 0,
        },
        RelayedCase {
            what: "relayed withdraw 20 USDC with extraGas",
            token: usdc(),
            amount: 20 * USDC_UNIT,
            fee: USDC_UNIT / 2,
            user_max: USDC_UNIT,
            native_gas: ETH / 2000,
        },
    ] {
        relayed_withdraw(ctx, f, k, &info, &case).await?;
    }
    Ok(())
}

async fn relayed_withdraw(
    ctx: &Ctx,
    f: &mut Flow,
    k: &mut Fork<'_>,
    info: &RelayerInfo,
    case: &RelayedCase,
) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let token_a = to_alloy_address(case.token);
    let cfg = ctx.syncer.asset_config(&p, token_a).await?;
    let cap = relay_fee_cap(cfg.maxRelayFee);
    check!(
        cap.is_none(),
        "the live maxRelayFee caps something: {}",
        cfg.maxRelayFee
    );
    let intent = WithdrawIntent {
        token: case.token,
        amount: case.amount,
        recipient: f.payee.addr(),
        extra_gas: case.native_gas > 0,
        user_max_fee: case.user_max,
    };
    let request = withdraw_quote_request(&intent);
    let s = sync(ctx).await?;
    let set = set(ctx, f, k).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let inputs = select_inputs(
        &f.kao.spendable(&set, case.token),
        case.amount,
        case.user_max,
        TransactKind::Withdraw,
    )?;
    check!(inputs.len() == 1, "one input");
    let body = f.relayer.quote_receive(
        &request.to_json(),
        case.fee,
        case.native_gas,
        cfg.maxRelayFee,
        now_ms(),
    )?;
    let q = WithdrawQuote::parse(&body)?;
    let now = now_ms();
    check!(
        matches!(
            validate_withdraw_quote(
                &q,
                &WithdrawIntent {
                    user_max_fee: case.fee - 1,
                    ..intent
                },
                info,
                cap,
                now,
                MARGIN_MS
            ),
            Err(FlowError::QuoteRejected(_))
        ) && matches!(
            validate_withdraw_quote(&q, &intent, info, cap, now + QUOTE_EXPIRATION_MS, MARGIN_MS),
            Err(FlowError::QuoteRejected(_))
        ),
        "{}: a fee above the user's cap / an expired quote was accepted",
        case.what
    );
    let params = validate_withdraw_quote(&q, &intent, info, cap, now, MARGIN_MS)?;
    check!(
        params.processor == from_alloy_address(SEPOLIA_RELAYS[0])
            && PayoutRouting::decode_strict(&params.data)?
                == PayoutRouting {
                    recipient: f.payee.addr(),
                    fee_recipient: f.relayer.signer.addr(),
                    fee_amount: case.fee,
                    native_gas: case.native_gas
                },
        "{}: validate_withdraw_quote params (processor = the live relay)",
        case.what
    );
    let plan = plan_transact(
        &inputs,
        case.amount,
        case.fee,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut || entropy(),
    )?;
    check!(
        plan.amount_out == q.amount_out()? && plan.fee == case.fee,
        "planned amountOut"
    );
    let nd = transact_note_data(
        &plan,
        &f.kao.keys.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut || seal_entropy(),
    )?;
    let tinputs = transact_inputs(
        &plan,
        &params,
        &nd,
        &f.kao.keys,
        &s.state,
        s.keystore.tree(),
        set.tree(),
    )?;
    check_real_paths(&tinputs, &s, &set)?;
    let proof = f.prover.prove(&tinputs)?;
    // Relayed: no eth_call of the spend through the user's RPC, only the root reads.
    ctx.syncer
        .check_proof_roots(
            &p,
            tinputs.state_root,
            tinputs.keystore_root,
            tinputs.asp_root,
        )
        .await?;
    count();
    let nullifiers = plan.nullifiers(f.kao.keys.nullifying_key())?;
    let op = PendingOp::Transact {
        nullifiers: nullifiers.clone(),
        commitments: plan.commitments()?,
        tx_hash: None,
    };
    f.kao.begin(op.clone())?;
    let body = withdrawal_body(info, &proof, &nd, &q.fee_commitment, &tinputs, now_ms())?;
    for (what, other) in mismatched_inputs(&tinputs) {
        check!(
            withdrawal_body(info, &proof, &nd, &q.fee_commitment, &other, now_ms()).is_err(),
            "withdrawal_body accepted the proof under {what}"
        );
    }
    let erc = IMockERC20::new(USDC, &p);
    let payee = f.payee.address();
    let rel = f.relayer.signer.address();
    let (payee_eth0, rel_eth0, pool_eth0) = (
        ctx.chain.balance(payee).await?,
        ctx.chain.balance(rel).await?,
        ctx.chain.balance(d.pool_vault).await?,
    );
    let (payee_t0, rel_t0, pool_t0) = (
        erc.balanceOf(payee).call().await?,
        erc.balanceOf(rel).call().await?,
        erc.balanceOf(d.pool_vault).call().await?,
    );
    let reply = f
        .relayer
        .relay_withdrawal(&f.chain, &body.to_json(), now_ms())
        .await?;
    let resp = RelayResponse::from_http(reply.status, &reply.body)?;
    let r = reply
        .receipt
        .ok_or_else(|| anyhow!("relayer answered 200 without a transaction"))?;
    check!(resp.tx_hash == r.transaction_hash, "RelayResponse txHash");
    check!(
        r.to == Some(SEPOLIA_RELAYS[0]),
        "the relay transaction was not sent to the live relay"
    );
    let ts = ctx.receipt_timestamp(&r).await?;
    check_spend_receipt(
        ctx,
        &SpendExpect {
            plan: &plan,
            note_data: &nd,
            nullifiers: &nullifiers,
            caller: SEPOLIA_RELAYS[0],
            relayed: Some((&params, case.amount)),
        },
        &r,
        ts,
    )?;
    let ev = verify_relayed(logs(&r), &params, case.token, case.amount)?;
    check!(
        ev.relay == SEPOLIA_RELAYS[0],
        "Relayed was not emitted by the live relay"
    );
    let gas = gas_cost(&r);
    let (amount, fee, ng) = (u256(case.amount), u256(case.fee), u256(case.native_gas));
    if case.token == NATIVE_ASSET {
        check!(
            ctx.chain.balance(payee).await? == payee_eth0 + amount
                && ctx.chain.balance(rel).await? == rel_eth0 + fee - gas
                && ctx.chain.balance(d.pool_vault).await? == pool_eth0 - amount - fee,
            "{}: ETH balances (payee +amount, relayer +fee − gas, pool −amountOut)",
            case.what
        );
        k.ledger.pool_eth -= (case.amount + case.fee) as i128;
    } else {
        check!(
            erc.balanceOf(payee).call().await? == payee_t0 + amount
                && erc.balanceOf(rel).call().await? == rel_t0 + fee
                && erc.balanceOf(d.pool_vault).call().await? == pool_t0 - amount - fee
                && ctx.chain.balance(payee).await? == payee_eth0 + ng
                && ctx.chain.balance(rel).await? == rel_eth0 - ng - gas
                && ctx.chain.balance(d.pool_vault).await? == pool_eth0,
            "{}: USDC / ETH balances (payee +amount and +nativeGas, relayer +fee, −nativeGas − gas)",
            case.what
        );
        k.ledger.pool_usdc -= (case.amount + case.fee) as i128;
    }
    let s = sync(ctx).await?;
    f.kao.expect_landed(&s, &op, resp.tx_hash.0)?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    check!(
        f.kao.status(inputs[0].note.commitment()?)? == NoteStatus::Spent
            && f.kao.status(plan.change_notes()[0].commitment()?)? == NoteStatus::Active,
        "input Spent / change Active"
    );
    println!(
        "  ✓ {}: the harness relayer (fresh EOA) → live PrivacyPoolRelay.relay → PoolVault.transact; Transacted(caller = relay), Relayed(payee, {}, fee {}, gasFunding {}); payee / relayer / pool balances exact; journal Landed",
        case.what, case.amount, case.fee, case.native_gas
    );
    Ok(())
}

// --- 7. transfers ----------------------------------------------------------------------------

async fn transfers(ctx: &Ctx, f: &mut Flow, k: &mut Fork<'_>) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let info = onboard(ctx, f).await?;
    let (amount, fee, user_max) = (ETH / 5, ETH / 1000, ETH / 500);
    let s = sync(ctx).await?;
    let set = set(ctx, f, k).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    check!(
        f.dave.scan(&s, Some(&set), Some(s.head))? == 0,
        "Dave has notes before the transfer"
    );
    let dave_vk = ctx
        .syncer
        .viewing_key(&p, f.dave.address())
        .await?
        .ok_or_else(|| anyhow!("Dave has no viewing key on the live Keystore"))?;
    check!(
        viewing_key_status(&f.dave.keys, Some(dave_vk)) == ViewingKeyStatus::Matches,
        "Dave's on-chain viewing key"
    );
    let inputs = select_inputs(
        &f.kao.spendable(&set, NATIVE_ASSET),
        amount,
        user_max,
        TransactKind::Transfer,
    )?;
    check!(inputs.len() == 1, "one input");
    let input = inputs[0].note;
    let one_by_two = Circuit::Transact {
        inputs: 1,
        outputs: 2,
    };
    gates::require_zkey(f.prover.store(), one_by_two)?;
    let body = f.relayer.quote_transfer(
        &transfer_quote_request(NATIVE_ASSET).to_json(),
        fee,
        now_ms(),
    )?;
    let q = TransferQuote::parse(&body)?;
    let now = now_ms();
    check!(
        matches!(
            validate_transfer_quote(&q, NATIVE_ASSET, &info, fee - 1, now, MARGIN_MS),
            Err(FlowError::QuoteRejected(_))
        ) && matches!(
            validate_transfer_quote(&q, usdc(), &info, user_max, now, MARGIN_MS),
            Err(FlowError::QuoteRejected(_))
        ),
        "validate_transfer_quote accepted a fee above the cap / another asset"
    );
    let (params, qfee) =
        validate_transfer_quote(&q, NATIVE_ASSET, &info, user_max, now, MARGIN_MS)?;
    let fr = f.relayer.signer.addr();
    check!(
        qfee == fee
            && params.processor == fr
            && PayoutRouting::decode_strict(&params.data)?
                == PayoutRouting {
                    recipient: fr,
                    fee_recipient: fr,
                    fee_amount: 0,
                    native_gas: 0
                },
        "validate_transfer_quote: processor = relayer EOA, data (r, r, 0, 0)"
    );
    let plan = plan_transact(
        &inputs,
        amount,
        fee,
        TransactKind::Transfer,
        &RecipientSlots::Address {
            owner: f.dave.owner(),
        },
        &mut || entropy(),
    )?;
    let recipient = plan.recipient_notes()[0];
    check!(
        plan.circuit == one_by_two
            && plan.outputs[0].output.value == input.value - amount - fee
            && recipient.value == amount
            && recipient.owner == f.dave.owner()
            && recipient.label == input.label
            && plan.amount_out == fee
            && plan.token_out() == NATIVE_ASSET,
        "1x2 transfer plan"
    );
    let nd = transact_note_data(
        &plan,
        &f.kao.keys.viewing_public_key(),
        &Delivery::Discoverable {
            viewing_key: dave_vk,
        },
        &mut || seal_entropy(),
    )?;
    check!(
        nd.len() == 2
            && nd.iter().all(|n| n.data.len() == TRANSACT_NOTE_DATA_LEN)
            && f.dave.keys.open_note(&nd[1].data)
                == Some(NotePayload::Full {
                    note_secret: recipient.secret,
                    value: amount,
                    token: NATIVE_ASSET,
                    label: input.label
                })
            && f.dave.keys.open_note(&nd[0].data).is_none(),
        "note data: change sealed to Kao, the recipient note to Dave"
    );
    let tinputs = transact_inputs(
        &plan,
        &params,
        &nd,
        &f.kao.keys,
        &s.state,
        s.keystore.tree(),
        set.tree(),
    )?;
    check_real_paths(&tinputs, &s, &set)?;
    let proof = f.prover.prove(&tinputs)?;
    ctx.syncer
        .check_proof_roots(
            &p,
            tinputs.state_root,
            tinputs.keystore_root,
            tinputs.asp_root,
        )
        .await?;
    count();
    let nullifiers = plan.nullifiers(f.kao.keys.nullifying_key())?;
    let op = PendingOp::Transact {
        nullifiers: nullifiers.clone(),
        commitments: plan.commitments()?,
        tx_hash: None,
    };
    f.kao.begin(op.clone())?;
    for (what, other) in mismatched_inputs(&tinputs) {
        check!(
            transfer_body(&info, &proof, &nd, &q.fee_commitment, &other, now_ms()).is_err(),
            "transfer_body accepted the proof under {what}"
        );
    }
    let body = transfer_body(&info, &proof, &nd, &q.fee_commitment, &tinputs, now_ms())?;
    let rel = f.relayer.signer.address();
    let (rel0, pool0) = (
        ctx.chain.balance(rel).await?,
        ctx.chain.balance(d.pool_vault).await?,
    );
    let reply = f
        .relayer
        .relay_transfer(&f.chain, d.pool_vault, &body.to_json(), now_ms())
        .await?;
    let resp = RelayResponse::from_http(reply.status, &reply.body)?;
    let r = reply
        .receipt
        .ok_or_else(|| anyhow!("relayer answered 200 without a transaction"))?;
    check!(resp.tx_hash == r.transaction_hash, "RelayResponse txHash");
    let ts = ctx.receipt_timestamp(&r).await?;
    check_spend_receipt(
        ctx,
        &SpendExpect {
            plan: &plan,
            note_data: &nd,
            nullifiers: &nullifiers,
            caller: rel,
            relayed: None,
        },
        &r,
        ts,
    )?;
    check!(
        ctx.chain.balance(rel).await? == rel0 + u256(fee) - gas_cost(&r)
            && ctx.chain.balance(d.pool_vault).await? == pool0 - u256(fee),
        "the relayer EOA was not paid amountOut = fee"
    );
    k.ledger.pool_eth -= fee as i128;
    let s = sync(ctx).await?;
    f.kao.expect_landed(&s, &op, resp.tx_hash.0)?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let found = discover(&f.dave.keys, f.dave.owner(), &s.logs, &s.activity)?;
    check!(
        found.len() == 1
            && found[0].note == recipient
            && found[0].inserted.kind == InsertKind::Transact,
        "Dave discovered {} notes",
        found.len()
    );
    check!(
        f.dave.scan(&s, Some(&set), Some(s.head))? == 1,
        "Dave's wallet did not add the note"
    );
    let dc = recipient.commitment()?;
    check!(
        f.dave.status(dc)? == NoteStatus::Active
            && f.dave.balances()[&NATIVE_ASSET].spendable == amount,
        "Dave's received note"
    );
    println!("  ✓ relayed transfer 0.2 ETH Kao → Dave: transact_1x2 (CircuitStore zkey), processor = relayer EOA, amountOut = fee 0.001 ETH to it; Dave discovers his note among the live ones (Active)");

    // Dave → Kao, self-submitted: amountOut 0, nothing leaves the pool.
    let kao_vk = ctx
        .syncer
        .viewing_key(&p, f.kao.address())
        .await?
        .ok_or_else(|| anyhow!("Kao has no viewing key"))?;
    let back = ETH / 20;
    let inputs = select_inputs(
        &f.dave.spendable(&set, NATIVE_ASSET),
        back,
        0,
        TransactKind::Transfer,
    )?;
    check!(
        inputs.len() == 1 && inputs[0].note == recipient,
        "Dave's input is the received note"
    );
    let plan = plan_transact(
        &inputs,
        back,
        0,
        TransactKind::Transfer,
        &RecipientSlots::Address {
            owner: f.kao.owner(),
        },
        &mut || entropy(),
    )?;
    let to_kao = plan.recipient_notes()[0];
    check!(
        plan.circuit == one_by_two
            && plan.amount_out == 0
            && plan.token_out() == Address::ZERO
            && to_kao.owner == f.kao.owner(),
        "self-submitted transfer plan"
    );
    let nd = transact_note_data(
        &plan,
        &f.dave.keys.viewing_public_key(),
        &Delivery::Discoverable {
            viewing_key: kao_vk,
        },
        &mut || seal_entropy(),
    )?;
    let params = direct_params(f.dave.owner());
    let tinputs = transact_inputs(
        &plan,
        &params,
        &nd,
        &f.dave.keys,
        &s.state,
        s.keystore.tree(),
        set.tree(),
    )?;
    check_real_paths(&tinputs, &s, &set)?;
    let proof = f.prover.prove(&tinputs)?;
    ctx.syncer
        .check_proof_roots(
            &p,
            tinputs.state_root,
            tinputs.keystore_root,
            tinputs.asp_root,
        )
        .await?;
    count();
    let nullifiers = plan.nullifiers(f.dave.keys.nullifying_key())?;
    let op = PendingOp::Transact {
        nullifiers: nullifiers.clone(),
        commitments: plan.commitments()?,
        tx_hash: None,
    };
    f.dave.begin(op.clone())?;
    let tx = transact_tx(d.pool_vault, &proof, &plan, &params, &nd)?;
    let (pool0, eth0) = (
        ctx.chain.balance(d.pool_vault).await?,
        ctx.chain.balance(f.dave.address()).await?,
    );
    let r = f
        .send_tx(
            ctx,
            "Dave → Kao 0.05 ETH (self-submitted)",
            &f.dave.actor,
            &tx,
        )
        .await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    check_spend_receipt(
        ctx,
        &SpendExpect {
            plan: &plan,
            note_data: &nd,
            nullifiers: &nullifiers,
            caller: f.dave.address(),
            relayed: None,
        },
        &r,
        ts,
    )?;
    check!(
        ctx.chain.balance(d.pool_vault).await? == pool0
            && ctx.chain.balance(f.dave.address()).await? == eth0 - gas_cost(&r),
        "a self-submitted transfer moved ETH"
    );
    let s = sync(ctx).await?;
    f.dave.expect_landed(&s, &op, r.transaction_hash.0)?;
    f.dave.scan(&s, Some(&set), Some(s.head))?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let rec = *f.kao.record(to_kao.commitment()?)?;
    check!(
        rec.note == to_kao
            && rec.status == NoteStatus::Active
            && f.dave.status(recipient.commitment()?)? == NoteStatus::Spent
            && f.dave.status(plan.change_notes()[0].commitment()?)? == NoteStatus::Active,
        "statuses after Dave's transfer"
    );
    println!("  ✓ Dave → Kao 0.05 ETH self-submitted: transact_1x2, amountOut 0, Transacted(asset 0x0, withdrawn 0, caller dave), no ETH left the pool; Kao discovers it (Active)");
    Ok(())
}

// --- 8. rotation -----------------------------------------------------------------------------

async fn rotation_then_spend(ctx: &Ctx, f: &mut Flow, k: &mut Fork<'_>) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let kao = f.kao.owner();
    let s = sync(ctx).await?;
    let status = keystore_status(
        &f.kao.keys,
        kao,
        &s.keystore,
        &s.logs,
        DEFAULT_REVOCABLE_KEY_GAP,
    )?;
    let KeystoreStatus::Registered { index: 0, position } = status else {
        bail!("kao: {status:?} before rotating");
    };
    check!(position == k.live_keystore.len(), "Kao's leaf position");
    let old_keys = f.kao.keys.clone();
    let old_root = s.keystore.root().ok_or_else(|| anyhow!("empty keystore"))?;
    // A ragequit of U3 proven with the pre-rotation key against the pre-rotation root (not sent).
    let u3 = *f.kao.record(f.deposits[3].prepared.commitment()?)?;
    let old_rq = prepare_ragequit(&old_keys, &u3, kao, status, &s.keystore)?;
    let old_rq_tx = old_rq.tx(d.pool_vault, &f.prover.prove(&old_rq.inputs)?)?;
    let (tx, next) = rotation_tx(&old_keys, kao, &s.keystore, d.keystore)?;
    check!(
        next.revocable_key_index() == 1
            && next.nullifying_key() == old_keys.nullifying_key()
            && next.viewing_public_key() == old_keys.viewing_public_key()
            && next.auth_digest()? != old_keys.auth_digest()?
            && tx.to == d.keystore,
        "rotation_tx: next keys / tx"
    );
    let op = PendingOp::Rotation {
        from_index: 0,
        to_index: 1,
        old_leaf: old_keys.keystore_leaf(kao)?,
        new_leaf: next.keystore_leaf(kao)?,
    };
    f.kao.begin(op.clone())?;
    check!(
        journal::reconcile(&op, &s.activity, &s.keystore) == OpOutcome::NotSeen,
        "rotation reconciled before broadcast"
    );
    let r = f
        .send_tx(
            ctx,
            "kao rotation 0 → 1 on the live keystore",
            &f.kao.actor,
            &tx,
        )
        .await?;
    check!(
        footprint(&r)
            == vec![
                (d.keystore, IKeystore::RootSuperseded::SIGNATURE_HASH),
                (d.keystore, IKeystore::LeafUpdated::SIGNATURE_HASH),
                (d.keystore, IKeystore::AuthPolicyUpdated::SIGNATURE_HASH),
            ],
        "rotation footprint {:?}",
        footprint(&r)
    );
    let upd = IKeystore::LeafUpdated::decode_log_data(logs(&r)[1].data())?;
    let pol = IKeystore::AuthPolicyUpdated::decode_log_data(logs(&r)[2].data())?;
    check!(
        upd._newLeaf == privacy_pools::field_to_u256(next.keystore_leaf(kao)?)
            && upd._leafIndex == U256::from(position)
            && pol._account == f.kao.address()
            && pol._oldAuthDigest == privacy_pools::field_to_u256(old_keys.auth_digest()?)
            && pol._authDigest == privacy_pools::field_to_u256(next.auth_digest()?),
        "LeafUpdated / AuthPolicyUpdated fields"
    );
    let s = sync(ctx).await?;
    let outcomes = f.kao.reconcile(&s);
    check!(
        outcomes
            .iter()
            .any(|(o, out)| *o == op && *out == OpOutcome::Rotated { position }),
        "rotation did not reconcile as Rotated{{{position}}}: {outcomes:?}"
    );
    for (which, keys) in [("old", &old_keys), ("next", &next)] {
        let st = keystore_status(keys, kao, &s.keystore, &s.logs, DEFAULT_REVOCABLE_KEY_GAP)?;
        check!(
            st == KeystoreStatus::Registered { index: 1, position },
            "keystore_status with the {which} keys: {st:?}"
        );
    }
    let now_s = ctx.chain.block_timestamp(s.head).await?;
    check!(
        keystore_root_valid(old_root, &s.keystore, &s.logs, now_s)
            && !keystore_root_valid(
                old_root,
                &s.keystore,
                &s.logs,
                now_s + KEYSTORE_ROOT_LIVENESS + 1
            )
            && ctx
                .syncer
                .is_known_keystore_root(&p, old_root, None)
                .await?,
        "keystore_root_valid of the superseded root"
    );
    check!(
        ctx.syncer
            .preflight(&p, f.kao.address(), &old_rq_tx)
            .await?
            .is_none(),
        "a pre-rotation ragequit proof is refused inside the liveness window"
    );
    f.kao.keys = next;
    println!("  ✓ rotation 0 → 1 on the live keystore (leaf {position}; rotation_tx with the live tree's siblings): RootSuperseded, LeafUpdated, AuthPolicyUpdated; journal Rotated; Registered{{1}}; old root live for {KEYSTORE_ROOT_LIVENESS} s");

    // A spend with the rotated keys: withdraw 40 USDC.
    let set = set(ctx, f, k).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let amount = 40 * USDC_UNIT;
    let inputs = select_inputs(
        &f.kao.spendable(&set, usdc()),
        amount,
        0,
        TransactKind::Withdraw,
    )?;
    let plan = plan_transact(
        &inputs,
        amount,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut || entropy(),
    )?;
    let nd = transact_note_data(
        &plan,
        &f.kao.keys.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut || seal_entropy(),
    )?;
    let params = direct_params(kao);
    check!(
        matches!(
            transact_inputs(
                &plan,
                &params,
                &nd,
                &old_keys,
                &s.state,
                s.keystore.tree(),
                set.tree()
            ),
            Err(FlowError::StaleKeyIndex {
                keys: 0,
                registered: 1
            })
        ),
        "transact_inputs accepted the pre-rotation keys"
    );
    let tinputs = transact_inputs(
        &plan,
        &params,
        &nd,
        &f.kao.keys,
        &s.state,
        s.keystore.tree(),
        set.tree(),
    )?;
    check_real_paths(&tinputs, &s, &set)?;
    let paths = depths(&tinputs, &s, &set);
    let proof = f.prover.prove(&tinputs)?;
    ctx.syncer
        .check_proof_roots(
            &p,
            tinputs.state_root,
            tinputs.keystore_root,
            tinputs.asp_root,
        )
        .await?;
    count();
    let nullifiers = plan.nullifiers(f.kao.keys.nullifying_key())?;
    check!(
        nullifiers == plan.nullifiers(old_keys.nullifying_key())?,
        "rotation changed the nullifiers"
    );
    let op = PendingOp::Transact {
        nullifiers: nullifiers.clone(),
        commitments: plan.commitments()?,
        tx_hash: None,
    };
    f.kao.begin(op.clone())?;
    let tx = transact_tx(d.pool_vault, &proof, &plan, &params, &nd)?;
    let erc = IMockERC20::new(USDC, &p);
    let (k0, v0) = (
        erc.balanceOf(f.kao.address()).call().await?,
        erc.balanceOf(d.pool_vault).call().await?,
    );
    let r = f
        .send_tx(
            ctx,
            "withdraw 40 USDC with the rotated keys",
            &f.kao.actor,
            &tx,
        )
        .await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    check_spend_receipt(
        ctx,
        &SpendExpect {
            plan: &plan,
            note_data: &nd,
            nullifiers: &nullifiers,
            caller: f.kao.address(),
            relayed: None,
        },
        &r,
        ts,
    )?;
    check!(
        erc.balanceOf(f.kao.address()).call().await? == k0 + U256::from(amount)
            && erc.balanceOf(d.pool_vault).call().await? == v0 - U256::from(amount),
        "USDC balances after the rotated-key withdraw"
    );
    k.ledger.pool_usdc -= amount as i128;
    let s = sync(ctx).await?;
    f.kao.expect_landed(&s, &op, r.transaction_hash.0)?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    check!(
        f.kao.status(inputs[0].note.commitment()?)? == NoteStatus::Spent
            && f.kao.status(plan.change_notes()[0].commitment()?)? == NoteStatus::Active,
        "input / change statuses after the rotated-key spend"
    );
    println!(
        "  ✓ 40 USDC withdrawn with the rotated keys ({}; pre-rotation keys refused: StaleKeyIndex); [LeavesInserted, Transfer pool→kao, Note, Transacted] on live USDC",
        paths
    );

    // Past keystoreRootLiveness the pre-rotation root is gone.
    ctx.chain.increase_time(KEYSTORE_ROOT_LIVENESS + 1).await?;
    let s = sync(ctx).await?;
    let now_s = ctx.chain.block_timestamp(s.head).await?;
    check!(
        !keystore_root_valid(old_root, &s.keystore, &s.logs, now_s)
            && matches!(
                ctx.syncer.check_keystore_root(&p, old_root).await,
                Err(FlowError::KeystoreRootStale)
            ),
        "the expired keystore root is not KeystoreRootStale"
    );
    let rev = f
        .expect_revert(
            ctx,
            "pre-rotation ragequit after the liveness window",
            &f.kao.actor,
            &old_rq_tx,
            "PoolVault_UnknownKeystoreRoot",
        )
        .await?;
    check!(
        matches!(rev.flow_error(), Some(FlowError::KeystoreRootStale)),
        "UnknownKeystoreRoot → KeystoreRootStale"
    );
    println!("  ✓ pre-rotation ragequit proof: passes preflight inside the window, then UnknownKeystoreRoot → KeystoreRootStale after evm_increaseTime {}", KEYSTORE_ROOT_LIVENESS + 1);
    Ok(())
}

// --- 9. ragequit -----------------------------------------------------------------------------

async fn ragequit(ctx: &Ctx, f: &mut Flow, k: &mut Fork<'_>) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let kao = f.kao.owner();
    let s = sync(ctx).await?;
    let set = set(ctx, f, k).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let u3 = f.deposits[3].prepared.note;
    let u3c = u3.commitment()?;
    check!(
        f.kao.status(u3c)? == NoteStatus::Pending,
        "U3 is not Pending (never approved)"
    );
    let status = keystore_status(
        &f.kao.keys,
        kao,
        &s.keystore,
        &s.logs,
        DEFAULT_REVOCABLE_KEY_GAP,
    )?;
    let onchain = ctx.syncer.nullifying_key_hash(&p, f.kao.address()).await?;
    check!(
        matches!(status, KeystoreStatus::Registered { index: 1, .. })
            && confirm_keystore_status(status, &f.kao.keys, onchain)? == status,
        "keystore status {status:?} before the ragequit"
    );
    let rec = *f.kao.record(u3c)?;
    ragequit_eligibility(&rec, kao, status)?;
    count();
    check!(
        matches!(
            ragequit_eligibility(&rec, f.dave.owner(), status),
            Err(FlowError::Invalid(_))
        ) && matches!(
            ragequit_eligibility(&rec, kao, KeystoreStatus::Unregistered),
            Err(FlowError::NotRegistered)
        ) && matches!(
            ragequit_eligibility(
                f.kao.record(f.deposits[0].prepared.commitment()?)?,
                kao,
                status
            ),
            Err(FlowError::NoteNotUsable {
                status: NoteStatus::Spent
            })
        ),
        "ragequit_eligibility refusals (non-owner, unregistered, spent)"
    );
    let prepared = prepare_ragequit(&f.kao.keys, &rec, kao, status, &s.keystore)?;
    check!(
        prepared.commitment == u3c
            && prepared.token == usdc()
            && prepared.value == u3.value
            && prepared.inputs.keystore_root == s.keystore.root().unwrap_or_default(),
        "PreparedRagequit fields"
    );
    let rq_proof = f.prover.prove(&prepared.inputs)?;
    let tx = prepared.tx(d.pool_vault, &rq_proof)?;
    ctx.syncer
        .check_keystore_root(&p, prepared.inputs.keystore_root)
        .await?;
    count();
    let op = PendingOp::Ragequit {
        commitment: u3c,
        nullifier: prepared.nullifier,
    };
    f.kao.begin(op.clone())?;
    check!(
        f.kao.locked().contains(&u3c),
        "the in-flight exit does not lock U3"
    );
    f.expect_revert(
        ctx,
        "ragequit sent by a non-owner",
        &f.dave.actor,
        &tx,
        "PoolVault_InvalidOwnerAddress",
    )
    .await?;
    let erc = IMockERC20::new(USDC, &p);
    let (k0, v0) = (
        erc.balanceOf(f.kao.address()).call().await?,
        erc.balanceOf(d.pool_vault).call().await?,
    );
    let r = f.send_tx(ctx, "ragequit U3", &f.kao.actor, &tx).await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    let events = Flow::events(ctx, &r)?;
    let meta = prepared
        .match_receipt(&events)
        .ok_or_else(|| anyhow!("match_receipt found no Ragequit"))?;
    check!(
        meta.tx_hash == r.transaction_hash.0,
        "match_receipt points elsewhere"
    );
    ops::check_ragequit_receipt(
        ctx,
        &RagequitPlan {
            inputs: prepared.inputs.clone(),
            proof: rq_proof,
            calldata: tx.data.clone(),
            commitment: prepared.commitment,
            nullifier: prepared.nullifier,
        },
        &r,
        f.kao.address(),
        ts,
    )?;
    count();
    check!(
        erc.balanceOf(f.kao.address()).call().await? == k0 + u256(u3.value)
            && erc.balanceOf(d.pool_vault).call().await? == v0 - u256(u3.value),
        "the ragequit did not return 50 USDC"
    );
    k.ledger.pool_usdc -= u3.value as i128;
    let block = meta.position.block;
    f.kao.record_mut(u3c)?.own_exit = Some(block);
    notes::refresh_statuses(&mut f.kao.records, Some(&set), None);
    check!(
        f.kao.status(u3c)? == NoteStatus::ExitPending,
        "own exit is not ExitPending"
    );
    let s = sync(ctx).await?;
    f.kao.expect_landed(&s, &op, r.transaction_hash.0)?;
    f.kao.scan(&s, Some(&set), Some(block - 1))?;
    check!(
        f.kao.status(u3c)? == NoteStatus::ExitPending
            && f.kao.record(u3c)?.spent.map(|i| i.kind) == Some(InsertKind::Ragequit),
        "U3 not ExitPending before finality"
    );
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    check!(
        f.kao.status(u3c)? == NoteStatus::Exited,
        "U3 not Exited once final"
    );
    println!("  ✓ ragequit of U3 (50 USDC, never approved) with the rotated keys on the live pool: [LeavesInserted, Transfer pool→kao, Ragequit]; non-owner refused (InvalidOwnerAddress); ExitPending → Exited; journal Landed");
    Ok(())
}

// --- final -----------------------------------------------------------------------------------

fn signed(after: U256, before: U256) -> Result<i128> {
    Ok(if after >= before {
        i128::try_from(after - before)?
    } else {
        -i128::try_from(before - after)?
    })
}

async fn final_consistency(ctx: &Ctx, f: &mut Flow, k: &Fork<'_>) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let s = sync(ctx).await?;
    let set = set(ctx, f, k).await?;
    for w in [&mut f.kao, &mut f.dave] {
        w.scan(&s, Some(&set), Some(s.head))?;
        check!(
            w.journal.is_empty(),
            "{}: journal not empty: {:?}",
            w.actor.name,
            w.journal
        );
        for r in &w.records {
            check!(
                ctx.syncer.commitment_timestamp(&p, r.commitment).await?
                    == Some(r.inserted.timestamp)
                    && ctx.syncer.nullifier_spent_at(&p, r.nullifier).await?
                        == r.spent.map(|i| i.timestamp),
                "{}: record {} disagrees with the live PoolVault storage",
                w.actor.name,
                r.commitment.to_decimal()
            );
        }
    }
    let sum = |w: &Wallet, t: Address| -> u128 { w.live(t).iter().map(|r| r.note.value).sum() };
    // Kao: 0.8 − 0.25 − (0.1 + 0.003) − (0.2 + 0.001) + 0.05 ETH; USDC 300 + 120 + 50 − 20.5 − 40 − 50.
    let kao_eth =
        ETH * 8 / 10 - ETH / 4 - (ETH / 10 + ETH * 3 / 1000) - (ETH / 5 + ETH / 1000) + ETH / 20;
    let kao_usdc = (300 + 120 + 50 - 40 - 50) * USDC_UNIT - (20 * USDC_UNIT + USDC_UNIT / 2);
    let dave_eth = ETH / 5 - ETH / 20;
    check!(
        sum(&f.kao, NATIVE_ASSET) == kao_eth && sum(&f.kao, usdc()) == kao_usdc && sum(&f.dave, NATIVE_ASSET) == dave_eth,
        "live notes: kao {} wei / {} USDC units, dave {} wei; expected {kao_eth} / {kao_usdc} / {dave_eth}",
        sum(&f.kao, NATIVE_ASSET),
        sum(&f.kao, usdc()),
        sum(&f.dave, NATIVE_ASSET)
    );
    // Conservation against the live balances: what the pool gained is exactly what our wallets
    // still hold; the Entrypoint kept exactly the vetting fees.
    let erc = IMockERC20::new(USDC, &p);
    let l = &k.ledger;
    let pool_eth = signed(ctx.chain.balance(d.pool_vault).await?, l.pool_eth0)?;
    let pool_usdc = signed(erc.balanceOf(d.pool_vault).call().await?, l.pool_usdc0)?;
    let ep_usdc = signed(erc.balanceOf(d.entrypoint).call().await?, l.ep_usdc0)?;
    check!(
        pool_eth == l.pool_eth
            && pool_eth == (kao_eth + dave_eth) as i128
            && pool_usdc == l.pool_usdc
            && pool_usdc == kao_usdc as i128
            && ep_usdc == l.ep_usdc,
        "conservation: pool ETH {pool_eth} (expected {}), pool USDC {pool_usdc} (expected {}), Entrypoint USDC {ep_usdc} (expected {})",
        l.pool_eth,
        l.pool_usdc,
        l.ep_usdc
    );
    // The live trees are untouched below what we appended.
    let n = k.live_state.len();
    check!(
        s.state.size() > n && s.state.tree().leaves()[..n] == k.live_state[..],
        "the live state tree's leaves changed"
    );
    let m = k.live_keystore.len();
    check!(
        s.keystore.size() == m + 2 && s.keystore.tree().leaves()[..m] == k.live_keystore[..],
        "the live keystore tree's leaves changed"
    );
    let added = s.state.size() - n;
    live::code_untouched(k.anvil, k.live).await?;
    count();
    let kb = f.kao.balances();
    check!(
        kb[&NATIVE_ASSET].spendable == kao_eth
            && kb[&usdc()].spendable == kao_usdc
            && kb[&usdc()].locked == 0,
        "kao balances {kb:?}"
    );
    println!(
        "  ✓ final sync to block {}: {} + {} records match the live PoolVault.commitments / spentNullifiers; journals empty; Kao {kao_eth} wei + {kao_usdc} USDC units, Dave {dave_eth} wei = the live pool's gain (ETH {pool_eth}, USDC {pool_usdc}); Entrypoint kept {ep_usdc} USDC units of fees; {n} live state leaves and {m} live keystore leaves untouched ({added} state leaves appended); every live contract's code unchanged",
        s.head,
        f.kao.records.len(),
        f.dave.records.len(),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::expected_siblings;
    use privacy_pools::{Field, LeanImt};

    /// The independent sibling count agrees with the crate's LeanIMT proofs.
    #[test]
    fn expected_siblings_matches_lean_imt() {
        for size in 1..=70usize {
            let leaves: Vec<Field> = (0..size).map(|i| Field::from(i as u64 + 1)).collect();
            let tree = LeanImt::from_leaves(&leaves).unwrap();
            for pos in 0..size {
                assert_eq!(
                    tree.generate_proof(pos).unwrap().siblings.len(),
                    expected_siblings(size, pos),
                    "size {size}, pos {pos}"
                );
            }
        }
    }
}
