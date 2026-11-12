//! Scenario 9 (ragequit of the never-approved E3 while the pool is paused, with the rotated
//! keys; transact and deposit refused with `FlowError::Paused`), and the final consistency check
//! of both wallets against the chain.

use alloy::primitives::{Bytes, U256};
use alloy::sol_types::SolCall;
use anyhow::{anyhow, Result};
use privacy_pools::v2::flow::account::{
    confirm_keystore_status, keystore_status, DEFAULT_REVOCABLE_KEY_GAP,
};
use privacy_pools::v2::flow::asp::AspService;
use privacy_pools::v2::flow::deposit::{
    erc20_approve_calldata, plan_approvals, prepare_deposit, prepare_deposit_for, validate_deposit,
    DepositEntropy,
};
use privacy_pools::v2::flow::journal::PendingOp;
use privacy_pools::v2::flow::ragequit::{match_ragequit, prepare_ragequit, ragequit_eligibility};
use privacy_pools::v2::flow::transact::{
    direct_params, max_single_spend, plan_transact, select_inputs, transact_inputs,
    transact_note_data, transact_tx, Delivery, RecipientSlots, TransactKind,
};
use privacy_pools::v2::flow::{notes, FlowError, KeystoreStatus, NoteStatus, TxRequest};
use privacy_pools::v2::{InsertKind, NotePayload, NATIVE_ASSET};
use privacy_pools::{from_alloy_address, to_alloy_address, Field};

use super::spend::{check_spend_receipt, SpendExpect};
use super::{check, count, entropy, seal_entropy, sync, u256, Flow, ASP_BASE_URL, ETH, MUSD};
use crate::chain::gas_cost;
use crate::checks::{IHarnessAdmin, IMockERC20};
use crate::lifecycle::ops::{self, RagequitPlan};
use crate::lifecycle::Ctx;

pub async fn ragequit_while_paused(ctx: &mut Ctx, f: &mut Flow) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let token = from_alloy_address(d.mock_erc20);
    let kao = f.kao.owner();
    let s = sync(ctx).await?;
    let set = f.fetch_set(ctx).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let e3 = f.deposits[3].prepared.note;
    let e3c = e3.commitment()?;
    check!(
        f.kao.status(e3c)? == NoteStatus::Pending,
        "E3 is not Pending (never approved)"
    );

    // Before the pause: a direct withdraw of 0.01 ETH (journaled later) and a 0.01 ETH deposit,
    // both proven, to show what the pause refuses.
    let spend_amount = ETH / 100;
    let inputs = select_inputs(
        &f.kao.spendable(&set, NATIVE_ASSET),
        spend_amount,
        0,
        TransactKind::Withdraw,
    )?;
    let plan = plan_transact(
        &inputs,
        spend_amount,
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
    let tinputs = transact_inputs(
        &plan,
        &params,
        &nd,
        &f.kao.keys,
        &s.state,
        s.keystore.tree(),
        set.tree(),
    )?;
    let proof = f.prover.prove(&tinputs)?;
    let spend_tx = transact_tx(d.pool_vault, &proof, &plan, &params, &nd)?;
    let cfg = ctx
        .syncer
        .asset_config(&p, to_alloy_address(NATIVE_ASSET))
        .await?;
    let dep = prepare_deposit(
        &f.kao.keys,
        kao,
        NATIVE_ASSET,
        ETH / 100,
        &cfg,
        &ctx.asp.public_key(),
        &DepositEntropy::from_bytes(&entropy()),
    )?;
    let dep_tx = dep.tx(d.entrypoint, &f.prover.prove(&dep.inputs)?)?;

    // Pause (the harness holds PAUSER).
    let pause: Bytes = IHarnessAdmin::pauseCall {}.abi_encode().into();
    f.chain
        .send("pause", &ctx.deployer, d.pool_vault, pause, U256::ZERO)
        .await?;
    check!(ctx.syncer.paused(&p).await?, "Syncer::paused is false");
    // Kao's gate: paused → only ragequit; the chain agrees (EnforcedPause → FlowError::Paused).
    for (what, tx) in [
        ("transact while paused", &spend_tx),
        ("deposit while paused", &dep_tx),
    ] {
        let rev = f
            .expect_revert(ctx, what, &f.kao.actor, tx, "EnforcedPause")
            .await?;
        check!(
            matches!(rev.flow_error(), Some(FlowError::Paused)),
            "{what}: EnforcedPause does not map to FlowError::Paused"
        );
    }

    // The ragequit, with the rotated keys (index 1).
    let s = sync(ctx).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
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
    let rec = *f.kao.record(e3c)?;
    ragequit_eligibility(&rec, kao, status)?;
    count();
    let e2c = f.deposits[2].prepared.commitment()?;
    check!(
        matches!(
            ragequit_eligibility(&rec, f.dave.owner(), status),
            Err(FlowError::Invalid(_))
        ) && matches!(
            ragequit_eligibility(&rec, kao, KeystoreStatus::Unregistered),
            Err(FlowError::NotRegistered)
        ) && matches!(
            ragequit_eligibility(f.kao.record(e2c)?, kao, status),
            Err(FlowError::NoteNotUsable {
                status: NoteStatus::Spent
            })
        ),
        "ragequit_eligibility refusals (non-owner, unregistered, spent)"
    );
    check!(
        matches!(
            prepare_ragequit(
                &f.kao.keys.with_revocable_key_index(0),
                &rec,
                kao,
                status,
                &s.keystore
            ),
            Err(FlowError::StaleKeyIndex {
                keys: 0,
                registered: 1
            })
        ),
        "prepare_ragequit accepted the pre-rotation index"
    );
    let prepared = prepare_ragequit(&f.kao.keys, &rec, kao, status, &s.keystore)?;
    check!(
        prepared.commitment == e3c
            && prepared.nullifier == rec.nullifier
            && prepared.owner == kao
            && prepared.token == token
            && prepared.value == e3.value
            && prepared.inputs.keystore_root == s.keystore.root().unwrap_or_default(),
        "PreparedRagequit fields"
    );
    let rq_proof = f.prover.prove(&prepared.inputs)?;
    let tx = prepared.tx(d.pool_vault, &rq_proof)?;
    check!(
        tx.to == d.pool_vault && tx.value.is_zero(),
        "ragequit tx to / value"
    );
    check!(
        prepared.tx(d.pool_vault, &proof).is_err(),
        "PreparedRagequit::tx accepted a transact proof"
    );
    ctx.syncer
        .check_keystore_root(&p, prepared.inputs.keystore_root)
        .await?;
    count();
    let op = PendingOp::Ragequit {
        commitment: e3c,
        nullifier: prepared.nullifier,
    };
    f.kao.begin(op.clone())?;
    let b = f.kao.balances()[&token];
    check!(
        f.kao.locked().contains(&e3c) && b.locked == e3.value && b.pending == 0,
        "the in-flight exit does not lock E3 ({b:?})"
    );
    f.expect_revert(
        ctx,
        "ragequit sent by a non-owner",
        &f.dave.actor,
        &tx,
        "PoolVault_InvalidOwnerAddress",
    )
    .await?;
    let erc = IMockERC20::new(d.mock_erc20, &p);
    let before = erc.balanceOf(f.kao.address()).call().await?;
    let r = f
        .send_tx(ctx, "ragequit E3 while paused", &f.kao.actor, &tx)
        .await?;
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
            proof: rq_proof.clone(),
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
        erc.balanceOf(f.kao.address()).call().await? == before + u256(e3.value),
        "the ragequit did not return 50 mUSD"
    );
    check!(
        ctx.syncer.paused(&p).await?,
        "the pool was unpaused by the ragequit"
    );
    // Own exit recorded from the receipt: ExitPending until final, then Exited.
    let block = meta.position.block;
    f.kao.record_mut(e3c)?.own_exit = Some(block);
    notes::refresh_statuses(&mut f.kao.records, Some(&set), None);
    check!(
        f.kao.status(e3c)? == NoteStatus::ExitPending,
        "own exit is not ExitPending before the rescan"
    );
    let s = sync(ctx).await?;
    f.kao.expect_landed(&s, &op, r.transaction_hash.0)?;
    f.kao.scan(&s, Some(&set), Some(block - 1))?;
    let rec = *f.kao.record(e3c)?;
    check!(
        rec.status == NoteStatus::ExitPending
            && rec.spent.map(|i| i.kind) == Some(InsertKind::Ragequit)
            && f.kao.balances()[&token].exiting == e3.value,
        "E3 not ExitPending before finality"
    );
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    check!(
        f.kao.status(e3c)? == NoteStatus::Exited
            && f.kao.balances()[&token].exiting == 0
            && matches!(
                ragequit_eligibility(f.kao.record(e3c)?, kao, status),
                Err(FlowError::NoteNotUsable { .. })
            ),
        "E3 not Exited once final"
    );
    println!("  ✓ paused: transact and deposit refused (EnforcedPause → FlowError::Paused); ragequit of E3 (50 mUSD, never approved) with the rotated keys landed; ExitPending → Exited; journal Landed");

    // Unpause: the transact prepared before the pause now lands unchanged.
    let unpause: Bytes = IHarnessAdmin::unpauseCall {}.abi_encode().into();
    f.chain
        .send("unpause", &ctx.deployer, d.pool_vault, unpause, U256::ZERO)
        .await?;
    check!(!ctx.syncer.paused(&p).await?, "still paused");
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
    let before = ctx.chain.balance(f.kao.address()).await?;
    let r = f
        .send_tx(
            ctx,
            "the pre-pause withdraw, after unpausing",
            &f.kao.actor,
            &spend_tx,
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
        ctx.chain.balance(f.kao.address()).await? == before + u256(spend_amount) - gas_cost(&r),
        "the post-unpause withdraw did not pay Kao"
    );
    let s = sync(ctx).await?;
    f.kao.expect_landed(&s, &op, r.transaction_hash.0)?;
    println!(
        "  ✓ unpaused: the withdraw proven before the pause lands unchanged (roots still known)"
    );
    Ok(())
}

/// The ASP withdraws E2's label: every live note of that lineage (Kao's two changes, Dave's
/// change — all transact outputs) turns `Rejected` (it was approved: critique X6 / D5), leaves
/// `spendable`, counts as `rejected`, stays exitable, and a spend of one is refused before
/// proving (`LabelNotApproved`); re-approved, they are `Active` again.
pub async fn asp_revocation(ctx: &mut Ctx, f: &mut Flow) -> Result<()> {
    let token = from_alloy_address(ctx.deployed.mock_erc20);
    let e2 = f.deposits[2].prepared.note;
    ctx.asp.revoke(e2.label)?;
    f.publish(ctx).await?;
    let set = f.fetch_set(ctx).await?;
    let s = sync(ctx).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    f.dave.scan(&s, Some(&set), Some(s.head))?;
    let lineage = |w: &super::wallet::Wallet| -> Vec<privacy_pools::v2::flow::NoteRecord> {
        w.live(token)
            .into_iter()
            .filter(|r| r.note.label == e2.label)
            .copied()
            .collect()
    };
    let (kao_e2, dave_e2) = (lineage(&f.kao), lineage(&f.dave));
    let kao_sum: u128 = kao_e2.iter().map(|r| r.note.value).sum();
    check!(
        kao_e2.len() == 2
            && dave_e2.len() == 1
            && kao_e2.iter().chain(&dave_e2).all(
                |r| r.status == NoteStatus::Rejected && r.inserted.kind == InsertKind::Transact
            ),
        "E2-lineage notes are not Rejected: {:?}",
        kao_e2
            .iter()
            .chain(&dave_e2)
            .map(|r| r.status)
            .collect::<Vec<_>>()
    );
    check!(
        f.kao.balances()[&token].rejected == kao_sum
            && kao_sum == 19 * MUSD + (30 * MUSD - (20 * MUSD + MUSD / 2))
            && f.dave.balances()[&token].rejected == 70 * MUSD
            && f.dave.balances()[&token].spendable == 0,
        "rejected balances"
    );
    f.dave.expect_spendable(&set, token, &[])?;
    check!(
        matches!(
            select_inputs(
                &f.dave.spendable(&set, token),
                MUSD,
                0,
                TransactKind::Withdraw
            ),
            Err(FlowError::InsufficientValue { available: 0, .. })
        ),
        "select_inputs over no spendable note"
    );
    let status = keystore_status(
        &f.kao.keys,
        f.kao.owner(),
        &s.keystore,
        &s.logs,
        DEFAULT_REVOCABLE_KEY_GAP,
    )?;
    ragequit_eligibility(&kao_e2[0], f.kao.owner(), status)?;
    count();
    // A spend of a Rejected note is refused before any witness or proof.
    let inputs = [kao_e2[0].spend_note()];
    let plan = plan_transact(
        &inputs,
        MUSD,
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
    check!(
        matches!(
            transact_inputs(&plan, &direct_params(f.kao.owner()), &nd, &f.kao.keys, &s.state, s.keystore.tree(), set.tree()),
            Err(FlowError::LabelNotApproved { label }) if label == e2.label
        ),
        "transact_inputs did not refuse a Rejected note with LabelNotApproved"
    );
    // Re-approved: Active again.
    ctx.asp.approve(e2.label)?;
    f.publish(ctx).await?;
    let set = f.fetch_set(ctx).await?;
    let s = sync(ctx).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    f.dave.scan(&s, Some(&set), Some(s.head))?;
    check!(
        lineage(&f.kao)
            .iter()
            .chain(&lineage(&f.dave))
            .all(|r| r.status == NoteStatus::Active),
        "re-approved notes are not Active"
    );
    f.dave
        .expect_spendable(&set, token, &[dave_e2[0].commitment])?;
    println!("  ✓ ASP drops E2's label: 3 transact outputs of that lineage Rejected (kao {kao_sum}, dave 70000000 units), not spendable, still exitable, spend refused (LabelNotApproved); re-approved → Active");
    Ok(())
}

/// Both wallets against the chain: every record's insertion and spend equal
/// `PoolVault.commitments` / `spentNullifiers`, empty journals, and each wallet's live notes sum
/// to what the scenarios moved (computed independently of the crate).
pub async fn final_consistency(ctx: &Ctx, f: &mut Flow) -> Result<()> {
    let p = f.chain.provider.clone();
    let token = from_alloy_address(ctx.deployed.mock_erc20);
    let s = sync(ctx).await?;
    let set = f.fetch_set(ctx).await?;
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
                "{}: record {} disagrees with PoolVault storage",
                w.actor.name,
                r.commitment.to_decimal()
            );
        }
    }
    let sum =
        |w: &super::wallet::Wallet, t| -> u128 { w.live(t).iter().map(|r| r.note.value).sum() };
    // Kao: N1 0.8 − 0.25 (direct) − 0.103 (relayed, fee included) − 0.01 (after unpausing);
    // mUSD 300 + 120 + 50 − 101 (to Dave + fee) + 30 (from Dave) − 40 (withdrawn) − 50
    // (ragequit) − 20.5 (relayed with its fee) − 0.5 (the relayed merge's fee); Dave 100 − 30.
    // ETH also − 0.02 (the withdraw that was reorged out and rebroadcast: counted once); the
    // self transfer and self merge move nothing; Dave's 0.05 ETH deposit-for was ragequit.
    let kao_eth = ETH * 8 / 10 - ETH / 4 - (ETH / 10 + ETH * 3 / 1000) - ETH / 100 - ETH / 50;
    let kao_musd = (300 + 120 + 50 - 101 + 30 - 40 - 50) * MUSD - (20 * MUSD + MUSD / 2) - MUSD / 2;
    let dave_musd = 70 * MUSD;
    check!(
        sum(&f.kao, NATIVE_ASSET) == kao_eth && sum(&f.kao, token) == kao_musd,
        "kao live notes: {} wei / {} mUSD units, expected {kao_eth} / {kao_musd}",
        sum(&f.kao, NATIVE_ASSET),
        sum(&f.kao, token)
    );
    check!(
        sum(&f.dave, token) == dave_musd && sum(&f.dave, NATIVE_ASSET) == 0,
        "dave live notes"
    );
    // A spend no bundled or installed shape can prove is refused before any witness work.
    let cands = f.kao.spendable(&set, token);
    let big = select_inputs(&cands, 270 * MUSD, 0, TransactKind::Withdraw)?;
    let plan = plan_transact(
        &big,
        270 * MUSD,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut || entropy(),
    )?;
    let two_by_two = privacy_pools::v2::Circuit::Transact {
        inputs: 2,
        outputs: 2,
    };
    check!(
        big.len() == 2
            && plan.circuit == two_by_two
            && plan.outputs.iter().map(|o| o.output.value).sum::<u128>()
                == big.iter().map(|s| s.note.value).sum::<u128>() - 270 * MUSD
            && max_single_spend(&cands, TransactKind::Withdraw) == kao_musd,
        "a 270 mUSD withdraw is not a 2x2 plan over two labels"
    );
    check!(
        matches!(
            privacy_pools::v2::flow::gates::require_zkey(f.prover.store(), two_by_two),
            Err(FlowError::ZkeyMissing(c)) if c == two_by_two
        ),
        "require_zkey did not refuse the uninstalled transact_2x2"
    );
    let kb = f.kao.balances();
    check!(
        kb[&NATIVE_ASSET].spendable == kao_eth
            && kb[&token].spendable == kao_musd
            && kb[&token].pending == 0
            && kb[&token].locked == 0,
        "kao balances {kb:?}"
    );
    println!(
        "  ✓ final rescan to block {}: {} + {} records match PoolVault.commitments / spentNullifiers; journals empty; kao holds {kao_eth} wei + {kao_musd} mUSD units, dave {} mUSD units",
        s.head,
        f.kao.records.len(),
        f.dave.records.len(),
        dave_musd
    );
    Ok(())
}

/// Critique D-b / R-c: Kao deposits 12.345679 mUSD **for Dave** (`prepare_deposit_for`, Dave's
/// viewing key read through the provider), the ASP pin coming from `AspService::with_public_key`.
/// The value is chosen so the 100 bps vetting fee rounds (123 456.79 units → floor 123 456): the
/// Entrypoint's own `calcFee` must agree with `validate_deposit` to the unit, or the exact
/// approval / pull reverts. Over Kao's residual allowance the plan is `[approve(0),
/// approve(cost)]`. Only Dave's wallet finds the note; the ASP approves it; Kao (the depositor)
/// cannot ragequit it (`ragequit_eligibility` and the chain: `InvalidOwnerAddress`); Dave
/// ragequits it with his rotated keys, `PreparedRagequit::match_receipt` and
/// `ragequit::match_ragequit` agree on the receipt, and the tokens go to Dave's EOA.
pub async fn deposit_for_then_recipient_ragequit(ctx: &mut Ctx, f: &mut Flow) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let (kao, dave) = (f.kao.owner(), f.dave.owner());
    let service = AspService::new(ASP_BASE_URL, &d.deployment())?;
    check!(
        service.pinned_public_key().is_err(),
        "an unpinned AspService handed out a key"
    );
    let service = service.with_public_key(ctx.asp.public_key())?;
    check!(
        service.clone().with_public_key([0; 32]).is_err(),
        "AspService pinned a zero key"
    );
    let asp_pk = *service.pinned_public_key()?;
    let dave_vk = ctx
        .syncer
        .viewing_key(&p, f.dave.address())
        .await?
        .ok_or_else(|| anyhow!("Dave has no viewing key"))?;
    let token = from_alloy_address(d.mock_erc20);
    let cfg = ctx.syncer.asset_config(&p, d.mock_erc20).await?;
    let value: u128 = 12_345_679;
    // The harness's own floor: value · 100 / 10 000 = 123 456.79.
    let fee: u128 = 123_456;
    check!(
        cfg.vettingFeeBPS == U256::from(100) && validate_deposit(&cfg, value)? == u256(value + fee),
        "validate_deposit does not floor the vetting fee like the Entrypoint"
    );
    check!(
        matches!(
            prepare_deposit_for(
                kao,
                kao,
                &f.kao.keys.viewing_public_key(),
                token,
                value,
                &cfg,
                &asp_pk,
                &DepositEntropy::from_bytes(&entropy())
            ),
            Err(FlowError::Invalid(_))
        ),
        "prepare_deposit_for accepted the depositor as recipient"
    );
    let prepared = prepare_deposit_for(
        kao,
        dave,
        &dave_vk,
        token,
        value,
        &cfg,
        &asp_pk,
        &DepositEntropy::from_bytes(&entropy()),
    )?;
    let allowance = ctx
        .syncer
        .erc20_allowance(&p, d.mock_erc20, f.kao.address(), d.entrypoint)
        .await?;
    let approvals = prepared.approvals(d.entrypoint, allowance);
    check!(
        prepared.note.owner == dave
            && prepared.note.value == value
            && prepared.note.token == token
            && !prepared.is_native()
            && prepared.msg_value().is_zero()
            && prepared.cost == u256(value + fee)
            && !allowance.is_zero()
            && approvals == plan_approvals(d.mock_erc20, d.entrypoint, allowance, prepared.cost)
            && approvals
                == vec![
                    TxRequest {
                        to: d.mock_erc20,
                        data: erc20_approve_calldata(d.entrypoint, U256::ZERO),
                        value: U256::ZERO
                    },
                    TxRequest {
                        to: d.mock_erc20,
                        data: erc20_approve_calldata(d.entrypoint, prepared.cost),
                        value: U256::ZERO
                    },
                ],
        "prepared deposit-for {prepared:?} over an allowance of {allowance}: approvals {approvals:?}"
    );
    check!(
        matches!(
            f.dave.keys.open_note(&prepared.note_data.data),
            Some(NotePayload::Full { note_secret, value: v, token: t, label })
                if note_secret == prepared.note.secret && v == value && t == token
                    && label == prepared.note.label
        ) && f.kao.keys.open_note(&prepared.note_data.data).is_none(),
        "the deposit-for note data is not sealed to Dave only"
    );
    let proof = f.prover.prove(&prepared.inputs)?;
    let c = prepared.commitment()?;
    let op = PendingOp::Deposit {
        commitment: c,
        tx_hash: None,
    };
    f.kao.begin(op.clone())?;
    super::deposit::send_approvals(ctx, f, &approvals).await?;
    let erc = IMockERC20::new(d.mock_erc20, &p);
    check!(
        erc.allowance(f.kao.address(), d.entrypoint).call().await? == prepared.cost,
        "allowance after [approve(0), approve(cost)]"
    );
    let bal = |who| {
        let erc = &erc;
        async move { erc.balanceOf(who).call().await }
    };
    let (kao0, ep0, pool0) = (
        bal(f.kao.address()).await?,
        bal(d.entrypoint).await?,
        bal(d.pool_vault).await?,
    );
    // send_deposit checks the receipt exactly, incl. the token pull of `cost` and
    // Entrypoint.Deposited(fee) — the Entrypoint's rounding.
    let (dep, _tx, r) =
        super::deposit::send_deposit(ctx, f, "D-for (12.345679 mUSD for Dave)", &prepared, &proof)
            .await?;
    check!(
        bal(f.kao.address()).await? == kao0 - prepared.cost
            && bal(d.entrypoint).await? == ep0 + u256(fee)
            && bal(d.pool_vault).await? == pool0 + u256(value)
            && erc.allowance(f.kao.address(), d.entrypoint).call().await?.is_zero(),
        "deposit-for balances (Kao paid value + floor fee, the Entrypoint kept the fee, the pool holds the value)"
    );
    let s = sync(ctx).await?;
    f.kao.expect_landed(&s, &op, r.transaction_hash.0)?;
    let set = f.fetch_set(ctx).await?;
    check!(
        f.kao.scan(&s, Some(&set), Some(s.head))? == 0
            && f.kao.records.iter().all(|r| r.commitment != c),
        "the depositor's wallet picked up the note it deposited for Dave"
    );
    check!(
        f.dave.scan(&s, Some(&set), Some(s.head))? == 1,
        "Dave did not discover the deposit made for him"
    );
    let rec = *f.dave.record(c)?;
    check!(
        rec.note == prepared.note
            && rec.inserted.kind == InsertKind::Deposit
            && rec.status == NoteStatus::Pending,
        "Dave's record of the deposit-for {rec:?}"
    );
    // The ASP links the ciphertext to the deposit and approves it.
    let reg = ctx.asp.open_registration(&dep.ciphertext)?;
    check!(
        reg.label == prepared.note.label && reg.commitment == c && reg.value == value,
        "the ASP ciphertext does not describe the deposit-for"
    );
    ctx.asp.approve(reg.label)?;
    f.publish(ctx).await?;
    let set = f.fetch_set(ctx).await?;
    f.dave.scan(&s, Some(&set), Some(s.head))?;
    check!(
        f.dave.status(c)? == NoteStatus::Active,
        "the approved deposit-for is not Active"
    );

    // Only Dave can exit it.
    let s = sync(ctx).await?;
    let status = keystore_status(
        &f.dave.keys,
        dave,
        &s.keystore,
        &s.logs,
        DEFAULT_REVOCABLE_KEY_GAP,
    )?;
    check!(
        matches!(status, KeystoreStatus::Registered { index: 1, .. }),
        "dave {status:?}"
    );
    ragequit_eligibility(&rec, dave, status)?;
    count();
    check!(
        matches!(
            ragequit_eligibility(&rec, kao, status),
            Err(FlowError::Invalid(_))
        ),
        "the depositor passed ragequit_eligibility for Dave's note"
    );
    let rq = prepare_ragequit(&f.dave.keys, f.dave.record(c)?, dave, status, &s.keystore)?;
    let rq_proof = f.prover.prove(&rq.inputs)?;
    let tx = rq.tx(d.pool_vault, &rq_proof)?;
    ctx.syncer
        .check_keystore_root(&p, rq.inputs.keystore_root)
        .await?;
    count();
    let op = PendingOp::Ragequit {
        commitment: c,
        nullifier: rq.nullifier,
    };
    f.dave.begin(op.clone())?;
    f.expect_revert(
        ctx,
        "the depositor ragequits the note he made for Dave",
        &f.kao.actor,
        &tx,
        "PoolVault_InvalidOwnerAddress",
    )
    .await?;
    let before = bal(f.dave.address()).await?;
    let r = f
        .send_tx(
            ctx,
            "dave ragequits the deposit made for him",
            &f.dave.actor,
            &tx,
        )
        .await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    let events = Flow::events(ctx, &r)?;
    let m1 = rq
        .match_receipt(&events)
        .ok_or_else(|| anyhow!("match_receipt found no Ragequit"))?;
    let m2 = match_ragequit(&events, c, rq.nullifier)
        .ok_or_else(|| anyhow!("match_ragequit found no Ragequit"))?;
    check!(
        m1 == m2
            && m1.tx_hash == r.transaction_hash.0
            && m1.block_timestamp == Some(ts)
            && match_ragequit(&events, c, Field::from(1u64)).is_none()
            && match_ragequit(&events, rq.nullifier, c).is_none(),
        "match_receipt / match_ragequit disagree or match the wrong pair"
    );
    ops::check_ragequit_receipt(
        ctx,
        &RagequitPlan {
            inputs: rq.inputs.clone(),
            proof: rq_proof.clone(),
            calldata: tx.data.clone(),
            commitment: c,
            nullifier: rq.nullifier,
        },
        &r,
        f.dave.address(),
        ts,
    )?;
    count();
    check!(
        bal(f.dave.address()).await? == before + u256(value),
        "the ragequit did not pay Dave 12.345679 mUSD"
    );
    let s = sync(ctx).await?;
    f.dave.expect_landed(&s, &op, r.transaction_hash.0)?;
    f.dave.scan(&s, Some(&set), Some(s.head))?;
    check!(
        f.dave.status(c)? == NoteStatus::Exited,
        "the deposit-for is not Exited"
    );
    println!("  ✓ Kao deposits 12.345679 mUSD for Dave (prepare_deposit_for, ASP key pinned via AspService): fee floor 0.123456 = the Entrypoint's calcFee, [approve(0), approve(cost)] over a residual allowance, Entrypoint.Deposited(depositor kao), only Dave discovers it, ASP approves → Active; Kao's ragequit refused (eligibility, InvalidOwnerAddress); Dave's ragequit lands (match_receipt == match_ragequit), Dave +12.345679 mUSD, Exited");
    Ok(())
}
