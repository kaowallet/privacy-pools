//! Scenarios 5 (direct withdraw), 6 (relayed withdraw, the harness as relayer) and 7 (relayed
//! private transfer to Dave, `transact_1x2`), all through `v2::flow::{transact, relayer}`, with
//! the journal (scenario 10) around every broadcast.

use alloy::primitives::{Address as AlloyAddress, U256};
use alloy::rpc::types::TransactionReceipt;
use alloy::sol_types::SolEvent;
use anyhow::{anyhow, bail, Result};
use privacy_pools::v2::abi::{IPoolVault, IPrivacyPoolRelay};
use privacy_pools::v2::flow::account::viewing_key_status;
use privacy_pools::v2::flow::journal::{self, OpOutcome, PendingOp};
use privacy_pools::v2::flow::relayer::{
    details_url, relay_fee_cap, relayer_info, transfer_body, transfer_quote_request,
    validate_transfer_quote, validate_withdraw_quote, verify_relayed, withdraw_quote_request,
    withdrawal_body, RelayResponse, RelayerDetails, RelayerInfo, TransferQuote, WireAddress,
    WireBytes, WithdrawIntent, WithdrawQuote,
};
use privacy_pools::v2::flow::transact::{
    direct_params, max_single_spend, plan_transact, select_inputs, transact_inputs,
    transact_note_data, transact_tx, verify_spend, Delivery, RecipientSlots, Role, TransactKind,
    TransactPlan, TRANSACT_NOTE_DATA_LEN,
};
use privacy_pools::v2::flow::{gates, FlowError, NoteStatus, ViewingKeyStatus};
use privacy_pools::v2::{
    discover, note, Circuit, Event, InsertKind, LogMeta, NoteData, NotePayload, PayoutRouting,
    TransactParams, NATIVE_ASSET,
};
use privacy_pools::{from_alloy_address, to_alloy_address, Address, Field};

use super::relayer::{now_ms, QUOTE_EXPIRATION_MS};
use super::{check, count, entropy, seal_entropy, sync, u256, Flow, ETH, MUSD};
use crate::chain::{footprint, gas_cost, logs};
use crate::checks::IMockERC20;
use crate::lifecycle::ops::decode_pool_events;
use crate::lifecycle::Ctx;

/// How long a quote must outlive "now" for the wallet to start proving (validate_*_quote).
pub(super) const MARGIN_MS: u64 = 10_000;

/// What a transact receipt must show.
pub struct SpendExpect<'a> {
    pub plan: &'a TransactPlan,
    pub note_data: &'a [NoteData],
    pub nullifiers: &'a [Field],
    /// `msg.sender` of `PoolVault.transact` (= `params.processor`).
    pub caller: AlloyAddress,
    /// A relayed withdrawal: the bound params and the amount the recipient must receive.
    pub relayed: Option<(&'a TransactParams, u128)>,
}

/// Check a transact receipt against the plan: the exact log footprint (`LeavesInserted`, the
/// token `Transfer` of `amountOut` for an ERC-20, one `Note` per `NoteData`, `Transacted`, then
/// the relay's `Relayed`), the leaves (commitments then nullifiers, at `block.timestamp`), the
/// `Note` payloads (196 bytes each), every `Transacted` field, `verify_spend` (and a negative
/// control), and `verify_relayed` for a relayed withdrawal. Returns the `Transacted` meta.
pub fn check_spend_receipt(
    ctx: &Ctx,
    e: &SpendExpect<'_>,
    r: &TransactionReceipt,
    ts: u64,
) -> Result<LogMeta> {
    let d = &ctx.deployed;
    let plan = e.plan;
    let erc20_out = plan.amount_out > 0 && plan.token != NATIVE_ASSET;
    let mut expected = vec![(d.pool_vault, IPoolVault::LeavesInserted::SIGNATURE_HASH)];
    if erc20_out {
        expected.push((
            to_alloy_address(plan.token),
            IMockERC20::Transfer::SIGNATURE_HASH,
        ));
    }
    expected.extend(
        e.note_data
            .iter()
            .map(|_| (d.pool_vault, IPoolVault::Note::SIGNATURE_HASH)),
    );
    expected.push((d.pool_vault, IPoolVault::Transacted::SIGNATURE_HASH));
    if e.relayed.is_some() {
        // _distribute: an ERC-20 goes to the recipient, then the fee to the fee recipient.
        if plan.token != NATIVE_ASSET {
            let t = to_alloy_address(plan.token);
            expected.push((t, IMockERC20::Transfer::SIGNATURE_HASH));
            if plan.fee > 0 {
                expected.push((t, IMockERC20::Transfer::SIGNATURE_HASH));
            }
        }
        expected.push((d.relay, IPrivacyPoolRelay::Relayed::SIGNATURE_HASH));
    }
    check!(
        footprint(r) == expected,
        "transact footprint {:?}, expected {expected:?}",
        footprint(r)
    );
    let commitments = plan.commitments()?;
    let pool_logs: Vec<_> = logs(r)
        .iter()
        .filter(|l| l.address() == d.pool_vault)
        .cloned()
        .collect();
    let events = decode_pool_events(ctx, &pool_logs)?;
    let Event::LeavesInserted { leaves, .. } = &events[0] else {
        bail!("first pool event is not LeavesInserted");
    };
    let mut want = commitments
        .iter()
        .map(|&c| note::commitment_leaf(c, ts))
        .collect::<privacy_pools::Result<Vec<_>>>()?;
    for &n in e.nullifiers {
        want.push(note::nullifier_leaf(n, ts)?);
    }
    check!(
        *leaves == want,
        "leaves are not [commitment leaves, nullifier leaves] at block.timestamp"
    );
    for (i, nd) in e.note_data.iter().enumerate() {
        let Event::Note { hint, data } = &events[1 + i] else {
            bail!("pool event {} is not a Note", 1 + i);
        };
        check!(
            *hint == nd.hint && *data == nd.data && data.len() == TRANSACT_NOTE_DATA_LEN,
            "Note {i} is not the planned 196-byte NoteData"
        );
    }
    let Event::Transacted {
        commitments: created,
        nullifiers: spent,
        asset,
        withdrawn,
        caller,
    } = &events[1 + e.note_data.len()]
    else {
        bail!("last pool event is not Transacted");
    };
    check!(
        *created == commitments
            && spent.as_slice() == e.nullifiers
            && *asset == plan.token_out()
            && *withdrawn == plan.amount_out
            && to_alloy_address(*caller) == e.caller,
        "Transacted fields (asset {}, withdrawn {withdrawn}, caller {})",
        asset.to_checksum(),
        caller.to_checksum()
    );
    if erc20_out {
        let t = IMockERC20::Transfer::decode_log_data(logs(r)[1].data())?;
        check!(
            t.from == d.pool_vault && t.to == e.caller && t.value == U256::from(plan.amount_out),
            "token Transfer of amountOut to the processor"
        );
    }
    let decoded = Flow::events(ctx, r)?;
    let meta = verify_spend(&decoded, e.nullifiers, &commitments)?;
    check!(
        meta.tx_hash == r.transaction_hash.0,
        "verify_spend found another transaction"
    );
    let mut wrong = commitments.clone();
    wrong.reverse();
    wrong.push(Field::from(1u64));
    check!(
        verify_spend(&decoded, e.nullifiers, &wrong).is_err(),
        "verify_spend accepted other outputs"
    );
    if let Some((params, amount)) = e.relayed {
        let ev = verify_relayed(logs(r), params, plan.token, amount)?;
        let routing = PayoutRouting::decode_strict(&params.data)?;
        check!(
            ev.relay == d.relay
                && ev.recipient == routing.recipient
                && ev.recipient_amount == U256::from(amount)
                && ev.fee == U256::from(plan.fee)
                && ev.fee_recipient == routing.fee_recipient
                && ev.gas_funding == U256::from(routing.native_gas),
            "Relayed {ev:?}"
        );
        if plan.token != NATIVE_ASSET {
            let all = logs(r);
            let n = 2 + e.note_data.len() + 1; // LeavesInserted, Transfer, Notes, Transacted
            let to_recipient = IMockERC20::Transfer::decode_log_data(all[n].data())?;
            check!(
                to_recipient.from == d.relay
                    && to_alloy_address(routing.recipient) == to_recipient.to
                    && to_recipient.value == U256::from(amount),
                "relay token Transfer to the recipient"
            );
            if plan.fee > 0 {
                let to_fee = IMockERC20::Transfer::decode_log_data(all[n + 1].data())?;
                check!(
                    to_fee.from == d.relay
                        && to_alloy_address(routing.fee_recipient) == to_fee.to
                        && to_fee.value == U256::from(plan.fee),
                    "relay token Transfer of the fee"
                );
            }
        }
        check!(
            verify_relayed(logs(r), params, plan.token, amount + 1).is_err(),
            "verify_relayed accepted another amount"
        );
    }
    Ok(meta)
}

/// Scenario 5: withdraw 0.25 ETH of N1 to Kao's own EOA.
pub async fn direct_withdraw(ctx: &mut Ctx, f: &mut Flow) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let s = sync(ctx).await?;
    let set = f.fetch_set(ctx).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let kao = f.kao.owner();
    let n1 = f.deposits[0].prepared.note;
    let n1c = n1.commitment()?;
    let cands = f.kao.spendable(&set, NATIVE_ASSET);
    check!(
        matches!(
            select_inputs(&cands, 100 * ETH, 0, TransactKind::Withdraw),
            Err(FlowError::InsufficientValue { available, .. }) if available == n1.value
        ),
        "select_inputs did not report InsufficientValue"
    );
    check!(
        max_single_spend(&cands, TransactKind::Withdraw) == n1.value,
        "max_single_spend"
    );
    let amount = ETH / 4;
    let inputs = select_inputs(&cands, amount, 0, TransactKind::Withdraw)?;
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
            && plan.outputs.len() == 1
            && plan.outputs[0].role == Role::Change
            && plan.outputs[0].output.value == n1.value - amount
            && plan.outputs[0].output.label == n1.label
            && plan.outputs[0].owner == Some(kao)
            && plan.amount_out == amount
            && plan.token_out() == NATIVE_ASSET
            && plan.recipient_notes().is_empty(),
        "plan_transact: 1x1 withdraw plan {plan:?}"
    );
    let nd = transact_note_data(
        &plan,
        &f.kao.keys.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut || seal_entropy(),
    )?;
    let change = plan.change_notes()[0];
    check!(
        nd.len() == 1
            && nd[0].data.len() == TRANSACT_NOTE_DATA_LEN
            && f.kao.keys.open_note(&nd[0].data)
                == Some(NotePayload::Full {
                    note_secret: change.secret,
                    value: change.value,
                    token: NATIVE_ASSET,
                    label: change.label
                }),
        "transact_note_data: one 196-byte change payload sealed to Kao"
    );
    let params = direct_params(kao);
    check!(
        params.processor == kao
            && PayoutRouting::decode_strict(&params.data)?
                == PayoutRouting {
                    recipient: kao,
                    fee_recipient: kao,
                    fee_amount: 0,
                    native_gas: 0
                },
        "direct_params is not (eoa, eoa, 0, 0)"
    );
    check!(
        transact_inputs(
            &plan,
            &direct_params(Address::ZERO),
            &nd,
            &f.kao.keys,
            &s.state,
            s.keystore.tree(),
            set.tree()
        )
        .is_err(),
        "transact_inputs accepted processor 0x0"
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

    // Journal before broadcast: the input is locked, so neither spendable nor exitable.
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
    f.kao.expect_spendable(&set, NATIVE_ASSET, &[])?;
    let b = f.kao.balances()[&NATIVE_ASSET];
    check!(
        b.locked == n1.value && b.spendable == 0,
        "balances while N1 is in flight {b:?}"
    );
    check!(
        journal::check_new_op(
            &PendingOp::Ragequit {
                commitment: n1c,
                nullifier: nullifiers[0]
            },
            &f.kao.journal
        )
        .is_err(),
        "a ragequit of an in-flight input joined the journal"
    );
    let tx = transact_tx(d.pool_vault, &proof, &plan, &params, &nd)?;
    check!(
        tx.to == d.pool_vault && tx.value.is_zero(),
        "transact_tx to / value"
    );
    let mut other = nd.clone();
    other[0].hint = entropy();
    check!(
        transact_tx(d.pool_vault, &proof, &plan, &params, &other).is_err(),
        "transact_tx accepted note data the proof does not bind"
    );
    f.expect_revert(
        ctx,
        "direct withdraw sent by a non-processor",
        &f.payee,
        &tx,
        "PoolVault_InvalidProcessor",
    )
    .await?;
    let before = ctx.chain.balance(f.kao.address()).await?;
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
        ctx.chain.balance(f.kao.address()).await? == before + u256(amount) - gas_cost(&r),
        "Kao was not paid amountOut"
    );
    // The same transaction again (unknown outcome): CommitmentAlreadyUsed → reconcile → Landed.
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
    check!(
        f.kao.locked().is_empty(),
        "the landed transact still locks N1"
    );
    let fake = PendingOp::Transact {
        nullifiers: nullifiers.clone(),
        commitments: vec![Field::from(12_345u64)],
        tx_hash: None,
    };
    check!(
        matches!(
            journal::reconcile(&fake, &s.activity, &s.keystore),
            OpOutcome::Conflict(_)
        ),
        "reconcile of a transact whose input went elsewhere is not a Conflict"
    );
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let cc = change.commitment()?;
    let rec = *f.kao.record(cc)?;
    check!(
        f.kao.status(n1c)? == NoteStatus::Spent
            && rec.inserted.kind == InsertKind::Transact
            && rec.note == change
            && rec.status == NoteStatus::Active,
        "N1 Spent / change discovered Active"
    );
    println!("  ✓ direct withdraw 0.25 ETH: transact_1x1, one 196-byte Note, routing (eoa, eoa, 0, 0), Transacted(ETH, 0.25, kao); journal locked N1, resend → reconcile Landed; change 0.55 ETH discovered");

    // Forced revert: a proof against the current set, then the ASP publishes a new root.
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
    ctx.asp.approve(Field::from(31_337_001u64))?;
    let root = f.publish(ctx).await?;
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
        "InvalidASPRoot does not map to AspRootStale"
    );
    // The change note is Active against the next root too.
    let set2 = f.fetch_set(ctx).await?;
    check!(set2.root() == root, "next set");
    let s = sync(ctx).await?;
    f.kao.scan(&s, Some(&set2), Some(s.head))?;
    check!(
        f.kao.status(cc)? == NoteStatus::Active,
        "change note not Active after the next ASP root"
    );
    f.kao.expect_spendable(&set2, NATIVE_ASSET, &[cc])?;
    println!("  ✓ next ASP root: a proof against the previous root → check_proof_roots AspRootStale, preflight InvalidASPRoot → flow_error AspRootStale; change note Active");
    Ok(())
}

/// Onboard the harness relayer from its `/v1/details`.
pub(super) fn onboard(ctx: &Ctx, f: &Flow) -> Result<RelayerInfo> {
    let d = &ctx.deployed;
    let details = RelayerDetails::parse(&f.relayer.details_body(d, ETH / 1000))?;
    let deployment = d.deployment();
    let info = relayer_info(&f.relayer.url, &details, &deployment, &[d.relay])?;
    check!(
        info.relay == d.relay
            && info.signer == f.relayer.signer.address()
            && info.chain_id == d.chain_id,
        "relayer_info {info:?}"
    );
    check!(
        relayer_info(&f.relayer.url, &details, &deployment, &[]).is_err(),
        "relayer_info accepted a relay that is not allowlisted"
    );
    // The wallet's request URLs are the relayer's routes (v1.0.2 `relayer/src/app.module`
    // controllers: details, quote receive / transfer, relay withdrawal / transfer).
    let base = f.relayer.url.trim_end_matches('/');
    let id = d.chain_id;
    check!(
        details_url(&format!("{base}/"), id)? == format!("{base}/v1/details/evm/{id}")
            && info.withdraw_quote_url() == format!("{base}/v1/quote/evm/{id}/receive")
            && info.transfer_quote_url() == format!("{base}/v1/quote/evm/{id}/transfer")
            && info.withdrawal_relay_url() == format!("{base}/v1/relay/evm/{id}/withdrawal")
            && info.transfer_relay_url() == format!("{base}/v1/relay/evm/{id}/transfer")
            && details_url("ftp://relayer", id).is_err()
            && details_url("http://user@relayer", id).is_err(),
        "relayer URLs"
    );
    Ok(info)
}

/// One relayed withdrawal: what the user asks for and what the harness relayer charges.
pub struct RelayedCase {
    pub what: &'static str,
    pub token: Address,
    pub amount: u128,
    pub fee: u128,
    pub user_max: u128,
    /// Gas top-up the relayer forwards to the recipient (`extraGas`), in wei.
    pub native_gas: u128,
    /// Let the ASP root move between proving and relaying on the first attempt.
    pub stale_first: bool,
}

/// Scenario 6: withdraw 0.1 ETH to the payee through the harness relayer (fee 0.003 ETH, user
/// cap 0.005 ETH); the first relay attempt meets a moved ASP root: the relayer's 400 maps to
/// `AspRootStale`, the wallet confirms it on-chain, re-quotes and re-proves.
pub async fn relayed_withdraw(ctx: &mut Ctx, f: &mut Flow) -> Result<()> {
    relayed_withdraw_case(
        ctx,
        f,
        &RelayedCase {
            what: "relayed withdraw 0.1 ETH",
            token: NATIVE_ASSET,
            amount: ETH / 10,
            fee: ETH * 3 / 1000,
            user_max: ETH / 200,
            native_gas: 0,
            stale_first: true,
        },
    )
    .await
}

/// Scenario 6b: withdraw 20 mUSD to the payee through the relayer with a gas top-up
/// (`extraGas`: the relay forwards 0.0005 ETH of `msg.value` to the recipient) and a 0.5 mUSD
/// fee. Run last, so the input `select_inputs` picks is the 30 mUSD note Kao received from Dave
/// (a transact output): footprint `Transfer(pool → relay)`, `Transfer(relay → payee)`,
/// `Transfer(relay → fee recipient)`, `Relayed(…, gasFunding)`.
pub async fn relayed_token_withdraw(ctx: &mut Ctx, f: &mut Flow) -> Result<()> {
    let token = from_alloy_address(ctx.deployed.mock_erc20);
    relayed_withdraw_case(
        ctx,
        f,
        &RelayedCase {
            what: "relayed withdraw 20 mUSD with extraGas",
            token,
            amount: 20 * MUSD,
            fee: MUSD / 2,
            user_max: MUSD,
            native_gas: ETH / 2000,
            stale_first: false,
        },
    )
    .await
}

async fn relayed_withdraw_case(ctx: &mut Ctx, f: &mut Flow, case: &RelayedCase) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let info = onboard(ctx, f)?;
    let cfg = ctx
        .syncer
        .asset_config(&p, to_alloy_address(case.token))
        .await?;
    let cap = relay_fee_cap(cfg.maxRelayFee);
    let (amount, fee, user_max) = (case.amount, case.fee, case.user_max);
    let intent = WithdrawIntent {
        token: case.token,
        amount,
        recipient: f.payee.addr(),
        extra_gas: case.native_gas > 0,
        user_max_fee: user_max,
    };
    let request = withdraw_quote_request(&intent);
    check!(
        request.commit && request.to_json().contains("\"commit\":true"),
        "the quote request does not commit"
    );

    let mut attempt = 0;
    let mut stale_op: Option<PendingOp> = None;
    loop {
        attempt += 1;
        let s = sync(ctx).await?;
        let set = f.fetch_set(ctx).await?;
        f.kao.scan(&s, Some(&set), Some(s.head))?;
        if let Some(op) = stale_op.take() {
            // The stale attempt never landed: drop it, re-plan the same input.
            check!(
                journal::reconcile(&op, &s.activity, &s.keystore) == OpOutcome::NotSeen,
                "the refused relay attempt landed"
            );
            f.kao.journal.retain(|o| *o != op);
        }
        // W-a: select with the user's ceiling (the shape is fixed before the quote).
        let inputs = select_inputs(
            &f.kao.spendable(&set, case.token),
            amount,
            user_max,
            TransactKind::Withdraw,
        )?;
        check!(inputs.len() == 1, "one input");
        let body = f.relayer.quote_receive(
            &request.to_json(),
            fee,
            case.native_gas,
            cfg.maxRelayFee,
            now_ms(),
        )?;
        let q = WithdrawQuote::parse(&body)?;
        let now = now_ms();
        if attempt == 1 {
            quote_negatives(ctx, f, &q, &intent, &info, cap, now)?;
        }
        let params = validate_withdraw_quote(&q, &intent, &info, cap, now, MARGIN_MS)?;
        check!(
            params.processor == from_alloy_address(d.relay)
                && PayoutRouting::decode_strict(&params.data)?
                    == PayoutRouting {
                        recipient: f.payee.addr(),
                        fee_recipient: f.relayer.signer.addr(),
                        fee_amount: fee,
                        native_gas: case.native_gas
                    }
                && q.fee()? == fee
                && q.amount_out()? == amount + fee,
            "validate_withdraw_quote params (processor = relay)"
        );
        let plan = plan_transact(
            &inputs,
            amount,
            fee,
            TransactKind::Withdraw,
            &RecipientSlots::None,
            &mut || entropy(),
        )?;
        check!(
            plan.amount_out == q.amount_out()? && plan.fee == fee,
            "planned amountOut is not the quote's"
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
        let proof = f.prover.prove(&tinputs)?;
        // Relayed: no eth_call of the spend through the user's RPC (X5), only the root reads.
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
        let body = withdrawal_body(&info, &proof, &nd, &q.fee_commitment, &tinputs, now_ms())?;
        for (what, other) in mismatched_inputs(&tinputs) {
            check!(
                withdrawal_body(&info, &proof, &nd, &q.fee_commitment, &other, now_ms()).is_err(),
                "withdrawal_body accepted the proof under {what}"
            );
        }
        // A proof bound to another commitment's data is refused before the relayer sees it.
        let mut other_fc = q.fee_commitment.clone();
        let other_data = PayoutRouting {
            recipient: f.dave.owner(),
            fee_recipient: f.relayer.signer.addr(),
            fee_amount: fee,
            native_gas: case.native_gas,
        }
        .encode();
        other_fc.data = WireBytes::parse(&format!("0x{}", hex::encode(other_data)))
            .map_err(|e| anyhow!("{e}"))?;
        check!(
            withdrawal_body(&info, &proof, &nd, &other_fc, &tinputs, now_ms()).is_err(),
            "withdrawal_body accepted a proof bound to other routing"
        );
        check!(
            withdrawal_body(
                &info,
                &proof,
                &nd,
                &q.fee_commitment,
                &tinputs,
                now + 2 * QUOTE_EXPIRATION_MS
            )
            .is_err(),
            "withdrawal_body accepted an expired commitment"
        );
        if attempt == 1 && case.stale_first {
            // The ASP root moves while the request is in flight.
            ctx.asp.approve(Field::from(31_337_002u64))?;
            f.publish(ctx).await?;
            let reply = f
                .relayer
                .relay_withdrawal(&f.chain, &body.to_json(), now_ms())
                .await?;
            check!(
                reply.status == 400 && reply.receipt.is_none(),
                "the relayer broadcast a stale-root proof"
            );
            check!(
                matches!(
                    RelayResponse::from_http(reply.status, &reply.body),
                    Err(ref r) if matches!(r.error, FlowError::AspRootStale)
                ),
                "relay_rejection did not map the 400 to AspRootStale: {}",
                String::from_utf8_lossy(&reply.body)
            );
            check!(
                matches!(
                    ctx.syncer
                        .check_proof_roots(
                            &p,
                            tinputs.state_root,
                            tinputs.keystore_root,
                            tinputs.asp_root
                        )
                        .await,
                    Err(FlowError::AspRootStale)
                ),
                "the chain does not confirm AspRootStale"
            );
            println!("  ✓ relay of a proof whose ASP root moved: relayer 400 → RelayResponse::from_http AspRootStale, confirmed by check_proof_roots; re-quote, re-prove (same nullifier)");
            stale_op = Some(op);
            continue;
        }
        // This attempt lands.
        let erc = IMockERC20::new(d.mock_erc20, &p);
        let native = case.token == NATIVE_ASSET;
        let token_balance = |who: AlloyAddress| {
            let erc = &erc;
            let chain = &ctx.chain;
            async move {
                if native {
                    chain.balance(who).await
                } else {
                    Ok(erc.balanceOf(who).call().await?)
                }
            }
        };
        let payee = f.payee.address();
        let relayer = f.relayer.signer.address();
        let (rcp0, rel0, pool0) = (
            token_balance(payee).await?,
            token_balance(relayer).await?,
            token_balance(d.pool_vault).await?,
        );
        let (payee_eth0, relayer_eth0) = (
            ctx.chain.balance(payee).await?,
            ctx.chain.balance(relayer).await?,
        );
        let reply = f
            .relayer
            .relay_withdrawal(&f.chain, &body.to_json(), now_ms())
            .await?;
        let resp = RelayResponse::from_http(reply.status, &reply.body)?;
        let r = reply
            .receipt
            .ok_or_else(|| anyhow!("relayer answered 200 without a transaction"))?;
        check!(
            resp.tx_hash == r.transaction_hash && resp.error.is_none(),
            "RelayResponse txHash"
        );
        let ts = ctx.receipt_timestamp(&r).await?;
        check_spend_receipt(
            ctx,
            &SpendExpect {
                plan: &plan,
                note_data: &nd,
                nullifiers: &nullifiers,
                caller: d.relay,
                relayed: Some((&params, amount)),
            },
            &r,
            ts,
        )?;
        let gas = gas_cost(&r);
        let ng = u256(case.native_gas);
        if native {
            check!(
                ctx.chain.balance(payee).await? == payee_eth0 + u256(amount) + ng
                    && ctx.chain.balance(relayer).await? == relayer_eth0 + u256(fee) - gas - ng
                    && ctx.chain.balance(d.pool_vault).await? == pool0 - u256(amount + fee),
                "relayed ETH withdraw balances (payee +amount, relayer +fee − gas, pool −amountOut)"
            );
        } else {
            check!(
                token_balance(payee).await? == rcp0 + u256(amount)
                    && token_balance(relayer).await? == rel0 + u256(fee)
                    && token_balance(d.pool_vault).await? == pool0 - u256(amount + fee)
                    && ctx.chain.balance(payee).await? == payee_eth0 + ng
                    && ctx.chain.balance(relayer).await? == relayer_eth0 - gas - ng,
                "relayed token withdraw balances (payee +amount and +nativeGas ETH, relayer +fee and −gas −nativeGas ETH)"
            );
        }
        // The relayer named its transaction: persist it with the entry (the encoding carries it).
        f.kao.journal.retain(|o| *o != op);
        let op = PendingOp::Transact {
            nullifiers: nullifiers.clone(),
            commitments: plan.commitments()?,
            tx_hash: Some(resp.tx_hash.0),
        };
        f.kao.begin(op.clone())?;
        let s = sync(ctx).await?;
        f.kao.expect_landed(&s, &op, resp.tx_hash.0)?;
        f.kao.scan(&s, Some(&set), Some(s.head))?;
        let change = plan.change_notes()[0].commitment()?;
        check!(
            f.kao.status(inputs[0].note.commitment()?)? == NoteStatus::Spent
                && f.kao.status(change)? == NoteStatus::Active,
            "relayed withdraw statuses"
        );
        println!(
            "  ✓ {}: processor = PrivacyPoolRelay, Relayed(payee, {amount}, relayer, fee {fee}, gasFunding {}) via verify_relayed; payee paid exactly; journal Landed",
            case.what, case.native_gas
        );
        return Ok(());
    }
}

/// Quote refusals the SDK makes and the ones Kao adds.
fn quote_negatives(
    ctx: &Ctx,
    f: &Flow,
    q: &WithdrawQuote,
    intent: &WithdrawIntent,
    info: &RelayerInfo,
    cap: Option<u128>,
    now: u64,
) -> Result<()> {
    let fee = q.fee()?;
    let rejected =
        |r: Result<TransactParams, FlowError>| matches!(r, Err(FlowError::QuoteRejected(_)));
    check!(
        rejected(validate_withdraw_quote(
            q,
            &WithdrawIntent {
                user_max_fee: fee - 1,
                ..*intent
            },
            info,
            cap,
            now,
            MARGIN_MS
        )),
        "a fee above the user's cap was accepted (X15)"
    );
    check!(
        rejected(validate_withdraw_quote(
            q,
            intent,
            info,
            cap,
            now + QUOTE_EXPIRATION_MS,
            MARGIN_MS
        )),
        "an expired quote was accepted"
    );
    check!(
        rejected(validate_withdraw_quote(
            q,
            &WithdrawIntent {
                recipient: f.dave.owner(),
                ..*intent
            },
            info,
            cap,
            now,
            MARGIN_MS
        )),
        "a quote for another recipient was accepted"
    );
    check!(
        rejected(validate_withdraw_quote(
            q,
            intent,
            info,
            Some(fee - 1),
            now,
            MARGIN_MS
        )),
        "a fee above maxRelayFee was accepted"
    );
    let mut other = q.clone();
    other.processor =
        Some(WireAddress::parse(&ctx.deployed.pool_vault.to_string()).map_err(|e| anyhow!("{e}"))?);
    check!(
        rejected(validate_withdraw_quote(
            &other, intent, info, cap, now, MARGIN_MS
        )),
        "a quote naming another processor was accepted"
    );
    Ok(())
}

/// Scenario 7: Kao sends Dave 100 mUSD through the relayer (fee 1 mUSD to the relayer EOA, user
/// cap 2 mUSD): `transact_1x2` (change + Dave's note, sealed to Dave's on-chain viewing key).
pub async fn relayed_transfer(ctx: &mut Ctx, f: &mut Flow) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let info = onboard(ctx, f)?;
    let token = from_alloy_address(d.mock_erc20);
    let (amount, fee, user_max) = (100 * MUSD, MUSD, 2 * MUSD);
    let s = sync(ctx).await?;
    let set = f.fetch_set(ctx).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    check!(
        f.dave.scan(&s, Some(&set), Some(s.head))? == 0,
        "Dave has notes before the transfer"
    );
    let dave_vk = ctx
        .syncer
        .viewing_key(&p, f.dave.address())
        .await?
        .ok_or_else(|| anyhow!("Dave has no viewing key"))?;
    check!(
        viewing_key_status(&f.dave.keys, Some(dave_vk)) == ViewingKeyStatus::Matches,
        "Dave's on-chain viewing key"
    );
    let e2 = f.deposits[2].prepared.note;
    let inputs = select_inputs(
        &f.kao.spendable(&set, token),
        amount,
        user_max,
        TransactKind::Transfer,
    )?;
    check!(
        inputs.len() == 1 && inputs[0].note == e2,
        "select_inputs did not pick E2 (the smallest note covering 102 mUSD)"
    );
    // The shape is fixed before the quote (M does not depend on the fee): 1x2, zkey installed.
    let shape = plan_transact(
        &inputs,
        amount,
        user_max,
        TransactKind::Transfer,
        &RecipientSlots::Address {
            owner: f.dave.owner(),
        },
        &mut || entropy(),
    )?
    .circuit;
    let one_by_two = Circuit::Transact {
        inputs: 1,
        outputs: 2,
    };
    check!(shape == one_by_two, "transfer shape {}", shape.name());
    gates::require_zkey(f.prover.store(), shape)?;
    count();

    let body = f
        .relayer
        .quote_transfer(&transfer_quote_request(token).to_json(), fee, now_ms())?;
    let q = TransferQuote::parse(&body)?;
    let now = now_ms();
    check!(
        matches!(
            validate_transfer_quote(&q, token, &info, fee - 1, now, MARGIN_MS),
            Err(FlowError::QuoteRejected(_))
        ) && matches!(
            validate_transfer_quote(&q, NATIVE_ASSET, &info, user_max, now, MARGIN_MS),
            Err(FlowError::QuoteRejected(_))
        ),
        "validate_transfer_quote accepted a fee above the cap or another asset"
    );
    let (params, qfee) = validate_transfer_quote(&q, token, &info, user_max, now, MARGIN_MS)?;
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
            && plan.outputs[0].role == Role::Change
            && plan.outputs[0].output.value == e2.value - amount - fee
            && plan.outputs[1].role == Role::Recipient
            && recipient.value == amount
            && recipient.owner == f.dave.owner()
            && recipient.label == e2.label
            && plan.amount_out == fee
            && plan.token_out() == token,
        "1x2 transfer plan {plan:?}"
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
                    token,
                    label: e2.label
                })
            && f.dave.keys.open_note(&nd[0].data).is_none()
            && f.kao.keys.open_note(&nd[0].data).is_some(),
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
    let erc = IMockERC20::new(d.mock_erc20, &p);
    let (rel0, pool0) = (
        erc.balanceOf(f.relayer.signer.address()).call().await?,
        erc.balanceOf(d.pool_vault).call().await?,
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
            caller: f.relayer.signer.address(),
            relayed: None,
        },
        &r,
        ts,
    )?;
    check!(
        erc.balanceOf(f.relayer.signer.address()).call().await? == rel0 + u256(fee)
            && erc.balanceOf(d.pool_vault).call().await? == pool0 - u256(fee),
        "the relayer EOA was not paid amountOut = fee in mUSD"
    );
    let s = sync(ctx).await?;
    f.kao.expect_landed(&s, &op, resp.tx_hash.0)?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    // Dave discovers his note from the chain alone.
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
            && f.dave.balances()[&token].spendable == amount
            && f.kao.status(e2.commitment()?)? == NoteStatus::Spent
            && f.kao.status(plan.change_notes()[0].commitment()?)? == NoteStatus::Active,
        "statuses after the transfer"
    );
    f.dave.expect_spendable(&set, token, &[dc])?;
    println!("  ✓ relayed transfer 100 mUSD to Dave: transact_1x2 (zkey from the CircuitStore), processor = relayer EOA, amountOut = fee 1 mUSD paid to it; Dave discovers his note (Active, spendable)");
    Ok(())
}

/// Scenario 7b (critique §4.3 "self transfer"): Dave spends the note he received, sending 30
/// mUSD to Kao **self-submitted** (`direct_params(dave)`): `transact_1x2`, `amountOut = 0`,
/// `tokenIdOut = 0`, nothing leaves the pool; Kao discovers the note sealed to his on-chain
/// viewing key.
pub async fn direct_transfer(ctx: &mut Ctx, f: &mut Flow) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let token = from_alloy_address(d.mock_erc20);
    let amount = 30 * MUSD;
    let s = sync(ctx).await?;
    let set = f.fetch_set(ctx).await?;
    f.dave.scan(&s, Some(&set), Some(s.head))?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let kao_vk = ctx
        .syncer
        .viewing_key(&p, f.kao.address())
        .await?
        .ok_or_else(|| anyhow!("Kao has no viewing key"))?;
    check!(
        viewing_key_status(&f.kao.keys, Some(kao_vk)) == ViewingKeyStatus::Matches,
        "Kao's on-chain viewing key"
    );
    let inputs = select_inputs(
        &f.dave.spendable(&set, token),
        amount,
        0,
        TransactKind::Transfer,
    )?;
    let received = inputs
        .first()
        .ok_or_else(|| anyhow!("Dave has nothing to spend"))?
        .note;
    check!(
        inputs.len() == 1 && received.owner == f.dave.owner() && received.value == 100 * MUSD,
        "select_inputs did not pick Dave's received note"
    );
    let plan = plan_transact(
        &inputs,
        amount,
        0,
        TransactKind::Transfer,
        &RecipientSlots::Address {
            owner: f.kao.owner(),
        },
        &mut || entropy(),
    )?;
    let to_kao = plan.recipient_notes()[0];
    check!(
        plan.circuit
            == (Circuit::Transact {
                inputs: 1,
                outputs: 2
            })
            && plan.amount_out == 0
            && plan.token_out() == Address::ZERO
            && plan.outputs[0].output.value == 70 * MUSD
            && to_kao.value == amount
            && to_kao.owner == f.kao.owner()
            && to_kao.label == received.label,
        "self-submitted transfer plan {plan:?}"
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
    f.dave.expect_spendable(&set, token, &[])?;
    let tx = transact_tx(d.pool_vault, &proof, &plan, &params, &nd)?;
    let erc = IMockERC20::new(d.mock_erc20, &p);
    let (pool0, dave0) = (
        erc.balanceOf(d.pool_vault).call().await?,
        erc.balanceOf(f.dave.address()).call().await?,
    );
    let eth0 = ctx.chain.balance(f.dave.address()).await?;
    let r = f
        .send_tx(
            ctx,
            "Dave → Kao 30 mUSD (self-submitted)",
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
        erc.balanceOf(d.pool_vault).call().await? == pool0
            && erc.balanceOf(f.dave.address()).call().await? == dave0
            && ctx.chain.balance(f.dave.address()).await? == eth0 - gas_cost(&r),
        "a self-submitted transfer moved tokens or ETH"
    );
    let s = sync(ctx).await?;
    f.dave.expect_landed(&s, &op, r.transaction_hash.0)?;
    f.dave.scan(&s, Some(&set), Some(s.head))?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let kc = to_kao.commitment()?;
    let rec = *f.kao.record(kc)?;
    check!(
        rec.note == to_kao
            && rec.inserted.kind == InsertKind::Transact
            && rec.status == NoteStatus::Active
            && f.dave.status(received.commitment()?)? == NoteStatus::Spent
            && f.dave.status(plan.change_notes()[0].commitment()?)? == NoteStatus::Active,
        "statuses after Dave's transfer"
    );
    println!("  ✓ Dave → Kao 30 mUSD self-submitted: transact_1x2, amountOut 0, Transacted(asset 0x0, withdrawn 0, caller dave), no token moved; Kao discovers his note (Active), Dave's change 70 Active");
    Ok(())
}

/// Proved inputs that differ from `t` in one way each (another shape, another
/// amount, another context): a relay body built with any of them and `t`'s
/// proof must be refused before the relayer sees it (finding F1).
pub(super) fn mismatched_inputs(
    t: &privacy_pools::v2::TransactInputs,
) -> Vec<(&'static str, privacy_pools::v2::TransactInputs)> {
    let mut out = Vec::new();
    let mut extra_output = t.clone();
    if let Some(o) = t.outputs.first() {
        extra_output.outputs.push(*o);
        out.push(("one more output (another shape)", extra_output));
    }
    if t.inputs.len() > 1 {
        let mut fewer = t.clone();
        fewer.inputs.pop();
        if let Some(o) = t.outputs.first() {
            fewer.outputs.push(*o);
        }
        out.push((
            "one input fewer, one output more (the swapped shape)",
            fewer,
        ));
    }
    let mut amount = t.clone();
    amount.amount_out = amount.amount_out.wrapping_add(1);
    out.push(("another amountOut", amount));
    let mut context = t.clone();
    let one = privacy_pools::Field::from(1u64);
    context.context = if t.context == one {
        privacy_pools::Field::from(2u64)
    } else {
        one
    };
    out.push(("another context", context));
    out
}
