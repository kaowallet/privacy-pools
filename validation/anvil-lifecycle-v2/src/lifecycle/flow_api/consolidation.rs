//! Scenario 11 (critique §4.3 "Consolidation", W-b, with W-c): labels never merge, so a wallet
//! merges one label's notes with a **transfer of `amount = 0`** — no recipient note, `kx1`.
//!
//! - **relayed merge** (what the live relayer-EOA `2x1` transactions look like): Kao's two
//!   E2-lineage mUSD notes (19 + 9.5) through the harness relayer's transfer endpoint,
//!   `validate_transfer_quote`, `plan_transact(notes, 0, fee, Transfer, None)` → `transact_2x1`
//!   (zkey from the `CircuitStore`), `transfer_body(…, 2, 1)`: `processor` = relayer EOA,
//!   `amountOut = fee` paid to it, one 196-byte `Note`; a forged proof first reverts
//!   `InvalidTransactProof` → `flow_error_for(2x1)` = `VerifierKeyMismatch(2x1)`;
//! - **self merge**: Kao sends 0.1 ETH to himself (`transact_1x2`, `Delivery::Discoverable` to
//!   his on-chain key: both notes found from the chain alone), then merges the two notes
//!   self-submitted **by a fresh, separately funded EOA** (`direct_params(processor)`, W-c):
//!   `amountOut = 0`, `Transacted.caller` = that EOA, no ETH moves, one note of the full value.

use alloy::primitives::Bytes;
use anyhow::{anyhow, Result};
use privacy_pools::v2::flow::account::viewing_key_status;
use privacy_pools::v2::flow::gates;
use privacy_pools::v2::flow::journal::PendingOp;
use privacy_pools::v2::flow::relayer::{
    transfer_body, transfer_quote_request, validate_transfer_quote, RelayResponse, TransferQuote,
};
use privacy_pools::v2::flow::transact::{
    direct_params, max_single_spend, plan_transact, select_inputs, transact_inputs,
    transact_note_data, transact_tx, Delivery, RecipientSlots, Role, TransactKind,
    TRANSACT_NOTE_DATA_LEN,
};
use privacy_pools::v2::flow::{FlowError, NoteStatus, ViewingKeyStatus};
use privacy_pools::v2::{discover, Circuit, InsertKind, SpendNote, NATIVE_ASSET};
use privacy_pools::{from_alloy_address, Address, Field};

use super::relayer::now_ms;
use super::spend::{check_spend_receipt, onboard, SpendExpect, MARGIN_MS};
use super::{check, count, entropy, seal_entropy, sync, u256, Flow, ETH, MUSD};
use crate::chain::gas_cost;
use crate::checks::IMockERC20;
use crate::lifecycle::Ctx;

const TWO_BY_ONE: Circuit = Circuit::Transact {
    inputs: 2,
    outputs: 1,
};
const ONE_BY_TWO: Circuit = Circuit::Transact {
    inputs: 1,
    outputs: 2,
};

pub async fn consolidation(ctx: &mut Ctx, f: &mut Flow) -> Result<()> {
    relayed_merge(ctx, f).await?;
    self_merge(ctx, f).await
}

/// `label`'s spendable notes of `token`, largest first (the merge candidates a wallet offers).
fn label_notes(
    f: &Flow,
    set: &privacy_pools::v2::flow::asp::AssociationSet,
    token: Address,
    label: Field,
) -> Vec<SpendNote> {
    let mut notes: Vec<SpendNote> = f
        .kao
        .spendable(set, token)
        .into_iter()
        .filter(|n| n.note.label == label)
        .collect();
    notes.sort_by_key(|n| std::cmp::Reverse(n.note.value));
    notes
}

async fn relayed_merge(ctx: &mut Ctx, f: &mut Flow) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let token = from_alloy_address(d.mock_erc20);
    let label = f.deposits[2].prepared.note.label;
    let info = onboard(ctx, f)?;
    let s = sync(ctx).await?;
    let set = f.fetch_set(ctx).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let notes = label_notes(f, &set, token, label);
    let total: u128 = notes.iter().map(|n| n.note.value).sum();
    check!(
        notes.len() == 2
            && notes[0].note.value == 19 * MUSD
            && notes[1].note.value == 19 * MUSD / 2,
        "Kao's E2-lineage notes are not 19 + 9.5 mUSD: {:?}",
        notes.iter().map(|n| n.note.value).collect::<Vec<_>>()
    );
    // What one transact can move from this label, and that selection would spend both notes.
    check!(
        max_single_spend(&notes, TransactKind::Withdraw) == total
            && select_inputs(&notes, 25 * MUSD, 0, TransactKind::Withdraw)?.len() == 2,
        "max_single_spend / select_inputs over the label's two notes"
    );

    let (fee, user_max) = (MUSD / 2, MUSD);
    let body = f
        .relayer
        .quote_transfer(&transfer_quote_request(token).to_json(), fee, now_ms())?;
    let q = TransferQuote::parse(&body)?;
    let (params, qfee) = validate_transfer_quote(&q, token, &info, user_max, now_ms(), MARGIN_MS)?;
    check!(
        qfee == fee && params.processor == f.relayer.signer.addr(),
        "transfer quote for the merge"
    );
    let plan = plan_transact(
        &notes,
        0,
        qfee,
        TransactKind::Transfer,
        &RecipientSlots::None,
        &mut || entropy(),
    )?;
    check!(
        plan.circuit == TWO_BY_ONE
            && plan.outputs.len() == 1
            && plan.outputs[0].role == Role::Change
            && plan.outputs[0].output.value == total - fee
            && plan.outputs[0].output.label == label
            && plan.outputs[0].owner == Some(f.kao.owner())
            && plan.amount_out == fee
            && plan.token_out() == token
            && plan.recipient_notes().is_empty(),
        "relayed merge plan {plan:?}"
    );
    gates::require_zkey(f.prover.store(), plan.circuit)?;
    count();
    let nd = transact_note_data(
        &plan,
        &f.kao.keys.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut || seal_entropy(),
    )?;
    check!(
        nd.len() == 1 && nd[0].data.len() == TRANSACT_NOTE_DATA_LEN,
        "a merge carries one change payload"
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

    // A forged proof (A and C swapped: valid curve points, not a proof): the verifier says no.
    let mut forged = proof.clone();
    std::mem::swap(&mut forged.proof.a, &mut forged.proof.c);
    let forged_tx = transact_tx(d.pool_vault, &forged, &plan, &params, &nd)?;
    let rev = f
        .expect_revert(
            ctx,
            "a 2x1 merge with a forged proof",
            &f.relayer.signer,
            &forged_tx,
            "PoolVault_InvalidTransactProof",
        )
        .await?;
    check!(
        rev.flow_error().is_none()
            && matches!(
                rev.flow_error_for(TWO_BY_ONE),
                Some(FlowError::VerifierKeyMismatch(c)) if c == TWO_BY_ONE
            ),
        "InvalidTransactProof: flow_error_for(2x1) {:?}",
        rev.flow_error_for(TWO_BY_ONE)
    );

    let nullifiers = plan.nullifiers(f.kao.keys.nullifying_key())?;
    let op = PendingOp::Transact {
        nullifiers: nullifiers.clone(),
        commitments: plan.commitments()?,
        tx_hash: None,
    };
    f.kao.begin(op.clone())?;
    check!(
        f.kao.locked()
            == notes
                .iter()
                .map(|n| n.note.commitment())
                .collect::<privacy_pools::Result<_>>()?,
        "the merge does not lock both inputs"
    );
    // Finding F1 (stage4-lifecycle-findings.md, fixed): the body builder takes the inputs the
    // proof was made from and requires the proof's public signals to equal theirs, so a 2x1
    // proof cannot be posted under another shape (1x2: one input dropped, an output added) or
    // another plan, and nothing reaches the relayer.
    for (what, other) in super::spend::mismatched_inputs(&tinputs) {
        check!(
            transfer_body(&info, &proof, &nd, &q.fee_commitment, &other, now_ms()).is_err(),
            "transfer_body accepted the 2x1 proof under {what}"
        );
    }
    let body = transfer_body(&info, &proof, &nd, &q.fee_commitment, &tinputs, now_ms())?;
    let erc = IMockERC20::new(d.mock_erc20, &p);
    let relayer = f.relayer.signer.address();
    let (rel0, pool0) = (
        erc.balanceOf(relayer).call().await?,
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
            caller: relayer,
            relayed: None,
        },
        &r,
        ts,
    )?;
    check!(
        erc.balanceOf(relayer).call().await? == rel0 + u256(fee)
            && erc.balanceOf(d.pool_vault).call().await? == pool0 - u256(fee),
        "the relayer EOA was not paid amountOut = fee"
    );
    let s = sync(ctx).await?;
    f.kao.expect_landed(&s, &op, resp.tx_hash.0)?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let merged = plan.change_notes()[0].commitment()?;
    for n in &notes {
        check!(
            f.kao.status(n.note.commitment()?)? == NoteStatus::Spent,
            "a merged input is not Spent"
        );
    }
    let after = label_notes(f, &set, token, label);
    check!(
        f.kao.status(merged)? == NoteStatus::Active
            && after.len() == 1
            && after[0].note.commitment()? == merged
            && max_single_spend(&after, TransactKind::Withdraw) == total - fee,
        "after the merge: one Active note of {} units",
        total - fee
    );
    println!("  ✓ relayed merge of 19 + 9.5 mUSD (amount 0, fee 0.5): transact_2x1, processor = relayer EOA, amountOut = fee paid to it, one 196-byte Note; forged proof → InvalidTransactProof → flow_error_for = VerifierKeyMismatch(2x1); one 28 mUSD note Active");
    Ok(())
}

async fn self_merge(ctx: &mut Ctx, f: &mut Flow) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let kao = f.kao.owner();
    let s = sync(ctx).await?;
    let set = f.fetch_set(ctx).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let cands = f.kao.spendable(&set, NATIVE_ASSET);
    check!(cands.len() == 1, "Kao has {} ETH notes", cands.len());
    let n = cands[0].note;
    let kao_vk = ctx
        .syncer
        .viewing_key(&p, f.kao.address())
        .await?
        .ok_or_else(|| anyhow!("Kao has no viewing key"))?;
    check!(
        viewing_key_status(&f.kao.keys, Some(kao_vk)) == ViewingKeyStatus::Matches,
        "Kao's on-chain viewing key"
    );

    // 1. Send 0.1 ETH to himself: change + a recipient note, both of N1's label.
    let amount = ETH / 10;
    let inputs = select_inputs(&cands, amount, 0, TransactKind::Transfer)?;
    let plan = plan_transact(
        &inputs,
        amount,
        0,
        TransactKind::Transfer,
        &RecipientSlots::Address { owner: kao },
        &mut || entropy(),
    )?;
    let to_self = plan.recipient_notes()[0];
    check!(
        plan.circuit == ONE_BY_TWO
            && plan.amount_out == 0
            && plan.token_out() == Address::ZERO
            && plan.outputs[0].output.value == n.value - amount
            && to_self.value == amount
            && to_self.owner == kao
            && to_self.label == n.label,
        "self-transfer plan {plan:?}"
    );
    let nd = transact_note_data(
        &plan,
        &f.kao.keys.viewing_public_key(),
        &Delivery::Discoverable {
            viewing_key: kao_vk,
        },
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
    let tx = transact_tx(d.pool_vault, &proof, &plan, &params, &nd)?;
    let (pool0, kao0) = (
        ctx.chain.balance(d.pool_vault).await?,
        ctx.chain.balance(f.kao.address()).await?,
    );
    let r = f
        .send_tx(ctx, "Kao → Kao 0.1 ETH (self transfer)", &f.kao.actor, &tx)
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
        ctx.chain.balance(d.pool_vault).await? == pool0
            && ctx.chain.balance(f.kao.address()).await? == kao0 - gas_cost(&r),
        "the self transfer moved ETH"
    );
    let s = sync(ctx).await?;
    f.kao.expect_landed(&s, &op, r.transaction_hash.0)?;
    let found = discover(&f.kao.keys, kao, &s.logs, &s.activity)?;
    let change = plan.change_notes()[0];
    for note in [change, to_self] {
        check!(
            found
                .iter()
                .any(|x| x.note == note && x.inserted.kind == InsertKind::Transact),
            "a self-transfer output was not discovered from the chain"
        );
    }
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let both = label_notes(f, &set, NATIVE_ASSET, n.label);
    check!(
        both.len() == 2
            && both.iter().map(|x| x.note.value).sum::<u128>() == n.value
            && f.kao.status(n.commitment()?)? == NoteStatus::Spent,
        "two Active ETH notes of N1's label after the self transfer"
    );

    // 2. Merge them, self-submitted by a fresh EOA (W-c): nothing to pay it, nothing leaves.
    check!(
        matches!(
            select_inputs(&both, 0, 0, TransactKind::Transfer),
            Err(FlowError::Invalid(_))
        ),
        "select_inputs selected for a zero target (a merge is planned from one label's notes)"
    );
    f.chain
        .send(
            "fund the W-c processor",
            &ctx.deployer,
            f.processor.address(),
            Bytes::new(),
            u256(ETH / 10),
        )
        .await?;
    let plan = plan_transact(
        &both,
        0,
        0,
        TransactKind::Transfer,
        &RecipientSlots::None,
        &mut || entropy(),
    )?;
    check!(
        plan.circuit == TWO_BY_ONE
            && plan.amount_out == 0
            && plan.token_out() == Address::ZERO
            && plan.outputs.len() == 1
            && plan.outputs[0].output.value == n.value
            && plan.outputs[0].owner == Some(kao),
        "self merge plan {plan:?}"
    );
    let nd = transact_note_data(
        &plan,
        &f.kao.keys.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut || seal_entropy(),
    )?;
    let params = direct_params(f.processor.addr());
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
    let tx = transact_tx(d.pool_vault, &proof, &plan, &params, &nd)?;
    f.expect_revert(
        ctx,
        "the merge sent by its owner instead of its processor",
        &f.kao.actor,
        &tx,
        "PoolVault_InvalidProcessor",
    )
    .await?;
    let (pool0, kao0, proc0) = (
        ctx.chain.balance(d.pool_vault).await?,
        ctx.chain.balance(f.kao.address()).await?,
        ctx.chain.balance(f.processor.address()).await?,
    );
    let r = f
        .send_tx(ctx, "merge by the W-c processor", &f.processor, &tx)
        .await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    check_spend_receipt(
        ctx,
        &SpendExpect {
            plan: &plan,
            note_data: &nd,
            nullifiers: &nullifiers,
            caller: f.processor.address(),
            relayed: None,
        },
        &r,
        ts,
    )?;
    check!(
        ctx.chain.balance(d.pool_vault).await? == pool0
            && ctx.chain.balance(f.kao.address()).await? == kao0
            && ctx.chain.balance(f.processor.address()).await? == proc0 - gas_cost(&r)
            && r.from == f.processor.address()
            && r.from != f.kao.address(),
        "the merge moved ETH, or Kao's EOA appears in it"
    );
    let s = sync(ctx).await?;
    f.kao.expect_landed(&s, &op, r.transaction_hash.0)?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let merged = plan.change_notes()[0].commitment()?;
    let after = label_notes(f, &set, NATIVE_ASSET, n.label);
    check!(
        after.len() == 1
            && after[0].note.commitment()? == merged
            && after[0].note.value == n.value
            && both.iter().all(
                |x| f.kao.status(x.note.commitment().unwrap_or_default()).ok()
                    == Some(NoteStatus::Spent)
            ),
        "after the self merge: one note of the full value"
    );
    println!("  ✓ self transfer 0.1 ETH (transact_1x2, amountOut 0, both notes discovered from the chain), then a self merge by a fresh EOA (W-c): transact_2x1, Transacted(asset 0x0, withdrawn 0, caller = that EOA), no ETH moved, Kao's EOA absent; one note of the full value");
    Ok(())
}
