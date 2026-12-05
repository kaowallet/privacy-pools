//! Scenario 1 (registration through `account::plan_registration`) and scenario 8 (rotation
//! through `account::rotation_tx`, then a spend with the rotated keys).

use alloy::primitives::U256;
use alloy::sol_types::SolEvent;
use anyhow::{anyhow, bail, Result};
use privacy_pools::v2::abi::{self, IKeystore};
use privacy_pools::v2::flow::account::{
    check_registration_capacity, confirm_keystore_status, disable_viewing_key_tx,
    keystore_root_valid, keystore_status, plan_registration, rotation_tx, update_auth_policy_tx,
    viewing_key_status, DEFAULT_REVOCABLE_KEY_GAP,
};
use privacy_pools::v2::flow::deposit::{prepare_deposit_for, DepositEntropy};
use privacy_pools::v2::flow::journal::{self, OpOutcome, PendingOp};
use privacy_pools::v2::flow::ragequit::prepare_ragequit;
use privacy_pools::v2::flow::transact::{
    direct_params, plan_transact, select_inputs, transact_inputs, transact_note_data, transact_tx,
    RecipientSlots, TransactKind,
};
use privacy_pools::v2::flow::{FlowError, KeystoreStatus, NoteStatus, ViewingKeyStatus};
use privacy_pools::v2::{KEYSTORE_MAX_DEPTH, NATIVE_ASSET};
use privacy_pools::{from_alloy_address, to_alloy_address, Field};

use super::spend::{check_spend_receipt, SpendExpect};
use super::wallet::Wallet;
use super::{check, count, entropy, seal_entropy, sync, Flow, ETH, MUSD};
use crate::chain::{footprint, logs};
use crate::checks::{IMockERC20, KEYSTORE_ROOT_LIVENESS, MAX_KEYSTORE_TREE_SIZE};
use crate::lifecycle::Ctx;

/// Scenario 1 for Kao, then for Dave (the transfer recipient needs his own registration and
/// viewing key).
pub async fn registration(ctx: &Ctx, f: &mut Flow) -> Result<()> {
    let f: &Flow = f;
    register(ctx, f, &f.kao).await?;
    register(ctx, f, &f.dave).await?;
    Ok(())
}

async fn register(ctx: &Ctx, f: &Flow, w: &Wallet) -> Result<()> {
    let d = &ctx.deployed;
    let p = &f.chain.provider;
    let name = w.actor.name;
    let params = ctx.syncer.params(p).await?;
    let s = sync(ctx).await?;

    // Status from the verified tree, settled with the on-chain nullifyingKeys read.
    let status = keystore_status(
        &w.keys,
        w.owner(),
        &s.keystore,
        &s.logs,
        DEFAULT_REVOCABLE_KEY_GAP,
    )?;
    check!(
        status == KeystoreStatus::Unregistered,
        "{name}: keystore_status {status:?} before registering"
    );
    let onchain_nkh = ctx.syncer.nullifying_key_hash(p, w.address()).await?;
    check!(
        onchain_nkh.unwrap_or(Field::ZERO) == Field::ZERO,
        "{name}: Keystore.nullifyingKeys is set before registering"
    );
    let status = confirm_keystore_status(status, &w.keys, onchain_nkh)?;
    check!(
        status == KeystoreStatus::Unregistered,
        "{name}: confirm_keystore_status {status:?}"
    );
    let viewing = viewing_key_status(&w.keys, ctx.syncer.viewing_key(p, w.address()).await?);
    check!(
        viewing == ViewingKeyStatus::Unset,
        "{name}: viewing key {viewing:?} before registering"
    );
    check_registration_capacity(&s.keystore, params.max_keystore_tree_size)?;
    check!(
        privacy_pools::v2::keystore_capacity(params.max_keystore_tree_size)
            == MAX_KEYSTORE_TREE_SIZE.min(1 << KEYSTORE_MAX_DEPTH),
        "usable keystore capacity"
    );

    // The plan: setAuthPolicy, then setViewingKey, both to the keystore with no value.
    let txs = plan_registration(&w.keys, d.keystore, status, viewing)?;
    check!(
        txs.len() == 2
            && txs.iter().all(|t| t.to == d.keystore && t.value.is_zero())
            && txs[0].data
                == abi::set_auth_policy_calldata(
                    w.keys.auth_digest()?,
                    w.keys.nullifying_key_hash()?
                )
            && txs[1].data == abi::set_viewing_key_calldata(&w.keys.viewing_public_key()),
        "{name}: plan_registration is not [setAuthPolicy, setViewingKey]"
    );
    let r1 = f
        .send_tx(ctx, &format!("{name} setAuthPolicy"), &w.actor, &txs[0])
        .await?;
    check!(
        footprint(&r1)
            == vec![
                (d.keystore, IKeystore::RootSuperseded::SIGNATURE_HASH),
                (d.keystore, IKeystore::LeafInserted::SIGNATURE_HASH),
                (d.keystore, IKeystore::AuthPolicySet::SIGNATURE_HASH),
            ],
        "{name}: setAuthPolicy footprint {:?}",
        footprint(&r1)
    );
    let set = IKeystore::AuthPolicySet::decode_log_data(logs(&r1)[2].data())?;
    check!(
        set._account == w.address()
            && set._nullifyingKeyHash
                == privacy_pools::field_to_u256(w.keys.nullifying_key_hash()?)
            && set._authDigest == privacy_pools::field_to_u256(w.keys.auth_digest()?),
        "{name}: AuthPolicySet fields"
    );
    // The second only after the first's successful receipt.
    let r2 = f
        .send_tx(ctx, &format!("{name} setViewingKey"), &w.actor, &txs[1])
        .await?;
    check!(
        footprint(&r2) == vec![(d.keystore, IKeystore::ViewingKeySet::SIGNATURE_HASH)],
        "{name}: setViewingKey footprint"
    );
    check!(
        r2.block_number == r1.block_number.map(|b| b + 1),
        "{name}: setViewingKey is not in the block after setAuthPolicy"
    );

    // Rescan: Registered at index 0, at the leaf's verified position; viewing key Matches.
    let s = sync(ctx).await?;
    let status = keystore_status(
        &w.keys,
        w.owner(),
        &s.keystore,
        &s.logs,
        DEFAULT_REVOCABLE_KEY_GAP,
    )?;
    let leaf = w.keys.keystore_leaf(w.owner())?;
    let KeystoreStatus::Registered { index, position } = status else {
        bail!("{name}: keystore_status {status:?} after registering");
    };
    check!(
        index == 0 && Some(position) == s.keystore.position(leaf),
        "{name}: Registered{{{index}, {position}}} is not leaf {:?} at index 0",
        s.keystore.position(leaf)
    );
    let onchain_nkh = ctx.syncer.nullifying_key_hash(p, w.address()).await?;
    check!(
        onchain_nkh == Some(w.keys.nullifying_key_hash()?)
            && confirm_keystore_status(status, &w.keys, onchain_nkh)? == status,
        "{name}: on-chain nullifyingKeys disagrees"
    );
    let viewing = viewing_key_status(&w.keys, ctx.syncer.viewing_key(p, w.address()).await?);
    check!(
        viewing == ViewingKeyStatus::Matches,
        "{name}: viewing key {viewing:?} after registering"
    );
    check!(
        plan_registration(&w.keys, d.keystore, status, viewing)?.is_empty(),
        "{name}: a registered account still has a plan"
    );
    // A resend of the registration: AuthPolicyAlreadySet, which means "reconcile".
    let rev = f
        .expect_revert(
            ctx,
            &format!("{name} registration resent"),
            &w.actor,
            &txs[0],
            "Keystore_AuthPolicyAlreadySet",
        )
        .await?;
    check!(
        rev.may_have_landed(),
        "AuthPolicyAlreadySet may have landed"
    );

    // Another key family on this address (Alice's keys): ForeignKeys from the tree + log hint,
    // confirmed on-chain, and refused by the planner (registration is write-once).
    let foreign = ctx.alice_keys.clone();
    let fstatus = keystore_status(
        &foreign,
        w.owner(),
        &s.keystore,
        &s.logs,
        DEFAULT_REVOCABLE_KEY_GAP,
    )?;
    check!(
        fstatus
            == KeystoreStatus::ForeignKeys {
                nullifying_key_hash: Some(w.keys.nullifying_key_hash()?)
            },
        "{name}: another key family is {fstatus:?}"
    );
    check!(
        confirm_keystore_status(fstatus, &foreign, onchain_nkh)? == fstatus,
        "confirm ForeignKeys"
    );
    check!(
        matches!(
            plan_registration(&foreign, d.keystore, fstatus, ViewingKeyStatus::Unset),
            Err(FlowError::ForeignKeys)
        ),
        "plan_registration accepted ForeignKeys"
    );
    println!(
        "  ✓ {name} registered via plan_registration (blocks {:?}/{:?}): Registered{{0, {position}}}, viewing key Matches; ForeignKeys refused",
        r1.block_number, r2.block_number
    );
    Ok(())
}

/// Scenario 8: rotate Kao's revocable key 0 → 1 (journaled), check the rotated status and the
/// old root's liveness, then withdraw 40 mUSD of E1 with the rotated keys (the old keys are
/// refused before proving).
pub async fn rotation_then_spend(ctx: &Ctx, f: &mut Flow) -> Result<()> {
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
    let old_keys = f.kao.keys.clone();
    let old_root = s.keystore.root().ok_or_else(|| anyhow!("empty keystore"))?;
    // A ragequit of E3 proven with the pre-rotation key against the pre-rotation root (not
    // sent): valid until keystoreRootLiveness after the rotation lands (critique X7), then stale.
    let e3 = *f.kao.record(f.deposits[3].prepared.commitment()?)?;
    let old_rq = prepare_ragequit(&old_keys, &e3, kao, status, &s.keystore)?;
    let old_rq_tx = old_rq.tx(d.pool_vault, &f.prover.prove(&old_rq.inputs)?)?;
    let (tx, next) = rotation_tx(&old_keys, kao, &s.keystore, d.keystore)?;
    check!(
        next.revocable_key_index() == 1
            && next.nullifying_key() == old_keys.nullifying_key()
            && next.viewing_public_key() == old_keys.viewing_public_key()
            && next.auth_digest()? != old_keys.auth_digest()?
            && tx.to == d.keystore
            && tx.value.is_zero(),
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
        f.kao.locked().is_empty(),
        "a pending rotation locks no note"
    );
    check!(
        journal::reconcile(&op, &s.activity, &s.keystore) == OpOutcome::NotSeen,
        "rotation reconciled before broadcast"
    );
    check!(
        journal::check_new_op(
            &PendingOp::Rotation {
                from_index: 0,
                to_index: 2,
                old_leaf: op_leaf(&op, true),
                new_leaf: old_keys.with_revocable_key_index(2).keystore_leaf(kao)?,
            },
            &f.kao.journal
        )
        .is_err(),
        "a second rotation joined the journal while one is in flight"
    );
    let r = f
        .send_tx(ctx, "kao rotation 0 → 1", &f.kao.actor, &tx)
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
    // keystore_status from the persisted (old) index finds n + 1; the next keys agree.
    for (which, keys) in [("old", &old_keys), ("next", &next)] {
        let st = keystore_status(keys, kao, &s.keystore, &s.logs, DEFAULT_REVOCABLE_KEY_GAP)?;
        check!(
            st == KeystoreStatus::Registered { index: 1, position },
            "keystore_status with the {which} keys: {st:?}"
        );
    }
    check!(
        matches!(
            rotation_tx(&old_keys, kao, &s.keystore, d.keystore),
            Err(FlowError::StaleKeyIndex {
                keys: 0,
                registered: 1
            })
        ),
        "rotation_tx from the stale index was not refused"
    );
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
                .await?
            && keystore_root_valid(
                s.keystore.root().unwrap_or_default(),
                &s.keystore,
                &s.logs,
                u64::MAX
            ),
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
    println!("  ✓ rotation 0 → 1 landed (RootSuperseded, LeafUpdated, AuthPolicyUpdated); journal Rotated{{{position}}}; keystore_status Registered{{1, {position}}}; stale index refused; old root live for {KEYSTORE_ROOT_LIVENESS} s");

    // A spend with the rotated keys: withdraw 40 mUSD of E1 to Kao's own EOA.
    let set = f.fetch_set(ctx).await?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let token = from_alloy_address(d.mock_erc20);
    let e1 = f.deposits[1].prepared.commitment()?;
    let amount = 40 * MUSD;
    let inputs = select_inputs(
        &f.kao.spendable(&set, token),
        amount,
        0,
        TransactKind::Withdraw,
    )?;
    check!(
        inputs.len() == 1 && inputs[0].note.commitment()? == e1,
        "select_inputs did not pick E1"
    );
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
        &privacy_pools::v2::flow::transact::Delivery::OutOfBand,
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
        nullifiers == old_keys_nullifiers(&plan, &old_keys)?,
        "rotation changed the nullifiers (it must not: the nullifying key is unchanged)"
    );
    let op = PendingOp::Transact {
        nullifiers: nullifiers.clone(),
        commitments: plan.commitments()?,
        tx_hash: None,
    };
    f.kao.begin(op.clone())?;
    let tx = transact_tx(d.pool_vault, &proof, &plan, &params, &nd)?;
    let erc = IMockERC20::new(d.mock_erc20, &p);
    let (k0, v0) = (
        erc.balanceOf(f.kao.address()).call().await?,
        erc.balanceOf(d.pool_vault).call().await?,
    );
    let r = f
        .send_tx(
            ctx,
            "withdraw 40 mUSD with the rotated keys",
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
        "mUSD balances after the rotated-key withdraw"
    );
    let s = sync(ctx).await?;
    f.kao.expect_landed(&s, &op, r.transaction_hash.0)?;
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let change = plan.change_notes()[0].commitment()?;
    check!(
        f.kao.status(e1)? == NoteStatus::Spent && f.kao.status(change)? == NoteStatus::Active,
        "E1 / change statuses after the spend"
    );
    println!("  ✓ 40 mUSD withdrawn from E1 with the rotated keys (pre-rotation keys refused: NotRegistered); change 260 mUSD Active");

    // Past keystoreRootLiveness the pre-rotation root is gone: KeystoreRootStale everywhere.
    ctx.chain.increase_time(KEYSTORE_ROOT_LIVENESS + 1).await?;
    let s = sync(ctx).await?;
    let now_s = ctx.chain.block_timestamp(s.head).await?;
    check!(
        !keystore_root_valid(old_root, &s.keystore, &s.logs, now_s)
            && matches!(
                ctx.syncer.check_keystore_root(&p, old_root).await,
                Err(FlowError::KeystoreRootStale)
            )
            && matches!(
                ctx.syncer
                    .check_proof_roots(&p, s.state.root().unwrap_or_default(), old_root, set.root())
                    .await,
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
        "UnknownKeystoreRoot does not map to KeystoreRootStale"
    );
    println!("  ✓ pre-rotation ragequit proof: passes preflight within {KEYSTORE_ROOT_LIVENESS} s, then UnknownKeystoreRoot → KeystoreRootStale (keystore_root_valid / check_keystore_root / check_proof_roots agree)");
    Ok(())
}

fn op_leaf(op: &PendingOp, old: bool) -> Field {
    match op {
        PendingOp::Rotation {
            old_leaf, new_leaf, ..
        } => {
            if old {
                *old_leaf
            } else {
                *new_leaf
            }
        }
        _ => Field::ZERO,
    }
}

fn old_keys_nullifiers(
    plan: &privacy_pools::v2::flow::transact::TransactPlan,
    keys: &privacy_pools::v2::Keys,
) -> Result<Vec<Field>> {
    Ok(plan.nullifiers(keys.nullifying_key())?)
}

/// The account maintenance a wallet meets after registration, on Kao and Dave (keystore leaves
/// 2 and 3: siblings in the LeanIMT, so either one's rotation moves the other's path):
///
/// - **rotation race** (`rotation_tx` docs: "any keystore insert or update in between reverts
///   it with `WrongSiblingNodes` — retryable"): Dave journals a rotation 0 → 1 built against the
///   verified tree, Kao's rotation 1 → 2 against the same tree lands first, Dave's preflight
///   reverts `WrongSiblingNodes` (→ `KeystoreRootStale`, not may-have-landed, journal `NotSeen`);
///   Dave rebuilds the same digests against the new verified tree with
///   `update_auth_policy_tx` (= a fresh `rotation_tx`) and it lands;
/// - **rotation resend**: the landed rotation sent again reverts `LeafDoesNotExist`
///   (may-have-landed) and `reconcile` says `Rotated`; `update_auth_policy_tx` then refuses;
/// - **viewing key off / on**: `disable_viewing_key_tx` publishes `ViewingKeySet(dave, k, 0)`;
///   `viewing_key_status` = `Unset`, so senders refuse (`prepare_deposit_for`,
///   `Delivery::Discoverable`); `plan_registration` re-enables it with exactly one
///   `setViewingKey(k)` (`ViewingKeySet(dave, 0, k)`), `Matches` again.
pub async fn rotation_race_and_viewing_key(ctx: &Ctx, f: &mut Flow) -> Result<()> {
    let d = ctx.deployed;
    let p = f.chain.provider.clone();
    let (kao, dave) = (f.kao.owner(), f.dave.owner());
    let s = sync(ctx).await?;
    let gap = DEFAULT_REVOCABLE_KEY_GAP;
    let KeystoreStatus::Registered {
        index: 1,
        position: kpos,
    } = keystore_status(&f.kao.keys, kao, &s.keystore, &s.logs, gap)?
    else {
        bail!("kao is not Registered at index 1");
    };
    let KeystoreStatus::Registered {
        index: 0,
        position: dpos,
    } = keystore_status(&f.dave.keys, dave, &s.keystore, &s.logs, gap)?
    else {
        bail!("dave is not Registered at index 0");
    };
    check!(
        kpos ^ 1 == dpos,
        "Kao's leaf ({kpos}) is not Dave's ({dpos}) level-0 sibling"
    );

    // Dave prepares (and journals) his rotation against the verified tree.
    let dave_old = f.dave.keys.clone();
    let (dtx, dnext) = rotation_tx(&dave_old, dave, &s.keystore, d.keystore)?;
    let dop = PendingOp::Rotation {
        from_index: 0,
        to_index: 1,
        old_leaf: dave_old.keystore_leaf(dave)?,
        new_leaf: dnext.keystore_leaf(dave)?,
    };
    f.dave.begin(dop.clone())?;
    // Kao's rotation 1 → 2, built against the same tree, lands first.
    let (ktx, knext) = rotation_tx(&f.kao.keys, kao, &s.keystore, d.keystore)?;
    let kop = PendingOp::Rotation {
        from_index: 1,
        to_index: 2,
        old_leaf: f.kao.keys.keystore_leaf(kao)?,
        new_leaf: knext.keystore_leaf(kao)?,
    };
    f.kao.begin(kop.clone())?;
    let kr = f
        .send_tx(ctx, "kao rotation 1 → 2", &f.kao.actor, &ktx)
        .await?;
    check!(
        footprint(&kr)
            == vec![
                (d.keystore, IKeystore::RootSuperseded::SIGNATURE_HASH),
                (d.keystore, IKeystore::LeafUpdated::SIGNATURE_HASH),
                (d.keystore, IKeystore::AuthPolicyUpdated::SIGNATURE_HASH),
            ],
        "kao rotation footprint"
    );
    let upd = IKeystore::LeafUpdated::decode_log_data(logs(&kr)[1].data())?;
    check!(
        upd._leafIndex == U256::from(kpos)
            && upd._newLeaf == privacy_pools::field_to_u256(knext.keystore_leaf(kao)?),
        "kao LeafUpdated"
    );
    // Dave's prepared rotation is now stale: WrongSiblingNodes, a remedy (rebuild), not a landing.
    let rev = f
        .expect_revert(
            ctx,
            "Dave's rotation built before Kao's landed",
            &f.dave.actor,
            &dtx,
            "WrongSiblingNodes",
        )
        .await?;
    check!(
        matches!(rev.flow_error(), Some(FlowError::KeystoreRootStale)) && !rev.may_have_landed(),
        "WrongSiblingNodes: flow_error {:?}, may_have_landed {}",
        rev.flow_error(),
        rev.may_have_landed()
    );
    let s = sync(ctx).await?;
    let kout = f.kao.reconcile(&s);
    check!(
        kout.iter()
            .any(|(o, out)| *o == kop && *out == OpOutcome::Rotated { position: kpos }),
        "kao's rotation did not reconcile as Rotated{{{kpos}}}: {kout:?}"
    );
    f.kao.keys = knext;
    check!(
        keystore_status(&f.kao.keys, kao, &s.keystore, &s.logs, gap)?
            == KeystoreStatus::Registered {
                index: 2,
                position: kpos
            },
        "kao is not Registered{{2}}"
    );
    let dout = f.dave.reconcile(&s);
    check!(
        dout == vec![(dop.clone(), OpOutcome::NotSeen)] && f.dave.journal == vec![dop.clone()],
        "dave's stale rotation: {dout:?}"
    );
    // Rebuild from the persisted digests against the new verified tree.
    let rebuilt = update_auth_policy_tx(
        dave,
        dave_old.nullifying_key_hash()?,
        dave_old.auth_digest()?,
        dnext.auth_digest()?,
        &s.keystore,
        d.keystore,
    )?;
    let (fresh, fresh_next) = rotation_tx(&dave_old, dave, &s.keystore, d.keystore)?;
    check!(
        rebuilt == fresh && fresh_next == dnext && rebuilt.data != dtx.data,
        "update_auth_policy_tx differs from a fresh rotation_tx (or did not change the siblings)"
    );
    check!(
        matches!(
            update_auth_policy_tx(
                dave,
                dave_old.nullifying_key_hash()?,
                dave_old.auth_digest()?,
                dave_old.auth_digest()?,
                &s.keystore,
                d.keystore
            ),
            Err(FlowError::Invalid(_))
        ),
        "update_auth_policy_tx accepted new == old"
    );
    let dr = f
        .send_tx(
            ctx,
            "dave rotation 0 → 1 (rebuilt)",
            &f.dave.actor,
            &rebuilt,
        )
        .await?;
    let upd = IKeystore::LeafUpdated::decode_log_data(logs(&dr)[1].data())?;
    let pol = IKeystore::AuthPolicyUpdated::decode_log_data(logs(&dr)[2].data())?;
    check!(
        footprint(&dr) == footprint(&kr)
            && upd._leafIndex == U256::from(dpos)
            && upd._newLeaf == privacy_pools::field_to_u256(dnext.keystore_leaf(dave)?)
            && pol._account == f.dave.address()
            && pol._oldAuthDigest == privacy_pools::field_to_u256(dave_old.auth_digest()?)
            && pol._authDigest == privacy_pools::field_to_u256(dnext.auth_digest()?),
        "dave rotation footprint / fields"
    );
    // The same transaction again (unknown outcome): LeafDoesNotExist → reconcile → Rotated.
    let rev = f
        .expect_revert(
            ctx,
            "Dave's landed rotation resent",
            &f.dave.actor,
            &rebuilt,
            "LeafDoesNotExist",
        )
        .await?;
    check!(
        rev.may_have_landed() && rev.flow_error().is_none(),
        "LeafDoesNotExist is not may-have-landed"
    );
    let s = sync(ctx).await?;
    let dout = f.dave.reconcile(&s);
    check!(
        dout == vec![(dop, OpOutcome::Rotated { position: dpos })] && f.dave.journal.is_empty(),
        "dave's rotation did not reconcile as Rotated{{{dpos}}}: {dout:?}"
    );
    check!(
        matches!(
            update_auth_policy_tx(
                dave,
                dave_old.nullifying_key_hash()?,
                dave_old.auth_digest()?,
                dnext.auth_digest()?,
                &s.keystore,
                d.keystore
            ),
            Err(FlowError::Invalid(_))
        ) && matches!(
            rotation_tx(&dave_old, dave, &s.keystore, d.keystore),
            Err(FlowError::StaleKeyIndex { keys, registered })
                if keys == dave_old.revocable_key_index() && registered == keys + 1
        ),
        "a landed rotation was rebuilt"
    );
    f.dave.keys = dnext;
    let dstatus = keystore_status(&f.dave.keys, dave, &s.keystore, &s.logs, gap)?;
    check!(
        dstatus
            == KeystoreStatus::Registered {
                index: 1,
                position: dpos
            }
            && confirm_keystore_status(
                dstatus,
                &f.dave.keys,
                ctx.syncer.nullifying_key_hash(&p, f.dave.address()).await?
            )? == dstatus,
        "dave is not Registered{{1, {dpos}}}"
    );
    println!("  ✓ rotation race: Dave's rotation built on the tree Kao's rotation then changed reverts WrongSiblingNodes (→ KeystoreRootStale, journal NotSeen); rebuilt with update_auth_policy_tx (= fresh rotation_tx) it lands at leaf {dpos}; resent → LeafDoesNotExist (may have landed) → reconcile Rotated; Kao Registered{{2}}, Dave Registered{{1}}");

    // Viewing key off.
    let vk = f.dave.keys.viewing_public_key();
    check!(
        ctx.syncer.viewing_key(&p, f.dave.address()).await? == Some(vk),
        "dave's viewing key before disabling"
    );
    let off = disable_viewing_key_tx(d.keystore);
    check!(
        off.to == d.keystore
            && off.value.is_zero()
            && off.data == abi::set_viewing_key_calldata(&[0; 32]),
        "disable_viewing_key_tx is not setViewingKey(0)"
    );
    let r = f
        .send_tx(ctx, "dave disables his viewing key", &f.dave.actor, &off)
        .await?;
    check!(
        footprint(&r) == vec![(d.keystore, IKeystore::ViewingKeySet::SIGNATURE_HASH)],
        "setViewingKey(0) footprint"
    );
    let set = IKeystore::ViewingKeySet::decode_log_data(logs(&r)[0].data())?;
    check!(
        set._account == f.dave.address()
            && set._oldViewingKey.0 == vk
            && set._newViewingKey.is_zero(),
        "ViewingKeySet(dave, k, 0) fields"
    );
    let onchain = ctx.syncer.viewing_key(&p, f.dave.address()).await?;
    let viewing = viewing_key_status(&f.dave.keys, onchain);
    check!(
        onchain.is_none() && viewing == ViewingKeyStatus::Unset,
        "viewing key after disabling: {onchain:?} / {viewing:?}"
    );
    // Senders read no key and refuse: a deposit for Dave, a discoverable transfer to him.
    let zero = onchain.unwrap_or([0; 32]);
    let cfg = ctx
        .syncer
        .asset_config(&p, to_alloy_address(NATIVE_ASSET))
        .await?;
    check!(
        matches!(
            prepare_deposit_for(
                kao,
                dave,
                &zero,
                NATIVE_ASSET,
                ETH / 20,
                &cfg,
                &ctx.asp.public_key(),
                &DepositEntropy::from_bytes(&entropy())
            ),
            Err(FlowError::Invalid(_))
        ),
        "prepare_deposit_for accepted a recipient without a viewing key"
    );
    let set_now = f.fetch_set(ctx).await?;
    f.kao.scan(&s, Some(&set_now), Some(s.head))?;
    let token = from_alloy_address(d.mock_erc20);
    let inputs = select_inputs(
        &f.kao.spendable(&set_now, token),
        MUSD,
        0,
        TransactKind::Transfer,
    )?;
    let plan = plan_transact(
        &inputs,
        MUSD,
        0,
        TransactKind::Transfer,
        &RecipientSlots::Address { owner: dave },
        &mut || entropy(),
    )?;
    check!(
        matches!(
            transact_note_data(
                &plan,
                &f.kao.keys.viewing_public_key(),
                &privacy_pools::v2::flow::transact::Delivery::Discoverable { viewing_key: zero },
                &mut || seal_entropy(),
            ),
            Err(FlowError::Invalid(_))
        ),
        "transact_note_data sealed a recipient note to a zero viewing key"
    );
    // Dave's own discovery does not use the published key: nothing changes for him.
    let before: Vec<_> = f
        .dave
        .records
        .iter()
        .map(|r| (r.commitment, r.status))
        .collect();
    check!(
        f.dave.scan(&s, Some(&set_now), Some(s.head))? == 0
            && f.dave
                .records
                .iter()
                .map(|r| (r.commitment, r.status))
                .collect::<Vec<_>>()
                == before,
        "disabling the viewing key changed Dave's own records"
    );
    // On again: plan_registration for a Registered account with an Unset key = one setViewingKey.
    let txs = plan_registration(&f.dave.keys, d.keystore, dstatus, viewing)?;
    check!(
        txs.len() == 1
            && txs[0].to == d.keystore
            && txs[0].value.is_zero()
            && txs[0].data == abi::set_viewing_key_calldata(&vk),
        "plan_registration(Registered, Unset) is not [setViewingKey(k)]"
    );
    let r = f
        .send_tx(
            ctx,
            "dave re-enables his viewing key",
            &f.dave.actor,
            &txs[0],
        )
        .await?;
    let set = IKeystore::ViewingKeySet::decode_log_data(logs(&r)[0].data())?;
    check!(
        footprint(&r) == vec![(d.keystore, IKeystore::ViewingKeySet::SIGNATURE_HASH)]
            && set._oldViewingKey.is_zero()
            && set._newViewingKey.0 == vk,
        "ViewingKeySet(dave, 0, k)"
    );
    let viewing = viewing_key_status(
        &f.dave.keys,
        ctx.syncer.viewing_key(&p, f.dave.address()).await?,
    );
    check!(
        viewing == ViewingKeyStatus::Matches
            && plan_registration(&f.dave.keys, d.keystore, dstatus, viewing)?.is_empty(),
        "dave's viewing key is not back"
    );
    println!("  ✓ viewing key off: ViewingKeySet(dave, k, 0), status Unset, prepare_deposit_for and Delivery::Discoverable refuse, Dave's own records unchanged; on again via plan_registration = [setViewingKey(k)], Matches");
    Ok(())
}
