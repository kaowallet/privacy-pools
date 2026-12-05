//! Wallet operations of the pre-flow lifecycle, built only from the v2 building blocks below
//! `v2::flow` (`v2::{Note, seal, asp_ciphertext, deposit_context, transact_context,
//! DepositInputs, RagequitInputs, TransactInputs, abi::*}`), each with the receipt checks that
//! pin its on-chain footprint.

use alloy::primitives::{Address as AlloyAddress, Bytes, U256};
use alloy::rpc::types::TransactionReceipt;
use alloy::sol_types::{SolCall, SolEvent};
use anyhow::{anyhow, bail, ensure, Result};
use privacy_pools::v2::abi::{self, IASPRegistry, IEntrypoint, IPoolVault, IPrivacyPoolRelay};
use privacy_pools::v2::{
    asp_ciphertext, deposit_context, note, transact_context, ChainEvent, DepositInputs, Event,
    Keys, Note, NoteData, NotePayload, RagequitInputs, SealEntropy, SpendNote, TransactInputs,
    TransactParams, ValueWidth,
};
use privacy_pools::{to_alloy_address, Address, Field, Groth16Proof, LeanImt};
use rand::RngCore;

use super::{Ctx, Synced};
use crate::chain::{self, footprint};
use crate::checks::IMockERC20;
use crate::vk::BN254_SCALAR_MODULUS;

/// Fresh OS randomness.
pub fn entropy<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

/// A fresh note / deposit secret (`secret_from_entropy` of 48 random bytes).
pub fn fresh_secret() -> Field {
    privacy_pools::v2::secret_from_entropy(&entropy::<48>())
}

/// Fresh sealing randomness (random hint, as the SDK uses for its own notes).
pub fn seal_entropy() -> SealEntropy {
    SealEntropy {
        ephemeral_secret: entropy(),
        nonce: entropy(),
        hint: entropy(),
    }
}

/// `value`'s minimal big-endian length (the SDK's deposit payload width).
pub fn minimal_len(value: u128) -> usize {
    (16 - value.leading_zeros() as usize / 8).max(1)
}

/// `|NoteData.data|` of a deposit of `value` (SDK minimal width): `164 + minimal_len(value)`,
/// one byte less for `value < 0x80` (RLP's single-byte form has no length header).
pub fn deposit_note_data_len(value: u128) -> usize {
    164 + minimal_len(value) - usize::from(value < 0x80)
}

// --- deposit -----------------------------------------------------------------------------------

/// A proven deposit, ready to send.
pub struct DepositPlan {
    pub note: Note,
    pub deposit_secret: Field,
    pub note_data: NoteData,
    pub asp_ciphertext: Vec<u8>,
    pub inputs: DepositInputs,
    pub proof: Groth16Proof,
    pub calldata: Bytes,
    /// `value + floor(value · bps / 10000)`.
    pub cost: U256,
    pub fee: U256,
}

impl DepositPlan {
    /// The commitment the deposit inserts.
    pub fn commitment(&self) -> Result<Field> {
        Ok(self.inputs.commitment()?)
    }

    /// `msg.value` of the Entrypoint call: the cost for ETH, 0 for an ERC-20.
    pub fn msg_value(&self) -> U256 {
        if self.note.token == privacy_pools::v2::NATIVE_ASSET {
            self.cost
        } else {
            U256::ZERO
        }
    }
}

/// Build and prove a deposit of `value` `token` owned by `owner` (`keys`): the note sealed to
/// the owner's own viewing key (`ValueWidth::Minimal`, as the SDK seals deposits), the ASP
/// ciphertext sealed to the ASP's key, the context over the note data.
pub fn plan_deposit(
    ctx: &Ctx,
    owner: Address,
    keys: &Keys,
    token: Address,
    value: u128,
    fee_bps: U256,
) -> Result<DepositPlan> {
    let deposit_secret = fresh_secret();
    let note = Note::deposit(owner, token, value, fresh_secret(), deposit_secret)?;
    let note_data = NotePayload::full(&note).seal(
        ValueWidth::Minimal,
        &keys.viewing_public_key(),
        &seal_entropy(),
    )?;
    let asp_ct = asp_ciphertext(
        note.note_address_hash()?,
        token,
        value,
        deposit_secret,
        &ctx.asp.public_key(),
        &entropy(),
        &entropy(),
    )?;
    let inputs = DepositInputs::new(&note, deposit_secret, deposit_context(&note_data))?;
    let proof = ctx.provers.prove(&inputs)?;
    let calldata = abi::deposit_calldata(&proof, &note_data, &asp_ct)?;
    let cost = abi::deposit_cost(value, fee_bps);
    Ok(DepositPlan {
        note,
        deposit_secret,
        note_data,
        asp_ciphertext: asp_ct,
        inputs,
        proof,
        calldata,
        cost,
        fee: cost - U256::from(value),
    })
}

/// Check a deposit receipt: the exact PoolVault / Entrypoint / ASPRegistry log sequence (with
/// the token's two `Transfer`s first for an ERC-20), and every field of every event.
pub fn check_deposit_receipt(
    ctx: &Ctx,
    plan: &DepositPlan,
    receipt: &TransactionReceipt,
    depositor: AlloyAddress,
    state_size_before: u64,
    block_timestamp: u64,
) -> Result<()> {
    let d = &ctx.deployed;
    let native = plan.note.token == privacy_pools::v2::NATIVE_ASSET;
    let mut expected = Vec::new();
    if !native {
        expected.push((d.mock_erc20, IMockERC20::Transfer::SIGNATURE_HASH));
        expected.push((d.mock_erc20, IMockERC20::Transfer::SIGNATURE_HASH));
    }
    expected.extend([
        (d.pool_vault, IPoolVault::LeavesInserted::SIGNATURE_HASH),
        (d.pool_vault, IPoolVault::Note::SIGNATURE_HASH),
        (d.pool_vault, IPoolVault::Deposited::SIGNATURE_HASH),
        (d.entrypoint, IEntrypoint::Deposited::SIGNATURE_HASH),
        (
            d.asp_registry,
            IASPRegistry::LabelRegistered::SIGNATURE_HASH,
        ),
    ]);
    ensure!(
        footprint(receipt) == expected,
        "deposit log footprint {:?}",
        footprint(receipt)
    );
    let logs = chain::logs(receipt);
    let skip = if native { 0 } else { 2 };
    if !native {
        let pull = IMockERC20::Transfer::decode_log_data(logs[0].data())?;
        let push = IMockERC20::Transfer::decode_log_data(logs[1].data())?;
        ensure!(
            pull.from == depositor && pull.to == d.entrypoint && pull.value == plan.cost,
            "ERC-20 pull {} -> {} of {}",
            pull.from,
            pull.to,
            pull.value
        );
        ensure!(
            push.from == d.entrypoint
                && push.to == d.pool_vault
                && push.value == U256::from(plan.note.value),
            "ERC-20 push {} -> {} of {}",
            push.from,
            push.to,
            push.value
        );
    }
    let commitment = plan.commitment()?;
    let events = decode_pool_events(ctx, &logs[skip..skip + 3])?;
    match &events[..] {
        [Event::LeavesInserted {
            leaves,
            start_index,
            ..
        }, Event::Note { hint, data }, Event::Deposited {
            commitment: c,
            asset,
            value,
        }] => {
            ensure!(
                *leaves == vec![note::commitment_leaf(commitment, block_timestamp)?],
                "deposit leaf is not P(TAG, commitment, block.timestamp)"
            );
            ensure!(*start_index == state_size_before, "deposit leaf index");
            ensure!(
                *hint == plan.note_data.hint && *data == plan.note_data.data,
                "Note event is not the note data sent"
            );
            ensure!(
                *c == commitment && *asset == plan.note.token && *value == plan.note.value,
                "PoolVault.Deposited fields"
            );
        }
        other => bail!("unexpected deposit events {other:?}"),
    }
    let ep = IEntrypoint::Deposited::decode_log_data(logs[skip + 3].data())?;
    ensure!(
        ep._asset == to_alloy_address(plan.note.token)
            && ep._depositor == depositor
            && ep._value == U256::from(plan.note.value)
            && ep._fee == plan.fee,
        "Entrypoint.Deposited fields (asset, depositor, value, fee {})",
        ep._fee
    );
    let reg = IASPRegistry::LabelRegistered::decode_log_data(logs[skip + 4].data())?;
    ensure!(
        reg._ciphertext.as_ref() == plan.asp_ciphertext.as_slice(),
        "LabelRegistered is not the ASP ciphertext sent"
    );
    // Footprint sizes (critique §4.3), checked for every deposit: |NoteData.data| = 164 + k
    // (k = minimal value bytes), except that RLP writes a single byte < 0x80 without a length
    // header, so 164 for values 1..=0x7f; ASP ciphertext = 330 + hex digits of the value.
    ensure!(
        plan.note_data.data.len() == deposit_note_data_len(plan.note.value),
        "deposit NoteData is {} bytes, expected {}",
        plan.note_data.data.len(),
        deposit_note_data_len(plan.note.value)
    );
    let digits = format!("{:x}", plan.note.value).len();
    ensure!(
        plan.asp_ciphertext.len() == 330 + digits,
        "ASP ciphertext is {} bytes",
        plan.asp_ciphertext.len()
    );
    Ok(())
}

/// Decode PoolVault logs with the crate's own decoder.
pub fn decode_pool_events(ctx: &Ctx, logs: &[alloy::rpc::types::Log]) -> Result<Vec<Event>> {
    logs.iter()
        .map(|l| {
            ctx.syncer
                .decode(l)?
                .map(|e: ChainEvent| e.event)
                .ok_or_else(|| anyhow!("log is not a v2 event"))
        })
        .collect()
}

// --- ragequit ----------------------------------------------------------------------------------

/// A proven ragequit.
pub struct RagequitPlan {
    pub inputs: RagequitInputs,
    pub proof: Groth16Proof,
    pub calldata: Bytes,
    pub commitment: Field,
    pub nullifier: Field,
}

/// Prove `note`'s ragequit against `keystore` (the verified keystore tree).
pub fn plan_ragequit(
    ctx: &Ctx,
    keys: &Keys,
    note: &Note,
    keystore: &LeanImt,
) -> Result<RagequitPlan> {
    let inputs =
        RagequitInputs::from_trees(note, keys.nullifying_key(), keys.revocable_key(), keystore)?;
    let proof = ctx.provers.prove(&inputs)?;
    let calldata = abi::ragequit_calldata(&proof)?;
    Ok(RagequitPlan {
        commitment: inputs.commitment()?,
        nullifier: note::nullifier_hash(keys.nullifying_key(), inputs.commitment()?)?,
        inputs,
        proof,
        calldata,
    })
}

/// Check a ragequit receipt: `[LeavesInserted, (ERC-20 Transfer), Ragequit]` with the nullifier
/// leaf and every `Ragequit` field.
pub fn check_ragequit_receipt(
    ctx: &Ctx,
    plan: &RagequitPlan,
    receipt: &TransactionReceipt,
    owner: AlloyAddress,
    block_timestamp: u64,
) -> Result<()> {
    let d = &ctx.deployed;
    let native = plan.inputs.token == privacy_pools::v2::NATIVE_ASSET;
    let mut expected = vec![(d.pool_vault, IPoolVault::LeavesInserted::SIGNATURE_HASH)];
    if !native {
        expected.push((d.mock_erc20, IMockERC20::Transfer::SIGNATURE_HASH));
    }
    expected.push((d.pool_vault, IPoolVault::Ragequit::SIGNATURE_HASH));
    ensure!(
        footprint(receipt) == expected,
        "ragequit log footprint {:?}",
        footprint(receipt)
    );
    let logs = chain::logs(receipt);
    let first = decode_pool_events(ctx, &logs[..1])?;
    let last = decode_pool_events(ctx, &logs[logs.len() - 1..])?;
    match (&first[..], &last[..]) {
        (
            [Event::LeavesInserted { leaves, .. }],
            [Event::Ragequit {
                ragequitter,
                asset,
                value,
                commitment,
                nullifier,
                label,
            }],
        ) => {
            ensure!(
                *leaves == vec![note::nullifier_leaf(plan.nullifier, block_timestamp)?],
                "ragequit leaf is not P(NULLIFIER_TAG, nullifier, block.timestamp)"
            );
            ensure!(
                to_alloy_address(*ragequitter) == owner
                    && *asset == plan.inputs.token
                    && *value == plan.inputs.value
                    && *commitment == plan.commitment
                    && *nullifier == plan.nullifier
                    && *label == plan.inputs.label,
                "Ragequit event fields"
            );
        }
        other => bail!("unexpected ragequit events {other:?}"),
    }
    if !native {
        let t = IMockERC20::Transfer::decode_log_data(logs[1].data())?;
        ensure!(
            t.from == d.pool_vault && t.to == owner && t.value == U256::from(plan.inputs.value),
            "ragequit ERC-20 transfer {} -> {} of {}",
            t.from,
            t.to,
            t.value
        );
    }
    Ok(())
}

// --- transact (1x1) ----------------------------------------------------------------------------

/// A proven `transact_1x1`: one input note, one change note (same owner and label).
pub struct TransactPlan {
    pub input: SpendNote,
    pub change: Note,
    pub note_data: NoteData,
    pub params: TransactParams,
    pub inputs: TransactInputs,
    pub proof: Groth16Proof,
    pub amount_out: u128,
}

impl TransactPlan {
    /// The input note's nullifier hash (revealed by the spend).
    pub fn nullifier(&self, keys: &Keys) -> Result<Field> {
        Ok(self.input.note.nullifier_hash(keys.nullifying_key())?)
    }

    /// `PoolVault.transact` calldata (sent by `params.processor`).
    pub fn transact_calldata(&self) -> Result<Bytes> {
        Ok(abi::transact_calldata(
            &self.proof,
            1,
            1,
            &self.params,
            std::slice::from_ref(&self.note_data),
        )?)
    }

    /// `PrivacyPoolRelay.relay` calldata (`params.processor` = the relay).
    pub fn relay_calldata(&self) -> Result<Bytes> {
        Ok(abi::relay_calldata(
            &self.proof,
            1,
            1,
            &self.params,
            std::slice::from_ref(&self.note_data),
        )?)
    }
}

/// Withdraw `amount_out` of `input` with `params` (0: an internal transfer to self, `tokenIdOut`
/// = 0), keeping the rest as a change note sealed to the owner's viewing key (`ValueWidth::Word`, as the SDK seals transact outputs); proven
/// against the verified state and keystore trees of `synced` and the association set `asp`.
pub fn plan_withdraw(
    ctx: &Ctx,
    keys: &Keys,
    input: SpendNote,
    amount_out: u128,
    params: TransactParams,
    synced: &Synced,
    asp: &LeanImt,
) -> Result<TransactPlan> {
    ensure!(
        amount_out < input.note.value,
        "a 1x1 spend keeps a non-zero change note"
    );
    let change = Note {
        secret: fresh_secret(),
        value: input.note.value - amount_out,
        ..input.note
    };
    let note_data = NotePayload::full(&change).seal(
        ValueWidth::Word,
        &keys.viewing_public_key(),
        &seal_entropy(),
    )?;
    let context = transact_context(&params, std::slice::from_ref(&note_data));
    let inputs = TransactInputs::from_trees(
        &[input],
        vec![change.as_output()?],
        amount_out,
        context,
        keys.nullifying_key(),
        keys.revocable_key(),
        synced.state.tree(),
        synced.keystore.tree(),
        asp,
    )?;
    let proof = ctx.provers.prove(&inputs)?;
    Ok(TransactPlan {
        input,
        change,
        note_data,
        params,
        inputs,
        proof,
        amount_out,
    })
}

/// Check a transact receipt: `[LeavesInserted, Note, Transacted]` (+ `Relayed` when relayed),
/// the leaves (commitment first, then nullifier, both at `block.timestamp`), one 196-byte note
/// (`transact_1x1` footprint), and the `Transacted` / `Relayed` fields.
pub fn check_transact_receipt(
    ctx: &Ctx,
    keys: &Keys,
    plan: &TransactPlan,
    receipt: &TransactionReceipt,
    caller: AlloyAddress,
    relayed: Option<(AlloyAddress, AlloyAddress, u128)>,
    block_timestamp: u64,
) -> Result<()> {
    let d = &ctx.deployed;
    let mut expected = vec![
        (d.pool_vault, IPoolVault::LeavesInserted::SIGNATURE_HASH),
        (d.pool_vault, IPoolVault::Note::SIGNATURE_HASH),
        (d.pool_vault, IPoolVault::Transacted::SIGNATURE_HASH),
    ];
    if relayed.is_some() {
        expected.push((d.relay, IPrivacyPoolRelay::Relayed::SIGNATURE_HASH));
    }
    ensure!(
        footprint(receipt) == expected,
        "transact log footprint {:?}",
        footprint(receipt)
    );
    let logs = chain::logs(receipt);
    let change_commitment = plan.change.commitment()?;
    let nullifier = plan.nullifier(keys)?;
    // `Transacted.asset` is `tokenIdOut`: the token when withdrawing, address(0) otherwise.
    let expected_asset = if plan.amount_out == 0 {
        Address::ZERO
    } else {
        plan.input.note.token
    };
    ensure!(
        plan.note_data.data.len() == 196,
        "1x1 note data is {} bytes",
        plan.note_data.data.len()
    );
    match &decode_pool_events(ctx, &logs[..3])?[..] {
        [Event::LeavesInserted { leaves, .. }, Event::Note { hint, data }, Event::Transacted {
            commitments,
            nullifiers,
            asset,
            withdrawn,
            caller: c,
        }] => {
            ensure!(
                *leaves
                    == vec![
                        note::commitment_leaf(change_commitment, block_timestamp)?,
                        note::nullifier_leaf(nullifier, block_timestamp)?,
                    ],
                "transact leaves are not [commitment leaf, nullifier leaf] at block.timestamp"
            );
            ensure!(
                *hint == plan.note_data.hint && *data == plan.note_data.data,
                "Note event is not the change note data"
            );
            ensure!(
                *commitments == vec![change_commitment]
                    && *nullifiers == vec![nullifier]
                    && *asset == expected_asset
                    && *withdrawn == plan.amount_out
                    && to_alloy_address(*c) == caller,
                "Transacted fields"
            );
        }
        other => bail!("unexpected transact events {other:?}"),
    }
    if let Some((recipient, fee_recipient, fee)) = relayed {
        let r = IPrivacyPoolRelay::Relayed::decode_log_data(logs[3].data())?;
        ensure!(
            r._asset == to_alloy_address(plan.input.note.token)
                && r._recipient == recipient
                && r._recipientAmount == U256::from(plan.amount_out - fee)
                && r._feeRecipient == fee_recipient
                && r._fee == U256::from(fee)
                && r._gasFunding.is_zero(),
            "Relayed fields (recipient amount {}, fee {})",
            r._recipientAmount,
            r._fee
        );
    }
    Ok(())
}

/// The deposit plan's `Entrypoint.deposit` calldata with `noteData` replaced (same proof): the
/// context no longer matches.
pub fn deposit_with_other_note_data(plan: &DepositPlan) -> Result<Bytes> {
    let other = NoteData {
        hint: entropy(),
        data: plan.note_data.data.clone(),
    };
    Ok(abi::deposit_calldata(
        &plan.proof,
        &other,
        &plan.asp_ciphertext,
    )?)
}

/// The deposit plan's proof with its `value` signal bumped by one (with the matching
/// `msg.value`): an invalid proof that passes the Entrypoint's own checks.
pub fn deposit_with_bumped_value(plan: &DepositPlan) -> Result<(Bytes, U256)> {
    let mut proof = plan.proof.clone();
    proof.public_signals[2] += Field::from(1u64).0;
    let calldata = abi::deposit_calldata(&proof, &plan.note_data, &plan.asp_ciphertext)?;
    Ok((calldata, plan.cost + U256::from(1)))
}

/// `PoolVault.ragequit` calldata with public signal `index` replaced by `signal + r`: the same
/// field element, a different `uint256` (index 0 is the nullifier hash, the `spentNullifiers`
/// key). The ceremony verifier's `checkField` must reject it.
pub fn ragequit_with_signal_plus_r(calldata: &Bytes, index: usize) -> Result<Bytes> {
    let mut call = IPoolVault::ragequitCall::abi_decode(calldata)?;
    let s = call
        ._proof
        .pubSignals
        .get_mut(index)
        .ok_or_else(|| anyhow!("no ragequit signal {index}"))?;
    *s += BN254_SCALAR_MODULUS;
    Ok(call.abi_encode().into())
}

/// `PoolVault.transact` calldata with every nullifier and output commitment replaced by
/// `value + r` (groups 0 and 1 of `pubSignals`): fresh `spentNullifiers` / `commitments` keys
/// for the same field elements, i.e. a replay of a spent proof that only the verifier's
/// `checkField` stops.
pub fn transact_with_spends_plus_r(calldata: &Bytes) -> Result<Bytes> {
    let mut call = IPoolVault::transactCall::abi_decode(calldata)?;
    ensure!(
        call._proof.pubSignals.len() == 8,
        "transact pubSignals has {} groups",
        call._proof.pubSignals.len()
    );
    for group in &mut call._proof.pubSignals[..2] {
        for s in group.iter_mut() {
            *s += BN254_SCALAR_MODULUS;
        }
    }
    Ok(call.abi_encode().into())
}
