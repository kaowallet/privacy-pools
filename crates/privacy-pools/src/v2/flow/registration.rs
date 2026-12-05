//! Register and withdraw in one relayed transaction
//! (`PrivacyPoolRelay.registerAndRelay`): for an account that holds notes but
//! was never registered in the keystore and has no gas to register itself.
//!
//! The account signs an EIP-712 authorization off-chain; the relayer's
//! transaction registers it (`Keystore.setAuthPolicyWithSig`) and relays the
//! withdrawal, whose proof is made against the keystore root **as it will be
//! once the account's leaf is appended**. It runs, in order:
//!
//! 1. the account is unregistered (`account::keystore_status`, settled with
//!    `account::confirm_keystore_status`), there is room
//!    (`account::check_registration_capacity`) and the Keystore has
//!    `setAuthPolicyWithSig` (`account::code_has_selector` with
//!    `account::SET_AUTH_POLICY_WITH_SIG_SELECTOR`; Sepolia v9's has not);
//! 2. [`registration_policy`] → the wallet signs
//!    [`set_auth_policy_typed_data`](crate::v2::set_auth_policy_typed_data)
//!    (`eth_signTypedData_v4`);
//! 3. the ordinary relayed withdrawal (quote, `validate_withdraw_quote`,
//!    plan, note data), with `transact::transact_inputs` given
//!    [`pending_keystore`] in place of the keystore tree;
//! 4. prove, then [`register_and_withdrawal_body`], posted to
//!    `RelayerInfo::register_and_withdrawal_relay_url`;
//! 5. on the receipt, `transact::verify_spend` and `relayer::verify_relayed`
//!    as for any relayed withdrawal; the registration itself shows on the
//!    next keystore scan (`keystore_status` → `Registered`).
//!
//! The predicted root holds only while no other keystore leaf is added or
//! rotated before inclusion: any other registration in between makes the
//! proof stale and the relay revert (nothing is lost; rescan and re-prove).
//! If someone submits the signed registration on its own first, the relay
//! skips it and the withdrawal still goes through.
//!
//! The viewing key is not published by this flow (`setViewingKey` takes a
//! transaction from the account); the account's own notes are found with the
//! locally derived key either way.
//!
//! Matches `@0xbow/privacy-pools-v2-sdk@1.0.2`
//! (`PoolSessionKeystore.prepareRelayedRegistration`,
//! `PoolSessionWithdraw.registerAndWithdraw`,
//! `RelayerInteractor.relayRegisterAndWithdrawal`). The SDK has no standalone
//! relayed registration either: its relayer exposes only the atomic route.
//!
//! **Kao is stricter than the SDK:** the authorization must be for this
//! deployment's Keystore and chain; the body is refused unless its
//! registration is the proof's own account and keys (the SDK sends whatever
//! it is given), on top of every check of `relayer::withdrawal_body`; an
//! empty signature is refused. The signature itself is not verified here:
//! the Keystore accepts ERC-1271 contract signatures as well as ECDSA.

use serde::Serialize;

use super::relayer::{
    to_json, withdrawal_body, NoteDataJson, ProofJson, RelayerInfo, WithdrawFeeCommitment,
};
use super::types::{FlowError, FlowResult};
use crate::context::Address;
use crate::onchain::from_alloy_address;
use crate::proof::Groth16Proof;
use crate::tree::LeanImt;
use crate::v2::{note, Deployment, Keys, KeystoreTree, NoteData, SetAuthPolicy, TransactInputs};

fn invalid(m: impl Into<String>) -> FlowError {
    FlowError::Invalid(m.into())
}

/// `deadline > ⌊now / 1000⌋`, the SDK's `RegistrationDeadlineInPast` rule (the
/// Keystore requires `block.timestamp <= deadline`).
fn check_deadline(deadline_s: u64, now_ms: u64) -> FlowResult<()> {
    if deadline_s <= now_ms / 1000 {
        return Err(invalid(format!(
            "the registration authorization expired at {deadline_s} s (now {} s): sign a new one",
            now_ms / 1000
        )));
    }
    Ok(())
}

/// The authorization `owner` signs to be registered with `keys` (at their
/// current revocable-key index) by whoever submits it, valid until
/// `deadline_s` (Unix seconds): the SDK's `prepareRelayedRegistration`
/// message. Sign [`set_auth_policy_typed_data`](crate::v2::set_auth_policy_typed_data)
/// of it; the signature is public once posted and lets anyone perform exactly
/// this registration, nothing else.
///
/// Refuses a deadline that is not in the future, as the SDK does. Keep it
/// short (the proof takes about a minute; the fee commitment lives about as
/// long): the signature cannot be revoked, only outlived.
pub fn registration_policy(
    keys: &Keys,
    owner: Address,
    deployment: &Deployment,
    deadline_s: u64,
    now_ms: u64,
) -> FlowResult<SetAuthPolicy> {
    check_deadline(deadline_s, now_ms)?;
    Ok(SetAuthPolicy {
        keystore: from_alloy_address(deployment.keystore),
        chain_id: deployment.chain_id,
        account: owner,
        auth_digest: keys.auth_digest()?,
        nullifying_key_hash: keys.nullifying_key_hash()?,
        deadline: deadline_s,
    })
}

/// The keystore tree as `registerAndRelay` will leave it: `keystore` with the
/// leaf of `policy` appended. Pass it to `transact::transact_inputs` as the
/// keystore tree. `max_size` is `Keystore.maxKeystoreTreeSize()`.
///
/// Refuses an account whose leaf is already there (use a plain relayed
/// withdrawal; the SDK refuses too) and a full tree. `keystore` must be the
/// verified tree at the head: a leaf added after it makes the prediction, and
/// the proof, stale.
pub fn pending_keystore(
    policy: &SetAuthPolicy,
    keystore: &KeystoreTree,
    max_size: u64,
) -> FlowResult<LeanImt> {
    let leaf = note::keystore_leaf(
        policy.account,
        policy.nullifying_key_hash,
        policy.auth_digest,
    )?;
    if keystore.position(leaf).is_some() {
        return Err(invalid(
            "the account is already registered with these keys: use a plain relayed withdrawal",
        ));
    }
    Ok(keystore.with_pending_registration(leaf, max_size)?)
}

/// A registration authorization with the account's signature over it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRegistration {
    policy: SetAuthPolicy,
    signature: Vec<u8>,
}

impl SignedRegistration {
    /// `policy` (from [`registration_policy`]) with the wallet's signature of
    /// its typed data. Refuses an empty signature (the SDK refuses an
    /// unsigned registration) and an authorization for another Keystore or
    /// chain than `deployment`'s (Kao). The signature is not verified: the
    /// Keystore accepts ERC-1271 contract signatures as well as ECDSA.
    pub fn new(
        policy: SetAuthPolicy,
        signature: &[u8],
        deployment: &Deployment,
    ) -> FlowResult<Self> {
        if signature.is_empty() {
            return Err(invalid(
                "the registration is unsigned: sign the typed data first",
            ));
        }
        if policy.keystore != from_alloy_address(deployment.keystore)
            || policy.chain_id != deployment.chain_id
        {
            return Err(invalid(
                "the registration authorization is for another keystore or chain",
            ));
        }
        Ok(Self {
            policy,
            signature: signature.to_vec(),
        })
    }

    pub fn policy(&self) -> &SetAuthPolicy {
        &self.policy
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// The `registration` object of a [`RegisterAndWithdrawalBody`]: the
/// arguments of `Keystore.setAuthPolicyWithSig`, numbers as `0x` + 64 hex
/// digits (the SDK's `bigintToHex`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationJson {
    /// EIP-55.
    pub account: String,
    pub auth_digest: String,
    pub nullifying_key_hash: String,
    pub deadline: String,
    pub signature: String,
}

/// `POST /v1/relay/evm/{id}/register-and-withdrawal` body: the withdrawal
/// body plus `registration`, field order as the SDK posts it. Send
/// [`RegisterAndWithdrawalBody::to_json`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterAndWithdrawalBody {
    pub proof: ProofJson,
    pub note_data: Vec<NoteDataJson>,
    pub signed_fee_commitment: WithdrawFeeCommitment,
    pub input_nullifier_number: u8,
    pub output_commitment_number: u8,
    pub registration: RegistrationJson,
}

impl RegisterAndWithdrawalBody {
    /// The exact JSON text (`JSON.stringify` order) to post.
    pub fn to_json(&self) -> String {
        to_json(self)
    }

    /// As a `serde_json::Value` (key order is lost: post [`Self::to_json`]).
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("serialising a relayer body cannot fail")
    }
}

/// The register-and-withdraw body, byte-compatible with the SDK's
/// `RelayerInteractor.relayRegisterAndWithdrawal` (for `0x` + 64-digit
/// `deadline`, which the SDK echoes as the caller spelled it).
///
/// `proved` is the [`TransactInputs`] the proof was made from, built against
/// [`pending_keystore`]; `registration` is the authorization the account
/// signed. Every check of
/// [`withdrawal_body`] runs (live
/// commitment, the proof exactly its plan's and bound to the relay and the
/// commitment). On top, so the relayer is never shown a bundle that could
/// only revert:
///
/// - the authorization is still valid (`deadline > now`, as the SDK checks);
/// - it registers the proof's own account and keys: `policy.account`,
///   `nullifyingKeyHash` and `authDigest` are `proved`'s owner, `P(nk)` and
///   `P(0, rk)` — otherwise the leaf registered would not be the one the
///   proof's keystore root predicts.
pub fn register_and_withdrawal_body(
    info: &RelayerInfo,
    proof: &Groth16Proof,
    note_data: &[NoteData],
    fee_commitment: &WithdrawFeeCommitment,
    proved: &TransactInputs,
    registration: &SignedRegistration,
    now_ms: u64,
) -> FlowResult<RegisterAndWithdrawalBody> {
    let (policy, signature) = (&registration.policy, &registration.signature);
    check_deadline(policy.deadline, now_ms)?;
    if policy.account != proved.owner
        || policy.nullifying_key_hash != note::nullifying_key_hash(proved.nullifying_key)?
        || policy.auth_digest != note::auth_digest(proved.revocable_key)?
    {
        return Err(invalid(
            "the registration is not for the account and keys the proof spends with",
        ));
    }
    let body = withdrawal_body(info, proof, note_data, fee_commitment, proved, now_ms)?;
    let word = |bytes: [u8; 32]| format!("0x{}", hex::encode(bytes));
    Ok(RegisterAndWithdrawalBody {
        proof: body.proof,
        note_data: body.note_data,
        signed_fee_commitment: body.signed_fee_commitment,
        input_nullifier_number: body.input_nullifier_number,
        output_commitment_number: body.output_commitment_number,
        registration: RegistrationJson {
            account: policy.account.to_checksum(),
            auth_digest: word(policy.auth_digest.to_bytes_be()),
            nullifying_key_hash: word(policy.nullifying_key_hash.to_bytes_be()),
            deadline: format!("0x{:064x}", policy.deadline),
            signature: format!("0x{}", hex::encode(signature)),
        },
    })
}
