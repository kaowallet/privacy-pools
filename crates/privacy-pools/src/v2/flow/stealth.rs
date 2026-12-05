//! Stealth withdrawal: a relayed withdrawal to an ERC-5564 stealth address,
//! announced in the same transaction (`PrivacyPoolRelay.relayAndAnnounce`).
//!
//! The recipient publishes a *stealth meta-address* (a spending and a viewing
//! public key). The sender derives from it a fresh address only the recipient
//! can spend from, withdraws to it, and the relay publishes the announcement
//! the recipient scans for. Nobody else can link the address to the
//! recipient. It runs, in order:
//!
//! 1. [`MetaAddress::new`] from the recipient's two keys, then
//!    [`StealthPayment::derive`] with 32 fresh OS-RNG bytes;
//! 2. the ordinary relayed withdrawal (quote, `validate_withdraw_quote`,
//!    plan, note data, `transact_inputs`, prove) with
//!    `recipient = payment.stealth_address`;
//! 3. [`relay_and_announce_body`], posted to
//!    `RelayerInfo::relay_and_announce_relay_url`;
//! 4. on the receipt, `transact::verify_spend`, `relayer::verify_relayed` and
//!    [`verify_announced`].
//!
//! The relay contract requires the announced address to be the withdrawal's
//! payout recipient, and announces through its immutable `ANNOUNCER()`:
//! check once ([`Syncer::relay_announcer`]) that it is
//! [`CANONICAL_ANNOUNCER`], where every recipient scans.
//!
//! Only ERC-5564 scheme 1 (secp256k1, the EIP's point-addition scheme with a
//! one-byte view tag) is implemented; it matches
//! `@0xbow/privacy-pools-v2-sdk@1.0.2/stealth` (`resolveRecipient`,
//! `deriveStealthAddress`, `toStealthAnnouncementFields`) and
//! `RelayerInteractor.relayWithAnnounce`. Not covered: the SDK's FluidKey
//! scheme (`0xfffe`), and the receiving side (scanning announcements and
//! deriving the stealth private key use the recipient wallet's secp256k1
//! keys, which this crate never holds).
//!
//! **Kao differences:** the ephemeral key comes from caller-supplied entropy
//! and is dropped after the derivation (the SDK draws it itself and returns
//! the key pair); out-of-range entropy is refused, not redrawn; the body is
//! refused unless the announced address is the routing's recipient (the SDK
//! posts what it is given and the contract reverts); the receipt must carry
//! the announcement.

use alloy::primitives::{address, Address as AlloyAddress, U256};
use alloy::providers::Provider;
use alloy::rpc::types::Log;
use alloy::sol_types::SolEvent;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{NonZeroScalar, ProjectivePoint, PublicKey, Scalar};
use serde::Serialize;

use super::relayer::{
    to_json, withdrawal_body, NoteDataJson, ProofJson, RelayerInfo, WithdrawFeeCommitment,
};
use super::types::{FlowError, FlowResult};
use crate::context::{keccak256, Address};
use crate::onchain::{from_alloy_address, to_alloy_address};
use crate::proof::Groth16Proof;
use crate::v2::abi::{IERC5564Announcer, IPrivacyPoolRelay};
use crate::v2::{NoteData, Syncer, TransactInputs};

/// ERC-5564 scheme 1: secp256k1 with view tags.
pub const SCHEME_SECP256K1: u64 = 1;

/// The canonical ERC-5564 announcer (the same address on every chain; the
/// SDK's `CANONICAL_ANNOUNCER_ADDRESS`). A relay announcing anywhere else is
/// not found by recipients' scanners.
pub const CANONICAL_ANNOUNCER: AlloyAddress = address!("55649E01B5Df198D18D95b5cc5051630cfD45564");

impl Syncer {
    /// Read `relay.ANNOUNCER()`, the ERC-5564 announcer a relay's
    /// `relayAndAnnounce` publishes through (immutable, so one read per relay
    /// is enough): expect [`CANONICAL_ANNOUNCER`]. A relay without the entry
    /// point (Sepolia v9's `0x762665…`) fails the read.
    pub async fn relay_announcer<P: Provider>(
        &self,
        provider: &P,
        relay: AlloyAddress,
    ) -> crate::Result<AlloyAddress> {
        IPrivacyPoolRelay::new(relay, provider)
            .ANNOUNCER()
            .call()
            .await
            .map_err(|e| crate::Error::Chain(format!("relay {relay} ANNOUNCER(): {e}")))
    }
}

fn invalid(m: impl Into<String>) -> FlowError {
    FlowError::Invalid(m.into())
}

/// A recipient's ERC-5564 scheme-1 stealth meta-address: two compressed
/// secp256k1 public keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetaAddress {
    spending: [u8; 33],
    viewing: [u8; 33],
}

impl MetaAddress {
    /// From the spending and viewing public keys, each 33 bytes (`02` / `03`
    /// prefix) and a valid curve point, as the SDK's `resolveRecipient`
    /// (`kind: "canonical"`) requires.
    pub fn new(spending: &[u8], viewing: &[u8]) -> FlowResult<Self> {
        let key = |bytes: &[u8], what: &str| -> FlowResult<[u8; 33]> {
            let key: [u8; 33] = bytes.try_into().map_err(|_| {
                invalid(format!(
                    "stealth {what} key must be 33 bytes (compressed), got {}",
                    bytes.len()
                ))
            })?;
            point(&key, what)?;
            Ok(key)
        };
        Ok(Self {
            spending: key(spending, "spending")?,
            viewing: key(viewing, "viewing")?,
        })
    }

    /// From the 66-byte ERC-5564 form `spending ‖ viewing` (the bytes of an
    /// `st:eth:0x…` meta-address).
    pub fn from_bytes(bytes: &[u8]) -> FlowResult<Self> {
        if bytes.len() != 66 {
            return Err(invalid(format!(
                "a stealth meta-address is 66 bytes, got {}",
                bytes.len()
            )));
        }
        Self::new(&bytes[..33], &bytes[33..])
    }

    pub fn spending_key(&self) -> &[u8; 33] {
        &self.spending
    }

    pub fn viewing_key(&self) -> &[u8; 33] {
        &self.viewing
    }
}

fn point(key: &[u8; 33], what: &str) -> FlowResult<PublicKey> {
    if !matches!(key[0], 2 | 3) {
        return Err(invalid(format!("stealth {what} key is not compressed")));
    }
    PublicKey::from_sec1_bytes(key)
        .map_err(|_| invalid(format!("stealth {what} key is not a secp256k1 point")))
}

/// One payment to a stealth address: where to send, and what the recipient
/// needs announced to find it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StealthPayment {
    /// The address to withdraw to. Only the meta-address's owner can derive
    /// its private key.
    pub stealth_address: Address,
    /// The ephemeral public key (compressed), published in the announcement.
    pub ephemeral_pub_key: [u8; 33],
    /// The first byte of the shared secret's hash: lets the recipient skip
    /// most announcements cheaply.
    pub view_tag: u8,
}

impl StealthPayment {
    /// Derive a stealth address for `meta` (ERC-5564 scheme 1, the SDK's
    /// `deriveStealthAddress`):
    ///
    /// ```text
    /// e = ephemeral scalar            E = e·G (announced)
    /// h = keccak256(uncompressed(e · viewing))
    /// address = last 20 bytes of keccak256(spending + (h mod n)·G)
    /// view tag = h[0]
    /// ```
    ///
    /// `entropy` is 32 fresh OS-RNG bytes, used as `e` and not kept: derive a
    /// new payment for every withdrawal (reusing one sends two payments to the
    /// same address and links them). Bytes that are not a scalar in `1..n`
    /// are refused (the chance is 2^-128: draw again), as is a derivation
    /// that lands on the point at infinity.
    pub fn derive(meta: &MetaAddress, entropy: &[u8; 32]) -> FlowResult<Self> {
        let e = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr((*entropy).into()))
            .ok_or_else(|| invalid("stealth entropy is not a secp256k1 scalar: draw again"))?;
        let viewing = point(&meta.viewing, "viewing")?;
        let spending = point(&meta.spending, "spending")?;
        let shared = (viewing.to_projective() * *e)
            .to_affine()
            .to_encoded_point(false);
        let hash = keccak256(shared.as_bytes());
        let h = <Scalar as Reduce<k256::U256>>::reduce_bytes(&hash.into());
        if bool::from(h.is_zero()) {
            return Err(invalid("stealth derivation gave a zero scalar: draw again"));
        }
        let stealth = (spending.to_projective() + ProjectivePoint::GENERATOR * h).to_affine();
        let encoded = stealth.to_encoded_point(false);
        if encoded.is_identity() {
            return Err(invalid(
                "stealth derivation gave the point at infinity: draw again",
            ));
        }
        let address: [u8; 20] = keccak256(&encoded.as_bytes()[1..])[12..]
            .try_into()
            .expect("20 bytes");
        let ephemeral = (ProjectivePoint::GENERATOR * *e)
            .to_affine()
            .to_encoded_point(true);
        Ok(Self {
            stealth_address: Address(address),
            ephemeral_pub_key: ephemeral.as_bytes().try_into().expect("33 bytes"),
            view_tag: hash[0],
        })
    }

    /// The announcement's `metadata`: the view tag, one byte.
    pub fn metadata(&self) -> [u8; 1] {
        [self.view_tag]
    }
}

/// The `announcement` object of a [`RelayAndAnnounceBody`], as the SDK's
/// `toStealthAnnouncementFields` spells it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnnouncementJson {
    /// Minimal hex (`0x1`).
    pub scheme_id: String,
    pub stealth_address: String,
    pub ephemeral_pub_key: String,
    /// The view tag as one byte of hex.
    pub metadata: String,
}

/// `POST /v1/relay/evm/{id}/relay-and-announce` body: the withdrawal body
/// plus `announcement`, field order as the SDK posts it. Send
/// [`RelayAndAnnounceBody::to_json`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayAndAnnounceBody {
    pub proof: ProofJson,
    pub note_data: Vec<NoteDataJson>,
    pub signed_fee_commitment: WithdrawFeeCommitment,
    pub input_nullifier_number: u8,
    pub output_commitment_number: u8,
    pub announcement: AnnouncementJson,
}

impl RelayAndAnnounceBody {
    /// The exact JSON text (`JSON.stringify` order) to post.
    pub fn to_json(&self) -> String {
        to_json(self)
    }

    /// As a `serde_json::Value` (key order is lost: post [`Self::to_json`]).
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("serialising a relayer body cannot fail")
    }
}

/// The relay-and-announce body, byte-compatible with the SDK's
/// `RelayerInteractor.relayWithAnnounce` (the stealth address in lowercase
/// hex, as the SDK's derivation gives it).
///
/// Every check of [`withdrawal_body`] runs (live commitment, the proof
/// exactly its plan's and bound to the relay and the commitment). On top,
/// the commitment's routing must pay `payment.stealth_address`: the relay
/// reverts `AnnouncementRecipientMismatch` otherwise (the SDK posts what it
/// is given), and an announcement for an address the withdrawal does not
/// fund would mislead the recipient.
pub fn relay_and_announce_body(
    info: &RelayerInfo,
    proof: &Groth16Proof,
    note_data: &[NoteData],
    fee_commitment: &WithdrawFeeCommitment,
    proved: &TransactInputs,
    payment: &StealthPayment,
    now_ms: u64,
) -> FlowResult<RelayAndAnnounceBody> {
    let recipient = fee_commitment.routing()?.recipient;
    if recipient != payment.stealth_address {
        return Err(invalid(format!(
            "the withdrawal pays {}, not the announced stealth address {}",
            recipient.to_checksum(),
            payment.stealth_address.to_checksum()
        )));
    }
    let body = withdrawal_body(info, proof, note_data, fee_commitment, proved, now_ms)?;
    Ok(RelayAndAnnounceBody {
        proof: body.proof,
        note_data: body.note_data,
        signed_fee_commitment: body.signed_fee_commitment,
        input_nullifier_number: body.input_nullifier_number,
        output_commitment_number: body.output_commitment_number,
        announcement: AnnouncementJson {
            scheme_id: format!("0x{SCHEME_SECP256K1:x}"),
            stealth_address: format!("0x{}", hex::encode(payment.stealth_address.0)),
            ephemeral_pub_key: format!("0x{}", hex::encode(payment.ephemeral_pub_key)),
            metadata: format!("0x{}", hex::encode(payment.metadata())),
        },
    })
}

/// Check a stealth withdrawal's receipt logs for its announcement (a Kao
/// addition): exactly one ERC-5564 `Announcement` from `announcer` (the
/// relay's `ANNOUNCER()`, normally [`CANONICAL_ANNOUNCER`]) naming
/// `payment.stealth_address`, with scheme 1, `caller == relay`, and the
/// payment's ephemeral key and view tag. Without it the recipient's scanner
/// does not find the payment (the money is at the stealth address either
/// way; announcing again is permissionless).
///
/// Run it with `transact::verify_spend` and `relayer::verify_relayed` on the
/// same receipt. Removed logs are ignored. A receipt without the expected
/// announcement is [`FlowError::Invalid`].
pub fn verify_announced(
    logs: &[Log],
    payment: &StealthPayment,
    relay: AlloyAddress,
    announcer: AlloyAddress,
) -> FlowResult<()> {
    let stealth = to_alloy_address(payment.stealth_address);
    let mut found = Vec::new();
    for log in logs.iter().filter(|l| !l.removed) {
        if log.address() != announcer
            || log.topics().first() != Some(&IERC5564Announcer::Announcement::SIGNATURE_HASH)
        {
            continue;
        }
        let e = log
            .log_decode::<IERC5564Announcer::Announcement>()
            .map_err(|e| {
                FlowError::Crate(crate::Error::Chain(format!("Announcement log decode: {e}")))
            })?
            .inner
            .data;
        if e.stealthAddress == stealth {
            found.push(e);
        }
    }
    let e = match found.as_slice() {
        [e] => e,
        _ => {
            return Err(invalid(format!(
                "the receipt has {} announcements of {stealth} from {announcer}, expected one",
                found.len()
            )))
        }
    };
    let mismatch = |what: &str| {
        invalid(format!(
            "the receipt's announcement has another {what} than the payment"
        ))
    };
    if e.schemeId != U256::from(SCHEME_SECP256K1) {
        return Err(mismatch("scheme"));
    }
    if e.caller != relay {
        return Err(invalid(format!(
            "the receipt's announcement was made by {}, not the relay {relay}",
            from_alloy_address(e.caller).to_checksum()
        )));
    }
    if e.ephemeralPubKey[..] != payment.ephemeral_pub_key {
        return Err(mismatch("ephemeral key"));
    }
    if e.metadata[..] != payment.metadata() {
        return Err(mismatch("view tag"));
    }
    Ok(())
}
