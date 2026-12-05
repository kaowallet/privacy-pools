//! Privacy Pools v2 wallet flows (`onchain` + `keys-v2`, the `wallet-v2`
//! feature): registration, deposit, withdraw / transfer (direct or relayed)
//! and ragequit, plus the note bookkeeping they need.
//!
//! Everything here is pure and synchronous unless it is a `Syncer` method
//! (async chain reads over the wallet's provider). This module never makes a
//! network request of its own: ASP data, relayer quotes, zkey downloads,
//! signing and broadcasting are the wallet's, each on a user action. Flows
//! take randomness (OS-RNG bytes) and the time as arguments and return
//! [`TxRequest`]s or relayer request bodies for the wallet to send.
//!
//! Choices that are visible on-chain (for the notes being spent: their order,
//! the `N x M` shape, output order, note ciphertexts, routing data) match the
//! official SDK (`@0xbow/privacy-pools-v2-sdk@1.0.2`) so Kao users blend in;
//! which notes to spend is Kao's policy (`transact::select_inputs`). Where Kao is
//! deliberately stricter (fee caps, relay allowlists and code-hash pins,
//! reproducible signatures, refusing what could only revert) the item's docs
//! say so. Refusals are typed ([`FlowError`]) with the remedy, and keystore
//! and note statuses are computed from verified chain facts (the anchored
//! trees, the root-verified association set), not from log hints.
//!
//! **Deployment.** A proof-bearing flow (deposit, withdraw / transfer,
//! ragequit) works only where the deployment's verifiers embed the ceremony
//! keys this crate proves with. Gate each one with
//! [`Syncer::check_verifier`](crate::v2::Syncer::check_verifier)
//! ([`gates`]): it refuses every circuit on Sepolia v9, whose verifiers
//! predate the ceremony keys, with [`FlowError::VerifierKeyMismatch`]. The
//! local anvil harness (`validation/anvil-lifecycle-v2`) deploys
//! ceremony-key verifiers and runs the flows end to end against them, and
//! against an anvil fork of Sepolia v9 where only the 27 verifiers' code is
//! swapped for the ceremony verifiers.
//!
//! Modules:
//! - [`account`] — keystore registration (after the reproducible-signature
//!   check), revocable-key rotation, viewing key.
//! - [`asp`] — association-set data: parsing, root check, label membership.
//! - [`notes`] — per-note records, status, spendability and balances.
//! - [`transact`] — input selection, the SDK's `N x M` output plan, note
//!   ciphertexts, routing, and receipt checks for withdraw / transfer.
//! - [`deposit`] — deposits (native and ERC-20).
//! - [`payment`] — payment requests: making one, paying one, and finding
//!   the notes that pay it.
//! - [`ragequit`] — public exit of a note to its owner.
//! - [`relayer`] — relayer onboarding (relay allowlist, code-hash pin), wire
//!   types, quote validation, relay bodies and the `Relayed` receipt check.
//! - [`batch`] — withdrawing a token's whole balance in one `relayBatch`:
//!   the SDK's note partition and fee split, the batch quote, the relay body,
//!   the self-submitted transaction and the `RelayedBatch` receipt check.
//! - [`registration`] — registering and withdrawing in one relayed
//!   transaction (`registerAndRelay`), for an account with no gas: the
//!   authorization to sign, the predicted keystore tree, the relay body.
//! - [`stealth`] — withdrawing to an ERC-5564 stealth address
//!   (`relayAndAnnounce`): deriving the address from the recipient's
//!   meta-address, the announcement, the relay body, the receipt check.
//! - [`export`] — the SDK's account export (notes, sync cursor, payment
//!   requests), cleartext or passphrase-sealed, and importing a note received
//!   out of band.
//! - [`gates`] — capability and freshness checks before proving / sending,
//!   and revert decoding.
//! - [`journal`] — pending operations and reconciliation after a rescan.
//!
//! Not covered: receiving at a stealth address (scanning announcements and
//! deriving the stealth private key need the wallet's secp256k1 keys), the
//! FluidKey stealth scheme, swaps, reshield, yield and points.

mod types;

pub mod account;
pub mod asp;
pub mod batch;
pub mod deposit;
pub mod export;
pub mod gates;
pub mod journal;
pub mod notes;
pub mod payment;
pub mod ragequit;
pub mod registration;
pub mod relayer;
pub mod stealth;
pub mod transact;

pub use types::{
    FlowError, FlowResult, KeystoreStatus, NoteRecord, NoteStatus, TxRequest, ViewingKeyStatus,
};
