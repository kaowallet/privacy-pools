//! Keystore registration, revocable-key rotation and viewing-key status.
//!
//! An account is usable for spending once `P(owner, P(nullifyingKey),
//! P(0, revocableKey_n))` is a leaf of the `Keystore` tree. Registration
//! (`setAuthPolicy`) is **one-time per address, forever** — the contract's
//! `nullifyingKeys[account]` is write-once — and the keys depend only on the
//! `r` of the account's SecretDerivation signature, so the order of a safe
//! onboarding is:
//!
//! 1. [`check_signature_reproducible`]: sign the SecretDerivation payload twice
//!    and refuse unless the two signatures are identical and recover to the
//!    account (rule R-a: a non-deterministic signer would register keys it can
//!    never derive again, making every note of the address unspendable and
//!    un-ragequittable).
//! 2. Sync and verify the keystore tree (`Syncer::scan`, `verify_trees`), then
//!    [`keystore_status`] and [`viewing_key_status`]; settle `Unregistered`
//!    with [`confirm_keystore_status`] (the verified on-chain
//!    `nullifyingKeys(owner)`).
//! 3. [`check_registration_capacity`], [`plan_registration`]: `setAuthPolicy`,
//!    then — after its successful receipt — `setViewingKey`, both from the
//!    account (the SDK's two-transaction shape and order).
//!
//! Rotation ([`rotation_tx`]) replaces the leaf in place against the **exact
//! current** keystore root (no grace window). [`keystore_root_valid`] says
//! whether a prepared proof's keystore root is still accepted.
//!
//! Status here comes from the **verified** keystore tree, not from
//! `nullifyingKeys(owner) != 0` as in the SDK: a leaf of ours in a tree whose
//! root was anchored on-chain is proof of registration, the scan names no
//! account to the RPC, and a registration with another key family (which the
//! SDK reports as "registered") is detected as [`KeystoreStatus::ForeignKeys`]
//! once the verified tree (or the on-chain `nullifyingKeys(owner)`,
//! [`confirm_keystore_status`]) confirms it — never from a log hint alone.
//! Every function is pure and synchronous except the `Syncer` capability
//! probe, which reads code and storage through the wallet's provider.

use std::collections::HashMap;

use alloy::primitives::{Address as AlloyAddress, Signature, B256, U256};
use alloy::providers::Provider;
use alloy::sol_types::SolCall;

use super::{FlowError, FlowResult, KeystoreStatus, TxRequest, ViewingKeyStatus};
use crate::context::Address;
use crate::error::Error;
use crate::field::Field;
use crate::onchain::from_alloy_address;
use crate::tree::LeanImt;
use crate::v2::abi::{self, IKeystore};
use crate::v2::{
    keystore_capacity, note, secret_derivation_digest, ChainLogs, Event, Keys, KeystoreTree, Syncer,
};

/// The SDK's `DEFAULT_REVOCABLE_KEY_GAP_LIMIT`: how many revocable-key indices
/// (`0..20`) index recovery tries.
pub const DEFAULT_REVOCABLE_KEY_GAP: u64 = 20;

/// The largest `gap` [`keystore_status`] accepts (each index costs an HKDF
/// expansion and two Poseidon hashes).
pub const MAX_REVOCABLE_KEY_GAP: u64 = 4096;

/// How many distinct logged digests (newest first) and foreign nullifying-key
/// hashes [`keystore_status`] tries against the verified tree. An honest log
/// has one `AuthPolicySet` per account and one digest per rotation; these
/// only bound the hashing a lying log source can cause (hints beyond them are
/// ignored, which can only make the status `Unregistered`).
const MAX_HINTED_DIGESTS: usize = 64;
const MAX_HINTED_NULLIFYING_KEYS: usize = 4;

/// `Keystore.setAuthPolicyWithSig(address,uint256,uint256,uint256,bytes)`
/// (`0xe6c97c2b`), the selector relayed registration needs.
pub const SET_AUTH_POLICY_WITH_SIG_SELECTOR: [u8; 4] =
    IKeystore::setAuthPolicyWithSigCall::SELECTOR;

/// `eip712Domain()` (`0x84b0196e`, EIP-5267).
pub const EIP712_DOMAIN_SELECTOR: [u8; 4] = IEip712Domain::eip712DomainCall::SELECTOR;

/// The EIP-1967 implementation slot,
/// `bytes32(uint256(keccak256("eip1967.proxy.implementation")) - 1)`.
pub const EIP1967_IMPLEMENTATION_SLOT: B256 =
    alloy::primitives::b256!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc");

/// The EIP-712 domain name and version the `Keystore` signs `SetAuthPolicy`
/// under (`Keystore.sol` `__EIP712_init`); what `v2::SetAuthPolicy::digest`
/// hashes.
const KEYSTORE_EIP712_NAME: &str = "PrivacyPoolsKeystore";
const KEYSTORE_EIP712_VERSION: &str = "1";
/// EIP-5267 `fields`: name, version, chainId, verifyingContract.
const KEYSTORE_EIP712_FIELDS: u8 = 0x0f;

alloy::sol! {
    /// EIP-5267 (`EIP712Upgradeable.eip712Domain`).
    #[sol(rpc)]
    interface IEip712Domain {
        function eip712Domain() external view returns (bytes1 fields, string name, string version, uint256 chainId, address verifyingContract, bytes32 salt, uint256[] extensions);
    }
}

// --- R-a: reproducible SecretDerivation signature -----------------------------------

/// Kao rule R-a: two signatures of the SecretDerivation digest
/// ([`secret_derivation_digest`]`(signer)`) must be **byte-identical**
/// (a deterministic, RFC 6979 signer) and recover to `signer`; else
/// registration would brick the account.
///
/// Why: `v2::Keys` depend only on the signature's `r` and the signer
/// address, and registration is write-once. A signer that randomizes `k`
/// (some hardware wallets, MPC or smart-contract accounts) produces a
/// different key family on every signature, so the registered nullifying key
/// could never be derived again and every note of the address would be lost.
/// A signature that does not recover to `signer` (an ERC-1271 / contract
/// wallet, a wrong account selected in the wallet, a different payload)
/// derives keys for nobody the wallet can reproduce either.
///
/// Call it before the first registration (and before trusting a re-derived
/// key family on a new device). Each signature must also be well formed as
/// `Keys::from_signature` requires (65 bytes `r ‖ s ‖ v`, `r, s ∈ [1, n)`,
/// `v ∈ {0, 1, 27, 28}`); high-`s` recovers as `ecrecover` does.
///
/// **SDK divergence (stricter):** the SDK performs no such check (none in
/// `KeystoreManager`, `PoolSessionKeystore` or the sample apps). Comparing
/// the full 65 bytes (not only `r`) also rejects a wallet that re-encodes
/// `s`/`v` between calls, which no deterministic signer does.
pub fn check_signature_reproducible(
    first: &[u8],
    second: &[u8],
    signer: Address,
) -> FlowResult<()> {
    for (which, sig) in [("first", first), ("second", second)] {
        Keys::from_signature(sig, signer, 0).map_err(|e| {
            let reason = match e {
                Error::Input(m) => m,
                other => other.to_string(),
            };
            FlowError::Invalid(format!("{which} SecretDerivation signature: {reason}"))
        })?;
    }
    if first != second {
        return Err(FlowError::Invalid(
            "the wallet produced two different SecretDerivation signatures: it is not a \
             deterministic (RFC 6979) signer, so keys registered from either one could never \
             be derived again — do not register this account with this wallet"
                .into(),
        ));
    }
    let digest = B256::from(secret_derivation_digest(signer));
    let recovered = Signature::from_raw(first)
        .and_then(|s| s.recover_address_from_prehash(&digest))
        .map_err(|e| FlowError::Invalid(format!("SecretDerivation signature: {e}")))?;
    if from_alloy_address(recovered) != signer {
        return Err(FlowError::Invalid(format!(
            "the SecretDerivation signature recovers to {}, not to the account {} \
             (wrong account, wrong payload or a contract wallet): keys derived from it are \
             not the account's",
            from_alloy_address(recovered).to_checksum(),
            signer.to_checksum()
        )));
    }
    Ok(())
}

// --- status ----------------------------------------------------------------------

/// The account's keystore registration, judged against the **verified**
/// keystore tree (rebuilt from logs with every event root checked and its
/// final root anchored by `Syncer::verify_trees`).
///
/// Every verdict but `Unregistered` is the account's leaf in `tree` (the
/// contract keeps at most one per account, and every leaf of an account
/// carries its `nullifyingKeys[owner]`); log hints only say which leaves to
/// look for. In one pass over the leaves:
///
/// 1. `Registered { index, position }`: the leaf of `keys` at revocable-key
///    index `index` is at array `position`, for any `index` in `0..gap`,
///    `keys`'s own index `n` and `n + 1` (a rotation that landed before the
///    wallet committed it, see [`rotation_tx`]). If `index` differs from
///    `keys.revocable_key_index()`, continue with
///    `keys.with_revocable_key_index(index)` (and persist it): the flows
///    refuse the stale keys with [`FlowError::StaleKeyIndex`] (see
///    [`keystore_leaf_position`]).
/// 2. `IndexBeyondGap`: the leaf is `P(owner, our nullifying-key hash, d)`
///    for a digest `d` the account's `AuthPolicySet` / `AuthPolicyUpdated`
///    logs name — registered with these keys at an index outside the search:
///    widen `gap`.
/// 3. `ForeignKeys { nullifying_key_hash: Some(h) }`: the leaf is
///    `P(owner, h, d)` for a logged `AuthPolicySet` hash `h` that is not ours
///    and a logged digest `d`; these keys can never be registered for this
///    address.
/// 4. `Unregistered` otherwise: the tree holds no leaf the search and the
///    hints point to. That is *not* proof that the address never registered
///    (a log source can withhold or garble the hints, and a foreign
///    registration known only from an `AuthPolicyUpdated`, which carries no
///    nullifying-key hash, cannot be checked): settle it with
///    [`confirm_keystore_status`] before registering.
///
/// This function never returns `ForeignKeys { nullifying_key_hash: None }`.
/// Two matching leaves (impossible on-chain) are a corrupt-tree error.
///
/// **Trust.** Every verdict but `Unregistered` is as trustworthy as `tree`:
/// a hint the tree does not confirm is ignored (no root covers the
/// `AuthPolicy*` events), so a lying log source can make a registered account
/// look `Unregistered` (a `setAuthPolicy` then reverts with
/// `Keystore_AuthPolicyAlreadySet`, which the preflight `eth_call` catches,
/// and [`confirm_keystore_status`] settles it) but never makes an account
/// look `ForeignKeys` or `IndexBeyondGap`, and never yields a spend with wrong
/// keys. `logs` should cover the account's registration and rotations (a scan
/// from the deployment block, as `Syncer::scan` does); with incremental logs
/// a registration outside them shows as `Unregistered` too.
///
/// `gap` is the SDK's `gapLimit` (use [`DEFAULT_REVOCABLE_KEY_GAP`]); at most
/// [`MAX_REVOCABLE_KEY_GAP`].
///
/// **SDK divergences:** the SDK reports "registered" for any
/// `nullifyingKeys(owner) != 0` (foreign key families included, critique
/// X4 / spec C12) and recovers the index from the latest logged digest over
/// `0..gap` only; Kao answers from the verified tree, names no account to the
/// RPC, and also checks `keys`'s own (persisted) index and the next one, so
/// an account rotated past the gap is still found.
pub fn keystore_status(
    keys: &Keys,
    owner: Address,
    tree: &KeystoreTree,
    logs: &ChainLogs,
    gap: u64,
) -> FlowResult<KeystoreStatus> {
    if gap > MAX_REVOCABLE_KEY_GAP {
        return Err(FlowError::Invalid(format!(
            "revocable-key gap {gap} exceeds {MAX_REVOCABLE_KEY_GAP}"
        )));
    }
    let nkh = keys.nullifying_key_hash()?;
    let n = keys.revocable_key_index();
    let mut candidates = HashMap::new();
    own_candidates(
        &mut candidates,
        keys,
        owner,
        (0..gap).chain([n]).chain(n.checked_add(1)),
    )?;
    // Leaves the hints point to. `or_insert`: a hinted digest that is one of
    // ours above stays `Own`.
    let (digests, foreign) = auth_policy_hints(logs, owner, nkh);
    for &digest in &digests {
        candidates
            .entry(note::keystore_leaf(owner, nkh, digest)?)
            .or_insert(Candidate::OwnHinted);
        for &h in &foreign {
            candidates
                .entry(note::keystore_leaf(owner, h, digest)?)
                .or_insert(Candidate::Foreign(h));
        }
    }
    Ok(match find_account_leaf(tree.tree(), &candidates)? {
        Some((Candidate::Own(index), position)) => KeystoreStatus::Registered { index, position },
        Some((Candidate::OwnHinted, _)) => KeystoreStatus::IndexBeyondGap,
        Some((Candidate::Foreign(h), _)) => KeystoreStatus::ForeignKeys {
            nullifying_key_hash: Some(h),
        },
        None => KeystoreStatus::Unregistered,
    })
}

/// Settle a [`keystore_status`] verdict with the account's on-chain
/// `Keystore.nullifyingKeys(owner)` (`Syncer::nullifying_key_hash`; `None`
/// or zero when unset) — the read critique X4 keeps for telling foreign keys
/// from an index beyond the gap when the tree has no leaf of ours:
///
/// - `Unregistered` + unset → `Unregistered` (now final: registration is
///   write-once, so nobody registered this address up to the read's block);
/// - `Unregistered` + our hash → `IndexBeyondGap` (rescan if the tree's head
///   is older than the read, then widen the gap);
/// - `Unregistered` or `ForeignKeys { None }` + another hash →
///   `ForeignKeys { Some(hash) }`;
/// - a verdict from the tree (`Registered`, `IndexBeyondGap`,
///   `ForeignKeys { Some(h) }`) comes back unchanged when the read agrees
///   (our hash, our hash, `h`).
///
/// Any other combination contradicts the verified tree (a registration never
/// disappears and its hash never changes) and is an error: the read is from
/// another chain or keystore, from a block before the tree's head, or the
/// provider lied.
///
/// **Trust.** Read `onchain` through the **verifying** provider at or after
/// the tree's verified head: the verdicts it adds (`ForeignKeys` refuses
/// registration for good) are as trustworthy as that read. **Privacy:** the
/// call names the account to the RPC; make it when acting on `Unregistered`
/// (before registering, whose preflight `eth_call` and transaction name the
/// account anyway), not on every scan.
///
/// **SDK divergence:** the SDK reads `nullifyingKeys(owner) != 0` alone and
/// calls any non-zero value "registered".
pub fn confirm_keystore_status(
    status: KeystoreStatus,
    keys: &Keys,
    onchain_nullifying_key_hash: Option<Field>,
) -> FlowResult<KeystoreStatus> {
    let nkh = keys.nullifying_key_hash()?;
    let onchain = onchain_nullifying_key_hash.filter(|h| *h != Field::ZERO);
    let settled = match (status, onchain) {
        (KeystoreStatus::Unregistered, None) => Some(status),
        (KeystoreStatus::Unregistered, Some(h)) if h == nkh => Some(KeystoreStatus::IndexBeyondGap),
        (
            KeystoreStatus::Unregistered
            | KeystoreStatus::ForeignKeys {
                nullifying_key_hash: None,
            },
            Some(h),
        ) if h != nkh => Some(KeystoreStatus::ForeignKeys {
            nullifying_key_hash: Some(h),
        }),
        (KeystoreStatus::Registered { .. } | KeystoreStatus::IndexBeyondGap, Some(h))
            if h == nkh =>
        {
            Some(status)
        }
        (
            KeystoreStatus::ForeignKeys {
                nullifying_key_hash: Some(x),
            },
            Some(h),
        ) if x == h => Some(status),
        _ => None,
    };
    settled.ok_or_else(|| {
        FlowError::Crate(Error::Chain(format!(
            "keystore status {status:?} contradicts the on-chain nullifyingKeys(owner) = {} \
             (another chain or keystore, a read older than the verified tree, or a lying \
             provider)",
            onchain.map_or_else(|| "0".to_string(), |h| h.to_decimal())
        )))
    })
}

/// What a keystore leaf of the account would prove.
#[derive(Clone, Copy, Debug)]
enum Candidate {
    /// Our leaf at this revocable-key index.
    Own(u64),
    /// Our nullifying-key hash with a logged digest outside the search.
    OwnHinted,
    /// A logged foreign nullifying-key hash with a logged digest.
    Foreign(Field),
}

/// Add `keys`'s leaf at each revocable-key index of `indices`.
fn own_candidates(
    candidates: &mut HashMap<Field, Candidate>,
    keys: &Keys,
    owner: Address,
    indices: impl IntoIterator<Item = u64>,
) -> FlowResult<()> {
    let nkh = keys.nullifying_key_hash()?;
    for index in indices {
        let digest = keys.with_revocable_key_index(index).auth_digest()?;
        candidates.insert(
            note::keystore_leaf(owner, nkh, digest)?,
            Candidate::Own(index),
        );
    }
    Ok(())
}

/// The account's logged digests (`AuthPolicySet` and `AuthPolicyUpdated`) and
/// `AuthPolicySet` nullifying-key hashes other than `own_nkh`, distinct,
/// newest first, capped — unverified hints, for [`keystore_status`] to check
/// against the tree.
fn auth_policy_hints(logs: &ChainLogs, owner: Address, own_nkh: Field) -> (Vec<Field>, Vec<Field>) {
    let mut digests = Vec::new();
    let mut foreign = Vec::new();
    for e in logs.events().iter().rev() {
        let Event::AuthPolicy {
            account,
            auth_digest,
            nullifying_key_hash,
        } = &e.event
        else {
            continue;
        };
        if *account != owner {
            continue;
        }
        if digests.len() < MAX_HINTED_DIGESTS && !digests.contains(auth_digest) {
            digests.push(*auth_digest);
        }
        if let Some(h) = nullifying_key_hash {
            if *h != own_nkh && foreign.len() < MAX_HINTED_NULLIFYING_KEYS && !foreign.contains(h) {
                foreign.push(*h);
            }
        }
        if digests.len() == MAX_HINTED_DIGESTS && foreign.len() == MAX_HINTED_NULLIFYING_KEYS {
            break;
        }
    }
    (digests, foreign)
}

/// The one leaf of `tree` among `candidates` (all leaves of one account), in
/// one pass over the verified leaves. Two matches are impossible on-chain
/// (one leaf per account: `setAuthPolicy` is write-once and
/// `updateAuthPolicy` replaces in place), so they mean a corrupt tree.
fn find_account_leaf(
    tree: &LeanImt,
    candidates: &HashMap<Field, Candidate>,
) -> FlowResult<Option<(Candidate, usize)>> {
    let mut found: Option<(Candidate, usize)> = None;
    for (position, leaf) in tree.leaves().iter().enumerate() {
        if let Some(&candidate) = candidates.get(leaf) {
            if let Some((other, at)) = found {
                return Err(FlowError::Crate(Error::Chain(format!(
                    "the keystore tree holds two leaves of one account ({other:?} at {at}, \
                     {candidate:?} at {position}; impossible on-chain: the tree is corrupt)"
                ))));
            }
            found = Some((candidate, position));
        }
    }
    Ok(found)
}

/// The position of `keys`'s keystore leaf for `owner` in `keystore`: the one
/// registration check every flow that proves or rotates with `keys` runs
/// ([`rotation_tx`], `transact::transact_inputs`,
/// `ragequit::prepare_ragequit`), so all three give the same remedy for the
/// same state.
///
/// `keystore` is the verified keystore tree (`KeystoreTree::tree`), or the
/// tree `KeystoreTree::with_pending_registration` predicts for
/// `registerAndRelay`.
///
/// Errors, only when the leaf of `keys` (at `n = keys.revocable_key_index()`)
/// is absent:
/// - [`FlowError::StaleKeyIndex`]` { keys: n, registered: k }` when the
///   account's leaf for these keys at another revocable-key index `k` (any of
///   `0..`[`DEFAULT_REVOCABLE_KEY_GAP`], or `n + 1`) is in `keystore`: a
///   rotation landed that the wallet has not committed (the crash window of
///   keystore.md V:C7), or the wallet's index is behind. Continue with
///   `keys.with_revocable_key_index(k)` and persist it. (The SDK says
///   `CurrentLeafNotFound`.)
/// - [`FlowError::NotRegistered`] when no leaf of these keys is in
///   `keystore` at any of those indices: unregistered, foreign keys, or
///   registered at an index outside the search ([`keystore_status`] with a
///   wider gap tells these apart).
///
/// The search derives `gap + 1` leaves and runs only when the leaf is
/// missing. Two leaves of one account are a corrupt-tree error, as in
/// [`keystore_status`].
pub fn keystore_leaf_position(
    keys: &Keys,
    owner: Address,
    keystore: &LeanImt,
) -> FlowResult<usize> {
    let leaf = keys.keystore_leaf(owner)?;
    if let Some(position) = keystore.leaves().iter().position(|&l| l == leaf) {
        return Ok(position);
    }
    let n = keys.revocable_key_index();
    let mut candidates = HashMap::new();
    own_candidates(
        &mut candidates,
        keys,
        owner,
        (0..DEFAULT_REVOCABLE_KEY_GAP).chain(n.checked_add(1)),
    )?;
    match find_account_leaf(keystore, &candidates)? {
        Some((Candidate::Own(registered), _)) => Err(FlowError::StaleKeyIndex {
            keys: n,
            registered,
        }),
        _ => Err(FlowError::NotRegistered),
    }
}

/// The account's published viewing key (`Keystore.viewingKeys(owner)`, `None`
/// or zero when unset) compared with ours.
///
/// Read `onchain` through the verifying provider (`Syncer::viewing_key`); the
/// log hint `ChainLogs::viewing_key` is unverified. Own discovery, change
/// notes and own deposits always use the locally derived key; the published
/// one only decides what *other* senders encrypt to.
pub fn viewing_key_status(keys: &Keys, onchain: Option<[u8; 32]>) -> ViewingKeyStatus {
    match onchain {
        Some(k) if k == [0; 32] => ViewingKeyStatus::Unset,
        None => ViewingKeyStatus::Unset,
        Some(k) if k == keys.viewing_public_key() => ViewingKeyStatus::Matches,
        Some(k) => ViewingKeyStatus::Other(k),
    }
}

// --- registration ------------------------------------------------------------------

/// Ordered txs, all `to: keystore, value: 0`, sent from the account:
/// `setAuthPolicy(authDigest, nullifyingKeyHash)` (if `Unregistered`, with
/// `keys` at their current revocable-key index), then
/// `setViewingKey(viewingPublicKey)` (if `Unset`). Errors on `ForeignKeys`
/// ([`FlowError::ForeignKeys`]) / `IndexBeyondGap` ([`FlowError::Invalid`]:
/// widen the gap first); never overwrites [`ViewingKeyStatus::Other`].
///
/// Send the second only after the first's **successful receipt** (the SDK's
/// `executeRegisterKeystore` order): setting the viewing key before or in the
/// same transaction as the registration is a wallet fingerprint. Before
/// sending, check [`check_registration_capacity`], preflight with `eth_call`
/// from the account, and afterwards rescan and expect `Registered` and
/// `Matches`. An empty plan means nothing is left to do.
///
/// Trust: `status` and `viewing` come from [`keystore_status`] /
/// [`viewing_key_status`] over verified reads; settle an `Unregistered`
/// status with [`confirm_keystore_status`] (the verified on-chain
/// `nullifyingKeys(owner)`) before planning, since the tree alone cannot
/// rule out a registration whose log hints were withheld.
///
/// **SDK divergences:** the SDK (`prepareRegisterKeystore`) treats any
/// registered nullifying-key hash as "already registered": for a foreign key
/// family it returns nothing, or — with the viewing key unset — emits
/// `setViewingKey` and publishes this key family's viewing key on an address
/// whose spend authority belongs to another (spec C12). Kao refuses both.
/// With a viewing key `Other(k)` the SDK and Kao both skip `setViewingKey`;
/// show `k` to the user (overwriting it would redirect other senders' notes).
/// The SDK's `includeViewingKey: false` is not offered (the SDK default, and
/// 98% of live registrations, include it); drop the second tx to emulate it.
pub fn plan_registration(
    keys: &Keys,
    keystore: AlloyAddress,
    status: KeystoreStatus,
    viewing: ViewingKeyStatus,
) -> FlowResult<Vec<TxRequest>> {
    let mut txs = Vec::with_capacity(2);
    match status {
        KeystoreStatus::ForeignKeys { .. } => return Err(FlowError::ForeignKeys),
        KeystoreStatus::IndexBeyondGap => {
            return Err(FlowError::Invalid(
                "the account is registered with these keys at a revocable-key index beyond \
                 the gap: find the index (a larger gap) before planning"
                    .into(),
            ))
        }
        KeystoreStatus::Unregistered => txs.push(keystore_tx(
            keystore,
            abi::set_auth_policy_calldata(keys.auth_digest()?, keys.nullifying_key_hash()?),
        )),
        KeystoreStatus::Registered { .. } => {}
    }
    if viewing == ViewingKeyStatus::Unset {
        txs.push(keystore_tx(
            keystore,
            abi::set_viewing_key_calldata(&keys.viewing_public_key()),
        ));
    }
    Ok(txs)
}

/// Can one more account register? `Keystore_KeystoreTreeFull` reverts at
/// `maxKeystoreTreeSize` (read it on-chain each session; governance can
/// change it), and the circuits cap the tree at
/// 2^[`KEYSTORE_MAX_DEPTH`](crate::v2::KEYSTORE_MAX_DEPTH) leaves even if
/// governance raises the contract limit — a leaf beyond it could never spend
/// or ragequit. The cap is [`v2::keystore_capacity`](keystore_capacity), the
/// one rule every capacity check uses.
///
/// **SDK divergence (stricter):** the SDK checks neither.
pub fn check_registration_capacity(
    tree: &KeystoreTree,
    max_keystore_tree_size: u64,
) -> FlowResult<()> {
    let cap = keystore_capacity(max_keystore_tree_size);
    let size = tree.size() as u64;
    if size >= cap {
        return Err(FlowError::Invalid(format!(
            "the keystore tree is full ({size} of {cap} usable leaves): registration would \
             revert or produce an unusable leaf"
        )));
    }
    Ok(())
}

/// How many keystore leaves usable accounts can occupy: exactly
/// [`v2::keystore_capacity`](keystore_capacity) (`min(maxKeystoreTreeSize,
/// 2^18)`), the single capacity rule, which this delegates to. The limit
/// [`check_registration_capacity`] enforces; `cap - tree.size()` is how many
/// registrations remain.
///
/// Trust: as trustworthy as the `maxKeystoreTreeSize()` read.
#[deprecated(note = "use `privacy_pools::v2::keystore_capacity`, the single capacity rule")]
pub fn usable_keystore_capacity(max_keystore_tree_size: u64) -> u64 {
    keystore_capacity(max_keystore_tree_size)
}

/// `setViewingKey(bytes32(0))`: stop receiving discoverable notes (senders
/// then fail or fall back to out-of-band delivery). Own discovery is
/// unaffected. Offer it only as an explicit user action: the SDK never sends
/// it and no live account has done so, so it is a unique on-chain mark.
/// Re-enable with [`plan_registration`] (status `Unset`).
pub fn disable_viewing_key_tx(keystore: AlloyAddress) -> TxRequest {
    keystore_tx(keystore, abi::set_viewing_key_calldata(&[0; 32]))
}

// --- rotation ----------------------------------------------------------------------

/// `updateAuthPolicy` n → n+1 against the verified tree; returns the tx (sent
/// by `owner`) and the next `Keys` (index `n + 1`, checked).
///
/// The siblings are the leaf's LeanIMT (zk-kit compressed) path, zero-padded
/// to 18 exactly as the SDK (`buildUpdateAuthPolicyCalldata`); the contract
/// checks them against its **current** root, so build this from a tree
/// verified at the latest head immediately before signing (any keystore
/// insert or update in between reverts it with `WrongSiblingNodes` —
/// retryable: rebuild and resend, possibly caused by a third party).
///
/// Persist `{n → n+1, tx}` before broadcasting and switch to the returned
/// keys only once a rescan shows their leaf in the verified tree
/// ([`keystore_status`] finds whichever of `leaf_n` / `leaf_{n+1}` is there).
/// The old key can still spend through pre-rotation roots for
/// `keystoreRootLiveness` after inclusion.
///
/// Errors:
/// - [`FlowError::Invalid`] at index `u64::MAX` (no next index), before
///   anything else.
/// - The registration check [`keystore_leaf_position`] (shared with
///   `transact::transact_inputs` and `ragequit::prepare_ragequit`):
///   [`FlowError::StaleKeyIndex`]` { keys: n, registered }` when `keys`'s
///   leaf is not in `tree` but the account's leaf at another index in
///   `0..`[`DEFAULT_REVOCABLE_KEY_GAP`] or `n + 1` is (a rotation landed that
///   the wallet has not committed — the SDK's `CurrentLeafNotFound`):
///   continue with the keys at `registered` and rotate from there;
///   [`FlowError::NotRegistered`] when no leaf of these keys is in `tree` at
///   any of those indices (unregistered, foreign keys, or registered at an
///   index outside them — [`keystore_status`] with a wider gap tells these
///   apart). The SDK says `KeystoreNotRegistered` when `nullifyingKeys` is
///   zero and `CurrentLeafNotFound` otherwise; Kao reads no account state.
pub fn rotation_tx(
    keys: &Keys,
    owner: Address,
    tree: &KeystoreTree,
    keystore: AlloyAddress,
) -> FlowResult<(TxRequest, Keys)> {
    let n = keys.revocable_key_index();
    let next_index = n.checked_add(1).ok_or_else(|| {
        FlowError::Invalid("the revocable-key index cannot be rotated past u64::MAX".into())
    })?;
    let next = keys.with_revocable_key_index(next_index);
    // Registered at another index is not "not registered" (the crash window
    // of keystore.md V:C7: the rotation landed, `n + 1` was not committed).
    keystore_leaf_position(keys, owner, tree.tree())?;
    let tx = update_auth_policy_tx(
        owner,
        keys.nullifying_key_hash()?,
        keys.auth_digest()?,
        next.auth_digest()?,
        tree,
        keystore,
    )?;
    Ok((tx, next))
}

/// `updateAuthPolicy(old, new, siblings)` for `owner`'s leaf
/// `P(owner, nullifying_key_hash, old)` in `tree`: the digest-level core of
/// [`rotation_tx`], for rebuilding the siblings of an already-prepared
/// rotation against a newer tree (the SDK's `executeRotateRevocableKey`
/// re-derives them from the calldata's digests the same way).
///
/// Errors: [`FlowError::Invalid`] if `new == old` or the new leaf is already
/// in `tree` (checked first: with the old leaf gone the rotation has landed,
/// so continue with the new digest; with both present the contract would
/// revert `LeafAlreadyExists`); [`FlowError::NotRegistered`] if the old leaf
/// is not in `tree`.
pub fn update_auth_policy_tx(
    owner: Address,
    nullifying_key_hash: Field,
    old_auth_digest: Field,
    new_auth_digest: Field,
    tree: &KeystoreTree,
    keystore: AlloyAddress,
) -> FlowResult<TxRequest> {
    if old_auth_digest == new_auth_digest {
        return Err(FlowError::Invalid(
            "the new authorizer digest equals the old one".into(),
        ));
    }
    let old_leaf = note::keystore_leaf(owner, nullifying_key_hash, old_auth_digest)?;
    let new_leaf = note::keystore_leaf(owner, nullifying_key_hash, new_auth_digest)?;
    if tree.position(new_leaf).is_some() {
        return Err(FlowError::Invalid(
            "the rotated keystore leaf is already in the tree (the rotation landed: continue \
             with the new digest; with the old leaf still there the contract would revert \
             LeafAlreadyExists)"
                .into(),
        ));
    }
    let position = tree.position(old_leaf).ok_or(FlowError::NotRegistered)?;
    let proof = tree.tree().generate_proof(position)?;
    Ok(keystore_tx(
        keystore,
        abi::update_auth_policy_calldata(old_auth_digest, new_auth_digest, &proof.siblings)?,
    ))
}

// --- root validity -------------------------------------------------------------------

/// Root validity for a prepared proof (its `keystoreRoot` public signal):
/// the current root of `tree`, or superseded with `valid_until > now_s` —
/// `Keystore.isKnownRoot` (`root != 0 && (root == currentRoot || now <
/// previousRoots[root])`).
///
/// Pass `tree` and `logs` from the same verified scan, and as `now_s` the time
/// the transaction is expected to be **included** (head timestamp plus a
/// margin), not when it is signed. The `RootSuperseded` validity comes from
/// logs (a hint: `ChainLogs::keystore_root_valid_until`); before submitting,
/// `Syncer::is_known_keystore_root` gives the on-chain answer.
///
/// **SDK divergence:** the SDK runs no keystore-root preflight (a stale proof
/// reverts with `PoolVault_UnknownKeystoreRoot`).
pub fn keystore_root_valid(root: Field, tree: &KeystoreTree, logs: &ChainLogs, now_s: u64) -> bool {
    root != Field::ZERO
        && (tree.root() == Some(root)
            || logs
                .keystore_root_valid_until(root)
                .is_some_and(|valid_until| now_s < valid_until))
}

// --- capability ----------------------------------------------------------------------

/// Does runtime `code` dispatch `selector`? True only for a Solidity
/// dispatcher entry — `PUSH<k> selector` (leading zero bytes dropped)
/// immediately followed by `EQ`, or by one `DUPn` then `EQ` — found by
/// walking the opcodes (push data skipped). A selector that only appears as
/// data, e.g. in an outgoing call (`PUSH32 selector‖0…`, as the relay calls
/// `setAuthPolicyWithSig`), does not count.
pub fn code_has_selector(code: &[u8], selector: [u8; 4]) -> bool {
    let start = selector.iter().position(|&b| b != 0).unwrap_or(4);
    let wanted = &selector[start..];
    if wanted.is_empty() {
        return false;
    }
    let is_eq_next = |at: usize| match code.get(at) {
        Some(0x14) => true,
        Some(0x80..=0x8f) => code.get(at + 1) == Some(&0x14),
        _ => false,
    };
    let mut i = 0;
    while i < code.len() {
        let op = code[i];
        if (0x60..=0x7f).contains(&op) {
            let n = usize::from(op - 0x5f);
            let end = i + 1 + n;
            if n == wanted.len() && code.get(i + 1..end) == Some(wanted) && is_eq_next(end) {
                return true;
            }
            i = end;
        } else {
            i += 1;
        }
    }
    false
}

impl Syncer {
    /// Is `setAuthPolicyWithSig` deployed behind the keystore proxy (EIP-1967
    /// impl code has the selector)? Reads the implementation slot of
    /// `deployment.keystore` (the keystore's own code when the slot is empty,
    /// i.e. not a proxy) and checks its dispatcher with [`code_has_selector`].
    ///
    /// `false` means only direct `setAuthPolicy` from the account works
    /// (Sepolia v9: the Keystore implementation lacks it, so
    /// `PrivacyPoolRelay.registerAndRelay` reverts there even though the relay
    /// has it — critique X2). The Keystore is UUPS, so re-check each session.
    /// `true` is necessary, not sufficient: also require
    /// [`Syncer::keystore_eip712_domain_ok`] before asking the user to sign a
    /// `SetAuthPolicy`. Read through the verifying provider (code and storage
    /// are provable).
    pub async fn keystore_supports_relayed_registration<P: Provider>(
        &self,
        provider: &P,
    ) -> crate::Result<bool> {
        let code = self.keystore_implementation_code(provider).await?;
        Ok(code_has_selector(&code, SET_AUTH_POLICY_WITH_SIG_SELECTOR))
    }

    /// Is the keystore's EIP-712 domain the one `v2::SetAuthPolicy::digest`
    /// signs under: `eip712Domain()` (EIP-5267) returns fields `0x0f`, name
    /// `"PrivacyPoolsKeystore"`, version `"1"`, `deployment.chain_id` and the
    /// keystore proxy address? An upgraded proxy whose
    /// `initializeEIP712()` never ran has an empty name and version, and every
    /// `SetAuthPolicy` signature would fail `Keystore_InvalidSignature`.
    /// `false` (without an `eth_call`) when the implementation has no
    /// `eip712Domain`.
    pub async fn keystore_eip712_domain_ok<P: Provider>(
        &self,
        provider: &P,
    ) -> crate::Result<bool> {
        let code = self.keystore_implementation_code(provider).await?;
        if !code_has_selector(&code, EIP712_DOMAIN_SELECTOR) {
            return Ok(false);
        }
        let keystore = self.deployment.keystore;
        let d = IEip712Domain::new(keystore, provider)
            .eip712Domain()
            .call()
            .await
            .map_err(|e| Error::Chain(format!("Keystore.eip712Domain: {e}")))?;
        Ok(d.fields.0 == [KEYSTORE_EIP712_FIELDS]
            && d.name == KEYSTORE_EIP712_NAME
            && d.version == KEYSTORE_EIP712_VERSION
            && d.chainId == U256::from(self.deployment.chain_id)
            && d.verifyingContract == keystore)
    }

    /// Runtime code of the keystore's EIP-1967 implementation (or of the
    /// keystore itself when the slot is empty).
    async fn keystore_implementation_code<P: Provider>(
        &self,
        provider: &P,
    ) -> crate::Result<alloy::primitives::Bytes> {
        let keystore = self.deployment.keystore;
        let slot = provider
            .get_storage_at(keystore, U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0))
            .await
            .map_err(|e| Error::Chain(format!("Keystore EIP-1967 slot: {e}")))?;
        let word = B256::from(slot);
        if word.0[..12] != [0; 12] {
            return Err(Error::Chain(format!(
                "Keystore EIP-1967 implementation slot holds no address: {word}"
            )));
        }
        let implementation = AlloyAddress::from_word(word);
        let target = if implementation.is_zero() {
            keystore
        } else {
            implementation
        };
        provider
            .get_code_at(target)
            .await
            .map_err(|e| Error::Chain(format!("eth_getCode {target}: {e}")))
    }
}

fn keystore_tx(keystore: AlloyAddress, data: alloy::primitives::Bytes) -> TxRequest {
    TxRequest {
        to: keystore,
        value: U256::ZERO,
        data,
    }
}
