//! Association-set (ASP) data: strict leaf parsing, root check, label
//! membership and proofs, and the shape of the wallet's requests to the ASP.
//!
//! The association set is a LeanIMT over `P(label)` leaves. A transact proves
//! every input's `P(label)` against `associationSetRoot`, and `PoolVault`
//! accepts the proof only if that root **equals**
//! `ASPRegistry.latestASPRoot()` at execution (there is no root history). The
//! chain stores only the root; the leaves come from the ASP service (HTTP) or
//! IPFS, so they are untrusted until rebuilt and compared.
//!
//! **Flow** (asp.md §4.2 A, C):
//! 1. wallet: `root = Syncer::latest_asp_root(..)` (`None` → the registry is
//!    empty: no private spend, only ragequit);
//! 2. wallet: `GET` [`AspService::leaves_url`] with
//!    [`AspService::leaves_request_headers`];
//! 3. [`parse_leaves`] (strict) → [`AssociationSet::build`]; if
//!    [`UnverifiedSet::matches`] fails for `root`, re-read the root **once**
//!    and test the same build again (the SDK's one forced refresh,
//!    `ASPClient.ts:143-155`); then [`UnverifiedSet::verify`] against the
//!    root that matched, or give up;
//! 4. before proving a spend, [`AssociationSet::require_label`] for every
//!    input (the SDK only fails late, at witness time), and re-read
//!    `latestASPRoot` right before broadcast: any change means a new proof.
//!
//! **What a root match proves.** That every leaf *in* the list is in the
//! on-chain set: its Merkle proof verifies against `latestASPRoot`. It does
//! **not** prove the list is whole. A LeanIMT hashes leaves and inner nodes
//! the same way and promotes a lone right-hand node unchanged, and the chain
//! stores no leaf count, so a server can replace any right-hand run of
//! leaves by the inner nodes above them — down to the root alone as a
//! one-"leaf" list — and still rebuild the exact root. Inclusion is
//! therefore verified, absence is not: a label missing from a root-matched
//! list may have been approved all along. [`AssociationSet::is_complete`]
//! says whether absence can be believed (the list was authenticated by the
//! on-chain IPFS CID, [`AssociationSet::verify_ipfs`], or the wallet chose
//! to trust its source, [`AssociationSet::assume_complete`]);
//! [`AssociationSet::label_approval`] is the three-way answer note statuses
//! use.
//!
//! **Privacy.** Fetch only the whole set (never per-label status in flows:
//! that names the wallet's deposits to the ASP), pin the ASP public key so a
//! deposit makes no ASP request, and never call `/association-set/root` (the
//! on-chain root is authoritative). See [`AspService`].
//!
//! **SDK divergences** (all fail-closed, none visible on-chain):
//! - leaves must be canonical decimal or `0x`-hex strings below the field
//!   modulus; the SDK takes anything `BigInt()` parses (`" 123 "`, `"+1"`,
//!   `"0b101"`, `""` → 0, JSON numbers, values ≥ p reduced by Poseidon);
//! - an empty set is never accepted (the registry cannot publish root 0);
//! - a label absent from a root-matched list is "unknown", not "rejected",
//!   unless the list is complete (see above; the SDK treats every
//!   root-matched list as the whole set);
//! - IPFS: only raw / json codec CIDv1 are accepted, and the CID is parsed
//!   before anything is fetched (the SDK accepts any codec whose digest
//!   matches the bytes and fetches the placeholder CID first).

use std::collections::HashMap;
use std::fmt;

use alloy::primitives::Address as AlloyAddress;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::types::{FlowError, FlowResult};
use crate::field::Field;
use crate::tree::{LeanImt, MerkleProof};
use crate::v2::note::asp_leaf;
use crate::v2::{Deployment, ASP_MAX_DEPTH};

/// Most leaves an association set can have: the circuits prove membership at
/// depth ≤ [`ASP_MAX_DEPTH`] (2^18 = 262,144). The SDK refuses more
/// (`ASPClient.ts:84-89`); no contract enforces it.
pub const MAX_ASSOCIATION_SET_LEAVES: usize = 1 << ASP_MAX_DEPTH;

/// Largest leaves body [`parse_leaves`] reads: 2^18 leaves × 128 bytes
/// (a 77-digit decimal string with quotes and comma is 80; this leaves room
/// for whitespace). The live Sepolia body is 2.2 MB for 27,930 leaves.
pub const MAX_LEAVES_BODY_BYTES: usize = MAX_ASSOCIATION_SET_LEAVES * 128;

/// Largest `/public-key` or `/labels/{x}/status` body the parsers read.
const MAX_SMALL_BODY_BYTES: usize = 4096;

/// The BN254 scalar field modulus p, in decimal (77 digits).
const P_DECIMAL: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";
/// p in lowercase hex (64 digits).
const P_HEX: &str = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";

// --- leaves ----------------------------------------------------------------------

/// Strictly parse an ASP leaves body, `{"leaves": ["<leaf>", ...]}` as served
/// by `GET {asp}/association-set/leaves?chainId=&entrypoint=`
/// (`HttpASPDataProvider.ts:89-100`), keeping the served order.
///
/// Each leaf must be a JSON string holding either a canonical decimal
/// integer (digits only, no sign, space or leading zero except `"0"`) or
/// `0x` followed by 1..=64 hex digits, and its value must be **below** the
/// field modulus — it is rejected, never reduced (`Field::from_decimal`
/// would reduce `p + 5` to `5`). Other keys are ignored, as by the SDK; a
/// duplicate `leaves` key, trailing bytes, or anything but strings in the
/// array is an error.
///
/// Bounds are checked before work is done: the body must be at most
/// [`MAX_LEAVES_BODY_BYTES`], and parsing stops as soon as the array holds
/// more than [`MAX_ASSOCIATION_SET_LEAVES`] elements, without parsing the
/// extra one (the SDK's cap, checked before hashing).
///
/// The result is untrusted until [`AssociationSet::verify`] anchors it to the
/// on-chain root.
///
/// **SDK divergence** (fail-closed): the SDK maps every element through
/// `BigInt()`, so it also accepts `" 123 "`, `"+123"`, `"0123"`, `"0X7b"`,
/// `"0b101"`, `"0o17"`, `""` (as 0), JSON numbers (losing precision above
/// 2^53) and values ≥ p (which Poseidon reduces, while its `indexOf` lookup
/// then never matches). The live ASP serves canonical decimal strings.
pub fn parse_leaves(body: &[u8]) -> FlowResult<Vec<Field>> {
    if body.len() > MAX_LEAVES_BODY_BYTES {
        return Err(FlowError::Invalid(format!(
            "ASP leaves body is {} bytes, more than the {MAX_LEAVES_BODY_BYTES} a set of \
             2^{ASP_MAX_DEPTH} leaves needs",
            body.len()
        )));
    }
    let mut de = serde_json::Deserializer::from_slice(body);
    let leaves = de
        .deserialize_map(LeavesBody {
            capacity: (body.len() / 70).min(MAX_ASSOCIATION_SET_LEAVES),
        })
        .and_then(|leaves| de.end().map(|()| leaves))
        .map_err(|e| FlowError::Invalid(format!("ASP leaves body: {e}")))?;
    Ok(leaves)
}

/// Parse one leaf string strictly (see [`parse_leaves`]).
pub fn parse_leaf(s: &str) -> FlowResult<Field> {
    parse_canonical(s).map_err(|m| FlowError::Invalid(format!("ASP leaf {s:?}: {m}")))
}

/// A canonical decimal or `0x`-hex integer below p.
fn parse_canonical(s: &str) -> std::result::Result<Field, String> {
    if let Some(hex) = s.strip_prefix("0x") {
        if hex.is_empty() || hex.len() > 64 {
            return Err("hex must have 1 to 64 digits after 0x".into());
        }
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("not a hex integer".into());
        }
        let digits = hex.trim_start_matches('0').to_ascii_lowercase();
        if digits.len() == P_HEX.len() && digits.as_str() >= P_HEX {
            return Err("not below the field modulus".into());
        }
        return Field::from_hex(s).map_err(|e| e.to_string());
    }
    if s.is_empty() {
        return Err("empty string".into());
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("not a canonical decimal or 0x-hex integer".into());
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err("decimal with a leading zero".into());
    }
    if s.len() > P_DECIMAL.len() || (s.len() == P_DECIMAL.len() && s >= P_DECIMAL) {
        return Err("not below the field modulus".into());
    }
    Field::from_decimal(s).map_err(|e| e.to_string())
}

/// The top-level object: finds `leaves`, ignores other keys.
struct LeavesBody {
    capacity: usize,
}

impl<'de> Visitor<'de> for LeavesBody {
    type Value = Vec<Field>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object with a \"leaves\" array")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut leaves: Option<Vec<Field>> = None;
        while let Some(key) = map.next_key::<String>()? {
            if key == "leaves" {
                if leaves.is_some() {
                    return Err(de::Error::duplicate_field("leaves"));
                }
                leaves = Some(map.next_value_seed(LeavesArray {
                    capacity: self.capacity,
                })?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        leaves.ok_or_else(|| de::Error::missing_field("leaves"))
    }
}

/// The `leaves` array, bounded at [`MAX_ASSOCIATION_SET_LEAVES`].
struct LeavesArray {
    capacity: usize,
}

impl<'de> DeserializeSeed<'de> for LeavesArray {
    type Value = Vec<Field>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for LeavesArray {
    type Value = Vec<Field>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of leaf strings")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::with_capacity(self.capacity);
        loop {
            if out.len() == MAX_ASSOCIATION_SET_LEAVES {
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom(format!(
                        "more than {MAX_ASSOCIATION_SET_LEAVES} leaves (the circuit's \
                         2^{ASP_MAX_DEPTH})"
                    )));
                }
                return Ok(out);
            }
            match seq.next_element_seed(Leaf { index: out.len() })? {
                Some(leaf) => out.push(leaf),
                None => return Ok(out),
            }
        }
    }
}

/// One leaf: a string only.
struct Leaf {
    index: usize,
}

impl<'de> DeserializeSeed<'de> for Leaf {
    type Value = Field;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for Leaf {
    type Value = Field;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "leaf {} as a canonical decimal or 0x-hex string below the field modulus",
            self.index
        )
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        parse_canonical(v).map_err(|m| E::custom(format!("leaf {} ({v:?}): {m}", self.index)))
    }
}

// --- the verified set --------------------------------------------------------------

/// Served leaves hashed into a LeanIMT (in served order, never re-sorted),
/// not yet compared with the chain. Build once, then [`verify`](Self::verify)
/// against `latestASPRoot`; [`matches`](Self::matches) lets the wallet test a
/// re-read root without rebuilding.
#[derive(Clone, Debug)]
pub struct UnverifiedSet {
    tree: LeanImt,
}

impl UnverifiedSet {
    /// The root the leaves rebuild to (`None` for no leaves).
    pub fn rebuilt_root(&self) -> Option<Field> {
        self.tree.root()
    }

    /// Number of leaves.
    pub fn len(&self) -> usize {
        self.tree.size()
    }

    /// Whether there are no leaves.
    pub fn is_empty(&self) -> bool {
        self.tree.size() == 0
    }

    /// Whether the leaves rebuild to `onchain_root`.
    pub fn matches(&self, onchain_root: Field) -> bool {
        self.tree.root() == Some(onchain_root)
    }

    /// Accept the set only if its root equals `onchain_root` (read from
    /// `ASPRegistry.latestASPRoot()` through a verifying provider).
    ///
    /// The result proves inclusion only ([`AssociationSet::is_complete`] is
    /// `false`): see the module docs.
    ///
    /// A mismatch means the ASP is ahead of or behind the chain (or lying):
    /// re-read the root once and retry; never fall back to the ASP's own
    /// `/association-set/root`. The error is [`FlowError::Crate`] with a
    /// `Chain` error naming both roots. `verify` consumes the build, so test
    /// a re-read root with [`matches`](Self::matches) (or verify a clone)
    /// to retry without rebuilding.
    pub fn verify(self, onchain_root: Field) -> FlowResult<AssociationSet> {
        if !self.matches(onchain_root) {
            return Err(FlowError::Crate(crate::Error::Chain(format!(
                "ASP leaves root mismatch: rebuilt {} over {} leaves, on-chain latestASPRoot {}",
                self.tree
                    .root()
                    .map(|r| r.to_decimal())
                    .unwrap_or_else(|| "none".into()),
                self.tree.size(),
                onchain_root.to_decimal()
            ))));
        }
        let mut first = HashMap::with_capacity(self.tree.size());
        for (i, &leaf) in self.tree.leaves().iter().enumerate() {
            first.entry(leaf).or_insert(i);
        }
        Ok(AssociationSet {
            tree: self.tree,
            first,
            root: onchain_root,
            complete: false,
        })
    }
}

/// A root-verified association set with O(1) label lookup.
///
/// Built only by [`verify`](Self::verify), [`verify_ipfs`](Self::verify_ipfs)
/// or [`UnverifiedSet::verify`], so its root equals the on-chain
/// `latestASPRoot` it was checked against. Duplicate leaves are kept (they
/// are part of the root); lookups use the **first** occurrence, as the SDK's
/// LeanIMT `indexOf` does, so proofs match the SDK's.
///
/// Every leaf it holds is in the on-chain set. Whether it holds **all** of
/// them is a separate fact, [`is_complete`](Self::is_complete): only then
/// does a missing label mean "not approved" (module docs).
///
/// The set is only as fresh as that root: re-read `latestASPRoot` before
/// broadcasting a spend built from it.
#[derive(Clone, Debug)]
pub struct AssociationSet {
    tree: LeanImt,
    first: HashMap<Field, usize>,
    root: Field,
    complete: bool,
}

impl AssociationSet {
    /// Hash `leaves` (served order) into a LeanIMT without checking a root,
    /// refusing more than [`MAX_ASSOCIATION_SET_LEAVES`]. Use it to retry a
    /// mismatch against a re-read root without rebuilding.
    pub fn build(leaves: Vec<Field>) -> FlowResult<UnverifiedSet> {
        if leaves.len() > MAX_ASSOCIATION_SET_LEAVES {
            return Err(FlowError::Invalid(format!(
                "{} association-set leaves exceed the circuit's 2^{ASP_MAX_DEPTH}",
                leaves.len()
            )));
        }
        Ok(UnverifiedSet {
            tree: LeanImt::from_leaves(&leaves)?,
        })
    }

    /// Accept `leaves` only if their LeanIMT root, in served order, equals
    /// `onchain_root` (`ASPRegistry.latestASPRoot()`): the SDK's
    /// `assertLeavesMatchChainRoot`. Order matters and is never re-sorted.
    ///
    /// **SDK divergence:** an empty set is always refused (the SDK accepts
    /// zero leaves against a zero root, which the registry can never
    /// publish).
    ///
    /// The result proves inclusion only: [`is_complete`](Self::is_complete)
    /// is `false`, because a root match cannot show that no leaves were left
    /// out (module docs).
    pub fn verify(leaves: Vec<Field>, onchain_root: Field) -> FlowResult<Self> {
        Self::build(leaves)?.verify(onchain_root)
    }

    /// Accept an IPFS gateway's `body` as the **whole** set: its sha256 must
    /// equal `cid`'s digest ([`verify_ipfs_leaves`]) and its leaves must
    /// rebuild `onchain_root`. The result [`is_complete`](Self::is_complete).
    ///
    /// `cid` and `onchain_root` must be `ASPRegistry.latestIPFSCID()` and
    /// `latestASPRoot()` read **at the same block** through a verifying
    /// provider: the registry stores them together (`updateASPRoot(root,
    /// cid)`), so the file is the list the ASP committed to on-chain for that
    /// root, and nobody serving it can leave leaves out.
    pub fn verify_ipfs(body: &[u8], cid: &IpfsCid, onchain_root: Field) -> FlowResult<Self> {
        let mut set = Self::verify(verify_ipfs_leaves(body, cid)?, onchain_root)?;
        set.complete = true;
        Ok(set)
    }

    /// Declare this root-matched list to be the whole set, on the wallet's
    /// own trust in where the leaves came from (its own ASP, a local file, or
    /// a deliberate decision to believe the ASP's HTTP service as the SDK
    /// does). After this, a label missing from the list counts as **not
    /// approved** ([`label_approval`](Self::label_approval)), and note
    /// statuses can turn `Rejected` on it.
    ///
    /// Nothing checks the claim. Whoever serves the leaves can then make any
    /// approved deposit look de-approved (pushing its owner towards a public
    /// ragequit) by leaving leaves out, without touching the chain. Prefer
    /// [`verify_ipfs`](Self::verify_ipfs) where the deployment publishes a
    /// verifiable CID.
    #[must_use]
    pub fn assume_complete(mut self) -> Self {
        self.complete = true;
        self
    }

    /// Whether the list is known to be the whole on-chain set, so that a
    /// missing label means "not approved": `true` after
    /// [`verify_ipfs`](Self::verify_ipfs) or
    /// [`assume_complete`](Self::assume_complete), `false` after a plain root
    /// match ([`verify`](Self::verify)).
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// The verified root (= the on-chain `latestASPRoot` it was checked against).
    pub fn root(&self) -> Field {
        self.root
    }

    /// Number of leaves, duplicates included.
    pub fn len(&self) -> usize {
        self.tree.size()
    }

    /// Always `false` for a verified set (an empty set has no root).
    pub fn is_empty(&self) -> bool {
        self.tree.size() == 0
    }

    /// The leaves in served order.
    pub fn leaves(&self) -> &[Field] {
        self.tree.leaves()
    }

    /// The LeanIMT, for `TransactInputs::from_trees` (its root is
    /// [`root`](Self::root)).
    pub fn tree(&self) -> &LeanImt {
        &self.tree
    }

    /// Whether `leaf` (an ASP leaf `P(label)`) is in the set.
    pub fn contains_leaf(&self, leaf: Field) -> bool {
        self.first.contains_key(&leaf)
    }

    /// Whether `P(label)` is in the list. `true` is verified (the label is
    /// approved, and [`proof_for_label`](Self::proof_for_label) proves it
    /// against the on-chain root). `false` means "not approved" only for a
    /// [complete](Self::is_complete) list — and even then it does not
    /// distinguish "under review" from "declined". Use
    /// [`label_approval`](Self::label_approval) to judge a note.
    pub fn contains_label(&self, label: Field) -> FlowResult<bool> {
        Ok(self.contains_leaf(asp_leaf(label)?))
    }

    /// What the set says about `label`: `Some(true)` approved (in the list),
    /// `Some(false)` not approved (missing from a
    /// [complete](Self::is_complete) list), `None` unknown (missing from a
    /// list that only matched the root: it may have been left out).
    pub fn label_approval(&self, label: Field) -> FlowResult<Option<bool>> {
        Ok(match (self.contains_label(label)?, self.complete) {
            (true, _) => Some(true),
            (false, true) => Some(false),
            (false, false) => None,
        })
    }

    /// Array position of the first occurrence of `P(label)`.
    pub fn position_of_label(&self, label: Field) -> FlowResult<Option<usize>> {
        Ok(self.first.get(&asp_leaf(label)?).copied())
    }

    /// The membership proof a transact input needs for `label` (first
    /// occurrence of `P(label)`; `index` is the LeanIMT path index, siblings
    /// unpadded), or `None` if the label is not in the set.
    pub fn proof_for_label(&self, label: Field) -> FlowResult<Option<MerkleProof>> {
        match self.position_of_label(label)? {
            Some(i) => Ok(Some(self.tree.generate_proof(i)?)),
            None => Ok(None),
        }
    }

    /// [`FlowError::LabelNotApproved`] unless `label` is in the set. Check
    /// every input before quoting or proving: the circuit has no dummy
    /// inputs, so one unapproved note makes the whole spend unprovable (the
    /// SDK only finds out at witness time).
    pub fn require_label(&self, label: Field) -> FlowResult<()> {
        if self.contains_label(label)? {
            Ok(())
        } else {
            Err(FlowError::LabelNotApproved { label })
        }
    }
}

// --- the ASP service ------------------------------------------------------------

/// One ASP HTTP service for one pool (pinned per deployment in wallet
/// config). Pure: it builds URLs and headers and checks responses; the
/// wallet does the I/O, each on a user action.
///
/// Requests match the SDK's `HttpASPDataProvider` so Kao users blend in: the
/// same paths and query order, the entrypoint in EIP-55 form (as the SDK's
/// `DEPLOYMENTS` string), and the Node SDK's header profile (see
/// [`leaves_request_headers`](Self::leaves_request_headers), which also
/// says which transport headers to add). Send them without cookies or
/// credentials, through the wallet's proxy / Tor setting.
///
/// What Kao asks the ASP, and when (asp.md §4.3):
/// - the whole leaves set, on user-triggered syncs and spends — never a
///   per-note or per-label variant;
/// - the public key only with explicit consent when none is pinned, then pin
///   it ([`pinned_public_key`](Self::pinned_public_key));
/// - never `/association-set/root`, `/event-snapshot` or `/note-events`.
///
/// **SDK divergence:** the base URL must be `https`, or `http` to a loopback
/// host (the SDK accepts any `http(s)` URL) — the rule every service URL of
/// the flows follows, relayers included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AspService {
    /// Base URL, without a trailing `/` (e.g. `https://api-dev.0xbow.io`).
    pub base_url: String,
    /// The chain id sent as `chainId`.
    pub chain_id: u64,
    /// The pool's Entrypoint, sent as `entrypoint` (EIP-55).
    pub entrypoint: AlloyAddress,
    /// The pinned X25519 key deposits encrypt the ASP ciphertext to.
    pub public_key: Option<[u8; 32]>,
}

impl AspService {
    /// The service at `base_url` for `deployment`'s pool, with no key pinned.
    /// The URL must be `https://host[...]` or `http://` to `localhost`,
    /// `127.0.0.1` or `[::1]`, in printable ASCII, without query, fragment,
    /// credentials or backslash (the rule the relayer URL follows too); one
    /// trailing `/` is dropped (as the SDK does).
    pub fn new(base_url: &str, deployment: &Deployment) -> FlowResult<Self> {
        Self::for_pool(base_url, deployment.chain_id, deployment.entrypoint)
    }

    /// As [`new`](Self::new), for a pool given by chain id and Entrypoint.
    /// (Build the struct literally only with a base URL that went through
    /// one of these: the URL builders use it verbatim.)
    pub fn for_pool(base_url: &str, chain_id: u64, entrypoint: AlloyAddress) -> FlowResult<Self> {
        Ok(AspService {
            base_url: normalize_base_url(base_url)?,
            chain_id,
            entrypoint,
            public_key: None,
        })
    }

    /// Pin the ASP public key (checked like the SDK's `PublicKeySchema`:
    /// 32 bytes, not all zero). Obtain it out of band or by an explicit,
    /// user-approved [`public_key_url`](Self::public_key_url) fetch, and show
    /// its fingerprint.
    pub fn with_public_key(mut self, key: [u8; 32]) -> FlowResult<Self> {
        check_public_key(&key)?;
        self.public_key = Some(key);
        Ok(self)
    }

    /// The pinned key for a deposit's ASP ciphertext. An error when none is
    /// pinned: a deposit must never fetch the key silently (the SDK, unpinned,
    /// fetches it between proving and broadcast, tying the IP to the deposit).
    pub fn pinned_public_key(&self) -> FlowResult<&[u8; 32]> {
        let key = self.public_key.as_ref().ok_or_else(|| {
            FlowError::Invalid(
                "no ASP public key is pinned: fetch it with the user's consent and pin it".into(),
            )
        })?;
        check_public_key(key)?;
        Ok(key)
    }

    /// `{base}/association-set/leaves?chainId={chain_id}&entrypoint={EIP-55}`
    /// (`HttpASPDataProvider.ts:92`).
    pub fn leaves_url(&self) -> String {
        format!(
            "{}/association-set/leaves?chainId={}&entrypoint={}",
            self.base_url,
            self.chain_id,
            self.entrypoint.to_checksum(None)
        )
    }

    /// `{base}/public-key` (`HttpASPDataProvider.ts:126`).
    pub fn public_key_url(&self) -> String {
        format!("{}/public-key", self.base_url)
    }

    /// `{base}/labels/{P(label) in decimal}/status`.
    ///
    /// **Never call this in a flow.** It names one of the wallet's deposits
    /// to the ASP, and for a note received by transfer it names someone
    /// else's — a payment-graph edge. SDK v1.0.2 never requests it; note
    /// status comes from the whole set ([`AssociationSet`]). Offer it at most
    /// as an explicit, per-deposit, opt-in action for the user's **own**
    /// deposits. The endpoint is keyed by the label hash, not the label.
    pub fn label_status_url(&self, label: Field) -> FlowResult<String> {
        Ok(format!(
            "{}/labels/{}/status",
            self.base_url,
            asp_leaf(label)?.to_decimal()
        ))
    }

    /// Every application-level header the Node SDK sends on the leaves
    /// request, with its value, in its order (recorded from the SDK's own
    /// `HTTPClient` on Node 22: `tests/fixtures/v2/flow/asp/sdk_vectors.json`
    /// `nodeHeaders`). `HTTPClient.ts:43,89,109` adds `Content-Type:
    /// application/json` to every GET; Node's `fetch` adds `accept`,
    /// `accept-language` and `sec-fetch-mode`; `cache: "no-store"` adds the
    /// two `no-cache` headers.
    ///
    /// Send exactly these, plus only the transport headers the HTTP client
    /// owns (`host`, `connection`, `user-agent`, `accept-encoding`). Node
    /// sends `user-agent: node` between `sec-fetch-mode` and `pragma`, and
    /// `accept-encoding: gzip, deflate` last; using those values and that
    /// order makes the request match the Node profile header for header.
    /// Adding or dropping any header singles Kao users out.
    pub fn leaves_request_headers() -> &'static [(&'static str, &'static str)] {
        &[
            ("content-type", "application/json"),
            ("accept", "*/*"),
            ("accept-language", "*"),
            ("sec-fetch-mode", "cors"),
            ("pragma", "no-cache"),
            ("cache-control", "no-cache"),
        ]
    }

    /// Every application-level header the Node SDK sends on the public-key
    /// request, in its order: the leaves set without the `no-cache` pair
    /// (the key is cacheable). Transport headers as for
    /// [`leaves_request_headers`](Self::leaves_request_headers).
    pub fn public_key_request_headers() -> &'static [(&'static str, &'static str)] {
        &[
            ("content-type", "application/json"),
            ("accept", "*/*"),
            ("accept-language", "*"),
            ("sec-fetch-mode", "cors"),
        ]
    }
}

/// The ASP base URL: [`check_service_url`], then one trailing `/` dropped
/// (as the SDK does).
fn normalize_base_url(url: &str) -> FlowResult<String> {
    check_service_url(url, "ASP URL")?;
    Ok(url.strip_suffix('/').unwrap_or(url).to_string())
}

/// The base-URL rule of every service the wallet talks to over HTTP (the
/// ASP here, the relayer in `relayer`): `https://host[:port][/path]`, or
/// `http://` only to a loopback host (`localhost`, `127.0.0.1`, `[::1]`),
/// in printable ASCII (an IDN host in its punycode form), without
/// credentials (`@`), query, fragment or backslash. `what` names the URL in
/// the error.
///
/// **SDK divergence:** the SDK takes any `http(s)` URL. Over plain HTTP every
/// on-path observer reads the requests — the ASP leaves fetch, a relayer's
/// committed quote request (recipient and amount, tied to the user's IP)
/// and its relay body (the proof and its nullifiers) — and can rewrite the
/// answers (e.g. a relayer's `relayerAddress` at onboarding).
pub(super) fn check_service_url(url: &str, what: &str) -> FlowResult<()> {
    let bad = |why: &str| FlowError::Invalid(format!("{what} {url:?}: {why}"));
    if !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(bad(
            "must be printable ASCII without whitespace (an IDN host in punycode)",
        ));
    }
    if url.contains(['?', '#']) {
        return Err(bad("must not have a query or fragment"));
    }
    if url.contains('\\') {
        return Err(bad("must not contain a backslash"));
    }
    if url.contains('@') {
        return Err(bad("must not carry credentials"));
    }
    let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(bad(
            "must start with https:// (or http:// to a loopback host)",
        ));
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return Err(bad("has no host"));
    }
    // Split `host[:port]` exactly: whatever follows the host must be empty or
    // `:digits`, so `[::1]evil.com` or `localhost:80:evil` are refused.
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((h, after)) => (format!("[{h}]"), after),
            None => return Err(bad("has an unterminated IPv6 host")),
        },
        None => match authority.split_once(':') {
            Some((h, _)) => (h.to_owned(), &authority[h.len()..]),
            None => (authority.to_owned(), ""),
        },
    };
    let port_ok = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if host.is_empty() || host == "[]" || !port_ok {
        return Err(bad("has a malformed host or port"));
    }
    if !https
        && !matches!(
            host.to_ascii_lowercase().as_str(),
            "localhost" | "127.0.0.1" | "[::1]"
        )
    {
        return Err(bad("plain http is allowed only to a loopback host"));
    }
    Ok(())
}

fn check_public_key(key: &[u8; 32]) -> FlowResult<()> {
    if key.iter().all(|&b| b == 0) {
        return Err(FlowError::Invalid(
            "ASP public key is the all-zero X25519 point".into(),
        ));
    }
    Ok(())
}

fn small_json(body: &[u8], what: &str) -> FlowResult<serde_json::Map<String, Value>> {
    if body.len() > MAX_SMALL_BODY_BYTES {
        return Err(FlowError::Invalid(format!(
            "{what} body is {} bytes (at most {MAX_SMALL_BODY_BYTES})",
            body.len()
        )));
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(FlowError::Invalid(format!("{what} body is not an object"))),
        Err(e) => Err(FlowError::Invalid(format!("{what} body: {e}"))),
    }
}

/// Parse a `/public-key` body, `{"publicKey": "0x<64 hex digits>"}`, like the
/// SDK's `ASPPublicKeyResponseSchema`: `0x` + hex (either case) of exactly 32
/// bytes, not all zero. Other keys are ignored.
///
/// The key is **unauthenticated** (nothing on-chain commits to it): pin it
/// after showing the user its fingerprint, and never re-fetch it silently.
pub fn parse_public_key(body: &[u8]) -> FlowResult<[u8; 32]> {
    let map = small_json(body, "ASP public-key")?;
    let s = match map.get("publicKey") {
        Some(Value::String(s)) => s,
        _ => {
            return Err(FlowError::Invalid(
                "ASP public-key body has no \"publicKey\" string".into(),
            ))
        }
    };
    let hex = s
        .strip_prefix("0x")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| {
            FlowError::Invalid(format!(
                "ASP public key {s:?} is not 0x followed by 64 hex digits"
            ))
        })?;
    let mut key = [0u8; 32];
    hex::decode_to_slice(hex, &mut key)
        .map_err(|e| FlowError::Invalid(format!("ASP public key: {e}")))?;
    check_public_key(&key)?;
    Ok(key)
}

/// An ASP's per-label verdict (`LabelStatus`, `types/ASPClient.ts:18-23`).
/// Informational only: note status never depends on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LabelStatus {
    /// `pending` (the mock ASP's "not in the set yet").
    Pending,
    /// `approved`: the label hash is in the set.
    Approved,
    /// `rejected` (the mock ASP sets it on revoke).
    Rejected,
    /// `poi_required`; meaning unconfirmed upstream.
    PoiRequired,
    /// What the live ASP returns for a label hash outside the set.
    Unknown,
}

impl LabelStatus {
    /// The wire string.
    pub fn as_str(self) -> &'static str {
        match self {
            LabelStatus::Pending => "pending",
            LabelStatus::Approved => "approved",
            LabelStatus::Rejected => "rejected",
            LabelStatus::PoiRequired => "poi_required",
            LabelStatus::Unknown => "unknown",
        }
    }
}

/// Parse a `/labels/{x}/status` body like the SDK's `LabelStatusSchema`:
/// `{"status": "pending"|"approved"|"rejected"|"poi_required"|"unknown",
/// "timestamp"?: non-negative safe integer}`. Other keys are ignored.
///
/// Only for the explicit, opt-in own-deposit query described at
/// [`AspService::label_status_url`]; flows never use it.
pub fn parse_label_status(body: &[u8]) -> FlowResult<(LabelStatus, Option<u64>)> {
    let map = small_json(body, "ASP label-status")?;
    let status = match map.get("status").and_then(Value::as_str) {
        Some("pending") => LabelStatus::Pending,
        Some("approved") => LabelStatus::Approved,
        Some("rejected") => LabelStatus::Rejected,
        Some("poi_required") => LabelStatus::PoiRequired,
        Some("unknown") => LabelStatus::Unknown,
        _ => {
            return Err(FlowError::Invalid(
                "ASP label status is not one of pending, approved, rejected, poi_required, \
                 unknown"
                    .into(),
            ))
        }
    };
    let timestamp = match map.get("timestamp") {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .filter(|&t| t < 1u64 << 53) // Number.MAX_SAFE_INTEGER = 2^53 - 1
                .ok_or_else(|| {
                    FlowError::Invalid(format!(
                        "ASP label-status timestamp {v} is not a non-negative safe integer"
                    ))
                })?,
        ),
    };
    Ok((status, timestamp))
}

// --- IPFS (optional; unusable on Sepolia v9) ----------------------------------------

/// Multicodec of a raw-bytes CID.
pub const CODEC_RAW: u64 = 0x55;
/// Multicodec of a JSON CID (also a hash of the file bytes).
pub const CODEC_JSON: u64 = 0x0200;
/// Multihash code of sha2-256.
const MULTIHASH_SHA2_256: u64 = 0x12;

/// A CIDv1 from `ASPRegistry.latestIPFSCID()` whose sha2-256 digest covers the
/// file bytes themselves (codec raw or json), so a gateway's response can be
/// checked with one hash. The base32 text is kept for the gateway URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpfsCid {
    text: String,
    /// [`CODEC_RAW`] or [`CODEC_JSON`].
    pub codec: u64,
    /// sha256 of the file.
    pub digest: [u8; 32],
}

impl IpfsCid {
    /// The CID string (`b…`, base32).
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// `{gateway}/{cid}` with one trailing `/` of `gateway` dropped.
    pub fn gateway_url(&self, gateway: &str) -> String {
        format!(
            "{}/{}",
            gateway.strip_suffix('/').unwrap_or(gateway),
            self.text
        )
    }
}

/// Parse `ASPRegistry.latestIPFSCID()` bytes (UTF-8 CID text, as the SDK's
/// `ASPRegistryInteractor` decodes them). Parse **before** fetching anything.
///
/// Accepts only a canonical base32 (`b`-prefixed) CIDv1 with a sha2-256
/// multihash and codec raw (`0x55`) or json (`0x0200`): the codecs whose
/// digest covers the file bytes. Rejects CIDv0 (`Qm…`, dag-pb), dag-pb,
/// dag-json and everything else — the Sepolia v9 placeholder (`eEEe…`)
/// included.
///
/// **SDK divergence** (stricter): the SDK never checks the codec, so it also
/// accepts a dag-pb / dag-json / CIDv0 label whose digest happens to equal
/// sha256 of the bytes, and it fetches `{gateway}/{cid}` before parsing.
pub fn parse_registry_cid(latest_ipfs_cid: &[u8]) -> FlowResult<IpfsCid> {
    let text = std::str::from_utf8(latest_ipfs_cid)
        .map_err(|_| FlowError::Invalid("IPFS CID is not UTF-8".into()))?;
    let bad = |why: &str| FlowError::Invalid(format!("IPFS CID {text:?}: {why}"));
    let encoded = text
        .strip_prefix('b')
        .ok_or_else(|| bad("not a base32 CIDv1 (only raw/json CIDv1 are verifiable)"))?;
    let bytes = base32_decode(encoded).ok_or_else(|| bad("invalid base32"))?;
    let mut rest = bytes.as_slice();
    let version = read_varint(&mut rest).ok_or_else(|| bad("truncated"))?;
    if version != 1 {
        return Err(bad("not CIDv1"));
    }
    let codec = read_varint(&mut rest).ok_or_else(|| bad("truncated"))?;
    if codec != CODEC_RAW && codec != CODEC_JSON {
        return Err(bad(
            "codec is not raw or json, so its digest does not cover the file bytes",
        ));
    }
    let hash = read_varint(&mut rest).ok_or_else(|| bad("truncated"))?;
    let len = read_varint(&mut rest).ok_or_else(|| bad("truncated"))?;
    if hash != MULTIHASH_SHA2_256 || len != 32 {
        return Err(bad("multihash is not sha2-256"));
    }
    let digest: [u8; 32] = rest.try_into().map_err(|_| bad("bad digest length"))?;
    Ok(IpfsCid {
        text: text.to_string(),
        codec,
        digest,
    })
}

/// Check a gateway response against the CID (sha256 of the bytes must equal
/// the digest), then [`parse_leaves`] it. The result still goes through
/// [`AssociationSet::verify`] against `latestASPRoot`;
/// [`AssociationSet::verify_ipfs`] does both and marks the set complete.
///
/// **SDK divergence:** leaves are parsed as strictly as over HTTP (the SDK's
/// IPFS schema also takes safe-integer JSON numbers).
pub fn verify_ipfs_leaves(body: &[u8], cid: &IpfsCid) -> FlowResult<Vec<Field>> {
    let digest: [u8; 32] = Sha256::digest(body).into();
    if digest != cid.digest {
        return Err(FlowError::Invalid(format!(
            "IPFS body does not match CID {}: sha256 {}, expected {}",
            cid.text,
            hex::encode(digest),
            hex::encode(cid.digest)
        )));
    }
    parse_leaves(body)
}

/// RFC 4648 base32, lowercase, unpadded, canonical (zero trailing bits).
fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (bits < 5 && acc == 0).then_some(out)
}

/// Unsigned LEB128 (multiformats varint), at most 9 bytes.
fn read_varint(input: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for (i, &b) in input.iter().enumerate().take(9) {
        value |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            if i > 0 && b == 0 {
                return None; // non-minimal encoding
            }
            *input = &input[i + 1..];
            return Some(value);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modulus_constants_agree_with_the_field() {
        assert_eq!(Field::from_decimal(P_DECIMAL).unwrap(), Field::ZERO);
        assert_eq!(Field::from_hex(P_HEX).unwrap(), Field::ZERO);
        let p_minus_1 = Field::ZERO.0 - ark_bn254::Fr::from(1u64);
        assert_eq!(
            parse_canonical(&Field(p_minus_1).to_decimal()).unwrap(),
            Field(p_minus_1)
        );
    }

    #[test]
    fn base32_roundtrip_edges() {
        assert_eq!(base32_decode("").unwrap(), Vec::<u8>::new());
        assert_eq!(base32_decode("ae").unwrap(), vec![0x01]);
        assert!(base32_decode("af").is_none(), "non-zero trailing bits");
        assert!(base32_decode("a").is_none(), "5 dangling bits");
        assert!(base32_decode("A").is_none(), "uppercase");
    }

    #[test]
    fn varint_is_minimal() {
        assert_eq!(read_varint(&mut &[0x55][..]), Some(0x55));
        assert_eq!(read_varint(&mut &[0x80, 0x04][..]), Some(0x200));
        assert_eq!(read_varint(&mut &[0x80, 0x00][..]), None);
        assert_eq!(read_varint(&mut &[0x80][..]), None);
    }
}
