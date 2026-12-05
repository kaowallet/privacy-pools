//! `v2::flow::account`: keystore registration, rotation, status, root
//! validity and the relayed-registration capability probe.
//!
//! Fixtures (`fixtures/v2/flow/account/`, each records its source):
//! - `sdk_keystore_vectors.json` — `spec4/keystore_vectors.json` (real SDK
//!   1.0.2 over the live Sepolia keystore at block 12112426): keys,
//!   registration states, rotation calldata, predicted registration, index
//!   discovery, relayed-registration digest.
//! - `sdk_account_vectors.json` — `validation/differential-v2/flow-vectors/
//!   account_vectors.ts` (real SDK): signature reproducibility cases, the
//!   registration matrix, rotations on synthetic trees, guards, index
//!   discovery.
//! - `sepolia_keystore_events.txt` — every live `LeafInserted` /
//!   `LeafUpdated` up to block 12112426 plus sampled `AuthPolicySet`, the
//!   `AuthPolicyUpdated`, `RootSuperseded` and `ViewingKeySet` hints.
//! - `sepolia_keystore_raw_logs.json` — raw RPC logs of the first
//!   registration, its viewing key and the rotation (decoded by `Syncer`).
//! - `sepolia_rotation_tx_input.hex`, `sepolia_registration_inputs.json` —
//!   live calldata.
//! - `sepolia_keystore_impl.code`, `sepolia_relay_7430cc.code` — live
//!   runtime code for the capability probe.
#![cfg(all(feature = "onchain", feature = "keys-v2"))]

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Wake};

use privacy_pools::alloy::network::Ethereum;
use privacy_pools::alloy::primitives::{address, Address as AlloyAddress, FixedBytes, B256, U256};
use privacy_pools::alloy::providers::RootProvider;
use privacy_pools::alloy::rpc::client::RpcClient;
use privacy_pools::alloy::rpc::types::Log;
use privacy_pools::alloy::sol_types::{SolCall, SolValue};
use privacy_pools::alloy::transports::mock::Asserter;
use privacy_pools::v2::abi::{self, IKeystore};
use privacy_pools::v2::flow::account::{
    check_registration_capacity, check_signature_reproducible, code_has_selector,
    confirm_keystore_status, disable_viewing_key_tx, keystore_leaf_position, keystore_root_valid,
    keystore_status, plan_registration, rotation_tx, update_auth_policy_tx, viewing_key_status,
    DEFAULT_REVOCABLE_KEY_GAP, EIP1967_IMPLEMENTATION_SLOT, EIP712_DOMAIN_SELECTOR,
    MAX_REVOCABLE_KEY_GAP, SET_AUTH_POLICY_WITH_SIG_SELECTOR,
};
use privacy_pools::v2::flow::{FlowError, KeystoreStatus, TxRequest, ViewingKeyStatus};
use privacy_pools::v2::{
    keystore_capacity, note, secret_derivation_digest, ChainEvent, ChainLogs, Deployment, Event,
    Keys, KeystoreTree, LogMeta, LogPosition, SetAuthPolicy, Syncer, KEYSTORE_MAX_DEPTH,
};
use privacy_pools::{compute_root, Address, Field, LeanImt};
use proptest::prelude::*;
use serde_json::Value;

const SDK_KS: &str = include_str!("fixtures/v2/flow/account/sdk_keystore_vectors.json");
const SDK_ACC: &str = include_str!("fixtures/v2/flow/account/sdk_account_vectors.json");
const EVENTS: &str = include_str!("fixtures/v2/flow/account/sepolia_keystore_events.txt");
const RAW_LOGS: &str = include_str!("fixtures/v2/flow/account/sepolia_keystore_raw_logs.json");
const ROTATION_INPUT: &str = include_str!("fixtures/v2/flow/account/sepolia_rotation_tx_input.hex");
const REGISTRATION_INPUTS: &str =
    include_str!("fixtures/v2/flow/account/sepolia_registration_inputs.json");
const KEYSTORE_IMPL_CODE: &str =
    include_str!("fixtures/v2/flow/account/sepolia_keystore_impl.code");
const RELAY_CODE: &str = include_str!("fixtures/v2/flow/account/sepolia_relay_7430cc.code");

/// Sepolia v9 Keystore proxy (`Deployment::SEPOLIA.keystore`).
const KS: AlloyAddress = address!("6d264aCb9C3A7A3105c29470AfE2F5F1EC203C73");
/// `Keystore.currentRoot()` at block 12112426 (the fixture's head).
const HEAD_ROOT: &str =
    "19029240891594402006364755329935169700043310346234970820303851691246649055100";
const HEAD_BLOCK: u64 = 12_112_426;
/// The block of the only live rotation (tx 0x104944…3cab).
const ROTATION_BLOCK: u64 = 11_675_359;
const FIRST_REGISTRANT: &str = "0xe907104f230f8acd39bea89e62492101f71b25ee";
const ROTATED_ACCOUNT: &str = "0xbbac37f2af8a6db2f6b18f2f820d834003a0bfdb";
const SIGNER_A: &str = "kao-spec4-keystore-vector";
const SIGNER_B: &str = "kao-spec4-adversarial";
/// `maxKeystoreTreeSize()` on Sepolia v9.
const MAX_KEYSTORE_TREE_SIZE: u64 = 262_144;

// --- helpers -----------------------------------------------------------------------

fn sdk_ks() -> Value {
    serde_json::from_str(SDK_KS).unwrap()
}

fn sdk_acc() -> Value {
    serde_json::from_str(SDK_ACC).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str()
        .unwrap_or_else(|| panic!("expected a string, got {v}"))
}

fn dec(v: &Value) -> Field {
    Field::from_decimal(s(v)).unwrap()
}

fn hexf(h: &str) -> Field {
    Field::from_hex(h).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(s(v).trim_start_matches("0x")).unwrap()
}

/// A `0x`-prefixed hex quantity (the SDK's 32-byte index strings).
fn hex_u64(h: &str) -> u64 {
    u64::from_str_radix(h.strip_prefix("0x").unwrap(), 16).unwrap()
}

fn addr(h: &str) -> Address {
    Address::from_hex(h).unwrap()
}

fn alloy_addr(v: &Value) -> AlloyAddress {
    s(v).parse().unwrap()
}

/// A signer of `sdk_account_vectors.json`: (owner, SecretDerivation signature, keys at 0).
struct Signer {
    owner: Address,
    signature: Vec<u8>,
    keys: Keys,
    vectors: Value,
}

fn signer(label: &str) -> Signer {
    let v = sdk_acc()["keys"][label].clone();
    let owner = addr(s(&v["owner"]));
    let signature = bytes(&v["secretDerivationSignature"]);
    let keys = Keys::from_signature(&signature, owner, 0).unwrap();
    Signer {
        owner,
        signature,
        keys,
        vectors: v,
    }
}

fn leaf_of(sig: &Signer, n: u64) -> Field {
    dec(&sig.vectors["keystoreLeaf"][n as usize])
}

fn digest_of(sig: &Signer, n: u64) -> Field {
    dec(&sig.vectors["authDigest"][n as usize])
}

fn meta(block: u64, log_index: u64) -> LogMeta {
    LogMeta {
        position: LogPosition { block, log_index },
        tx_hash: [0; 32],
        block_timestamp: None,
    }
}

fn ev(block: u64, log_index: u64, event: Event) -> ChainEvent {
    ChainEvent {
        meta: meta(block, log_index),
        event,
    }
}

/// The compact live keystore events (`sepolia_keystore_events.txt`) before `before`.
fn live_events(before: u64) -> Vec<ChainEvent> {
    EVENTS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let (block, log_index): (u64, u64) = (w[0].parse().unwrap(), w[1].parse().unwrap());
            let event = match w[2] {
                "I" => Event::KeystoreLeafInserted {
                    index: w[3].parse().unwrap(),
                    leaf: hexf(w[4]),
                    root: hexf(w[5]),
                },
                "U" => Event::KeystoreLeafUpdated {
                    index: w[3].parse().unwrap(),
                    leaf: hexf(w[4]),
                    root: hexf(w[5]),
                },
                "S" => Event::AuthPolicy {
                    account: addr(w[3]),
                    nullifying_key_hash: Some(hexf(w[4])),
                    auth_digest: hexf(w[5]),
                },
                "P" => Event::AuthPolicy {
                    account: addr(w[3]),
                    nullifying_key_hash: None,
                    auth_digest: hexf(w[5]),
                },
                "R" => Event::KeystoreRootSuperseded {
                    old_root: hexf(w[3]),
                    new_root: hexf(w[4]),
                    valid_until: w[5].parse().unwrap(),
                },
                "V" => Event::ViewingKeySet {
                    account: addr(w[3]),
                    viewing_key: hex::decode(w[5]).unwrap().try_into().unwrap(),
                },
                k => panic!("unknown event kind {k}"),
            };
            ev(block, log_index, event)
        })
        .filter(|e| e.meta.position.block < before)
        .collect()
}

fn live_logs(before: u64) -> ChainLogs {
    let mut logs = ChainLogs::new();
    logs.extend(live_events(before));
    logs
}

/// The live keystore tree at the fixture's head, anchored on the on-chain root.
fn live_head() -> (ChainLogs, KeystoreTree) {
    let logs = live_logs(u64::MAX);
    let tree = logs.keystore_tree().unwrap();
    assert_eq!(tree.size(), 1010);
    assert_eq!(tree.root(), Some(Field::from_decimal(HEAD_ROOT).unwrap()));
    (logs, tree)
}

/// A root-checked keystore tree of `leaves` (each event root from a LeanIMT).
fn tree_of(leaves: &[Field]) -> KeystoreTree {
    let mut imt = LeanImt::new();
    let mut tree = KeystoreTree::new();
    for (i, &leaf) in leaves.iter().enumerate() {
        imt.insert(leaf).unwrap();
        tree.apply_leaf_inserted(leaf, imt.root().unwrap(), i as u64)
            .unwrap();
    }
    tree
}

/// `tree` plus `leaf` registered at the end (root from the predicted tree).
fn with_registered(tree: &KeystoreTree, leaf: Field) -> KeystoreTree {
    let predicted = tree
        .with_pending_registration(leaf, MAX_KEYSTORE_TREE_SIZE)
        .unwrap();
    let mut out = tree.clone();
    out.apply_leaf_inserted(leaf, predicted.root().unwrap(), tree.size() as u64)
        .unwrap();
    out
}

fn fillers() -> Vec<Field> {
    sdk_acc()["fillers"]
        .as_array()
        .unwrap()
        .iter()
        .map(dec)
        .collect()
}

/// `fillers` with `own` at `position` (`size` leaves in all).
fn synthetic_leaves(size: usize, position: usize, own: Field) -> Vec<Field> {
    let f = fillers();
    let mut it = f.into_iter();
    (0..size)
        .map(|i| {
            if i == position {
                own
            } else {
                it.next().unwrap()
            }
        })
        .collect()
}

fn auth_policy_set(block: u64, account: Address, nkh: Field, digest: Field) -> ChainEvent {
    ev(
        block,
        0,
        Event::AuthPolicy {
            account,
            auth_digest: digest,
            nullifying_key_hash: Some(nkh),
        },
    )
}

fn auth_policy_updated(block: u64, account: Address, digest: Field) -> ChainEvent {
    ev(
        block,
        0,
        Event::AuthPolicy {
            account,
            auth_digest: digest,
            nullifying_key_hash: None,
        },
    )
}

fn logs_of(events: impl IntoIterator<Item = ChainEvent>) -> ChainLogs {
    let mut logs = ChainLogs::new();
    logs.extend(events);
    logs
}

fn code(fixture: &str) -> Vec<u8> {
    let line = fixture
        .lines()
        .find(|l| l.starts_with("0x"))
        .expect("a 0x line");
    hex::decode(line.trim().trim_start_matches("0x")).unwrap()
}

fn invalid(r: Result<impl std::fmt::Debug, FlowError>) -> String {
    match r {
        Err(FlowError::Invalid(m)) => m,
        other => panic!("expected FlowError::Invalid, got {other:?}"),
    }
}

/// Poll a future to completion on this thread (the mocked transport never
/// waits on I/O, so no runtime is needed).
fn block_on<F: Future>(f: F) -> F::Output {
    struct Noop;
    impl Wake for Noop {
        fn wake(self: Arc<Self>) {}
    }
    let waker = Arc::new(Noop).into();
    let mut cx = Context::from_waker(&waker);
    let mut f = std::pin::pin!(f);
    for _ in 0..1_000_000 {
        if let Poll::Ready(out) = f.as_mut().poll(&mut cx) {
            return out;
        }
        std::thread::yield_now();
    }
    panic!("future did not complete");
}

fn mocked() -> (Asserter, RootProvider<Ethereum>) {
    let asserter = Asserter::new();
    let provider = RootProvider::new(RpcClient::mocked(asserter.clone()));
    (asserter, provider)
}

fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

// --- SDK key parity ----------------------------------------------------------------

#[test]
fn keys_match_the_sdk_for_every_index_searched() {
    for label in [SIGNER_A, SIGNER_B] {
        let sig = signer(label);
        let v = &sig.vectors;
        assert_eq!(
            hex0x(&secret_derivation_digest(sig.owner)),
            s(&v["secretDerivationDigest"])
        );
        assert_eq!(
            sig.keys.nullifying_key_hash().unwrap(),
            dec(&v["nullifyingKeyHash"])
        );
        assert_eq!(
            hex0x(&sig.keys.viewing_public_key()),
            s(&v["viewingPublicKey"])
        );
        for n in 0..=21u64 {
            let k = sig.keys.with_revocable_key_index(n);
            assert_eq!(
                k.auth_digest().unwrap(),
                digest_of(&sig, n),
                "{label} n={n}"
            );
            assert_eq!(k.keystore_leaf(sig.owner).unwrap(), leaf_of(&sig, n));
        }
    }
    // Signer A is the signer of spec4/keystore_vectors.json too.
    let ks = sdk_ks();
    let a = signer(SIGNER_A);
    assert_eq!(a.owner, addr(s(&ks["keys"]["owner"])));
    assert_eq!(
        hex0x(&a.signature),
        s(&ks["keys"]["secretDerivationSignature"])
    );
    for n in 0..4 {
        assert_eq!(digest_of(&a, n), dec(&ks["keys"]["authDigest"][n as usize]));
        assert_eq!(leaf_of(&a, n), dec(&ks["keys"]["keystoreLeaf"][n as usize]));
    }
    assert_eq!(
        sdk_acc()["sdkConstants"]["defaultRevocableKeyGapLimit"],
        DEFAULT_REVOCABLE_KEY_GAP
    );
    assert_eq!(
        sdk_acc()["sdkConstants"]["keystoreMaxDepth"],
        KEYSTORE_MAX_DEPTH as u64
    );
}

// --- R-a: reproducible signature ---------------------------------------------------

#[test]
fn reproducible_signature_passes() {
    let v = sdk_acc()["signatures"].clone();
    let owner = addr(s(&v["signer"]));
    let det = bytes(&v["deterministic"]["signature"]);
    // The SDK fixture's two signing calls (and viem's raw `sign`) agree.
    assert_eq!(det, bytes(&v["deterministicAgain"]["signature"]));
    assert_eq!(det, bytes(&v["viaSignHelper"]["signature"]));
    check_signature_reproducible(&det, &bytes(&v["deterministicAgain"]["signature"]), owner)
        .unwrap();
    // Any well-formed encoding that recovers to the owner passes when repeated.
    for case in ["highS", "vZeroOne"] {
        let sig = bytes(&v[case]["signature"]);
        assert_eq!(s(&v[case]["recoversTo"]), owner.to_checksum());
        check_signature_reproducible(&sig, &sig, owner).unwrap();
    }
}

#[test]
fn non_deterministic_signer_is_refused() {
    let v = sdk_acc()["signatures"].clone();
    let owner = addr(s(&v["signer"]));
    let det = bytes(&v["deterministic"]["signature"]);
    let randomized = bytes(&v["randomized"]["signature"]);
    // The randomized signature is valid for the owner...
    assert_eq!(s(&v["randomized"]["recoversTo"]), owner.to_checksum());
    check_signature_reproducible(&randomized, &randomized, owner).unwrap();
    // ...but derives a different key family (the SDK agrees), which is why a
    // registration from either could brick the account.
    let det_nkh = dec(&v["deterministic"]["sdkNullifyingKeyHash"]);
    let rnd_nkh = dec(&v["randomized"]["sdkNullifyingKeyHash"]);
    assert_ne!(det_nkh, rnd_nkh);
    assert_eq!(
        Keys::from_signature(&randomized, owner, 0)
            .unwrap()
            .nullifying_key_hash()
            .unwrap(),
        rnd_nkh
    );
    let m = invalid(check_signature_reproducible(&det, &randomized, owner));
    assert!(m.contains("deterministic"), "{m}");
    invalid(check_signature_reproducible(&randomized, &det, owner));
}

#[test]
fn re_encoded_signatures_are_not_identical() {
    // Same r, so the same keys (the SDK derives the same nkh), but a wallet
    // that changes its encoding between calls is refused (byte-identical rule).
    let v = sdk_acc()["signatures"].clone();
    let owner = addr(s(&v["signer"]));
    let det = bytes(&v["deterministic"]["signature"]);
    for case in ["highS", "vZeroOne"] {
        assert_eq!(
            v[case]["sdkNullifyingKeyHash"],
            v["deterministic"]["sdkNullifyingKeyHash"]
        );
        invalid(check_signature_reproducible(
            &det,
            &bytes(&v[case]["signature"]),
            owner,
        ));
    }
}

#[test]
fn signature_must_recover_to_the_account() {
    let v = sdk_acc()["signatures"].clone();
    let owner = addr(s(&v["signer"]));
    for case in ["wrongSigner", "wrongPayload"] {
        let sig = bytes(&v[case]["signature"]);
        let recovered = s(&v[case]["recoversTo"]);
        assert_ne!(recovered, owner.to_checksum());
        let m = invalid(check_signature_reproducible(&sig, &sig, owner));
        assert!(m.contains(recovered), "{case}: {m}");
    }
    // The owner's own signature, claimed for another account.
    let det = bytes(&v["deterministic"]["signature"]);
    let b = signer(SIGNER_B);
    invalid(check_signature_reproducible(&det, &det, b.owner));
}

#[test]
fn malformed_signatures_are_refused() {
    let v = sdk_acc()["signatures"].clone();
    let owner = addr(s(&v["signer"]));
    let det = bytes(&v["deterministic"]["signature"]);
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("64 bytes", det[..64].to_vec()),
        ("66 bytes", [det.as_slice(), &[0]].concat()),
    ];
    let mut bad_v = det.clone();
    bad_v[64] = 29;
    cases.push(("v = 29", bad_v));
    let mut eip155_v = det.clone();
    eip155_v[64] = 37;
    cases.push(("EIP-155 v", eip155_v));
    let mut zero_r = det.clone();
    zero_r[..32].fill(0);
    cases.push(("r = 0", zero_r));
    let mut big_s = det.clone();
    big_s[32..64].fill(0xff);
    cases.push(("s >= n", big_s));
    for (what, sig) in cases {
        for (first, second) in [(&sig, &sig), (&det, &sig), (&sig, &det)] {
            assert!(
                matches!(
                    check_signature_reproducible(first, second, owner),
                    Err(FlowError::Invalid(_))
                ),
                "{what}"
            );
        }
    }
    // A one-bit change in s: the pair differs; repeated, it recovers elsewhere.
    let mut flipped = det.clone();
    flipped[40] ^= 1;
    invalid(check_signature_reproducible(&det, &flipped, owner));
    invalid(check_signature_reproducible(&flipped, &flipped, owner));
}

// --- viewing key ---------------------------------------------------------------------

#[test]
fn viewing_key_status_compares_with_the_derived_key() {
    let a = signer(SIGNER_A);
    let b = signer(SIGNER_B);
    assert_eq!(viewing_key_status(&a.keys, None), ViewingKeyStatus::Unset);
    assert_eq!(
        viewing_key_status(&a.keys, Some([0; 32])),
        ViewingKeyStatus::Unset
    );
    assert_eq!(
        viewing_key_status(&a.keys, Some(a.keys.viewing_public_key())),
        ViewingKeyStatus::Matches
    );
    // The key does not depend on the revocable-key index.
    assert_eq!(
        viewing_key_status(
            &a.keys.with_revocable_key_index(7),
            Some(a.keys.viewing_public_key())
        ),
        ViewingKeyStatus::Matches
    );
    let other = b.keys.viewing_public_key();
    assert_eq!(
        viewing_key_status(&a.keys, Some(other)),
        ViewingKeyStatus::Other(other)
    );
}

// --- registration planning ------------------------------------------------------------

fn data(txs: &[TxRequest]) -> Vec<String> {
    txs.iter().map(|t| hex0x(&t.data)).collect()
}

#[test]
fn plan_registration_matches_the_sdk_matrix() {
    let acc = sdk_acc();
    let a = signer(SIGNER_A);
    let b = signer(SIGNER_B);
    let foreign_nkh = b.keys.nullifying_key_hash().unwrap();
    for case in acc["registration"].as_array().unwrap() {
        let status = match s(&case["nullifyingKeys"]) {
            "zero" => KeystoreStatus::Unregistered,
            "own" => KeystoreStatus::Registered {
                index: 0,
                position: 3,
            },
            "foreign" => KeystoreStatus::ForeignKeys {
                nullifying_key_hash: Some(foreign_nkh),
            },
            x => panic!("{x}"),
        };
        let onchain_vk = match s(&case["viewingKeys"]) {
            "zero" => [0; 32],
            "own" => a.keys.viewing_public_key(),
            "foreign" => b.keys.viewing_public_key(),
            x => panic!("{x}"),
        };
        let viewing = viewing_key_status(&a.keys, Some(onchain_vk));
        let planned = plan_registration(&a.keys, KS, status, viewing);
        let sdk: Vec<String> = [&case["setAuthPolicy"], &case["setViewingKey"]]
            .into_iter()
            .filter(|v| !v.is_null())
            .map(|v| s(v).to_string())
            .collect();
        let label = format!(
            "nkh={} vk={}",
            s(&case["nullifyingKeys"]),
            s(&case["viewingKeys"])
        );
        if s(&case["nullifyingKeys"]) == "foreign" {
            // Divergence (spec C12): the SDK says "already registered" or even
            // publishes this key family's viewing key; Kao refuses.
            assert!(
                case["alreadyRegistered"] == true
                    || sdk == [s(&acc["registration"][0]["setViewingKey"])],
                "{label}"
            );
            assert!(
                matches!(planned, Err(FlowError::ForeignKeys)),
                "{label}: {planned:?}"
            );
            continue;
        }
        let planned = planned.unwrap();
        assert_eq!(data(&planned), sdk, "{label}");
        assert_eq!(planned.is_empty(), case["alreadyRegistered"] == true);
        for tx in &planned {
            assert_eq!(tx.to, alloy_addr(&case["to"]), "{label}");
            assert_eq!(tx.value, U256::ZERO);
        }
    }
}

#[test]
fn plan_registration_matches_the_live_keystore_vectors() {
    let ks = sdk_ks();
    let a = signer(SIGNER_A);
    let reg = &ks["registration"];
    let fresh = plan_registration(
        &a.keys,
        KS,
        KeystoreStatus::Unregistered,
        ViewingKeyStatus::Unset,
    )
    .unwrap();
    assert_eq!(
        data(&fresh),
        [
            s(&reg["fresh"]["setAuthPolicy"]),
            s(&reg["fresh"]["setViewingKey"])
        ]
    );
    assert_eq!(fresh[0].to, alloy_addr(&reg["fresh"]["to"]));
    // includeViewingKey: false = the first tx alone.
    assert_eq!(
        hex0x(&fresh[0].data),
        s(&reg["freshNoViewingKey"]["setAuthPolicy"])
    );
    let registered = KeystoreStatus::Registered {
        index: 0,
        position: 1010,
    };
    let resume = plan_registration(&a.keys, KS, registered, ViewingKeyStatus::Unset).unwrap();
    assert_eq!(
        data(&resume),
        [s(&reg["partialResume_authSet_vkUnset"]["setViewingKey"])]
    );
    assert!(
        plan_registration(&a.keys, KS, registered, ViewingKeyStatus::Matches)
            .unwrap()
            .is_empty()
    );
    assert_eq!(reg["complete"]["alreadyRegistered"], true);
    assert_eq!(
        reg["foreignNullifyingKeyRegistered"]["alreadyRegistered"],
        true
    );
    assert!(matches!(
        plan_registration(
            &a.keys,
            KS,
            KeystoreStatus::ForeignKeys {
                nullifying_key_hash: Some(Field::from(12345u64))
            },
            ViewingKeyStatus::Matches
        ),
        Err(FlowError::ForeignKeys)
    ));
    assert_eq!(
        dec(&reg["fresh"]["nullifyingKeyHash"]),
        a.keys.nullifying_key_hash().unwrap()
    );
    assert_eq!(
        dec(&reg["fresh"]["authDigest"]),
        a.keys.auth_digest().unwrap()
    );
}

#[test]
fn plan_registration_never_overwrites_or_guesses() {
    let a = signer(SIGNER_A);
    let other = ViewingKeyStatus::Other([7; 32]);
    // Unregistered + someone else's viewing key: register, keep the key (SDK too).
    let p = plan_registration(&a.keys, KS, KeystoreStatus::Unregistered, other).unwrap();
    assert_eq!(p.len(), 1);
    assert_eq!(&p[0].data[..4], IKeystore::setAuthPolicyCall::SELECTOR);
    let registered = KeystoreStatus::Registered {
        index: 3,
        position: 0,
    };
    assert!(plan_registration(&a.keys, KS, registered, other)
        .unwrap()
        .is_empty());
    // Beyond the gap: refuse (find the index first).
    invalid(plan_registration(
        &a.keys,
        KS,
        KeystoreStatus::IndexBeyondGap,
        ViewingKeyStatus::Unset,
    ));
    // A foreign family never gets our viewing key (spec C12).
    for vk in [ViewingKeyStatus::Unset, ViewingKeyStatus::Matches, other] {
        assert!(matches!(
            plan_registration(
                &a.keys,
                KS,
                KeystoreStatus::ForeignKeys {
                    nullifying_key_hash: None
                },
                vk
            ),
            Err(FlowError::ForeignKeys)
        ));
    }
    // Registering at the persisted index uses that index's digest.
    let k3 = a.keys.with_revocable_key_index(3);
    let p = plan_registration(
        &k3,
        KS,
        KeystoreStatus::Unregistered,
        ViewingKeyStatus::Unset,
    )
    .unwrap();
    assert_eq!(
        p[0].data,
        abi::set_auth_policy_calldata(digest_of(&a, 3), a.keys.nullifying_key_hash().unwrap())
    );
    assert_eq!(
        p[1].data,
        abi::set_viewing_key_calldata(&a.keys.viewing_public_key())
    );
}

#[test]
fn live_registration_calldata_is_reencoded_byte_exact() {
    let live: Value = serde_json::from_str(REGISTRATION_INPUTS).unwrap();
    let auth = &live["set_auth_policy"];
    let data =
        abi::set_auth_policy_calldata(dec(&auth["auth_digest"]), dec(&auth["nullifying_key_hash"]));
    assert_eq!(hex0x(&data), s(&auth["input"]));
    assert_eq!(alloy_addr(&auth["to"]), KS);
    let vk = &live["set_viewing_key"];
    let key: [u8; 32] = bytes(&vk["viewing_key"]).try_into().unwrap();
    assert_eq!(hex0x(&abi::set_viewing_key_calldata(&key)), s(&vk["input"]));
    // The SDK built the same bytes (spec4 liveRegistration).
    let ks = sdk_ks();
    assert_eq!(
        s(&ks["liveRegistration"]["setAuthPolicyCalldata"]),
        s(&auth["input"])
    );
    assert_eq!(
        s(&ks["liveRegistration"]["setViewingKeyCalldata"]),
        s(&vk["input"])
    );
    // Its leaf is the first live LeafInserted.
    let first = addr(FIRST_REGISTRANT);
    let leaf = note::keystore_leaf(
        first,
        dec(&auth["nullifying_key_hash"]),
        dec(&auth["auth_digest"]),
    )
    .unwrap();
    assert_eq!(leaf, dec(&ks["liveRegistration"]["leaf"]));
    let (_, tree) = live_head();
    assert_eq!(tree.position(leaf), Some(0));
}

#[test]
fn disable_viewing_key_is_set_viewing_key_zero() {
    let tx = disable_viewing_key_tx(KS);
    assert_eq!(tx.to, KS);
    assert_eq!(tx.value, U256::ZERO);
    let call = IKeystore::setViewingKeyCall::abi_decode(&tx.data).unwrap();
    assert_eq!(call._viewingKey, B256::ZERO);
}

#[test]
fn registration_capacity() {
    let leaves: Vec<Field> = fillers().into_iter().take(3).collect();
    let tree = tree_of(&leaves);
    check_registration_capacity(&tree, 4).unwrap();
    check_registration_capacity(&tree, MAX_KEYSTORE_TREE_SIZE).unwrap();
    check_registration_capacity(&tree, u64::MAX).unwrap();
    invalid(check_registration_capacity(&tree, 3));
    invalid(check_registration_capacity(&tree, 2));
    invalid(check_registration_capacity(&KeystoreTree::new(), 0));
    check_registration_capacity(&KeystoreTree::new(), 1).unwrap();
    // The live tree on Sepolia's limit.
    let (_, live) = live_head();
    check_registration_capacity(&live, MAX_KEYSTORE_TREE_SIZE).unwrap();
    invalid(check_registration_capacity(&live, 1010));
    check_registration_capacity(&live, 1011).unwrap();
    // The circuits' depth cap (spec verification "missed 8"): governance can
    // raise maxKeystoreTreeSize past 2^18, the usable capacity stays 2^18.
    // (The full 2^18-leaf check is the ignored, slow review_5 test below.)
    let cap = 1u64 << KEYSTORE_MAX_DEPTH;
    assert_eq!(cap, MAX_KEYSTORE_TREE_SIZE);
    assert_eq!(keystore_capacity(MAX_KEYSTORE_TREE_SIZE), cap);
    assert_eq!(keystore_capacity(cap + 1), cap);
    assert_eq!(keystore_capacity(u64::MAX), cap);
    assert_eq!(keystore_capacity(cap - 1), cap - 1);
    assert_eq!(keystore_capacity(1011), 1011);
    assert_eq!(keystore_capacity(0), 0);
}

/// Review N2: the usable-capacity rule lives in one place,
/// `v2::keystore_capacity`; the deprecated `account::usable_keystore_capacity`
/// delegates to it and `check_registration_capacity` enforces exactly it.
#[test]
#[allow(deprecated)]
fn registration_capacity_is_the_single_keystore_capacity_rule() {
    use privacy_pools::v2::flow::account::usable_keystore_capacity;
    let tree = tree_of(&fillers().into_iter().take(3).collect::<Vec<_>>());
    for max in [
        0,
        1,
        3,
        4,
        1011,
        (1 << 18) - 1,
        1 << 18,
        (1 << 18) + 1,
        u64::MAX,
    ] {
        assert_eq!(
            usable_keystore_capacity(max),
            keystore_capacity(max),
            "{max}"
        );
        assert_eq!(
            check_registration_capacity(&tree, max).is_ok(),
            (tree.size() as u64) < keystore_capacity(max),
            "{max}"
        );
        // The predicted registration tree agrees on the same boundary.
        assert_eq!(
            tree.with_pending_registration(leaf_of(&signer(SIGNER_A), 0), max)
                .is_ok(),
            check_registration_capacity(&tree, max).is_ok(),
            "{max}"
        );
    }
}

// --- status ----------------------------------------------------------------------

#[test]
fn live_head_statuses() {
    let (logs, tree) = live_head();
    let a = signer(SIGNER_A);
    // Our test account never registered on Sepolia.
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &logs, DEFAULT_REVOCABLE_KEY_GAP).unwrap(),
        KeystoreStatus::Unregistered
    );
    // Every sampled live account is foreign to our keys, with its logged nkh —
    // and that hint is confirmed by the verified tree.
    let mut n = 0;
    for e in logs.events() {
        let Event::AuthPolicy {
            account,
            nullifying_key_hash: Some(nkh),
            ..
        } = &e.event
        else {
            continue;
        };
        let st =
            keystore_status(&a.keys, *account, &tree, &logs, DEFAULT_REVOCABLE_KEY_GAP).unwrap();
        assert_eq!(
            st,
            KeystoreStatus::ForeignKeys {
                nullifying_key_hash: Some(*nkh)
            }
        );
        let digest = logs.auth_digest(*account).unwrap();
        assert!(tree
            .position(note::keystore_leaf(*account, *nkh, digest).unwrap())
            .is_some());
        n += 1;
    }
    assert!(n > 100, "{n}");
}

#[test]
fn registered_after_the_predicted_insert() {
    let ks = sdk_ks();
    let p = &ks["predictedRegistration"];
    let (logs, head) = live_head();
    assert_eq!(head.size() as u64, p["headTreeSize"].as_u64().unwrap());
    assert_eq!(head.root(), Some(dec(&p["headRoot"])));
    assert_eq!(head.root(), Some(dec(&p["onchainCurrentRootAtHead"])));
    let a = signer(SIGNER_A);
    let leaf = a.keys.keystore_leaf(a.owner).unwrap();
    let predicted = head
        .with_pending_registration(leaf, MAX_KEYSTORE_TREE_SIZE)
        .unwrap();
    assert_eq!(predicted.root(), Some(dec(&p["predictedRoot"])));
    let proof = predicted.generate_proof(1010).unwrap();
    assert_eq!(proof.index, p["predictedLeafIndex"].as_u64().unwrap());
    assert_eq!(
        proof.siblings.len() as u64,
        p["predictedSiblingCount"].as_u64().unwrap()
    );
    // Once it lands, the status is Registered at array position 1010 even with
    // the AuthPolicySet hint absent from the logs.
    let tree = with_registered(&head, leaf);
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &logs, DEFAULT_REVOCABLE_KEY_GAP).unwrap(),
        KeystoreStatus::Registered {
            index: 0,
            position: 1010
        }
    );
    // A second registration of the same leaf is refused.
    assert!(tree
        .with_pending_registration(leaf, MAX_KEYSTORE_TREE_SIZE)
        .is_err());
}

#[test]
fn index_discovery_matches_the_sdk() {
    let acc = sdk_acc();
    let a = signer(SIGNER_A);
    let nkh = a.keys.nullifying_key_hash().unwrap();
    for case in acc["indexDiscovery"].as_array().unwrap() {
        let gap = case["gap"].as_u64().unwrap();
        let result = s(&case["result"]);
        let Some(k) = case["onChainIndex"].as_u64() else {
            // Never registered: the SDK throws KeystoreNotRegistered.
            assert_eq!(result, "KeystoreNotRegistered");
            let tree = tree_of(&fillers()[..10]);
            assert_eq!(
                keystore_status(&a.keys, a.owner, &tree, &ChainLogs::new(), gap).unwrap(),
                KeystoreStatus::Unregistered
            );
            continue;
        };
        let tree = tree_of(&synthetic_leaves(10, 4, leaf_of(&a, k)));
        let logs = logs_of([
            auth_policy_set(1, a.owner, nkh, digest_of(&a, 0)),
            auth_policy_updated(2, a.owner, digest_of(&a, k)),
        ]);
        let got = keystore_status(&a.keys, a.owner, &tree, &logs, gap).unwrap();
        let registered = KeystoreStatus::Registered {
            index: k,
            position: 4,
        };
        if let Some(index) = result.strip_prefix("0x") {
            assert_eq!(u64::from_str_radix(index, 16).unwrap(), k);
            assert_eq!(got, registered, "k={k} gap={gap}");
        } else {
            assert_eq!(result, "RevocableKeyIndexNotFound");
            let n = a.keys.revocable_key_index();
            if k == n || k == n + 1 {
                // Divergence: Kao also tries the keys' own (persisted) index
                // and the next one (a landed rotation).
                assert_eq!(got, registered, "k={k} gap={gap}");
            } else {
                // Verified by the tree: leaf(owner, our nkh, logged digest).
                assert_eq!(got, KeystoreStatus::IndexBeyondGap, "k={k} gap={gap}");
            }
        }
        // With the persisted index, the gap never matters.
        assert_eq!(
            keystore_status(
                &a.keys.with_revocable_key_index(k),
                a.owner,
                &tree,
                &logs,
                0
            )
            .unwrap(),
            registered
        );
    }
    // spec4 keystore_vectors indexDiscovery (digest at index 2, gap 2, none).
    let ks = sdk_ks();
    let d = &ks["indexDiscovery"];
    assert_eq!(hex_u64(s(&d["onChainDigestIsIndex2"])), 2);
    assert_eq!(s(&d["gapLimit2"]), "RevocableKeyIndexNotFound");
    assert_eq!(s(&d["unregistered"]), "KeystoreNotRegistered");
    let tree = tree_of(&synthetic_leaves(6, 5, leaf_of(&a, 2)));
    let logs = logs_of([auth_policy_set(1, a.owner, nkh, digest_of(&a, 2))]);
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &logs, 20).unwrap(),
        KeystoreStatus::Registered {
            index: 2,
            position: 5
        }
    );
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &logs, 2).unwrap(),
        KeystoreStatus::IndexBeyondGap
    );
}

#[test]
fn status_beyond_the_default_gap_with_the_persisted_index() {
    let a = signer(SIGNER_A);
    let k25 = a.keys.with_revocable_key_index(25);
    let tree = tree_of(&synthetic_leaves(9, 8, k25.keystore_leaf(a.owner).unwrap()));
    let none = ChainLogs::new();
    // Index 0 keys, no hints: nothing found, nothing logged.
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &none, DEFAULT_REVOCABLE_KEY_GAP).unwrap(),
        KeystoreStatus::Unregistered
    );
    // Persisted index 25: found directly.
    assert_eq!(
        keystore_status(&k25, a.owner, &tree, &none, DEFAULT_REVOCABLE_KEY_GAP).unwrap(),
        KeystoreStatus::Registered {
            index: 25,
            position: 8
        }
    );
    // Index 0 keys, a wider gap finds it.
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &none, 26).unwrap(),
        KeystoreStatus::Registered {
            index: 25,
            position: 8
        }
    );
}

#[test]
fn status_from_hints_when_no_leaf_matches() {
    let a = signer(SIGNER_A);
    let b = signer(SIGNER_B);
    let nkh_a = a.keys.nullifying_key_hash().unwrap();
    let nkh_b = b.keys.nullifying_key_hash().unwrap();
    let gap = DEFAULT_REVOCABLE_KEY_GAP;

    // Our nkh logged, digest not derivable within the gap, leaf in the tree.
    let far = a.keys.with_revocable_key_index(100);
    let far_digest = far.auth_digest().unwrap();
    let tree = tree_of(&synthetic_leaves(4, 1, far.keystore_leaf(a.owner).unwrap()));
    let logs = logs_of([auth_policy_set(1, a.owner, nkh_a, far_digest)]);
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &logs, gap).unwrap(),
        KeystoreStatus::IndexBeyondGap
    );
    // Only the rotation is in the logs: the digest hint alone, verified by the tree.
    let logs = logs_of([auth_policy_updated(1, a.owner, far_digest)]);
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &logs, gap).unwrap(),
        KeystoreStatus::IndexBeyondGap
    );
    // Our nkh logged but the leaf is not in this tree (a stale or forged
    // hint): unconfirmed, so no verdict from it; the on-chain read settles it.
    let empty_tree = tree_of(&fillers()[..4]);
    let logs = logs_of([auth_policy_set(1, a.owner, nkh_a, far_digest)]);
    let st = keystore_status(&a.keys, a.owner, &empty_tree, &logs, gap).unwrap();
    assert_eq!(st, KeystoreStatus::Unregistered);
    assert_eq!(
        confirm_keystore_status(st, &a.keys, Some(nkh_a)).unwrap(),
        KeystoreStatus::IndexBeyondGap
    );

    // B's key family registered on A's address, confirmed by the tree.
    let foreign_leaf = note::keystore_leaf(a.owner, nkh_b, digest_of(&b, 0)).unwrap();
    let tree = tree_of(&synthetic_leaves(4, 2, foreign_leaf));
    let logs = logs_of([auth_policy_set(1, a.owner, nkh_b, digest_of(&b, 0))]);
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &logs, gap).unwrap(),
        KeystoreStatus::ForeignKeys {
            nullifying_key_hash: Some(nkh_b)
        }
    );
    // ...and still after B rotated (its leaf now carries the newer digest).
    let rotated_leaf = note::keystore_leaf(a.owner, nkh_b, digest_of(&b, 1)).unwrap();
    let rotated = tree_of(&synthetic_leaves(4, 2, rotated_leaf));
    let logs = logs_of([
        auth_policy_set(1, a.owner, nkh_b, digest_of(&b, 0)),
        auth_policy_updated(2, a.owner, digest_of(&b, 1)),
    ]);
    assert_eq!(
        keystore_status(&a.keys, a.owner, &rotated, &logs, gap).unwrap(),
        KeystoreStatus::ForeignKeys {
            nullifying_key_hash: Some(nkh_b)
        }
    );
    // Only its rotation logged: the hint names no nkh, so the tree cannot
    // confirm it — no permanent verdict (review finding 4); the verified
    // on-chain nullifyingKeys(owner) settles it.
    let logs = logs_of([auth_policy_updated(1, a.owner, digest_of(&b, 1))]);
    let st = keystore_status(&a.keys, a.owner, &rotated, &logs, gap).unwrap();
    assert_eq!(st, KeystoreStatus::Unregistered);
    assert_eq!(
        confirm_keystore_status(st, &a.keys, Some(nkh_b)).unwrap(),
        KeystoreStatus::ForeignKeys {
            nullifying_key_hash: Some(nkh_b)
        }
    );
    // Hints for other accounts don't leak into ours.
    let logs = logs_of([auth_policy_set(1, b.owner, nkh_b, digest_of(&b, 0))]);
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &logs, gap).unwrap(),
        KeystoreStatus::Unregistered
    );
}

#[test]
fn verified_leaf_beats_forged_hints() {
    let a = signer(SIGNER_A);
    let b = signer(SIGNER_B);
    let tree = tree_of(&synthetic_leaves(5, 3, leaf_of(&a, 0)));
    // A log source claims a foreign registration for our address.
    let forged = logs_of([auth_policy_set(
        1,
        a.owner,
        b.keys.nullifying_key_hash().unwrap(),
        Field::from(9u64),
    )]);
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &forged, DEFAULT_REVOCABLE_KEY_GAP).unwrap(),
        KeystoreStatus::Registered {
            index: 0,
            position: 3
        }
    );
    // A forged foreign hint the tree does not confirm: no verdict from it
    // (never a permanent ForeignKeys); registration goes ahead once the
    // on-chain nullifyingKeys(owner) confirms zero.
    let tree = tree_of(&fillers()[..5]);
    let st = keystore_status(&a.keys, a.owner, &tree, &forged, DEFAULT_REVOCABLE_KEY_GAP).unwrap();
    assert_eq!(st, KeystoreStatus::Unregistered);
    assert_eq!(
        confirm_keystore_status(st, &a.keys, None).unwrap(),
        KeystoreStatus::Unregistered
    );
    // The same leaves under another owner are not ours.
    assert_eq!(
        keystore_status(
            &a.keys,
            b.owner,
            &tree_of(&synthetic_leaves(5, 3, leaf_of(&a, 0))),
            &ChainLogs::new(),
            DEFAULT_REVOCABLE_KEY_GAP
        )
        .unwrap(),
        KeystoreStatus::Unregistered
    );
}

#[test]
fn status_hints_are_checked_newest_first_and_bounded() {
    let a = signer(SIGNER_A);
    let b = signer(SIGNER_B);
    let nkh_b = b.keys.nullifying_key_hash().unwrap();
    let gap = DEFAULT_REVOCABLE_KEY_GAP;
    let foreign_leaf = note::keystore_leaf(a.owner, nkh_b, digest_of(&b, 0)).unwrap();
    let tree = tree_of(&synthetic_leaves(6, 2, foreign_leaf));
    let foreign = KeystoreStatus::ForeignKeys {
        nullifying_key_hash: Some(nkh_b),
    };
    // An honest AuthPolicySet followed by a forged rotation and a forged
    // second registration (impossible on-chain): every logged digest and
    // nkh is tried, so the honest leaf still confirms the verdict.
    let mut events = vec![
        auth_policy_set(1, a.owner, nkh_b, digest_of(&b, 0)),
        auth_policy_updated(2, a.owner, Field::from(9u64)),
        auth_policy_set(3, a.owner, Field::from(77u64), Field::from(10u64)),
    ];
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &logs_of(events.clone()), gap).unwrap(),
        foreign
    );
    // A flood of forged hints for the account: only the newest (capped) are
    // tried, so the work stays bounded (uncapped, this would be ~50M
    // Poseidon hashes) and the honest hint drops out — fail-safe
    // `Unregistered`, never a wrong verdict; the on-chain read settles it.
    events.extend((0..10_000u64).map(|i| {
        ev(
            10 + i,
            0,
            Event::AuthPolicy {
                account: a.owner,
                auth_digest: Field::from(1_000 + i),
                nullifying_key_hash: (i % 2 == 0).then(|| Field::from(50_000 + i)),
            },
        )
    }));
    let st = keystore_status(&a.keys, a.owner, &tree, &logs_of(events), gap).unwrap();
    assert_eq!(st, KeystoreStatus::Unregistered);
    assert_eq!(
        confirm_keystore_status(st, &a.keys, Some(nkh_b)).unwrap(),
        foreign
    );
    // Our own leaf is found whatever the hints say.
    let own = tree_of(&synthetic_leaves(6, 4, leaf_of(&a, 3)));
    let flood = logs_of((0..1_000u64).map(|i| auth_policy_updated(i, a.owner, Field::from(i))));
    assert_eq!(
        keystore_status(&a.keys, a.owner, &own, &flood, gap).unwrap(),
        KeystoreStatus::Registered {
            index: 3,
            position: 4
        }
    );
}

#[test]
fn confirm_keystore_status_settles_with_the_onchain_nullifying_key() {
    use KeystoreStatus::{IndexBeyondGap, Unregistered};
    let a = signer(SIGNER_A);
    let b = signer(SIGNER_B);
    let ours = a.keys.nullifying_key_hash().unwrap();
    let theirs = b.keys.nullifying_key_hash().unwrap();
    let registered = KeystoreStatus::Registered {
        index: 2,
        position: 7,
    };
    let foreign = |h: Option<Field>| KeystoreStatus::ForeignKeys {
        nullifying_key_hash: h,
    };
    for (status, onchain, want) in [
        (Unregistered, None, Unregistered),
        (Unregistered, Some(Field::ZERO), Unregistered),
        (Unregistered, Some(ours), IndexBeyondGap),
        (Unregistered, Some(theirs), foreign(Some(theirs))),
        (foreign(None), Some(theirs), foreign(Some(theirs))),
        (registered, Some(ours), registered),
        (IndexBeyondGap, Some(ours), IndexBeyondGap),
        (foreign(Some(theirs)), Some(theirs), foreign(Some(theirs))),
    ] {
        assert_eq!(
            confirm_keystore_status(status, &a.keys, onchain).unwrap(),
            want,
            "{status:?} + {onchain:?}"
        );
    }
    // A registration never disappears and its nkh never changes: anything
    // contradicting a verdict of the verified tree is an error.
    for (status, onchain) in [
        (registered, None),
        (registered, Some(theirs)),
        (IndexBeyondGap, None),
        (IndexBeyondGap, Some(theirs)),
        (foreign(Some(theirs)), None),
        (foreign(Some(theirs)), Some(ours)),
        (foreign(Some(theirs)), Some(Field::from(5u64))),
        (foreign(None), None),
        (foreign(None), Some(ours)),
    ] {
        match confirm_keystore_status(status, &a.keys, onchain) {
            Err(FlowError::Crate(privacy_pools::Error::Chain(m))) => {
                assert!(m.contains("contradicts"), "{m}")
            }
            other => panic!("{status:?} + {onchain:?}: {other:?}"),
        }
    }
    // End to end: a forged foreign hint, then the verified read.
    let tree = tree_of(&fillers()[..5]);
    let forged = logs_of([auth_policy_set(1, a.owner, theirs, Field::from(9u64))]);
    let st = keystore_status(&a.keys, a.owner, &tree, &forged, DEFAULT_REVOCABLE_KEY_GAP).unwrap();
    let fresh = confirm_keystore_status(st, &a.keys, None).unwrap();
    assert_eq!(
        plan_registration(&a.keys, KS, fresh, ViewingKeyStatus::Unset)
            .unwrap()
            .len(),
        2
    );
    let taken = confirm_keystore_status(st, &a.keys, Some(theirs)).unwrap();
    assert!(matches!(
        plan_registration(&a.keys, KS, taken, ViewingKeyStatus::Unset),
        Err(FlowError::ForeignKeys)
    ));
}

#[test]
fn status_edge_cases() {
    let a = signer(SIGNER_A);
    let none = ChainLogs::new();
    // Empty tree.
    assert_eq!(
        keystore_status(&a.keys, a.owner, &KeystoreTree::new(), &none, 20).unwrap(),
        KeystoreStatus::Unregistered
    );
    // Gap 0: only the keys' own index.
    let tree = tree_of(&synthetic_leaves(3, 0, leaf_of(&a, 0)));
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &none, 0).unwrap(),
        KeystoreStatus::Registered {
            index: 0,
            position: 0
        }
    );
    // Gap bounds.
    invalid(keystore_status(
        &a.keys,
        a.owner,
        &tree,
        &none,
        MAX_REVOCABLE_KEY_GAP + 1,
    ));
    invalid(keystore_status(&a.keys, a.owner, &tree, &none, u64::MAX));
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &none, MAX_REVOCABLE_KEY_GAP).unwrap(),
        KeystoreStatus::Registered {
            index: 0,
            position: 0
        }
    );
    // Two leaves of one account (impossible on-chain): a corrupt tree.
    let tree = tree_of(&[leaf_of(&a, 0), fillers()[0], leaf_of(&a, 1)]);
    match keystore_status(&a.keys, a.owner, &tree, &none, 20) {
        Err(FlowError::Crate(privacy_pools::Error::Chain(m))) => {
            assert!(m.contains("corrupt"), "{m}")
        }
        other => panic!("{other:?}"),
    }
}

// --- rotation ----------------------------------------------------------------------

#[test]
fn rotation_matches_the_sdk_on_synthetic_trees() {
    let acc = sdk_acc();
    let a = signer(SIGNER_A);
    let cases = acc["rotations"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let size = case["size"].as_u64().unwrap() as usize;
        let position = case["position"].as_u64().unwrap() as usize;
        let n = case["index"].as_u64().unwrap();
        let label = format!("size={size} position={position} n={n}");
        let tree = tree_of(&synthetic_leaves(size, position, leaf_of(&a, n)));
        assert_eq!(tree.root(), Some(dec(&case["root"])), "{label}");
        let keys = a.keys.with_revocable_key_index(n);
        assert_eq!(keys.auth_digest().unwrap(), dec(&case["oldAuthDigest"]));
        let (tx, next) = rotation_tx(&keys, a.owner, &tree, KS).unwrap();
        assert_eq!(hex0x(&tx.data), s(&case["calldata"]), "{label}");
        assert_eq!(tx.to, alloy_addr(&case["to"]));
        assert_eq!(tx.value, U256::ZERO);
        assert_eq!(next.revocable_key_index(), hex_u64(s(&case["newIndex"])));
        assert_eq!(next.revocable_key_index(), n + 1);
        assert_eq!(next.auth_digest().unwrap(), dec(&case["newAuthDigest"]));
        assert_eq!(
            next.nullifying_key_hash().unwrap(),
            keys.nullifying_key_hash().unwrap()
        );
        let proof = tree.tree().generate_proof(position).unwrap();
        assert_eq!(
            proof.siblings.len() as u64,
            case["compressedSiblingCount"].as_u64().unwrap()
        );
        assert_eq!(proof.index, case["proofIndex"].as_u64().unwrap());
    }
}

#[test]
fn rotation_matches_the_sdk_on_the_live_tree() {
    let ks = sdk_ks();
    let r = &ks["rotation"];
    let a = signer(SIGNER_A);
    let (_, head) = live_head();
    let tree = with_registered(&head, a.keys.keystore_leaf(a.owner).unwrap());
    let (tx, next) = rotation_tx(&a.keys, a.owner, &tree, KS).unwrap();
    assert_eq!(hex0x(&tx.data), s(&r["calldata"]));
    assert_eq!(tx.to, alloy_addr(&r["to"]));
    assert_eq!(next.revocable_key_index(), 1);
    assert_eq!(next.auth_digest().unwrap(), dec(&r["newAuthDigest"]));
    assert_eq!(a.keys.auth_digest().unwrap(), dec(&r["oldAuthDigest"]));
    let call = IKeystore::updateAuthPolicyCall::abi_decode(&tx.data).unwrap();
    assert_eq!(call._siblingNodes.len(), 18);
    let sdk_siblings: Vec<U256> = r["siblings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| s(v).parse().unwrap())
        .collect();
    assert_eq!(call._siblingNodes, sdk_siblings);
    let proof = tree.tree().generate_proof(1010).unwrap();
    assert_eq!(
        proof.siblings.len() as u64,
        r["compressedSiblingCount"].as_u64().unwrap()
    );
    assert_eq!(proof.index, r["leafIndex"].as_u64().unwrap());
    // After the rotation lands, status finds the new index.
    let mut rotated = tree.clone();
    let new_leaf = next.keystore_leaf(a.owner).unwrap();
    let mut imt = tree.tree().clone();
    imt.update(1010, new_leaf).unwrap();
    rotated
        .apply_leaf_updated(new_leaf, imt.root().unwrap(), 1010)
        .unwrap();
    assert_eq!(
        keystore_status(&a.keys, a.owner, &rotated, &ChainLogs::new(), 20).unwrap(),
        KeystoreStatus::Registered {
            index: 1,
            position: 1010
        }
    );
    // The old keys can no longer rotate (their leaf is gone): a stale index,
    // not "not registered".
    assert!(matches!(
        rotation_tx(&a.keys, a.owner, &rotated, KS),
        Err(FlowError::StaleKeyIndex {
            keys: 0,
            registered: 1
        })
    ));
    // Rebuilding the prepared rotation's siblings against the newer tree:
    // it already landed.
    let m = invalid(update_auth_policy_tx(
        a.owner,
        a.keys.nullifying_key_hash().unwrap(),
        a.keys.auth_digest().unwrap(),
        next.auth_digest().unwrap(),
        &rotated,
        KS,
    ));
    assert!(m.contains("landed"), "{m}");
    rotation_tx(&next, a.owner, &rotated, KS).unwrap();
}

#[test]
fn live_rotation_is_reproduced_byte_exact() {
    let ks = sdk_ks();
    let lr = &ks["liveRotation"];
    let logs = live_logs(ROTATION_BLOCK);
    let tree = logs.keystore_tree().unwrap();
    assert_eq!(tree.size() as u64, lr["treeSizeBefore"].as_u64().unwrap());
    assert_eq!(tree.root(), Some(dec(&lr["rebuiltRootBefore"])));
    // Digests from the live AuthPolicyUpdated (`P account old new`), nkh from
    // the account's AuthPolicySet hint.
    let account = addr(ROTATED_ACCOUNT);
    let p: Vec<&str> = EVENTS
        .lines()
        .find(|l| l.split_whitespace().nth(2) == Some("P"))
        .unwrap()
        .split_whitespace()
        .collect();
    assert_eq!(p[0].parse::<u64>().unwrap(), ROTATION_BLOCK);
    assert_eq!(addr(p[3]), account);
    let (old, new) = (hexf(p[4]), hexf(p[5]));
    let all = live_logs(u64::MAX);
    assert_eq!(all.auth_digest(account), Some(new));
    let nkh = all.nullifying_key_hash(account).unwrap();
    let old_leaf = note::keystore_leaf(account, nkh, old).unwrap();
    assert_eq!(
        tree.position(old_leaf),
        Some(lr["oldLeafIndex"].as_u64().unwrap() as usize)
    );
    let tx = update_auth_policy_tx(account, nkh, old, new, &tree, KS).unwrap();
    let live = ROTATION_INPUT
        .lines()
        .find(|l| l.starts_with("0x"))
        .unwrap()
        .trim();
    assert_eq!(hex0x(&tx.data), live);
    assert_eq!(lr["sdkCalldataEqualsLiveInput"], true);
    let proof = tree.tree().generate_proof(501).unwrap();
    assert_eq!(proof.index, lr["sdkProofIndex"].as_u64().unwrap());
    assert_eq!(
        proof.siblings.len() as u64,
        lr["sdkCompressedSiblingCount"].as_u64().unwrap()
    );
    // The chain's LeafUpdated then carries exactly the new leaf.
    let after = live_logs(ROTATION_BLOCK + 1).keystore_tree().unwrap();
    assert_eq!(
        after.position(note::keystore_leaf(account, nkh, new).unwrap()),
        Some(501)
    );
    assert_eq!(
        note::keystore_leaf(account, nkh, new).unwrap(),
        dec(&lr["newLeaf"])
    );
}

#[test]
fn rotation_guards() {
    let acc = sdk_acc();
    let g = &acc["rotationGuards"];
    assert_eq!(s(&g["unregistered"]), "KeystoreNotRegistered");
    assert_eq!(s(&g["leafMissing"]), "CurrentLeafNotFound");
    assert_eq!(s(&g["foreignNullifyingKey"]), "CurrentLeafNotFound");
    assert_eq!(s(&g["staleIndex"]), "CurrentLeafNotFound");
    let a = signer(SIGNER_A);
    let b = signer(SIGNER_B);
    // B's leaf in the tree, A rotating: unregistered / foreign / missing alike.
    let foreign = tree_of(&synthetic_leaves(5, 2, leaf_of(&b, 0)));
    assert!(matches!(
        rotation_tx(&a.keys, a.owner, &foreign, KS),
        Err(FlowError::NotRegistered)
    ));
    // Stale index (the SDK's CurrentLeafNotFound, not KeystoreNotRegistered):
    // the tree holds leaf_1 (n + 1) or leaf_7 (inside the gap), the keys are
    // at 0; the error names the index to continue from.
    let stale = tree_of(&synthetic_leaves(5, 2, leaf_of(&a, 1)));
    let stale_index = |r: Result<_, FlowError>| match r {
        Err(FlowError::StaleKeyIndex { keys, registered }) => (keys, registered),
        other => panic!("expected StaleKeyIndex, got {other:?}"),
    };
    assert_eq!(
        stale_index(rotation_tx(&a.keys, a.owner, &stale, KS)),
        (0, 1)
    );
    rotation_tx(&a.keys.with_revocable_key_index(1), a.owner, &stale, KS).unwrap();
    let stale7 = tree_of(&synthetic_leaves(5, 2, leaf_of(&a, 7)));
    assert_eq!(
        stale_index(rotation_tx(&a.keys, a.owner, &stale7, KS)),
        (0, 7)
    );
    // n + 1 is found even outside the gap (keys at 30, leaf_31 in the tree).
    let k30 = a.keys.with_revocable_key_index(30);
    let k31 = a.keys.with_revocable_key_index(31);
    let stale31 = tree_of(&synthetic_leaves(5, 2, k31.keystore_leaf(a.owner).unwrap()));
    assert_eq!(
        stale_index(rotation_tx(&k30, a.owner, &stale31, KS)),
        (30, 31)
    );
    // Registered far outside the search: indistinguishable without a wider
    // gap, NotRegistered (keystore_status with a wider gap finds it).
    let k40 = a.keys.with_revocable_key_index(40);
    let far = tree_of(&synthetic_leaves(5, 2, k40.keystore_leaf(a.owner).unwrap()));
    assert!(matches!(
        rotation_tx(&a.keys, a.owner, &far, KS),
        Err(FlowError::NotRegistered)
    ));
    // Empty tree.
    assert!(matches!(
        rotation_tx(&a.keys, a.owner, &KeystoreTree::new(), KS),
        Err(FlowError::NotRegistered)
    ));
    // Index overflow is refused before anything else.
    invalid(rotation_tx(
        &a.keys.with_revocable_key_index(u64::MAX),
        a.owner,
        &stale,
        KS,
    ));
    // Digest-level guards.
    let nkh = a.keys.nullifying_key_hash().unwrap();
    let tree = tree_of(&[leaf_of(&a, 0), fillers()[0], leaf_of(&a, 1)]);
    invalid(update_auth_policy_tx(
        a.owner,
        nkh,
        digest_of(&a, 0),
        digest_of(&a, 0),
        &tree,
        KS,
    ));
    // new == old is refused as such, before any tree lookup.
    let m = invalid(update_auth_policy_tx(
        a.owner,
        nkh,
        digest_of(&a, 5),
        digest_of(&a, 5),
        &tree,
        KS,
    ));
    assert!(m.contains("equals the old one"), "{m}");
    // The new leaf already exists (LeafAlreadyExists on-chain).
    invalid(update_auth_policy_tx(
        a.owner,
        nkh,
        digest_of(&a, 0),
        digest_of(&a, 1),
        &tree,
        KS,
    ));
    // Wrong owner or nkh: the old leaf is not there.
    assert!(matches!(
        update_auth_policy_tx(b.owner, nkh, digest_of(&a, 0), digest_of(&a, 2), &tree, KS),
        Err(FlowError::NotRegistered)
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Contract semantics, independent of the SDK: the calldata's siblings
    /// (compressed, zero-padded to 18) rebuild the current root from the old
    /// leaf and the post-update root from the new one.
    #[test]
    fn rotation_siblings_rebuild_both_roots(size in 1usize..=257, pos_seed in any::<u64>(), n in 0u64..4) {
        let a = signer(SIGNER_A);
        let position = (pos_seed % size as u64) as usize;
        let keys = a.keys.with_revocable_key_index(n);
        let tree = tree_of(&synthetic_leaves(size, position, leaf_of(&a, n)));
        let (tx, next) = rotation_tx(&keys, a.owner, &tree, KS).unwrap();
        let call = IKeystore::updateAuthPolicyCall::abi_decode(&tx.data).unwrap();
        prop_assert_eq!(call._siblingNodes.len(), KEYSTORE_MAX_DEPTH);
        prop_assert_eq!(call._oldAuthDigest, privacy_pools::field_to_u256(keys.auth_digest().unwrap()));
        prop_assert_eq!(call._updatedAuthDigest, privacy_pools::field_to_u256(next.auth_digest().unwrap()));
        let siblings: Vec<Field> = call._siblingNodes.iter().map(|&x| privacy_pools::u256_to_field(x)).collect();
        let index = tree.tree().generate_proof(position).unwrap().index;
        prop_assert_eq!(Some(compute_root(leaf_of(&a, n), index, &siblings).unwrap()), tree.root());
        let new_leaf = next.keystore_leaf(a.owner).unwrap();
        let mut updated = tree.tree().clone();
        updated.update(position, new_leaf).unwrap();
        prop_assert_eq!(Some(compute_root(new_leaf, index, &siblings).unwrap()), updated.root());
    }
}

// --- root validity -------------------------------------------------------------------

#[test]
fn keystore_root_validity() {
    let (logs, tree) = live_head();
    let head = tree.root().unwrap();
    assert!(keystore_root_valid(head, &tree, &logs, 0));
    assert!(keystore_root_valid(head, &tree, &logs, u64::MAX));
    assert!(!keystore_root_valid(Field::ZERO, &tree, &logs, 0));
    assert!(!keystore_root_valid(Field::from(1u64), &tree, &logs, 0));
    // The rotation's superseded root: valid strictly before validUntil
    // (spec4: previousRoots(2837815010…9566) = 1789049724 = rotation ts + 1200).
    let pre = sdk_ks()["liveRotation"]["rebuiltRootBefore"].clone();
    let pre = dec(&pre);
    assert_eq!(logs.keystore_root_valid_until(pre), Some(1_789_049_724));
    assert!(keystore_root_valid(pre, &tree, &logs, 1_789_048_524));
    assert!(keystore_root_valid(pre, &tree, &logs, 1_789_049_723));
    assert!(!keystore_root_valid(pre, &tree, &logs, 1_789_049_724));
    assert!(!keystore_root_valid(pre, &tree, &logs, u64::MAX));
    // The last superseded root at the head.
    let last = logs
        .events()
        .iter()
        .rev()
        .find_map(|e| match e.event {
            Event::KeystoreRootSuperseded {
                old_root,
                new_root,
                valid_until,
            } => Some((old_root, new_root, valid_until)),
            _ => None,
        })
        .unwrap();
    assert_eq!(Some(last.1), tree.root());
    assert!(keystore_root_valid(last.0, &tree, &logs, last.2 - 1));
    assert!(!keystore_root_valid(last.0, &tree, &logs, last.2));
    // Without the hints, only the current root is known.
    let bare = logs_of(Vec::new());
    assert!(!keystore_root_valid(last.0, &tree, &bare, 0));
    assert!(keystore_root_valid(head, &tree, &bare, 0));
    // The first RootSuperseded (old root 0, validUntil 0) never validates 0.
    assert_eq!(logs.keystore_root_valid_until(Field::ZERO), Some(0));
    assert!(!keystore_root_valid(Field::ZERO, &tree, &logs, 0));
    // Nor does a (forged) RootSuperseded that would keep root 0 alive:
    // `isKnownRoot(0)` is false whatever `previousRoots` says.
    let forged = logs_of([ev(
        1,
        0,
        Event::KeystoreRootSuperseded {
            old_root: Field::ZERO,
            new_root: head,
            valid_until: u64::MAX,
        },
    )]);
    assert_eq!(
        forged.keystore_root_valid_until(Field::ZERO),
        Some(u64::MAX)
    );
    assert!(!keystore_root_valid(Field::ZERO, &tree, &forged, 0));
    // An empty tree has no current root (and root 0 is not it).
    assert!(!keystore_root_valid(
        Field::ZERO,
        &KeystoreTree::new(),
        &bare,
        0
    ));
}

#[test]
fn root_current_again_after_a_revert_rotation() {
    // updateAuthPolicy(new, old) restores an earlier root; the contract deletes
    // its previousRoots entry. As the current root of the tree it is valid at
    // any time, whatever the earlier RootSuperseded said.
    let a = signer(SIGNER_A);
    let leaves = synthetic_leaves(3, 1, leaf_of(&a, 0));
    let tree = tree_of(&leaves);
    let r0 = tree.root().unwrap();
    let mut imt = tree.tree().clone();
    imt.update(1, leaf_of(&a, 1)).unwrap();
    let r1 = imt.root().unwrap();
    let logs = logs_of([
        ev(
            1,
            0,
            Event::KeystoreRootSuperseded {
                old_root: r0,
                new_root: r1,
                valid_until: 100,
            },
        ),
        ev(
            2,
            0,
            Event::KeystoreRootSuperseded {
                old_root: r1,
                new_root: r0,
                valid_until: 200,
            },
        ),
    ]);
    assert!(keystore_root_valid(r0, &tree, &logs, 1_000));
    assert!(keystore_root_valid(r1, &tree, &logs, 199));
    assert!(!keystore_root_valid(r1, &tree, &logs, 200));
}

// --- live decode -------------------------------------------------------------------

#[test]
fn raw_live_logs_decode_to_the_compact_fixture() {
    let raw: Value = serde_json::from_str(RAW_LOGS).unwrap();
    let syncer = Syncer::new(Deployment::SEPOLIA);
    let compact = live_events(u64::MAX);
    let mut decoded = Vec::new();
    for l in raw["logs"].as_array().unwrap() {
        let log: Log = serde_json::from_value(l.clone()).unwrap();
        let e = syncer.decode(&log).unwrap().expect("a keystore event");
        let twin = compact
            .iter()
            .find(|c| c.meta.position == e.meta.position)
            .unwrap_or_else(|| panic!("no compact event at {:?}", e.meta.position));
        assert_eq!(twin.event, e.event);
        decoded.push(e);
    }
    assert_eq!(decoded.len(), 7);
    let logs = logs_of(decoded);
    let first = addr(FIRST_REGISTRANT);
    let nkh = logs.nullifying_key_hash(first).unwrap();
    let live: Value = serde_json::from_str(REGISTRATION_INPUTS).unwrap();
    assert_eq!(nkh, dec(&live["set_auth_policy"]["nullifying_key_hash"]));
    assert_eq!(
        logs.auth_digest(first),
        Some(dec(&live["set_auth_policy"]["auth_digest"]))
    );
    assert_eq!(
        logs.viewing_key(first).map(|k| hex0x(&k)),
        Some(s(&live["set_viewing_key"]["viewing_key"]).to_string())
    );
    // On the full live tree, the decoded hints classify the first registrant
    // as foreign to our keys, and its own viewing key as `Other`.
    let (_, tree) = live_head();
    let a = signer(SIGNER_A);
    assert_eq!(
        keystore_status(&a.keys, first, &tree, &logs, DEFAULT_REVOCABLE_KEY_GAP).unwrap(),
        KeystoreStatus::ForeignKeys {
            nullifying_key_hash: Some(nkh)
        }
    );
    assert!(matches!(
        viewing_key_status(&a.keys, logs.viewing_key(first)),
        ViewingKeyStatus::Other(_)
    ));
    assert!(logs
        .events()
        .iter()
        .all(|e| e.meta.position.block < HEAD_BLOCK));
}

// --- relayed-registration capability -------------------------------------------------

#[test]
fn code_has_selector_on_live_code() {
    let ks = code(KEYSTORE_IMPL_CODE);
    for sel in [
        "735aeddc", "8e0b26e3", "73897d65", "a6232a93", "fb12c4bc", "696f0061", "03bb850a",
        "6c550aee",
    ] {
        let sel: [u8; 4] = hex::decode(sel).unwrap().try_into().unwrap();
        assert!(code_has_selector(&ks, sel), "{}", hex::encode(sel));
    }
    for sel in [
        SET_AUTH_POLICY_WITH_SIG_SELECTOR,
        EIP712_DOMAIN_SELECTOR,
        [0x63, 0x0f, 0xcb, 0xfb], // initializeEIP712
    ] {
        assert!(!code_has_selector(&ks, sel), "{}", hex::encode(sel));
    }
    assert_eq!(SET_AUTH_POLICY_WITH_SIG_SELECTOR, [0xe6, 0xc9, 0x7c, 0x2b]);
    assert_eq!(EIP712_DOMAIN_SELECTOR, [0x84, 0xb0, 0x19, 0x6e]);

    // The relay calls setAuthPolicyWithSig, so its code holds the selector as
    // PUSH32 data — not a dispatcher entry.
    let relay = code(RELAY_CODE);
    assert!(relay
        .windows(4)
        .any(|w| w == SET_AUTH_POLICY_WITH_SIG_SELECTOR));
    assert!(!code_has_selector(
        &relay,
        SET_AUTH_POLICY_WITH_SIG_SELECTOR
    ));
    for sel in ["aaa7a340", "ace97342", "c4056d6b", "c4c87453"] {
        let sel: [u8; 4] = hex::decode(sel).unwrap().try_into().unwrap();
        assert!(code_has_selector(&relay, sel), "{}", hex::encode(sel));
    }
}

#[test]
fn code_has_selector_synthetic() {
    let sel = SET_AUTH_POLICY_WITH_SIG_SELECTOR;
    let push4 = |tail: &[u8]| [&[0x63][..], &sel, tail].concat();
    assert!(code_has_selector(&push4(&[0x14]), sel)); // PUSH4 sel EQ
    assert!(code_has_selector(&push4(&[0x81, 0x14]), sel)); // PUSH4 sel DUP2 EQ
    assert!(code_has_selector(
        &[&[0x80][..], &push4(&[0x14, 0x61, 0, 0, 0x57])].concat(),
        sel
    ));
    assert!(!code_has_selector(&push4(&[]), sel)); // nothing after
    assert!(!code_has_selector(&push4(&[0x11]), sel)); // GT (a binary-search pivot)
    assert!(!code_has_selector(&push4(&[0x81, 0x11]), sel));
    assert!(!code_has_selector(&push4(&[0x81]), sel));
    assert!(!code_has_selector(&[0x63, 0xe6, 0xc9, 0x7c], sel)); // truncated push
                                                                 // As data of a wider push.
    let mut push32 = vec![0x7f];
    push32.extend_from_slice(&sel);
    push32.extend_from_slice(&[0; 28]);
    push32.push(0x14);
    assert!(!code_has_selector(&push32, sel));
    let push5 = [&[0x64, 0x00][..], &sel, &[0x14]].concat();
    assert!(!code_has_selector(&push5, sel));
    // Inside push data that hides an apparent PUSH4: skipped as data.
    let hidden = [&[0x65, 0x00][..], &push4(&[]), &[0x14]].concat();
    assert_eq!(hidden.len(), 8);
    assert!(!code_has_selector(&hidden[..7], sel));
    // Selectors with leading zero bytes are pushed shorter.
    assert!(code_has_selector(
        &[0x62, 0xab, 0xcd, 0xef, 0x14],
        [0, 0xab, 0xcd, 0xef]
    ));
    assert!(code_has_selector(&[0x60, 0x01, 0x14], [0, 0, 0, 1]));
    assert!(!code_has_selector(
        &[0x63, 0, 0xab, 0xcd, 0xef, 0x14],
        [0, 0xab, 0xcd, 0xef]
    ));
    assert!(!code_has_selector(&[0x5f, 0x14], [0, 0, 0, 0]));
    assert!(!code_has_selector(&[], sel));
}

const LIVE_SLOT: &str = "0x0000000000000000000000002aa77fa12ec391df772157e223f6b1d9862c20ad";

#[test]
fn capability_probe_on_sepolia_code() {
    let (asserter, provider) = mocked();
    asserter.push_success(&LIVE_SLOT);
    asserter.push_success(&hex0x(&code(KEYSTORE_IMPL_CODE)));
    let syncer = Syncer::new(Deployment::SEPOLIA);
    assert!(!block_on(syncer.keystore_supports_relayed_registration(&provider)).unwrap());
    // Same code, no eip712Domain: the domain probe stops without an eth_call.
    asserter.push_success(&LIVE_SLOT);
    asserter.push_success(&hex0x(&code(KEYSTORE_IMPL_CODE)));
    assert!(!block_on(syncer.keystore_eip712_domain_ok(&provider)).unwrap());
    assert!(asserter.read_q().is_empty());
}

/// A dispatcher stub with `setAuthPolicyWithSig` and `eip712Domain`.
fn upgraded_code() -> String {
    let mut c = vec![0x60, 0x80, 0x80]; // PUSH1 0x80 DUP1 (filler)
    for sel in [SET_AUTH_POLICY_WITH_SIG_SELECTOR, EIP712_DOMAIN_SELECTOR] {
        c.extend_from_slice(&[0x80, 0x63]);
        c.extend_from_slice(&sel);
        c.extend_from_slice(&[0x14, 0x61, 0x00, 0x10, 0x57]);
    }
    hex0x(&c)
}

#[test]
fn capability_probe_on_an_upgraded_keystore() {
    let syncer = Syncer::new(Deployment::SEPOLIA);
    let (asserter, provider) = mocked();
    asserter.push_success(&LIVE_SLOT);
    asserter.push_success(&upgraded_code());
    assert!(block_on(syncer.keystore_supports_relayed_registration(&provider)).unwrap());
    // Not a proxy (empty slot): the keystore's own code is read.
    asserter.push_success(&hex0x(&[0; 32]));
    asserter.push_success(&upgraded_code());
    assert!(block_on(syncer.keystore_supports_relayed_registration(&provider)).unwrap());
    asserter.push_success(&hex0x(&[0; 32]));
    asserter.push_success(&"0x");
    assert!(!block_on(syncer.keystore_supports_relayed_registration(&provider)).unwrap());
    // A slot that holds no address.
    asserter.push_success(&hex0x(&[0xff; 32]));
    assert!(block_on(syncer.keystore_supports_relayed_registration(&provider)).is_err());
    // RPC failures surface.
    asserter.push_failure_msg("boom");
    assert!(block_on(syncer.keystore_supports_relayed_registration(&provider)).is_err());
    asserter.push_success(&LIVE_SLOT);
    asserter.push_failure_msg("boom");
    assert!(block_on(syncer.keystore_supports_relayed_registration(&provider)).is_err());
    assert!(asserter.read_q().is_empty());
}

fn domain_return(
    fields: u8,
    name: &str,
    version: &str,
    chain_id: u64,
    contract: AlloyAddress,
) -> String {
    let ret = (
        FixedBytes::<1>([fields]),
        name.to_string(),
        version.to_string(),
        U256::from(chain_id),
        contract,
        B256::ZERO,
        Vec::<U256>::new(),
    );
    hex0x(&ret.abi_encode_params())
}

#[test]
fn eip712_domain_probe() {
    let syncer = Syncer::new(Deployment::SEPOLIA);
    let chain = Deployment::SEPOLIA.chain_id;
    let cases = [
        (
            domain_return(0x0f, "PrivacyPoolsKeystore", "1", chain, KS),
            true,
        ),
        // initializeEIP712() never ran: empty name and version.
        (domain_return(0x0f, "", "", chain, KS), false),
        (
            domain_return(0x0f, "PrivacyPoolsKeystore", "2", chain, KS),
            false,
        ),
        (
            domain_return(0x0f, "PrivacyPoolsKeystore", "1", 1, KS),
            false,
        ),
        (
            domain_return(0x0f, "PrivacyPoolsKeystore", "1", chain, AlloyAddress::ZERO),
            false,
        ),
        (
            domain_return(0x1f, "PrivacyPoolsKeystore", "1", chain, KS),
            false,
        ),
    ];
    for (ret, ok) in cases {
        let (asserter, provider) = mocked();
        asserter.push_success(&LIVE_SLOT);
        asserter.push_success(&upgraded_code());
        asserter.push_success(&ret);
        assert_eq!(
            block_on(syncer.keystore_eip712_domain_ok(&provider)).unwrap(),
            ok
        );
        assert!(asserter.read_q().is_empty());
    }
    // A reverting eip712Domain() is an error, not a silent false.
    let (asserter, provider) = mocked();
    asserter.push_success(&LIVE_SLOT);
    asserter.push_success(&upgraded_code());
    asserter.push_failure_msg("execution reverted");
    assert!(block_on(syncer.keystore_eip712_domain_ok(&provider)).is_err());
    // The domain the probe accepts is the one SetAuthPolicy::digest signs under
    // (spec4 relayedRegistration, SDK digest 0x317101bc…94a2).
    let ks = sdk_ks();
    let rr = &ks["relayedRegistration"];
    let td = &rr["typedData"];
    assert_eq!(s(&td["domain"]["name"]), "PrivacyPoolsKeystore");
    assert_eq!(s(&td["domain"]["version"]), "1");
    assert_eq!(td["domain"]["chainId"], chain);
    assert_eq!(alloy_addr(&td["domain"]["verifyingContract"]), KS);
    let a = signer(SIGNER_A);
    let policy = SetAuthPolicy {
        keystore: privacy_pools::from_alloy_address(KS),
        chain_id: chain,
        account: a.owner,
        auth_digest: a.keys.auth_digest().unwrap(),
        nullifying_key_hash: a.keys.nullifying_key_hash().unwrap(),
        deadline: hex_u64(s(&rr["deadline"])),
    };
    assert_eq!(hex0x(&policy.digest()), s(&rr["eip712Digest"]));
    assert_eq!(
        hex0x(&abi::set_auth_policy_with_sig_calldata(
            &policy,
            &bytes(&rr["signature"])
        )),
        s(&rr["setAuthPolicyWithSigCalldata"])
    );
}

#[test]
fn eip1967_slot_constant() {
    // bytes32(uint256(keccak256("eip1967.proxy.implementation")) - 1)
    let h = privacy_pools::alloy::primitives::keccak256("eip1967.proxy.implementation");
    let slot = U256::from_be_bytes(h.0) - U256::from(1);
    assert_eq!(B256::from(slot), EIP1967_IMPLEMENTATION_SLOT);
}

// --- review findings ---------------------------------------------------------------
//
// Reproductions from the adversarial reviews of `account.rs` (findings 1-5),
// kept as regression tests: each failed against the code it was written for
// and passes since its fix.

/// `before` with `keys`'s leaf at `position` rotated to `next`'s (the chain's
/// `LeafUpdated`, root from the LeanIMT).
fn landed_rotation(
    before: &KeystoreTree,
    position: usize,
    next: &Keys,
    owner: Address,
) -> KeystoreTree {
    let new_leaf = next.keystore_leaf(owner).unwrap();
    let mut imt = before.tree().clone();
    imt.update(position, new_leaf).unwrap();
    let mut after = before.clone();
    after
        .apply_leaf_updated(new_leaf, imt.root().unwrap(), position as u64)
        .unwrap();
    after
}

/// Review finding 1: `rotation_tx`'s rustdoc (and keystore.md §4.4 step 4) tells
/// the wallet to keep the pre-rotation keys until a rescan shows the new leaf,
/// because `keystore_status` "finds whichever of `leaf_n` / `leaf_{n+1}` is
/// there". It only tries `0..gap` and the keys' own index `n`, never `n + 1`:
/// once `n + 1 >= gap` (every `n` with gap 0, `n >= 19` with the default gap)
/// a landed rotation of a registered account is reported as `IndexBeyondGap`
/// (rotation hint present) or `Unregistered` (no hint).
#[test]
fn review_1_status_finds_a_landed_rotation_beyond_the_gap() {
    let a = signer(SIGNER_A);
    let nkh = a.keys.nullifying_key_hash().unwrap();
    let mut wrong = Vec::new();
    for (n, gap) in [
        (0u64, 0u64),
        (5, 3),
        (18, DEFAULT_REVOCABLE_KEY_GAP),
        (19, DEFAULT_REVOCABLE_KEY_GAP),
        (20, DEFAULT_REVOCABLE_KEY_GAP),
    ] {
        let keys = a.keys.with_revocable_key_index(n);
        let before = tree_of(&synthetic_leaves(6, 3, leaf_of(&a, n)));
        assert_eq!(
            keystore_status(&keys, a.owner, &before, &ChainLogs::new(), gap).unwrap(),
            KeystoreStatus::Registered {
                index: n,
                position: 3
            }
        );
        // The documented flow: build, persist, broadcast; the rotation lands.
        let (_tx, next) = rotation_tx(&keys, a.owner, &before, KS).unwrap();
        let after = landed_rotation(&before, 3, &next, a.owner);
        let landed = KeystoreStatus::Registered {
            index: n + 1,
            position: 3,
        };
        let hints = logs_of([
            auth_policy_set(1, a.owner, nkh, digest_of(&a, 0)),
            auth_policy_updated(2, a.owner, next.auth_digest().unwrap()),
        ]);
        let with_hints = keystore_status(&keys, a.owner, &after, &hints, gap).unwrap();
        let without = keystore_status(&keys, a.owner, &after, &ChainLogs::new(), gap).unwrap();
        if (with_hints, without) != (landed, landed) {
            wrong.push(format!(
                "n={n} gap={gap}: with hints {with_hints:?}, without {without:?}"
            ));
        }
    }
    // Before the fix: n=0/gap=0, n=5/gap=3, n=19 and n=20 (default gap)
    // were wrong; n=18 (n + 1 = 19 < 20) was found.
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Review finding 2: the permanent `ForeignKeys` verdict ("these keys can never
/// be registered for this address") and `IndexBeyondGap` come from the
/// `AuthPolicySet` log hint alone, even when the verified tree holds no leaf
/// `P(owner, hinted nkh, hinted digest)`. The hint carries everything needed to
/// check it (the digest-hint branch just above already does so for our nkh),
/// and log hints are unverified (an indexer can inject an `AuthPolicySet` for
/// any address without touching the tree roots), so an untrusted log source can
/// make a fresh account's wallet refuse registration forever.
#[test]
fn review_2_hint_verdicts_require_the_verified_tree_to_agree() {
    let a = signer(SIGNER_A);
    let b = signer(SIGNER_B);
    let nkh_a = a.keys.nullifying_key_hash().unwrap();
    let nkh_b = b.keys.nullifying_key_hash().unwrap();
    let gap = DEFAULT_REVOCABLE_KEY_GAP;
    // Control: a foreign registration the tree confirms.
    let foreign_leaf = note::keystore_leaf(a.owner, nkh_b, digest_of(&b, 0)).unwrap();
    let confirmed = tree_of(&synthetic_leaves(6, 2, foreign_leaf));
    let set_b = logs_of([auth_policy_set(1, a.owner, nkh_b, digest_of(&b, 0))]);
    assert_eq!(
        keystore_status(&a.keys, a.owner, &confirmed, &set_b, gap).unwrap(),
        KeystoreStatus::ForeignKeys {
            nullifying_key_hash: Some(nkh_b)
        }
    );
    // The same hints against a verified tree with no leaf for the account
    // (fresh, unregistered): injected, contradicted by the tree.
    let fresh = tree_of(&fillers()[..6]);
    let set_ours = logs_of([auth_policy_set(1, a.owner, nkh_a, Field::from(9u64))]);
    for (what, logs) in [
        ("foreign AuthPolicySet", &set_b),
        ("own-nkh AuthPolicySet", &set_ours),
    ] {
        let st = keystore_status(&a.keys, a.owner, &fresh, logs, gap).unwrap();
        assert!(
            !matches!(
                st,
                KeystoreStatus::ForeignKeys { .. } | KeystoreStatus::IndexBeyondGap
            ),
            "{what}: unverified hint gave {st:?}"
        );
        // ...and so registration is refused outright.
        assert!(
            plan_registration(&a.keys, KS, st, ViewingKeyStatus::Unset).is_ok(),
            "{what}"
        );
    }
}

/// Review finding 3: `rotation_tx` reports a registered account whose keys
/// are at a stale index (the crash window of keystore.md V:C7: the rotation
/// landed, the wallet has not committed `n + 1`) as `FlowError::NotRegistered`
/// — "account is not registered in the keystore" — while `keystore_status`
/// says `Registered`. The SDK keeps the two apart (`KeystoreNotRegistered` vs
/// `CurrentLeafNotFound`) precisely so such an account "is never misreported as
/// 'not registered'" (`core-sdk/src/utils/KeystoreRegistration.ts`).
#[test]
fn review_3_stale_index_rotation_is_not_reported_as_unregistered() {
    let a = signer(SIGNER_A);
    assert_eq!(
        s(&sdk_acc()["rotationGuards"]["staleIndex"]),
        "CurrentLeafNotFound"
    );
    let before = tree_of(&synthetic_leaves(5, 2, leaf_of(&a, 0)));
    let (_tx, next) = rotation_tx(&a.keys, a.owner, &before, KS).unwrap();
    let after = landed_rotation(&before, 2, &next, a.owner);
    assert_eq!(
        keystore_status(
            &a.keys,
            a.owner,
            &after,
            &ChainLogs::new(),
            DEFAULT_REVOCABLE_KEY_GAP
        )
        .unwrap(),
        KeystoreStatus::Registered {
            index: 1,
            position: 2
        }
    );
    // Retrying the rotation with the not-yet-committed keys:
    let retry = rotation_tx(&a.keys, a.owner, &after, KS);
    assert!(
        !matches!(retry, Err(FlowError::NotRegistered)),
        "a registered account reported as NotRegistered: {retry:?}"
    );
}

/// Review finding 4 (a residual of finding 2 that its reproduction does not
/// cover): an `AuthPolicyUpdated` hint alone — no `AuthPolicySet`, and no leaf
/// `P(owner, our nkh, hinted digest)` in the verified tree — yields the
/// permanent `ForeignKeys { None }` verdict ("these keys can never be
/// registered for this address") and `plan_registration` refuses. Unlike an
/// `AuthPolicySet`, the hint carries no nullifying-key hash, so the verified
/// tree can never confirm it; one injected log from an untrusted log source
/// (indexer / HyperSync: no root covers `AuthPolicy*` events) is enough. It
/// even overrides a registration *with these keys* that the verified tree
/// holds just beyond the gap (a wider gap finds it), turning an account the
/// wallet can recover into one it is told to abandon — and ragequit needs the
/// registration, so deposited notes are stuck in Kao.
#[test]
fn review_4_rotation_only_hint_is_not_a_permanent_foreign_verdict() {
    let a = signer(SIGNER_A);
    let gap = DEFAULT_REVOCABLE_KEY_GAP;
    // One injected AuthPolicyUpdated for our address (any digest).
    let forged = logs_of([auth_policy_updated(1, a.owner, Field::from(9u64))]);
    let mut wrong = Vec::new();

    // (a) A fresh address: the verified tree has no leaf for it.
    let fresh = tree_of(&fillers()[..6]);
    let st = keystore_status(&a.keys, a.owner, &fresh, &forged, gap).unwrap();
    if matches!(st, KeystoreStatus::ForeignKeys { .. }) {
        wrong.push(format!("fresh address: {st:?}"));
    }
    if matches!(
        plan_registration(&a.keys, KS, st, ViewingKeyStatus::Unset),
        Err(FlowError::ForeignKeys)
    ) {
        wrong.push("fresh address: registration refused as ForeignKeys".into());
    }

    // (b) Registered with *these* keys at index 25, keys at 0 (index lost).
    let k25 = a.keys.with_revocable_key_index(25);
    let own = tree_of(&synthetic_leaves(6, 4, k25.keystore_leaf(a.owner).unwrap()));
    // Control: the verified tree proves it with a wider gap.
    assert_eq!(
        keystore_status(&a.keys, a.owner, &own, &forged, 26).unwrap(),
        KeystoreStatus::Registered {
            index: 25,
            position: 4
        }
    );
    let st = keystore_status(&a.keys, a.owner, &own, &forged, gap).unwrap();
    if matches!(st, KeystoreStatus::ForeignKeys { .. }) {
        wrong.push(format!(
            "registered with these keys at index 25 (verified leaf): {st:?}"
        ));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A provider that records the `eth_getStorageAt` / `eth_getCode` /
/// `eth_call` targets the capability probes ask for (answers still come from
/// the mock queue).
struct RecordingProvider {
    inner: RootProvider<Ethereum>,
    calls: std::sync::Mutex<Vec<String>>,
}

impl privacy_pools::alloy::providers::Provider for RecordingProvider {
    fn root(&self) -> &RootProvider<Ethereum> {
        &self.inner
    }

    fn get_storage_at(
        &self,
        address: AlloyAddress,
        key: U256,
    ) -> privacy_pools::alloy::providers::RpcWithBlock<(AlloyAddress, U256), U256> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("storage {address} {key:#x}"));
        privacy_pools::alloy::providers::Provider::get_storage_at(&self.inner, address, key)
    }

    fn get_code_at(
        &self,
        address: AlloyAddress,
    ) -> privacy_pools::alloy::providers::RpcWithBlock<
        AlloyAddress,
        privacy_pools::alloy::primitives::Bytes,
    > {
        self.calls.lock().unwrap().push(format!("code {address}"));
        privacy_pools::alloy::providers::Provider::get_code_at(&self.inner, address)
    }

    fn call(
        &self,
        tx: privacy_pools::alloy::rpc::types::TransactionRequest,
    ) -> privacy_pools::alloy::providers::EthCall<Ethereum, privacy_pools::alloy::primitives::Bytes>
    {
        let to = match tx.to {
            Some(privacy_pools::alloy::primitives::TxKind::Call(to)) => to.to_string(),
            other => format!("{other:?}"),
        };
        let input = tx.input.input().cloned().unwrap_or_default();
        self.calls
            .lock()
            .unwrap()
            .push(format!("call {to} {}", hex0x(&input)));
        privacy_pools::alloy::providers::Provider::call(&self.inner, tx)
    }
}

fn recording() -> (Asserter, RecordingProvider) {
    let (asserter, inner) = mocked();
    (
        asserter,
        RecordingProvider {
            inner,
            calls: std::sync::Mutex::new(Vec::new()),
        },
    )
}

/// A dispatcher stub (`DUP1 PUSH4 sel EQ PUSH2 JUMPI`) for `selectors`.
fn dispatcher_stub(selectors: &[[u8; 4]]) -> String {
    let mut c = vec![0x60, 0x80, 0x80];
    for sel in selectors {
        c.extend_from_slice(&[0x80, 0x63]);
        c.extend_from_slice(sel);
        c.extend_from_slice(&[0x14, 0x61, 0x00, 0x10, 0x57]);
    }
    hex0x(&c)
}

/// Review finding 5 (test coverage): the capability-probe tests answer from a
/// positional mock and never look at the request, and their only positive
/// fixture dispatches both selectors, so these `account.rs` mutants pass the
/// whole suite: reading the proxy's code instead of the EIP-1967
/// implementation's; dropping the malformed-slot check (the test still errs,
/// but only because the mock queue runs dry on the next call); probing
/// `eip712Domain` instead of `setAuthPolicyWithSig` in
/// `keystore_supports_relayed_registration` (and the reverse in the domain
/// pre-check). This pins the targets and the selectors (the library was
/// already right; regression protection).
#[test]
fn review_5_capability_probe_reads_the_proxy_slot_then_the_implementation() {
    let syncer = Syncer::new(Deployment::SEPOLIA);
    let slot = format!("{:#x}", U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0));
    let implementation = address!("2aa77fa12ec391df772157e223f6b1d9862c20ad");

    // A proxy: the slot of the keystore proxy, then the implementation's code.
    let (asserter, provider) = recording();
    asserter.push_success(&LIVE_SLOT);
    asserter.push_success(&hex0x(&code(KEYSTORE_IMPL_CODE)));
    assert!(!block_on(syncer.keystore_supports_relayed_registration(&provider)).unwrap());
    assert_eq!(
        *provider.calls.lock().unwrap(),
        [
            format!("storage {KS} {slot}"),
            format!("code {implementation}")
        ]
    );

    // Not a proxy (empty slot): the keystore's own code.
    let (asserter, provider) = recording();
    asserter.push_success(&hex0x(&[0; 32]));
    asserter.push_success(&dispatcher_stub(&[SET_AUTH_POLICY_WITH_SIG_SELECTOR]));
    assert!(block_on(syncer.keystore_supports_relayed_registration(&provider)).unwrap());
    assert_eq!(
        *provider.calls.lock().unwrap(),
        [format!("storage {KS} {slot}"), format!("code {KS}")]
    );

    // A slot that holds no address: refused before any eth_getCode.
    let (asserter, provider) = recording();
    asserter.push_success(&hex0x(&[0xff; 32]));
    asserter.push_success(&dispatcher_stub(&[SET_AUTH_POLICY_WITH_SIG_SELECTOR]));
    assert!(block_on(syncer.keystore_supports_relayed_registration(&provider)).is_err());
    assert_eq!(provider.calls.lock().unwrap().len(), 1);
    assert_eq!(
        asserter.read_q().len(),
        1,
        "the code response must be unused"
    );
}

/// Review finding 5, continued: each probe keys on its own selector, and the
/// dispatcher walk recognises the real v1.0.2 Keystore (via-IR, solc 0.8.32),
/// not only the hand-made stub.
#[test]
fn review_5_capability_probe_keys_on_its_own_selector() {
    let syncer = Syncer::new(Deployment::SEPOLIA);
    // setAuthPolicyWithSig only: relayed registration yes, domain probe stops
    // without an eth_call.
    let only_with_sig = dispatcher_stub(&[SET_AUTH_POLICY_WITH_SIG_SELECTOR]);
    let (asserter, provider) = mocked();
    asserter.push_success(&LIVE_SLOT);
    asserter.push_success(&only_with_sig);
    assert!(block_on(syncer.keystore_supports_relayed_registration(&provider)).unwrap());
    asserter.push_success(&LIVE_SLOT);
    asserter.push_success(&only_with_sig);
    assert!(!block_on(syncer.keystore_eip712_domain_ok(&provider)).unwrap());
    assert!(asserter.read_q().is_empty());
    // eip712Domain only: no relayed registration.
    let (asserter, provider) = mocked();
    asserter.push_success(&LIVE_SLOT);
    asserter.push_success(&dispatcher_stub(&[EIP712_DOMAIN_SELECTOR]));
    assert!(!block_on(syncer.keystore_supports_relayed_registration(&provider)).unwrap());
    assert!(asserter.read_q().is_empty());

    // The compiled upstream v1.0.2 Keystore implementation dispatches every
    // method of its ABI, the two probed selectors included.
    let fixture = include_str!("fixtures/v2/flow/account/v102_keystore_impl.code");
    let v102 = code(fixture);
    let mut n = 0;
    for line in fixture.lines().filter(|l| l.starts_with("#   ")) {
        let sel: [u8; 4] = hex::decode(&line[4..12]).unwrap().try_into().unwrap();
        assert!(code_has_selector(&v102, sel), "{line}");
        n += 1;
    }
    assert_eq!(n, 21);
    assert!(code_has_selector(&v102, SET_AUTH_POLICY_WITH_SIG_SELECTOR));
    assert!(code_has_selector(&v102, EIP712_DOMAIN_SELECTOR));
    let (asserter, provider) = mocked();
    asserter.push_success(&LIVE_SLOT);
    asserter.push_success(&hex0x(&v102));
    assert!(block_on(syncer.keystore_supports_relayed_registration(&provider)).unwrap());
    // ...while the live Sepolia v9 implementation dispatches neither.
    let live = code(KEYSTORE_IMPL_CODE);
    assert!(!code_has_selector(&live, SET_AUTH_POLICY_WITH_SIG_SELECTOR));
    assert!(!code_has_selector(&live, EIP712_DOMAIN_SELECTOR));
}

/// Review finding 5, continued: the domain probe reads the implementation's
/// code, then `eth_call`s `eip712Domain()` on the keystore **proxy** (the
/// domain's `verifyingContract`, whose storage holds the initialized name and
/// version), not on the implementation.
#[test]
fn review_5_eip712_domain_probe_calls_the_keystore_proxy() {
    let syncer = Syncer::new(Deployment::SEPOLIA);
    let slot = format!("{:#x}", U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0));
    let implementation = address!("2aa77fa12ec391df772157e223f6b1d9862c20ad");
    let (asserter, provider) = recording();
    asserter.push_success(&LIVE_SLOT);
    asserter.push_success(&dispatcher_stub(&[EIP712_DOMAIN_SELECTOR]));
    asserter.push_success(&domain_return(
        0x0f,
        "PrivacyPoolsKeystore",
        "1",
        Deployment::SEPOLIA.chain_id,
        KS,
    ));
    assert!(block_on(syncer.keystore_eip712_domain_ok(&provider)).unwrap());
    assert_eq!(
        *provider.calls.lock().unwrap(),
        [
            format!("storage {KS} {slot}"),
            format!("code {implementation}"),
            format!("call {KS} {}", hex0x(&EIP712_DOMAIN_SELECTOR)),
        ]
    );
    assert!(asserter.read_q().is_empty());
}

/// Review finding 5, continued: the circuit cap of `check_registration_capacity`
/// (`min(maxKeystoreTreeSize, 2^18)`, spec verification "missed 8") on a real
/// 2^18-leaf tree. The cap itself is `v2::keystore_capacity`, checked fast
/// in `registration_capacity`; this end-to-end check is ignored only because
/// building a 2^18-leaf root-checked tree takes over a minute.
#[test]
#[ignore = "slow (2^18-leaf tree); review finding 5"]
fn review_5_registration_capacity_applies_the_circuit_cap() {
    let cap = 1usize << KEYSTORE_MAX_DEPTH;
    let mut imt = LeanImt::new();
    let mut tree = KeystoreTree::new();
    for i in 0..cap {
        let leaf = Field::from(i as u64 + 1);
        imt.insert(leaf).unwrap();
        tree.apply_leaf_inserted(leaf, imt.root().unwrap(), i as u64)
            .unwrap();
    }
    assert_eq!(tree.size(), cap);
    // Governance raised maxKeystoreTreeSize above 2^18: the contract would
    // accept a registration, but its leaf (depth 19) could never spend.
    invalid(check_registration_capacity(&tree, cap as u64 + 1));
    invalid(check_registration_capacity(&tree, u64::MAX));
}

// --- stage-4 cross-module review --------------------------------------------------------

/// Review F4 (mutant A08): only the newest `MAX_HINTED_DIGESTS` = 64 distinct
/// logged digests are tried, bounding the hashing a lying log source can
/// force. Our leaf sits at revocable index 500 (beyond the gap), known only
/// from its honest `AuthPolicySet` digest: tried while it is among the 64
/// newest, ignored (fail-safe `Unregistered`) once 64 newer forged digests
/// push it out. (The flood test above is bounded by the 4-entry
/// nullifying-key cap alone, so it never exercised this one.)
#[test]
fn status_tries_only_the_newest_64_logged_digests() {
    let a = signer(SIGNER_A);
    let nkh = a.keys.nullifying_key_hash().unwrap();
    let honest = a.keys.with_revocable_key_index(500).auth_digest().unwrap();
    let tree = tree_of(&synthetic_leaves(
        3,
        1,
        note::keystore_leaf(a.owner, nkh, honest).unwrap(),
    ));
    let gap = DEFAULT_REVOCABLE_KEY_GAP;
    let forged = |count: u64| {
        (0..count).map(|i| auth_policy_updated(2 + i, a.owner, Field::from(1_000 + i)))
    };
    let with = |count: u64| {
        let mut events = vec![auth_policy_set(1, a.owner, nkh, honest)];
        events.extend(forged(count));
        keystore_status(&a.keys, a.owner, &tree, &logs_of(events), gap).unwrap()
    };
    assert_eq!(with(0), KeystoreStatus::IndexBeyondGap);
    // 63 newer digests: the honest one is the 64th newest, still tried.
    assert_eq!(with(63), KeystoreStatus::IndexBeyondGap);
    // 64 newer: it is the 65th, beyond the cap.
    assert_eq!(with(64), KeystoreStatus::Unregistered);
    // A repeated digest counts once (the cap is on distinct digests).
    let mut events = vec![auth_policy_set(1, a.owner, nkh, honest)];
    events.extend(forged(63));
    events.extend(forged(63).map(|mut e| {
        e.meta.position.block += 1_000;
        e
    }));
    assert_eq!(
        keystore_status(&a.keys, a.owner, &tree, &logs_of(events), gap).unwrap(),
        KeystoreStatus::IndexBeyondGap
    );
}

/// Review m4: after an uncommitted rotation (the keystore holds the leaf of
/// index 1, the wallet still has index 0 — keystore.md V:C7),
/// `transact_inputs`, `prepare_ragequit` and `rotation_tx` gave three
/// different errors (`NotRegistered`, two `Invalid` strings). All three now
/// run `keystore_leaf_position` and return `StaleKeyIndex { keys: 0,
/// registered: 1 }`; `NotRegistered` only when no leaf of these keys exists.
#[test]
fn stale_index_is_one_typed_error_in_every_flow() {
    use privacy_pools::v2::flow::ragequit::prepare_ragequit;
    use privacy_pools::v2::flow::transact::{
        direct_params, plan_transact, transact_inputs, transact_note_data, Delivery,
        RecipientSlots, TransactKind,
    };
    use privacy_pools::v2::flow::{NoteRecord, NoteStatus};
    use privacy_pools::v2::{InsertKind, Insertion, Note, SealEntropy, SpendNote, StateTree};

    let a = signer(SIGNER_A);
    let b = signer(SIGNER_B);
    let me = a.owner;
    let k0 = a.keys.clone();
    let k1 = k0.with_revocable_key_index(1);
    let rotated = tree_of(&synthetic_leaves(4, 2, leaf_of(&a, 1)));
    let foreign = tree_of(&synthetic_leaves(4, 2, leaf_of(&b, 0)));
    let status = keystore_status(&k0, me, &rotated, &ChainLogs::new(), 20).unwrap();
    assert_eq!(
        status,
        KeystoreStatus::Registered {
            index: 1,
            position: 2
        }
    );
    let stale = |r: Result<(), FlowError>, what: &str| match r {
        Err(FlowError::StaleKeyIndex {
            keys: 0,
            registered: 1,
        }) => {}
        other => panic!("{what}: expected StaleKeyIndex {{ 0, 1 }}, got {other:?}"),
    };
    let not_registered = |r: Result<(), FlowError>, what: &str| match r {
        Err(FlowError::NotRegistered) => {}
        other => panic!("{what}: expected NotRegistered, got {other:?}"),
    };

    // The shared check itself.
    stale(
        keystore_leaf_position(&k0, me, rotated.tree()).map(drop),
        "position",
    );
    assert_eq!(keystore_leaf_position(&k1, me, rotated.tree()).unwrap(), 2);
    not_registered(
        keystore_leaf_position(&k0, me, foreign.tree()).map(drop),
        "position",
    );

    // A note of the account, inserted and approved.
    let note = Note {
        owner: me,
        secret: Field::from(0x5eed_u64),
        token: Address([0x44; 20]),
        value: 1_000,
        label: Field::from(7u64),
    };
    let ts = 1_700_000_000;
    let leaf = note.commitment_leaf(ts).unwrap();
    let root = LeanImt::from_leaves(&[leaf]).unwrap().root().unwrap();
    let mut state = StateTree::new();
    state.apply_leaves_inserted(&[leaf], root, 0).unwrap();
    let asp = LeanImt::from_leaves(&[note.asp_leaf().unwrap()]).unwrap();
    let mut k = 0u8;
    let mut draw = move || {
        k += 1;
        let mut e = [0x5a; 48];
        e[47] = k;
        e
    };
    let plan = plan_transact(
        &[SpendNote {
            note,
            timestamp: ts,
        }],
        10,
        0,
        TransactKind::Withdraw,
        &RecipientSlots::None,
        &mut draw,
    )
    .unwrap();
    let nd = transact_note_data(
        &plan,
        &k0.viewing_public_key(),
        &Delivery::OutOfBand,
        &mut || SealEntropy {
            ephemeral_secret: [0xe1; 32],
            nonce: [0x0b; 24],
            hint: [0x11; 32],
        },
    )
    .unwrap();
    let spend = |keys: &Keys, tree: &KeystoreTree| {
        transact_inputs(
            &plan,
            &direct_params(me),
            &nd,
            keys,
            &state,
            tree.tree(),
            &asp,
        )
        .map(drop)
    };
    let commitment = note.commitment().unwrap();
    let record = NoteRecord {
        note,
        commitment,
        nullifier: note::nullifier_hash(k0.nullifying_key(), commitment).unwrap(),
        inserted: Insertion {
            kind: InsertKind::Deposit,
            meta: meta(10, 0),
            timestamp: ts,
            leaf_index: 0,
        },
        spent: None,
        status: NoteStatus::Active,
        own_exit: None,
    };

    // transact, ragequit (with the verified status, and with the wallet's
    // stale `Registered { index: 0 }`), rotation: one typed remedy.
    stale(spend(&k0, &rotated), "transact_inputs");
    stale(
        prepare_ragequit(&k0, &record, me, status, &rotated).map(drop),
        "prepare_ragequit",
    );
    let wallet_status = KeystoreStatus::Registered {
        index: 0,
        position: 2,
    };
    stale(
        prepare_ragequit(&k0, &record, me, wallet_status, &rotated).map(drop),
        "prepare_ragequit (stale status)",
    );
    stale(rotation_tx(&k0, me, &rotated, KS).map(drop), "rotation_tx");
    // The remedy works: the keys at the registered index pass all three.
    spend(&k1, &rotated).unwrap();
    prepare_ragequit(&k1, &record, me, status, &rotated).unwrap();
    rotation_tx(&k1, me, &rotated, KS).unwrap();
    // No leaf of these keys: NotRegistered everywhere.
    not_registered(spend(&k0, &foreign), "transact_inputs");
    not_registered(
        prepare_ragequit(&k0, &record, me, wallet_status, &foreign).map(drop),
        "prepare_ragequit",
    );
    not_registered(rotation_tx(&k0, me, &foreign, KS).map(drop), "rotation_tx");
    // The message names the index to continue from.
    let e = FlowError::StaleKeyIndex {
        keys: 0,
        registered: 1,
    };
    assert!(e.to_string().contains("index 1"), "{e}");
}
