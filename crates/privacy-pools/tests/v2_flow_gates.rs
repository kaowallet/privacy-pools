//! `v2::flow::gates`: revert decoding, the ceremony-vkey-in-verifier gate, the
//! deployment parameters and the `Syncer` gate reads.
//!
//! Fixtures (`tests/fixtures/v2/flow/gates/`):
//! - `error_selectors.json` — `cast sig` of every error the contracts declare
//!   (an independent source for the selectors);
//! - `sepolia_v9_reverts.json` — 49 live `eth_call` probes against Sepolia v9
//!   (PoolVault, Entrypoint, Keystore, relay `0x7430cc…`), each reverting with
//!   one reachable error (raw JSON-RPC error objects);
//! - `sepolia_v9_reads.json` — every read the gate helpers make, at one pinned
//!   block, with the raw responses (incl. the runtime code of all 27 verifiers);
//! - `ceremony_verifiers.json` — the 27 snarkjs verifiers rendered from this
//!   crate's ceremony vkeys, compiled with the upstream solc settings.
//!
//! All recorded by `validation/differential-v2/flow-vectors/gates_rpc_probes.ts`
//! (read-only RPC) except the selectors (`cast`) and the ceremony codes
//! (`forge build`); see each file's `source`. The `Syncer` tests replay the
//! recorded responses through alloy's mock transport, so nothing here touches
//! the network.
#![cfg(all(feature = "onchain", feature = "keys-v2"))]

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

use privacy_pools::alloy::primitives::{address, Address as AAddress, Bytes, U256};
use privacy_pools::alloy::providers::RootProvider;
use privacy_pools::alloy::rpc::client::RpcClient;
use privacy_pools::alloy::transports::mock::Asserter;
use privacy_pools::alloy::transports::{RpcError, TransportError};
use privacy_pools::v2::flow::gates::{
    ceremony_vkey, decode_revert, require_zkey, revert_from_rpc_error, verifier_selector,
    vkey_constants, vkey_constants_in_code, vkey_in_code, DeploymentParams, Revert,
};
use privacy_pools::v2::flow::{FlowError, TxRequest};
use privacy_pools::v2::{
    deposit_context, ArtifactKind, ArtifactSource, Circuit, CircuitStore, Deployment,
    DepositInputs, Note, NoteData, Syncer, NATIVE_ASSET,
};
use privacy_pools::{Address, Error, Field, Verifier};
use proptest::prelude::*;
use serde_json::Value;
use sha2::{Digest, Sha256};

const SELECTORS: &str = include_str!("fixtures/v2/flow/gates/error_selectors.json");
const REVERTS: &str = include_str!("fixtures/v2/flow/gates/sepolia_v9_reverts.json");
const READS: &str = include_str!("fixtures/v2/flow/gates/sepolia_v9_reads.json");
const CEREMONY: &str = include_str!("fixtures/v2/flow/gates/ceremony_verifiers.json");

// --- helpers -------------------------------------------------------------------

fn json(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn bytes(h: &str) -> Vec<u8> {
    hex::decode(h.strip_prefix("0x").unwrap_or(h)).unwrap()
}

fn sel(h: &str) -> [u8; 4] {
    bytes(h).try_into().unwrap()
}

fn all_circuits() -> Vec<Circuit> {
    Circuit::all().collect()
}

fn transact(inputs: u8, outputs: u8) -> Circuit {
    Circuit::Transact { inputs, outputs }
}

/// The recorded raw JSON-RPC response of the read labelled `label`.
fn read(label: &str) -> Value {
    let reads = json(READS);
    reads["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["label"] == label)
        .unwrap_or_else(|| panic!("no recorded read {label:?}"))["response"]
        .clone()
}

/// The live runtime code of `circuit`'s Sepolia v9 verifier.
fn sepolia_code(circuit: Circuit) -> Vec<u8> {
    let r = read(&format!("eth_getCode({} verifier)", circuit.name()));
    bytes(r["result"].as_str().unwrap())
}

/// `circuit`'s verifier compiled from the ceremony vkey.
fn ceremony_code(circuit: Circuit) -> Vec<u8> {
    bytes(
        json(CEREMONY)["runtime_code"][circuit.name()]
            .as_str()
            .unwrap(),
    )
}

fn verifier_read_label(circuit: Circuit) -> String {
    match circuit {
        Circuit::Deposit => "PoolVault.depositVerifier()".into(),
        Circuit::Ragequit => "PoolVault.ragequitVerifier()".into(),
        Circuit::Transact { inputs, outputs } => format!("PoolVault.verifiers({inputs},{outputs})"),
    }
}

/// A recorded JSON-RPC error object as the transport error alloy would return.
fn rpc_error(error: &Value) -> TransportError {
    RpcError::ErrorResp(serde_json::from_value(error.clone()).unwrap())
}

/// A provider whose responses are popped, in order, from the returned queue.
fn mock() -> (Asserter, RootProvider) {
    let asserter = Asserter::new();
    let provider = RootProvider::new(RpcClient::mocked(asserter.clone()));
    (asserter, provider)
}

/// Queue a recorded response (`{"result": …}` or `{"error": …}`).
fn push(asserter: &Asserter, response: &Value) {
    if let Some(error) = response.get("error") {
        asserter.push_failure(serde_json::from_value(error.clone()).unwrap());
    } else {
        asserter.push_success(&response["result"]);
    }
}

fn push_read(asserter: &Asserter, label: &str) {
    push(asserter, &read(label));
}

fn word(x: u64) -> Value {
    Value::String(format!("0x{x:064x}"))
}

/// A minimal executor: the mock transport never waits on I/O.
fn block_on<F: Future>(future: F) -> F::Output {
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::park(),
        }
    }
}

fn sepolia() -> Syncer {
    Syncer::new(Deployment::SEPOLIA)
}

// --- revert decoding ----------------------------------------------------------------

#[test]
fn every_error_selector_matches_cast_sig() {
    let fixture = json(SELECTORS);
    let errors = fixture["errors"].as_object().unwrap();
    let mut simple = 0;
    for (signature, selector) in errors {
        let selector = sel(selector.as_str().unwrap());
        let name = signature.split('(').next().unwrap();
        if signature.ends_with("()") {
            let revert = Revert::from_name(name)
                .unwrap_or_else(|| panic!("{signature} is not a known Revert"));
            assert_eq!(revert.selector(), Some(selector), "{signature}");
            assert_eq!(revert.name(), Some(name), "{signature}");
            assert_eq!(revert.abi_encode(), selector.to_vec(), "{signature}");
            assert_eq!(decode_revert(&selector), revert, "{signature}");
            assert!(revert.to_string().starts_with(name), "{revert}");
            simple += 1;
        } else {
            // Errors with arguments: build one, check selector and name.
            let revert = match name {
                "TransactVerifierRouter_UnsupportedCircuitConfiguration" => {
                    Revert::UnsupportedCircuitConfiguration {
                        nullifiers: U256::from(6),
                        commitments: U256::from(1),
                    }
                }
                "TransactVerifierRouter_VerifierCallReverted" => {
                    Revert::VerifierCallReverted(vec![1, 2, 3])
                }
                "ProofLib_TokenIdNotCanonical" => Revert::TokenIdNotCanonical(U256::from(1) << 160),
                "Error" => Revert::Message("boom".into()),
                "Panic" => Revert::Panic(U256::from(0x11)),
                other => panic!("unexpected error with arguments {other}"),
            };
            assert_eq!(revert.selector(), Some(selector), "{signature}");
            assert_eq!(revert.name(), Some(name), "{signature}");
            assert_eq!(Revert::from_name(name), None, "{name} carries arguments");
            assert_eq!(decode_revert(&revert.abi_encode()), revert, "{signature}");
        }
    }
    // Every argument-free error the contracts declare is known (and nothing
    // else is: `from_name` resolves exactly these).
    assert_eq!(simple, 53);
    assert_eq!(Revert::from_name("PoolVault_Bogus"), None);
    assert_eq!(Revert::from_name("PoolVault_InvalidASPRoot()"), None);
    assert_eq!(Revert::from_name(""), None);
}

#[test]
fn live_sepolia_reverts_decode_to_the_reached_error() {
    let fixture = json(REVERTS);
    let probes = fixture["probes"].as_array().unwrap();
    assert_eq!(probes.len(), 49);
    let mut seen = std::collections::HashSet::new();
    for probe in probes {
        let label = probe["label"].as_str().unwrap();
        let expect = probe["expect"].as_str().unwrap();
        let response = &probe["response"];
        if expect == "success" {
            assert!(response.get("result").is_some(), "{label}: {response}");
            continue;
        }
        let error = &response["error"];
        let revert = revert_from_rpc_error(&rpc_error(error))
            .unwrap_or_else(|| panic!("{label}: not a revert: {error}"));
        // Same answer straight from the data.
        let data = bytes(error["data"].as_str().unwrap_or("0x"));
        assert_eq!(decode_revert(&data), revert, "{label}");
        assert_eq!(revert.abi_encode(), data, "{label}");
        let want = match expect {
            "empty revert" => Revert::Empty,
            "TransactVerifierRouter_UnsupportedCircuitConfiguration(6,1)" => {
                Revert::UnsupportedCircuitConfiguration {
                    nullifiers: U256::from(6),
                    commitments: U256::from(1),
                }
            }
            "TransactVerifierRouter_UnsupportedCircuitConfiguration(1,0)" => {
                Revert::UnsupportedCircuitConfiguration {
                    nullifiers: U256::from(1),
                    commitments: U256::ZERO,
                }
            }
            "ProofLib_TokenIdNotCanonical(2^160)" => {
                Revert::TokenIdNotCanonical(U256::from(1) << 160)
            }
            name => Revert::from_name(name).unwrap_or_else(|| panic!("unknown {name}")),
        };
        assert_eq!(revert, want, "{label}");
        seen.insert(revert.name().unwrap_or("empty"));
    }
    // 37 distinct errors reached live, across all five contracts.
    assert_eq!(seen.len(), 37, "{seen:?}");
}

#[test]
fn relayer_messages_name_the_error() {
    // packages/relayer errors/redact.ts `viemTemplate` + `failWrite`.
    for (message, want) in [
        (
            "PoolVault transact failed: The contract function \"transact\" reverted \
             (PoolVault_InvalidASPRoot).",
            Some(Revert::InvalidAspRoot),
        ),
        (
            "Relay failed: Execution reverted (RPC sepolia.example) (EnforcedPause).",
            Some(Revert::EnforcedPause),
        ),
        (
            "PoolVault transact failed: The contract function \"transact\" reverted \
             (PoolVault_CommitmentAlreadyUsed) (HTTP 400).",
            Some(Revert::CommitmentAlreadyUsed),
        ),
        ("Relay failed: Request failed (HTTP 500).", None),
        ("quote expired", None),
        ("(", None),
        (")(", None),
        (
            "( PoolVault_UnknownStateRoot )",
            Some(Revert::UnknownStateRoot),
        ),
    ] {
        let got = Revert::from_message(message);
        assert_eq!(got, want, "{message}");
    }
    // Mapped onto the same remedy as an on-chain revert.
    let stale = Revert::from_message(
        "PoolVault transact failed: The contract function \"transact\" reverted \
         (PoolVault_InvalidASPRoot).",
    )
    .unwrap();
    assert!(matches!(stale.flow_error(), Some(FlowError::AspRootStale)));
}

#[test]
fn flow_errors_name_the_remedy() {
    use FlowError as F;
    let cases: Vec<(Revert, Option<&str>)> = vec![
        (Revert::InvalidAspRoot, Some("AspRootStale")),
        (Revert::EmptyAssociationSet, Some("AspRootStale")),
        (Revert::UnknownKeystoreRoot, Some("KeystoreRootStale")),
        (Revert::WrongSiblingNodes, Some("KeystoreRootStale")),
        (Revert::UnknownStateRoot, Some("StateRootStale")),
        (Revert::EnforcedPause, Some("Paused")),
        (Revert::AuthPolicyNotSet, Some("NotRegistered")),
        (
            Revert::InvalidDepositProof,
            Some("VerifierKeyMismatch(Deposit)"),
        ),
        (
            Revert::InvalidRagequitProof,
            Some("VerifierKeyMismatch(Ragequit)"),
        ),
        (Revert::RelayFeeExceedsMax, Some("QuoteRejected")),
        (Revert::RelayFeeExceedsWithdrawal, Some("QuoteRejected")),
        (Revert::RelayNativeGasMismatch, Some("QuoteRejected")),
        (Revert::InvalidTransactProof, None),
        (Revert::CommitmentAlreadyUsed, None),
        (Revert::NullifierAlreadySpent, None),
        (Revert::ProofContextMismatch, None),
        (Revert::InvalidEthAmount, None),
        (Revert::TransferFromFailed, None),
        (Revert::Message("x".into()), None),
        (Revert::Unknown([1, 2, 3, 4]), None),
        (Revert::Empty, None),
    ];
    for (revert, want) in cases {
        let got = revert.flow_error().map(|e| match e {
            F::AspRootStale => "AspRootStale".to_string(),
            F::KeystoreRootStale => "KeystoreRootStale".into(),
            F::StateRootStale => "StateRootStale".into(),
            F::Paused => "Paused".into(),
            F::NotRegistered => "NotRegistered".into(),
            F::VerifierKeyMismatch(c) => format!("VerifierKeyMismatch({c:?})"),
            F::QuoteRejected(m) => {
                assert!(m.contains(revert.name().unwrap()), "{m}");
                "QuoteRejected".into()
            }
            other => panic!("{revert:?} -> unexpected {other:?}"),
        });
        assert_eq!(got.as_deref(), want, "{revert:?}");
    }
    let dims = Revert::UnsupportedCircuitConfiguration {
        nullifiers: U256::from(6),
        commitments: U256::from(1),
    };
    assert!(matches!(
        dims.flow_error(),
        Some(F::Dimensions {
            inputs: 6,
            outputs: 1
        })
    ));
    // A huge count saturates instead of wrapping.
    let huge = Revert::UnsupportedCircuitConfiguration {
        nullifiers: U256::MAX,
        commitments: U256::ZERO,
    };
    assert!(matches!(
        huge.flow_error(),
        Some(F::Dimensions {
            inputs: usize::MAX,
            outputs: 0
        })
    ));

    // With the shape known, a transact proof rejection is a key mismatch.
    let c = transact(2, 3);
    for r in [
        Revert::InvalidTransactProof,
        Revert::VerifierCallReverted(vec![]),
    ] {
        assert!(matches!(r.flow_error_for(c), Some(F::VerifierKeyMismatch(x)) if x == c));
        // ... but not for a deposit or ragequit.
        assert!(r.flow_error_for(Circuit::Deposit).is_none());
    }
    assert!(matches!(
        Revert::InvalidAspRoot.flow_error_for(c),
        Some(F::AspRootStale)
    ));
    assert!(matches!(
        Revert::InvalidDepositProof.flow_error_for(Circuit::Deposit),
        Some(F::VerifierKeyMismatch(Circuit::Deposit))
    ));
}

#[test]
fn resend_signals_ask_for_a_reconcile() {
    for r in [
        Revert::CommitmentAlreadyUsed,
        Revert::NullifierAlreadySpent,
        Revert::AuthPolicyAlreadySet,
        Revert::LeafDoesNotExist,
    ] {
        assert!(r.may_have_landed(), "{r:?}");
    }
    for r in [
        Revert::InvalidAspRoot,
        Revert::LeafAlreadyExists,
        Revert::WrongSiblingNodes,
        Revert::Empty,
        Revert::ProofContextMismatch,
    ] {
        assert!(!r.may_have_landed(), "{r:?}");
    }
    // The live resends (deposit, ragequit, rotation) all say so.
    let fixture = json(REVERTS);
    for probe in fixture["probes"].as_array().unwrap() {
        if probe["label"]
            .as_str()
            .unwrap()
            .contains("resend after it landed")
        {
            let r = revert_from_rpc_error(&rpc_error(&probe["response"]["error"])).unwrap();
            assert!(r.may_have_landed(), "{}: {r:?}", probe["label"]);
        }
    }
}

#[test]
fn malformed_and_unknown_revert_data() {
    assert_eq!(decode_revert(&[]), Revert::Empty);
    assert_eq!(decode_revert(&[0xd5]), Revert::Malformed(vec![0xd5]));
    assert_eq!(
        decode_revert(&[0xd5, 0xc4, 0x01]),
        Revert::Malformed(vec![0xd5, 0xc4, 0x01])
    );
    // A known argument-free error with trailing bytes is not that error.
    let mut long = bytes("0xd5c4014d");
    long.push(0);
    assert_eq!(decode_revert(&long), Revert::Malformed(long.clone()));
    // Unknown selector, with or without arguments.
    assert_eq!(decode_revert(&[1, 2, 3, 4]), Revert::Unknown([1, 2, 3, 4]));
    assert_eq!(
        decode_revert(&[1, 2, 3, 4, 5]),
        Revert::Unknown([1, 2, 3, 4])
    );
    // Truncated arguments.
    let dims = Revert::UnsupportedCircuitConfiguration {
        nullifiers: U256::from(2),
        commitments: U256::from(3),
    }
    .abi_encode();
    assert_eq!(dims.len(), 4 + 64);
    assert_eq!(
        decode_revert(&dims[..40]),
        Revert::Malformed(dims[..40].to_vec())
    );
    let mut extra = dims.clone();
    extra.extend([0u8; 32]);
    assert_eq!(decode_revert(&extra), Revert::Malformed(extra.clone()));
    // Error(string) and Panic(uint256).
    let msg = Revert::Message("insufficient balance".into());
    assert_eq!(decode_revert(&msg.abi_encode()), msg);
    assert_eq!(msg.to_string(), "Error(\"insufficient balance\")");
    let panic = Revert::Panic(U256::from(0x11));
    assert_eq!(decode_revert(&panic.abi_encode()), panic);
    assert_eq!(panic.to_string(), "Panic(0x11)");
    // A non-canonical string encoding (offset 0x40 instead of 0x20) is not
    // accepted as `Error(string)`.
    let mut odd = msg.abi_encode();
    odd[4 + 31] = 0x40;
    assert!(matches!(decode_revert(&odd), Revert::Malformed(_)));
    // Dirty padding after a `bytes` argument.
    let mut dirty = Revert::VerifierCallReverted(vec![0xab]).abi_encode();
    *dirty.last_mut().unwrap() = 1;
    assert!(matches!(decode_revert(&dirty), Revert::Malformed(_)));
    // Nested verifier revert data survives.
    let nested = Revert::VerifierCallReverted(Revert::Panic(U256::from(1)).abi_encode());
    assert_eq!(decode_revert(&nested.abi_encode()), nested);
    // Display never panics and names what it can.
    for r in [
        Revert::Empty,
        Revert::Malformed(vec![1]),
        Revert::Unknown([0xde, 0xad, 0xbe, 0xef]),
        nested,
        Revert::TokenIdNotCanonical(U256::MAX),
    ] {
        assert!(!r.to_string().is_empty());
    }
    assert_eq!(
        Revert::Unknown([0xde, 0xad, 0xbe, 0xef]).to_string(),
        "unknown error 0xdeadbeef"
    );
    assert_eq!(Revert::Empty.name(), None);
    assert_eq!(Revert::Empty.selector(), None);
    assert_eq!(Revert::Malformed(vec![1, 2, 3, 4, 5]).selector(), None);
    assert_eq!(Revert::Unknown([9, 9, 9, 9]).selector(), Some([9, 9, 9, 9]));
}

#[test]
fn rpc_errors_that_are_not_reverts_are_not_decoded() {
    let not_revert = rpc_error(&serde_json::json!({
        "code": -32000,
        "message": "insufficient funds for gas * price + value",
        "data": "0xd5c4014d"
    }));
    assert_eq!(revert_from_rpc_error(&not_revert), None);
    // A revert without a data field is an empty revert.
    let no_data = rpc_error(&serde_json::json!({"code": 3, "message": "execution reverted"}));
    assert_eq!(revert_from_rpc_error(&no_data), Some(Revert::Empty));
    // Geth-style message with a reason.
    let reason = rpc_error(&serde_json::json!({
        "code": 3,
        "message": "execution reverted: custom error 0xbc158616",
        "data": "0xbc158616"
    }));
    assert_eq!(revert_from_rpc_error(&reason), Some(Revert::InvalidAspRoot));
    // Nethermind / OpenEthereum: generic message, "Reverted 0x…" data.
    let nethermind = rpc_error(&serde_json::json!({
        "code": -32015,
        "message": "VM execution error.",
        "data": "Reverted 0xd93c0665"
    }));
    assert_eq!(
        revert_from_rpc_error(&nethermind),
        Some(Revert::EnforcedPause)
    );
    let nethermind_empty = rpc_error(&serde_json::json!({
        "code": -32015, "message": "VM execution error.", "data": "Reverted 0x"
    }));
    assert_eq!(
        revert_from_rpc_error(&nethermind_empty),
        Some(Revert::Empty)
    );
    let nethermind_bad = rpc_error(&serde_json::json!({
        "code": -32015, "message": "VM execution error.", "data": "Reverted zz"
    }));
    assert_eq!(
        revert_from_rpc_error(&nethermind_bad),
        Some(Revert::Malformed(b"zz".to_vec()))
    );
    // A revert whose data is not hex is malformed, not empty.
    let odd = rpc_error(&serde_json::json!({
        "code": 3, "message": "execution reverted", "data": {"reason": "nope"}
    }));
    assert!(matches!(
        revert_from_rpc_error(&odd),
        Some(Revert::Malformed(_))
    ));
    let null = rpc_error(&serde_json::json!({
        "code": 3, "message": "execution reverted", "data": null
    }));
    assert_eq!(revert_from_rpc_error(&null), Some(Revert::Empty));
    let transport: TransportError = RpcError::NullResp;
    assert_eq!(revert_from_rpc_error(&transport), None);
}

proptest! {
    #[test]
    fn decode_revert_is_total_and_exact(data in prop::collection::vec(any::<u8>(), 0..200)) {
        let r = decode_revert(&data);
        match &r {
            Revert::Empty => prop_assert!(data.is_empty()),
            Revert::Malformed(d) => prop_assert_eq!(d, &data),
            Revert::Unknown(s) => prop_assert_eq!(&s[..], &data[..4]),
            known => prop_assert_eq!(known.abi_encode(), data),
        }
    }

    #[test]
    fn known_selectors_with_random_tails_never_panic(
        which in 0usize..58,
        tail in prop::collection::vec(any::<u8>(), 0..160),
    ) {
        let fixture = json(SELECTORS);
        let selector = fixture["errors"].as_object().unwrap().values().nth(which).unwrap();
        let mut data = bytes(selector.as_str().unwrap());
        data.extend(&tail);
        let r = decode_revert(&data);
        if !matches!(r, Revert::Malformed(_)) {
            prop_assert_eq!(r.abi_encode(), data);
        }
    }

    #[test]
    fn errors_with_arguments_round_trip(
        n in any::<[u8; 32]>(),
        m in any::<u64>(),
        payload in prop::collection::vec(any::<u8>(), 0..100),
        reason in ".{0,40}",
    ) {
        for r in [
            Revert::UnsupportedCircuitConfiguration { nullifiers: U256::from_be_bytes(n), commitments: U256::from(m) },
            Revert::VerifierCallReverted(payload.clone()),
            Revert::TokenIdNotCanonical(U256::from_be_bytes(n)),
            Revert::Message(reason.clone()),
            Revert::Panic(U256::from(m)),
        ] {
            prop_assert_eq!(decode_revert(&r.abi_encode()), r);
        }
    }
}

// --- ceremony vkeys in verifier code ------------------------------------------------------

#[test]
fn embedded_vkeys_are_the_pinned_ceremony_keys() {
    let artifacts = Path::new(env!("CARGO_MANIFEST_DIR")).join("artifacts/v2");
    for c in all_circuits() {
        let vkey = ceremony_vkey(c).unwrap();
        let file = std::fs::read(artifacts.join(format!("{}.vkey.json", c.name()))).unwrap();
        assert_eq!(vkey, &file[..], "{}", c.name());
        let pinned = ArtifactSource::all_for(c)
            .unwrap()
            .into_iter()
            .find(|s| s.kind == ArtifactKind::Vkey)
            .unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(vkey)),
            pinned.sha256,
            "{}",
            c.name()
        );

        let constants = vkey_constants(c).unwrap();
        assert_eq!(
            constants.len(),
            14 + 2 * (c.num_public() + 1),
            "{}",
            c.name()
        );
        // Every constant is long enough that a substring match is meaningful.
        for k in &constants {
            assert!(k.iter().position(|&b| b != 0).unwrap() <= 1, "{}", c.name());
        }
    }
    // alpha, beta and gamma are shared by all 27 keys; delta is per circuit.
    let deposit = vkey_constants(Circuit::Deposit).unwrap();
    let t55 = vkey_constants(transact(5, 5)).unwrap();
    assert_eq!(deposit[..10], t55[..10]);
    assert_ne!(deposit[10..14], t55[10..14]);
    // Shapes outside 1..=5 have no key.
    for bad in [transact(6, 1), transact(0, 1), transact(1, 0)] {
        assert!(matches!(ceremony_vkey(bad), Err(Error::Input(_))));
        assert!(vkey_in_code(&[], bad).is_err());
        assert!(verifier_selector(bad).is_err());
    }
}

#[test]
fn sepolia_v9_verifiers_lack_the_ceremony_keys() {
    // Only the 4 gamma constants (the G2 generator, in every
    // snarkjs verifier) occur in each live verifier.
    for c in all_circuits() {
        let code = sepolia_code(c);
        assert!(!code.is_empty());
        let (present, total) = vkey_constants_in_code(&code, c).unwrap();
        assert_eq!(present, 4, "{}", c.name());
        assert_eq!(total, 14 + 2 * (c.num_public() + 1));
        assert!(!vkey_in_code(&code, c).unwrap(), "{}", c.name());
    }
}

#[test]
fn ceremony_verifiers_embed_every_constant_and_only_their_own() {
    let codes: Vec<(Circuit, Vec<u8>)> = all_circuits()
        .into_iter()
        .map(|c| (c, ceremony_code(c)))
        .collect();
    for (c, code) in &codes {
        let (present, total) = vkey_constants_in_code(code, *c).unwrap();
        assert_eq!(present, total, "{}", c.name());
        assert!(vkey_in_code(code, *c).unwrap(), "{}", c.name());
        // The dispatcher has the selector PoolVault calls.
        let s = verifier_selector(*c).unwrap();
        assert!(code.windows(4).any(|w| w == s), "{}", c.name());
    }
    // A verifier is never mistaken for another circuit's: the shared alpha /
    // beta / gamma match, delta and IC do not.
    for (a, code) in &codes {
        for (b, _) in &codes {
            if a == b {
                continue;
            }
            let (present, total) = vkey_constants_in_code(code, *b).unwrap();
            assert!(
                present >= 10 && present < total,
                "{} code vs {} key",
                a.name(),
                b.name()
            );
        }
    }
}

/// The gate's key is the key the bundled prover's proofs verify under: a
/// deposit proven with the bundled zkey verifies against `ceremony_vkey`,
/// whose constants a ceremony verifier embeds and Sepolia v9's does not.
#[test]
fn the_gated_key_verifies_bundled_proofs() {
    let owner = Address::from_hex("0x8ba1f109551bD432803012645Ac136ddd64DBA72").unwrap();
    let (secret, deposit_secret) = (Field::from(11u64), Field::from(12u64));
    let note = Note::deposit(owner, NATIVE_ASSET, 1_000_000, secret, deposit_secret).unwrap();
    let context = deposit_context(&NoteData {
        hint: [0x5a; 32],
        data: vec![0xab; 166],
    });
    let inputs = DepositInputs::new(&note, deposit_secret, context).unwrap();
    let store = CircuitStore::new(Path::new(env!("CARGO_MANIFEST_DIR")).join("artifacts/v2"));
    let proof = store.prove(&inputs).unwrap();
    let verifier = Verifier::from_vkey_json(ceremony_vkey(Circuit::Deposit).unwrap()).unwrap();
    assert!(verifier.verify(&proof).unwrap());
    assert!(vkey_in_code(&ceremony_code(Circuit::Deposit), Circuit::Deposit).unwrap());
    assert!(!vkey_in_code(&sepolia_code(Circuit::Deposit), Circuit::Deposit).unwrap());
    // Any other circuit's key rejects it (wrong arity or wrong key).
    let ragequit = Verifier::from_vkey_json(ceremony_vkey(Circuit::Ragequit).unwrap()).unwrap();
    assert!(!matches!(ragequit.verify(&proof), Ok(true)));
}

#[test]
fn vkey_in_code_is_a_raw_substring_check() {
    let c = transact(2, 3);
    let constants = vkey_constants(c).unwrap();
    // The key stored as plain 32-byte words (no PUSH opcodes) still matches.
    let mut data: Vec<u8> = vec![0x60, 0x80];
    for k in &constants {
        data.extend_from_slice(k);
    }
    assert!(vkey_in_code(&data, c).unwrap());
    // Drop any one constant and the gate closes.
    for i in 0..constants.len() {
        let mut partial: Vec<u8> = Vec::new();
        for (j, k) in constants.iter().enumerate() {
            if j != i {
                partial.extend_from_slice(k);
            }
        }
        // Unless another constant repeats it (alpha/beta/gamma/delta and IC
        // are pairwise distinct here).
        assert!(!vkey_in_code(&partial, c).unwrap(), "constant {i}");
    }
    // One flipped byte in a live-shaped code breaks it too.
    let mut code = ceremony_code(c);
    let k = &constants[constants.len() - 1];
    let at = code.windows(31).position(|w| w == &k[1..]).unwrap();
    code[at + 7] ^= 1;
    assert!(!vkey_in_code(&code, c).unwrap());
    assert!(!vkey_in_code(&[], c).unwrap());
    assert_eq!(vkey_constants_in_code(&[], c).unwrap().0, 0);
}

#[test]
fn verifier_selectors_match_the_live_router_and_cast() {
    let fixture = json(SELECTORS);
    let verify = &fixture["verify_proof"];
    assert_eq!(
        verifier_selector(Circuit::Deposit).unwrap(),
        sel(
            verify["verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[4])"]
                .as_str()
                .unwrap()
        )
    );
    assert_eq!(
        verifier_selector(Circuit::Ragequit).unwrap(),
        sel(
            verify["verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[7])"]
                .as_str()
                .unwrap()
        )
    );
    assert_eq!(
        verifier_selector(transact(1, 1)).unwrap(),
        sel(
            verify["verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[8])"]
                .as_str()
                .unwrap()
        )
    );
    assert_eq!(
        verifier_selector(transact(5, 5)).unwrap(),
        sel(
            verify["verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[16])"]
                .as_str()
                .unwrap()
        )
    );
    // Every live router entry (selector in bytes 32..36 of the answer).
    for n in 1..=5 {
        for m in 1..=5 {
            let r = read(&format!("PoolVault.verifiers({n},{m})"));
            let answer = bytes(r["result"].as_str().unwrap());
            assert_eq!(
                verifier_selector(transact(n, m)).unwrap()[..],
                answer[32..36],
                "{n}x{m}"
            );
        }
    }
    // The live deposit / ragequit verifiers dispatch on the interface selector.
    for c in [Circuit::Deposit, Circuit::Ragequit] {
        let s = verifier_selector(c).unwrap();
        assert!(sepolia_code(c).windows(4).any(|w| w == s));
    }
}

// --- parameters and zkeys ------------------------------------------------------------

#[test]
fn deployment_params_capacities() {
    let sepolia = DeploymentParams {
        root_history_size: 16,
        max_state_tree_size: 4_194_304,
        keystore_root_liveness: 1200,
        max_keystore_tree_size: 262_144,
    };
    assert_eq!(sepolia.keystore_capacity(), 262_144);
    assert_eq!(sepolia.state_capacity(), 1 << 22);
    assert!(sepolia.state_tree_has_room(0, 1));
    assert!(sepolia.state_tree_has_room((1 << 22) - 10, 10));
    assert!(!sepolia.state_tree_has_room((1 << 22) - 10, 11));
    assert!(!sepolia.state_tree_has_room(u64::MAX, 1));
    // Governance may raise the contract caps beyond what the circuits prove.
    let raised = DeploymentParams {
        max_state_tree_size: u64::MAX,
        max_keystore_tree_size: u64::MAX,
        ..sepolia
    };
    assert_eq!(raised.keystore_capacity(), 1 << 18);
    assert_eq!(raised.state_capacity(), 1 << 22);
    assert!(!raised.state_tree_has_room(1 << 22, 1));
    let lowered = DeploymentParams {
        max_state_tree_size: 100,
        max_keystore_tree_size: 5,
        ..sepolia
    };
    assert_eq!(lowered.keystore_capacity(), 5);
    assert!(lowered.state_tree_has_room(95, 5));
    assert!(!lowered.state_tree_has_room(96, 5));
}

#[test]
fn require_zkey_reports_the_missing_shape() {
    let artifacts = CircuitStore::new(Path::new(env!("CARGO_MANIFEST_DIR")).join("artifacts/v2"));
    for c in [Circuit::Deposit, Circuit::Ragequit, transact(1, 1)] {
        require_zkey(&artifacts, c).unwrap();
    }
    let empty =
        CircuitStore::new(Path::new(env!("CARGO_TARGET_TMPDIR")).join("v2-flow-gates-empty-store"));
    let c = transact(2, 2);
    assert!(matches!(require_zkey(&empty, c), Err(FlowError::ZkeyMissing(x)) if x == c));
    assert!(matches!(
        require_zkey(&empty, transact(6, 1)),
        Err(FlowError::Crate(Error::Input(_)))
    ));
}

// --- Syncer gate reads (recorded Sepolia v9 responses) ----------------------------------------

#[test]
fn paused_reads_the_pool_flag() {
    let (asserter, provider) = mock();
    let syncer = sepolia();
    push_read(&asserter, "PoolVault.paused()");
    assert!(!block_on(syncer.paused(&provider)).unwrap());
    asserter.push_success(&word(1));
    assert!(block_on(syncer.paused(&provider)).unwrap());
    // A failing read is an error, never "not paused".
    asserter.push_failure_msg("upstream unavailable");
    assert!(matches!(
        block_on(syncer.paused(&provider)),
        Err(Error::Chain(_))
    ));
}

#[test]
fn params_reads_the_four_limits() {
    let (asserter, provider) = mock();
    for label in [
        "PoolVault.rootHistorySize()",
        "PoolVault.maxStateTreeSize()",
        "Keystore.keystoreRootLiveness()",
        "Keystore.maxKeystoreTreeSize()",
    ] {
        push_read(&asserter, label);
    }
    let params = block_on(sepolia().params(&provider)).unwrap();
    assert_eq!(
        params,
        DeploymentParams {
            root_history_size: 16,
            max_state_tree_size: 4_194_304,
            keystore_root_liveness: 1200,
            max_keystore_tree_size: 262_144,
        }
    );
    // uint256 values beyond u64 saturate.
    asserter.push_success(&word(16));
    asserter.push_success(&Value::String(format!("0x{}", "ff".repeat(32))));
    asserter.push_success(&word(1200));
    asserter.push_success(&Value::String(format!("0x01{}", "00".repeat(31))));
    let params = block_on(sepolia().params(&provider)).unwrap();
    assert_eq!(params.max_state_tree_size, u64::MAX);
    assert_eq!(params.max_keystore_tree_size, u64::MAX);
    assert_eq!(params.keystore_capacity(), 1 << 18);
}

#[test]
fn verifier_lookup_per_circuit() {
    let (asserter, provider) = mock();
    let syncer = sepolia();
    push_read(&asserter, "PoolVault.depositVerifier()");
    assert_eq!(
        block_on(syncer.verifier(&provider, Circuit::Deposit)).unwrap(),
        Some((
            address!("6b780f56aa1007AbD19980Cef5b8a68a74F34d06"),
            sel("0x5fe8c13b")
        ))
    );
    push_read(&asserter, "PoolVault.ragequitVerifier()");
    assert_eq!(
        block_on(syncer.verifier(&provider, Circuit::Ragequit)).unwrap(),
        Some((
            address!("03b81C5620A5A736cC7084337BD0eBE272ff6f0a"),
            sel("0xc894e757")
        ))
    );
    push_read(&asserter, "PoolVault.verifiers(2,3)");
    assert_eq!(
        block_on(syncer.verifier(&provider, transact(2, 3))).unwrap(),
        Some((
            address!("893756EB749E72F9137ab34B58a8856f0056a9ca"),
            sel("0xb9c6ea87")
        ))
    );
    // An unregistered shape reads as the zero struct: no verifier.
    push_read(&asserter, "PoolVault.verifiers(6,1)");
    assert_eq!(
        block_on(syncer.verifier(&provider, transact(5, 5))).unwrap(),
        None
    );
    // Shapes the crate cannot prove are refused before any read.
    assert!(matches!(
        block_on(syncer.verifier(&provider, transact(6, 1))),
        Err(Error::Input(_))
    ));
    assert!(asserter.read_q().is_empty());
}

#[test]
fn sepolia_v9_cannot_verify_any_bundled_proof() {
    let (asserter, provider) = mock();
    let syncer = sepolia();
    for c in all_circuits() {
        push_read(&asserter, &verifier_read_label(c));
        push_read(&asserter, &format!("eth_getCode({} verifier)", c.name()));
        assert!(!block_on(syncer.verifier_accepts_bundled_keys(&provider, c)).unwrap());
        push_read(&asserter, &verifier_read_label(c));
        push_read(&asserter, &format!("eth_getCode({} verifier)", c.name()));
        assert!(matches!(
            block_on(syncer.check_verifier(&provider, c)),
            Err(FlowError::VerifierKeyMismatch(x)) if x == c
        ));
    }
    assert!(asserter.read_q().is_empty());
}

#[test]
fn a_ceremony_verifier_passes_the_gate() {
    let (asserter, provider) = mock();
    let syncer = sepolia();
    // Same router answers, but the code at the verifier is the ceremony one.
    for c in all_circuits() {
        push_read(&asserter, &verifier_read_label(c));
        let code = format!("0x{}", hex::encode(ceremony_code(c)));
        asserter.push_success(&Value::String(code.clone()));
        assert!(
            block_on(syncer.verifier_accepts_bundled_keys(&provider, c)).unwrap(),
            "{}",
            c.name()
        );
        push_read(&asserter, &verifier_read_label(c));
        asserter.push_success(&Value::String(code));
        block_on(syncer.check_verifier(&provider, c)).unwrap();
    }
    // Another circuit's ceremony verifier at that address does not pass.
    push_read(&asserter, "PoolVault.verifiers(1,1)");
    asserter.push_success(&Value::String(format!(
        "0x{}",
        hex::encode(ceremony_code(transact(1, 2)))
    )));
    assert!(!block_on(syncer.verifier_accepts_bundled_keys(&provider, transact(1, 1))).unwrap());
    // No code at the address (e.g. a selfdestructed or wrong verifier).
    push_read(&asserter, "PoolVault.verifiers(1,1)");
    asserter.push_success(&Value::String("0x".into()));
    assert!(!block_on(syncer.verifier_accepts_bundled_keys(&provider, transact(1, 1))).unwrap());
    assert!(asserter.read_q().is_empty());
}

#[test]
fn wrong_selector_or_no_verifier_fails_without_fetching_code() {
    let (asserter, provider) = mock();
    let syncer = sepolia();
    // The router registered 1x1 with the 9-signal selector of 1x2: a proof
    // would hit the wrong function. No eth_getCode follows.
    push_read(&asserter, "PoolVault.verifiers(1,2)");
    assert!(!block_on(syncer.verifier_accepts_bundled_keys(&provider, transact(1, 1))).unwrap());
    // Zero address.
    push_read(&asserter, "PoolVault.verifiers(0,1)");
    assert!(!block_on(syncer.verifier_accepts_bundled_keys(&provider, transact(3, 3))).unwrap());
    asserter.push_success(&word(0));
    assert!(matches!(
        block_on(syncer.check_verifier(&provider, Circuit::Deposit)),
        Err(FlowError::VerifierKeyMismatch(Circuit::Deposit))
    ));
    assert!(asserter.read_q().is_empty());
    // A failing read is an error, not a verdict.
    asserter.push_failure_msg("rate limited");
    assert!(matches!(
        block_on(syncer.check_verifier(&provider, Circuit::Ragequit)),
        Err(FlowError::Crate(Error::Chain(_)))
    ));
}

fn root(label: &str) -> Field {
    Field::from_hex(read(label)["result"].as_str().unwrap()).unwrap()
}

#[test]
fn proof_roots_are_checked_in_contract_order() {
    let (asserter, provider) = mock();
    let syncer = sepolia();
    let state = root("PoolVault.roots(currentRootIndex)");
    let keystore = root("Keystore.currentRoot()");
    let asp = root("ASPRegistry.latestASPRoot()");
    let fresh = |a: &Asserter| {
        push_read(a, "PoolVault.isKnownRoot(stateRoot)");
        push_read(a, "Keystore.isKnownRoot(currentRoot)");
        push_read(a, "ASPRegistry.latestASPRoot()");
    };
    fresh(&asserter);
    block_on(syncer.check_proof_roots(&provider, state, keystore, asp)).unwrap();

    // The state root left the window: nothing else is read.
    push_read(&asserter, "PoolVault.isKnownRoot(1)");
    assert!(matches!(
        block_on(syncer.check_proof_roots(&provider, Field::from(1u64), keystore, asp)),
        Err(FlowError::StateRootStale)
    ));
    assert!(asserter.read_q().is_empty());

    // The keystore root expired.
    push_read(&asserter, "PoolVault.isKnownRoot(stateRoot)");
    push_read(&asserter, "Keystore.isKnownRoot(1)");
    assert!(matches!(
        block_on(syncer.check_proof_roots(&provider, state, Field::from(1u64), asp)),
        Err(FlowError::KeystoreRootStale)
    ));
    assert!(asserter.read_q().is_empty());

    // The ASP root moved.
    fresh(&asserter);
    assert!(matches!(
        block_on(syncer.check_proof_roots(&provider, state, keystore, Field::from(7u64))),
        Err(FlowError::AspRootStale)
    ));

    // No ASP root published yet (latestASPRoot reverts EmptyAssociationSet).
    push_read(&asserter, "PoolVault.isKnownRoot(stateRoot)");
    push_read(&asserter, "Keystore.isKnownRoot(currentRoot)");
    asserter.push_failure(
        serde_json::from_value(serde_json::json!({
            "code": 3, "message": "execution reverted", "data": "0xb89692d7"
        }))
        .unwrap(),
    );
    assert!(matches!(
        block_on(syncer.check_proof_roots(&provider, state, keystore, asp)),
        Err(FlowError::AspRootStale)
    ));

    // Any other failure is an error, not a stale root.
    push_read(&asserter, "PoolVault.isKnownRoot(stateRoot)");
    push_read(&asserter, "Keystore.isKnownRoot(currentRoot)");
    asserter.push_failure(
        serde_json::from_value(serde_json::json!({
            "code": 3, "message": "execution reverted", "data": "0x"
        }))
        .unwrap(),
    );
    assert!(matches!(
        block_on(syncer.check_proof_roots(&provider, state, keystore, asp)),
        Err(FlowError::Crate(Error::Chain(_)))
    ));

    // Ragequit only needs the keystore root.
    push_read(&asserter, "Keystore.isKnownRoot(currentRoot)");
    block_on(syncer.check_keystore_root(&provider, keystore)).unwrap();
    push_read(&asserter, "Keystore.isKnownRoot(1)");
    assert!(matches!(
        block_on(syncer.check_keystore_root(&provider, Field::from(1u64))),
        Err(FlowError::KeystoreRootStale)
    ));
    assert!(asserter.read_q().is_empty());
}

#[test]
fn refresh_deployment_notices_governance_moves() {
    let (asserter, provider) = mock();
    let syncer = sepolia();
    let word = |a: AAddress| Value::String(format!("0x{:0>64}", hex::encode(a)));
    // Order: Entrypoint.poolVault(), then that pool's keystore / registry.
    push_read(&asserter, "Entrypoint.poolVault()");
    push_read(&asserter, "PoolVault.keystore()");
    push_read(&asserter, "PoolVault.aspRegistry()");
    assert_eq!(
        block_on(syncer.refresh_deployment(&provider)).unwrap(),
        None
    );
    assert!(asserter.read_q().is_empty());

    // The pool now points at another keystore.
    let moved = address!("00000000000000000000000000000000000000aa");
    push_read(&asserter, "Entrypoint.poolVault()");
    asserter.push_success(&word(moved));
    push_read(&asserter, "PoolVault.aspRegistry()");
    let now = block_on(syncer.refresh_deployment(&provider))
        .unwrap()
        .unwrap();
    assert_eq!(now.keystore, moved);
    assert_eq!(
        Deployment {
            keystore: Deployment::SEPOLIA.keystore,
            ..now
        },
        Deployment::SEPOLIA
    );

    // The entrypoint forwards to another pool, which has its own keystore
    // and ASP registry: the refreshed deployment carries the new pool's.
    let (new_keystore, new_registry) = (
        address!("00000000000000000000000000000000000000cc"),
        address!("00000000000000000000000000000000000000dd"),
    );
    asserter.push_success(&word(moved));
    asserter.push_success(&word(new_keystore));
    asserter.push_success(&word(new_registry));
    let now = block_on(syncer.refresh_deployment(&provider))
        .unwrap()
        .unwrap();
    assert_eq!(
        now,
        Deployment {
            pool_vault: moved,
            keystore: new_keystore,
            asp_registry: new_registry,
            ..Deployment::SEPOLIA
        }
    );
    assert!(asserter.read_q().is_empty());
}

#[test]
fn preflight_names_the_revert() {
    let (asserter, provider) = mock();
    let syncer = sepolia();
    let tx = TxRequest {
        to: Deployment::SEPOLIA.entrypoint,
        value: U256::from(1u64),
        data: Bytes::from_static(&[0x5d, 0xc6, 0x7e, 0xa4]),
    };
    let from: AAddress = address!("000000000000000000000000000000000000dEaD");
    // Would succeed.
    asserter.push_success(&Value::String("0x".into()));
    assert_eq!(
        block_on(syncer.preflight(&provider, from, &tx)).unwrap(),
        None
    );
    // Every recorded live revert comes back as its Revert.
    let fixture = json(REVERTS);
    for probe in fixture["probes"].as_array().unwrap() {
        let response = &probe["response"];
        push(&asserter, response);
        let got = block_on(syncer.preflight(&provider, from, &tx)).unwrap();
        match response.get("error") {
            None => assert_eq!(got, None, "{}", probe["label"]),
            Some(e) => assert_eq!(
                got,
                revert_from_rpc_error(&rpc_error(e)),
                "{}",
                probe["label"]
            ),
        }
    }
    // A resent deposit asks for a reconcile.
    let resend = fixture["probes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["label"] == "deposit (native): resend after it landed")
        .unwrap();
    push(&asserter, &resend["response"]);
    let got = block_on(syncer.preflight(&provider, from, &tx))
        .unwrap()
        .unwrap();
    assert_eq!(got, Revert::CommitmentAlreadyUsed);
    assert!(got.may_have_landed());
    // A node error that is not a revert is an error, not a verdict.
    asserter.push_failure(
        serde_json::from_value(serde_json::json!({
            "code": -32000, "message": "insufficient funds for gas * price + value"
        }))
        .unwrap(),
    );
    assert!(matches!(
        block_on(syncer.preflight(&provider, from, &tx)),
        Err(Error::Chain(_))
    ));
}

// --- review findings ------------------------------------------------------------------------
//
// Regression tests for the adversarial review of `gates` (findings G1-G5,
// each reproduced here before it was fixed), plus the helios revert form.

use privacy_pools::alloy::eips::BlockId;
use privacy_pools::alloy::primitives::{keccak256, TxKind};
use privacy_pools::alloy::providers::network::Ethereum;
use privacy_pools::alloy::providers::{
    Caller, EthCall, EthCallManyParams, EthCallParams, Provider, ProviderCall,
};
use privacy_pools::alloy::rpc::types::TransactionRequest;
use privacy_pools::alloy::sol_types::decode_revert_reason;
use privacy_pools::alloy::transports::{TransportErrorKind, TransportResult};
use std::sync::Mutex;

/// An `eth_call` answer chosen by `(to, calldata)`.
type ReviewAnswer = Arc<dyn Fn(AAddress, &[u8]) -> Option<Bytes> + Send + Sync>;

/// One `eth_call` the code under test made: target, calldata, block tag.
type ReviewSeen = Arc<Mutex<Vec<(AAddress, Vec<u8>, Option<BlockId>)>>>;

/// Answers every `eth_call` by its target and calldata (order-independent,
/// unlike the FIFO mock) and records the block tag each call was made at.
#[derive(Clone)]
struct ReviewCaller {
    answer: ReviewAnswer,
    seen: ReviewSeen,
}

impl Caller<Ethereum, Bytes> for ReviewCaller {
    fn call(
        &self,
        params: EthCallParams<Ethereum>,
    ) -> TransportResult<ProviderCall<EthCallParams<Ethereum>, Bytes>> {
        let tx = params.data();
        let to = match tx.to {
            Some(TxKind::Call(a)) => a,
            _ => AAddress::ZERO,
        };
        let data = tx.input.input().cloned().unwrap_or_default().to_vec();
        self.seen
            .lock()
            .unwrap()
            .push((to, data.clone(), params.block()));
        Ok(ProviderCall::ready((self.answer)(to, &data).ok_or_else(
            || TransportErrorKind::custom_str("review provider: no answer for this call"),
        )))
    }

    fn estimate_gas(
        &self,
        _: EthCallParams<Ethereum>,
    ) -> TransportResult<ProviderCall<EthCallParams<Ethereum>, Bytes>> {
        Err(TransportErrorKind::custom_str("unsupported"))
    }

    fn call_many(
        &self,
        _: EthCallManyParams<'_>,
    ) -> TransportResult<ProviderCall<EthCallManyParams<'static>, Bytes>> {
        Err(TransportErrorKind::custom_str("unsupported"))
    }
}

/// A provider whose `eth_call`s go to a [`ReviewCaller`]. It overrides only
/// `call`, i.e. it does not pick a block for the caller: whatever block the
/// code under test asks for is what the caller records.
struct ReviewProvider {
    root: RootProvider,
    caller: ReviewCaller,
}

impl ReviewProvider {
    fn new(answer: ReviewAnswer) -> (Self, ReviewSeen) {
        let seen: ReviewSeen = Arc::default();
        let provider = ReviewProvider {
            root: RootProvider::new(RpcClient::mocked(Asserter::new())),
            caller: ReviewCaller {
                answer,
                seen: seen.clone(),
            },
        };
        (provider, seen)
    }
}

impl Provider for ReviewProvider {
    fn root(&self) -> &RootProvider {
        &self.root
    }

    fn call(&self, tx: TransactionRequest) -> EthCall<Ethereum, Bytes> {
        EthCall::call(self.caller.clone(), tx)
    }
}

fn selector_of(signature: &str) -> [u8; 4] {
    let h = keccak256(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

fn address_word(a: AAddress) -> Bytes {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a.as_slice());
    Bytes::from(w.to_vec())
}

/// G1: `Syncer::preflight` documents "simulate at the latest block", but it
/// never sets a block, so it inherits alloy's `Provider::call` default,
/// `pending` (alloy-provider 2.1 `trait.rs:192-193`). Helios (the verifying
/// provider the module tells wallets to use) resolves `pending` to no block
/// (`BlockCache::get_block` -> `None`, `ExecutionError::BlockNotFound`), so
/// through helios every preflight is an `Err`, never a decoded revert.
#[test]
fn review_g1_preflight_pins_the_latest_block() {
    // alloy's own default for an unpinned eth_call is `pending`.
    let root: RootProvider = RootProvider::new(RpcClient::mocked(Asserter::new()));
    let default_call = format!("{:?}", root.call(TransactionRequest::default()));
    assert!(
        default_call.contains("block: Some(pending)"),
        "{default_call}"
    );

    let (provider, seen) = ReviewProvider::new(Arc::new(|_, _| Some(Bytes::new())));
    let tx = TxRequest {
        to: Deployment::SEPOLIA.entrypoint,
        value: U256::from(1u64),
        data: Bytes::from_static(&[0x5d, 0xc6, 0x7e, 0xa4]),
    };
    let from: AAddress = address!("000000000000000000000000000000000000dEaD");
    assert_eq!(
        block_on(sepolia().preflight(&provider, from, &tx)).unwrap(),
        None
    );
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let block = seen[0].2;
    // Unpinned would be `None`, i.e. the provider's default (`pending`).
    assert!(
        matches!(block, Some(b) if b != BlockId::pending()),
        "preflight ran at {block:?}, not a pinned (latest) block"
    );
    assert_eq!(block, Some(BlockId::latest()));
}

/// G2: helios's JSON-RPC answers a revert as `{code: 1, message: "execution
/// reverted: <reason or hex>", data: null}` (`helios-common` `EvmError::Revert`
/// Display + `jsonrpc::convert_err`): the revert data is only in the message.
/// `revert_from_rpc_error` then claims `Revert::Empty` ("reverted without
/// data"), so a resent landed deposit (`CommitmentAlreadyUsed`) loses its
/// `may_have_landed()` signal and every typed remedy is lost.
#[test]
fn review_g2_helios_style_reverts_are_not_empty() {
    // Custom error that is not valid UTF-8: helios prints the bare hex.
    let hex_in_message = rpc_error(&serde_json::json!({
        "code": 1, "message": "execution reverted: d5c4014d"
    }));
    let got = revert_from_rpc_error(&hex_in_message);
    assert_eq!(got, Some(Revert::CommitmentAlreadyUsed), "{got:?}");
    // Custom error whose selector happens to be UTF-8 (LeafDoesNotExist
    // 0x7204756c = "r\x04ul"): helios prints it raw. At the very least the
    // decoder must not claim the node sent no data.
    let raw_in_message = rpc_error(&serde_json::json!({
        "code": 1, "message": "execution reverted: r\u{4}ul"
    }));
    assert_ne!(revert_from_rpc_error(&raw_in_message), Some(Revert::Empty));
}

/// G3: `Syncer::refresh_deployment` reads `keystore()` and `aspRegistry()`
/// from the **old** pool, then takes `pool_vault` from `Entrypoint.poolVault()`.
/// When governance moved the entrypoint to a new pool, the returned
/// `Deployment` pairs the new pool with the old pool's keystore and ASP
/// registry: the wallet would sync the wrong keystore tree and ASP root for
/// that pool (every proof then fails `UnknownKeystoreRoot` / `InvalidASPRoot`).
/// The existing test only checks `pool_vault` and `entrypoint` in this case.
#[test]
fn review_g3_refresh_deployment_reads_the_new_pools_contracts() {
    let old = Deployment::SEPOLIA;
    let new_pool = address!("00000000000000000000000000000000000000bb");
    let new_keystore = address!("00000000000000000000000000000000000000cc");
    let new_registry = address!("00000000000000000000000000000000000000dd");
    let (keystore_sel, registry_sel, pool_sel) = (
        selector_of("keystore()"),
        selector_of("aspRegistry()"),
        selector_of("poolVault()"),
    );
    let answer: ReviewAnswer = Arc::new(move |to, data| {
        let sel: [u8; 4] = data.get(..4)?.try_into().ok()?;
        let a = match (to, sel) {
            (t, s) if t == old.pool_vault && s == keystore_sel => old.keystore,
            (t, s) if t == old.pool_vault && s == registry_sel => old.asp_registry,
            (t, s) if t == new_pool && s == keystore_sel => new_keystore,
            (t, s) if t == new_pool && s == registry_sel => new_registry,
            (t, s) if t == old.entrypoint && s == pool_sel => new_pool,
            _ => return None,
        };
        Some(address_word(a))
    });
    let (provider, _) = ReviewProvider::new(answer);
    let now = block_on(sepolia().refresh_deployment(&provider))
        .unwrap()
        .expect("the pool moved");
    assert_eq!(now.pool_vault, new_pool);
    assert_eq!(
        (now.keystore, now.asp_registry),
        (new_keystore, new_registry),
        "the new pool's keystore / ASP registry, not the old pool's"
    );
}

/// G4: `revert_from_rpc_error` lowercases the message before looking for
/// "revert", but then delegates to alloy's `ErrorPayload::as_revert_data`,
/// which matches "revert" case-sensitively. A node message such as
/// "Execution Reverted" / "Reverted" with well-formed hex `data` therefore
/// decodes as `Malformed(b"\"0xbc158616\"")` (the JSON text) instead of the
/// error the data names.
#[test]
fn review_g4_revert_detection_is_case_insensitive_end_to_end() {
    for message in ["Execution Reverted", "Reverted", "EXECUTION REVERTED"] {
        let e = rpc_error(&serde_json::json!({
            "code": 3, "message": message, "data": "0xbc158616"
        }));
        assert_eq!(
            revert_from_rpc_error(&e),
            Some(Revert::InvalidAspRoot),
            "{message}"
        );
    }
}

/// G5: `Revert::flow_error` maps every
/// `TransactVerifierRouter_UnsupportedCircuitConfiguration(N, M)` to
/// `FlowError::Dimensions`, documented as "a circuit shape that doesn't exist
/// (N or M outside 1..=5)". For a real shape the router only says this
/// deployment registered no verifier for it — which `Syncer::check_verifier`
/// reports as `VerifierKeyMismatch(transact_NxM)` — and the UI text becomes
/// "no transact_3x3 circuit (1..=5 each)".
#[test]
fn review_g5_unregistered_valid_shape_is_not_a_dimensions_error() {
    let missing = Revert::UnsupportedCircuitConfiguration {
        nullifiers: U256::from(3),
        commitments: U256::from(3),
    };
    let got = missing.flow_error();
    assert!(
        matches!(got, Some(FlowError::VerifierKeyMismatch(c)) if c == transact(3, 3)),
        "{got:?}"
    );
    // A shape outside 1..=5 stays a dimensions error.
    let impossible = Revert::UnsupportedCircuitConfiguration {
        nullifiers: U256::from(6),
        commitments: U256::from(1),
    };
    assert!(matches!(
        impossible.flow_error(),
        Some(FlowError::Dimensions {
            inputs: 6,
            outputs: 1
        })
    ));
}

/// How helios reports a revert over JSON-RPC: `EvmError::Revert(output)`
/// rendered with alloy's `decode_revert_reason` (or the bare hex when that
/// fails; `"execution halted"` for a halt), as code 1 with no `data`
/// (helios `common/src/types.rs` `display_revert`, `core/src/jsonrpc/mod.rs`
/// `convert_err`).
fn helios_error(output: Option<&[u8]>) -> TransportError {
    let message = match output {
        Some(bytes) => format!(
            "execution reverted: {}",
            decode_revert_reason(bytes).unwrap_or_else(|| hex::encode(bytes))
        ),
        None => "execution reverted: execution halted".into(),
    };
    rpc_error(&serde_json::json!({"code": 1, "message": message}))
}

#[test]
fn helios_reverts_decode_from_the_message() {
    // Every live probe, re-rendered the way helios reports it, names the
    // same error as its recorded data (incl. the ones whose bytes are UTF-8
    // and are printed raw: LeafDoesNotExist, the argument-carrying errors).
    let fixture = json(REVERTS);
    let mut raw_printed = 0;
    for probe in fixture["probes"].as_array().unwrap() {
        let Some(error) = probe["response"].get("error") else {
            continue;
        };
        let data = bytes(error["data"].as_str().unwrap_or("0x"));
        let helios = helios_error(Some(&data));
        if std::str::from_utf8(&data).is_ok() && !data.is_empty() {
            raw_printed += 1;
        }
        assert_eq!(
            revert_from_rpc_error(&helios),
            Some(decode_revert(&data)),
            "{}: {helios}",
            probe["label"]
        );
    }
    assert!(raw_printed >= 4, "{raw_printed}");

    // Solidity built-ins come back by meaning.
    for r in [
        Revert::Message("Ownable: caller is not the owner".into()),
        Revert::Message(String::new()),
        Revert::Message("revert: (0x1) nested".into()),
        Revert::Panic(U256::from(0x11)),
        Revert::Panic(U256::ZERO),
        Revert::Panic(U256::from(0x99)),
        Revert::Panic(U256::MAX),
    ] {
        let e = helios_error(Some(&r.abi_encode()));
        assert_eq!(revert_from_rpc_error(&e), Some(r.clone()), "{e}");
    }
    // A halt (out of gas, invalid opcode) or an empty revert carries no data.
    assert_eq!(
        revert_from_rpc_error(&helios_error(None)),
        Some(Revert::Empty)
    );
    assert_eq!(
        revert_from_rpc_error(&helios_error(Some(&[]))),
        Some(Revert::Empty)
    );
    // Unknown custom errors keep their selector, printed as hex or as text
    // ("abcd" is also valid hex: the ABI-shaped reading wins).
    let mut unknown = vec![0xde, 0xad, 0xbe, 0xef];
    unknown.extend([0u8; 32]);
    for data in [
        vec![0xde, 0xad, 0xbe, 0xef],
        unknown,
        b"abcd".to_vec(),
        [b"abcd".as_slice(), &[0u8; 32]].concat(),
    ] {
        assert_eq!(
            revert_from_rpc_error(&helios_error(Some(&data))),
            Some(Revert::Unknown(data[..4].try_into().unwrap())),
            "{data:?}"
        );
    }
    // Other nodes' data-less forms.
    let message = |m: &str| rpc_error(&serde_json::json!({"code": 3, "message": m}));
    for (m, want) in [
        (
            "execution reverted: 0xd5c4014d",
            Revert::CommitmentAlreadyUsed,
        ),
        (
            "Execution Reverted: 0xD5C4014D",
            Revert::CommitmentAlreadyUsed,
        ),
        ("execution reverted: 0x", Revert::Empty),
        // 0x-prefixed is hex even where the text would be ABI-shaped.
        (
            "execution reverted: 0x0000000000000000000000000000000000",
            Revert::Unknown([0; 4]),
        ),
        // Not hex, not ABI-shaped: the text itself (a 4-byte text would be
        // a selector printed raw, i.e. `Unknown`).
        (
            "execution reverted: 0xzzz",
            Revert::Malformed(b"0xzzz".to_vec()),
        ),
        ("execution reverted: 0xzz", Revert::Unknown(*b"0xzz")),
        ("execution reverted:", Revert::Empty),
        ("execution reverted", Revert::Empty),
        (
            "VM Exception while processing transaction: revert",
            Revert::Empty,
        ),
        (
            "execution reverted: out of gas",
            Revert::Malformed(b"out of gas".to_vec()),
        ),
        (
            "execution reverted: panic: not a code (0xzz)",
            Revert::Malformed(b"panic: not a code (0xzz)".to_vec()),
        ),
    ] {
        assert_eq!(revert_from_rpc_error(&message(m)), Some(want), "{m}");
    }
    // The message form is only read when it is a revert at all.
    assert_eq!(
        revert_from_rpc_error(&message("header not found: 0xd5c4014d")),
        None
    );
}

proptest! {
    /// Any custom error helios renders (hex or raw text) decodes to what its
    /// data decodes to.
    #[test]
    fn helios_rendering_round_trips(
        selector in any::<[u8; 4]>(),
        words in prop::collection::vec(any::<[u8; 32]>(), 0..3),
        ascii in any::<bool>(),
    ) {
        let mut data = selector.to_vec();
        for w in &words {
            data.extend(w);
        }
        if ascii {
            // Valid UTF-8: helios prints the bytes as text.
            for b in &mut data {
                *b &= 0x7f;
            }
        }
        let builtin = [
            *b"reve",
            *b"pani",
            [0x08, 0xc3, 0x79, 0xa0],
            [0x4e, 0x48, 0x7b, 0x71],
        ];
        prop_assume!(!builtin.iter().any(|s| data.starts_with(s)));
        prop_assert_eq!(
            revert_from_rpc_error(&helios_error(Some(&data))),
            Some(decode_revert(&data))
        );
    }

    #[test]
    fn helios_builtins_round_trip(reason in ".{0,60}", code in any::<[u8; 32]>()) {
        // alloy prints "" as "<empty>": the literal reason "<empty>" is lost.
        prop_assume!(reason != "<empty>");
        for r in [Revert::Message(reason.clone()), Revert::Panic(U256::from_be_bytes(code))] {
            prop_assert_eq!(
                revert_from_rpc_error(&helios_error(Some(&r.abi_encode()))),
                Some(r)
            );
        }
    }
}

/// Through helios, a resent landed deposit still asks for a reconcile and a
/// missing ASP root is still `AspRootStale` (helios sends both as
/// `"execution reverted: <hex>"` with no data).
#[test]
fn helios_reverts_reach_the_gates() {
    let (asserter, provider) = mock();
    let syncer = sepolia();
    let helios = |a: &Asserter, hex_data: &str| {
        a.push_failure(
            serde_json::from_value(serde_json::json!({
                "code": 1, "message": format!("execution reverted: {hex_data}")
            }))
            .unwrap(),
        );
    };
    let tx = TxRequest {
        to: Deployment::SEPOLIA.entrypoint,
        value: U256::from(1u64),
        data: Bytes::from_static(&[0x5d, 0xc6, 0x7e, 0xa4]),
    };
    let from: AAddress = address!("000000000000000000000000000000000000dEaD");
    helios(&asserter, "d5c4014d");
    let got = block_on(syncer.preflight(&provider, from, &tx))
        .unwrap()
        .unwrap();
    assert_eq!(got, Revert::CommitmentAlreadyUsed);
    assert!(got.may_have_landed());
    // A paused pool keeps its remedy.
    helios(&asserter, "d93c0665");
    let got = block_on(syncer.preflight(&provider, from, &tx))
        .unwrap()
        .unwrap();
    assert!(matches!(got.flow_error(), Some(FlowError::Paused)));
    // helios's "block not found" (what an unpinned `pending` call hits) is
    // an error, not a verdict.
    asserter.push_failure(
        serde_json::from_value(serde_json::json!({
            "code": 1, "message": "evm error: \"block not found: pending\""
        }))
        .unwrap(),
    );
    assert!(matches!(
        block_on(syncer.preflight(&provider, from, &tx)),
        Err(Error::Chain(_))
    ));

    // check_proof_roots: no ASP root published yet.
    let state = root("PoolVault.roots(currentRootIndex)");
    let keystore = root("Keystore.currentRoot()");
    let asp = root("ASPRegistry.latestASPRoot()");
    push_read(&asserter, "PoolVault.isKnownRoot(stateRoot)");
    push_read(&asserter, "Keystore.isKnownRoot(currentRoot)");
    helios(&asserter, "b89692d7");
    assert!(matches!(
        block_on(syncer.check_proof_roots(&provider, state, keystore, asp)),
        Err(FlowError::AspRootStale)
    ));
    // Any other revert of latestASPRoot is an error, not a stale root.
    push_read(&asserter, "PoolVault.isKnownRoot(stateRoot)");
    push_read(&asserter, "Keystore.isKnownRoot(currentRoot)");
    helios(&asserter, "execution halted");
    assert!(matches!(
        block_on(syncer.check_proof_roots(&provider, state, keystore, asp)),
        Err(FlowError::Crate(Error::Chain(_)))
    ));
    assert!(asserter.read_q().is_empty());
}

// --- stage-4 cross-module review --------------------------------------------------------------

use privacy_pools::v2::flow::journal::PendingOp;

/// docs-tests F5 (G08): the gate requires the verifier's code to have the
/// called selector, but no test served code that embeds the ceremony vkey
/// without it. The ceremony deposit verifier with every occurrence of its
/// selector blanked must fail; and, since a selector that occurs only as data
/// cannot be called, so must code whose dispatcher entry is gone while the
/// four bytes still occur elsewhere (the gate now requires a `PUSH4 selector`
/// / `EQ` dispatcher entry, `account::code_has_selector`).
#[test]
fn g08_code_without_the_dispatched_selector_fails_the_gate() {
    let syncer = sepolia();
    for c in [Circuit::Deposit, Circuit::Ragequit, transact(2, 1)] {
        let selector = verifier_selector(c).unwrap();
        let code = ceremony_code(c);
        let gate = |code: &[u8]| {
            let (asserter, provider) = mock();
            push_read(&asserter, &verifier_read_label(c));
            asserter.push_success(&Value::String(format!("0x{}", hex::encode(code))));
            block_on(syncer.verifier_accepts_bundled_keys(&provider, c)).unwrap()
        };
        assert!(gate(&code), "{}: control", c.name());
        // Every occurrence of the selector blanked: the constants are intact.
        let mut blanked = code.clone();
        let mut i = 0;
        while i + 4 <= blanked.len() {
            if blanked[i..i + 4] == selector {
                blanked[i..i + 4].copy_from_slice(&[0xfe; 4]);
            }
            i += 1;
        }
        assert!(vkey_in_code(&blanked, c).unwrap(), "{}", c.name());
        assert!(!gate(&blanked), "{}: no selector", c.name());
        // The dispatcher's `PUSH4 selector EQ` turned into `PUSH4 selector
        // POP`, with the four bytes still in the code (as data): a raw
        // substring search would pass it, the dispatcher check does not.
        let mut undispatched = code.clone();
        let mut entries = 0;
        let mut i = 0;
        while i + 6 <= undispatched.len() {
            if undispatched[i] == 0x63
                && undispatched[i + 1..i + 5] == selector
                && undispatched[i + 5] == 0x14
            {
                undispatched[i + 5] = 0x50;
                entries += 1;
            }
            i += 1;
        }
        assert!(entries >= 1, "{}: the dispatcher entry", c.name());
        assert!(
            undispatched.windows(4).any(|w| w == selector),
            "{}",
            c.name()
        );
        assert!(vkey_in_code(&undispatched, c).unwrap(), "{}", c.name());
        assert!(!gate(&undispatched), "{}: selector only as data", c.name());
    }
}

/// docs-tests F5 (G03): `UnsupportedCircuitConfiguration { N, M }` maps to
/// `VerifierKeyMismatch(transact_NxM)` only when both are in `1..=5`; the live
/// Sepolia probe `(1, 0)` (a transact with no output) is a `Dimensions`
/// error, never a key mismatch for a `transact_1x0` that does not exist.
#[test]
fn g03_unsupported_configuration_outside_the_circuits_is_a_dimensions_error() {
    for (n, m) in [(1u64, 0u64), (0, 1), (0, 0), (6, 5), (5, 6)] {
        let r = Revert::UnsupportedCircuitConfiguration {
            nullifiers: U256::from(n),
            commitments: U256::from(m),
        };
        assert!(
            matches!(
                r.flow_error(),
                Some(FlowError::Dimensions { inputs, outputs })
                    if (inputs as u64, outputs as u64) == (n, m)
            ),
            "({n}, {m}): {:?}",
            r.flow_error()
        );
    }
    for (n, m) in [(1u8, 1u8), (5, 5), (1, 5), (5, 1)] {
        let r = Revert::UnsupportedCircuitConfiguration {
            nullifiers: U256::from(n),
            commitments: U256::from(m),
        };
        assert!(matches!(
            r.flow_error(),
            Some(FlowError::VerifierKeyMismatch(c)) if c == transact(n, m)
        ));
    }
    // The live Sepolia v9 probe (a transact with no output) decodes to (1, 0).
    let fixture = json(REVERTS);
    let probe = fixture["probes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["label"] == "transact: no verifier for 1x0")
        .unwrap();
    let r = revert_from_rpc_error(&rpc_error(&probe["response"]["error"])).unwrap();
    assert!(matches!(
        r.flow_error(),
        Some(FlowError::Dimensions {
            inputs: 1,
            outputs: 0
        })
    ));
}

/// integration N2: the usable keystore capacity was written three times;
/// `DeploymentParams::keystore_capacity` now is `v2::keystore_capacity`, the
/// single rule.
#[test]
fn deployment_keystore_capacity_is_the_single_rule() {
    for max in [0, 1, 5, 262_143, 262_144, 262_145, 1 << 40, u64::MAX] {
        let p = DeploymentParams {
            root_history_size: 16,
            max_state_tree_size: 4_194_304,
            keystore_root_liveness: 1200,
            max_keystore_tree_size: max,
        };
        assert_eq!(
            p.keystore_capacity(),
            privacy_pools::v2::keystore_capacity(max),
            "{max}"
        );
    }
}

/// docs-tests F1: `InvalidEthAmount` told the wallet to "re-prepare", which
/// draws new secrets and deposits twice; the remedy is to refresh the cost
/// and resend the same prepared deposit. And a deposit resend can revert in
/// the Entrypoint before the vault's commitment check — `InvalidETHAmount`
/// (native, stale cost) or `TransferFromFailed` (ERC-20, the exact allowance
/// spent by the landed original) — which `may_have_landed()` does not flag:
/// `may_have_landed_for(&PendingOp::Deposit)` does.
#[test]
fn deposit_resend_reverts_ask_for_a_reconcile() {
    let r = decode_revert(&bytes("add8ac22"));
    assert_eq!(r, Revert::InvalidEthAmount);
    let shown = r.to_string();
    assert!(shown.contains("refresh_cost"), "{shown}");
    assert!(shown.contains("same prepared deposit"), "{shown}");
    assert!(shown.contains("never re-prepare"), "{shown}");
    assert!(!shown.ends_with("re-prepare"), "{shown}");

    let deposit = PendingOp::Deposit {
        commitment: Field::from(1u64),
        tx_hash: None,
    };
    let transact = PendingOp::Transact {
        nullifiers: vec![Field::from(2u64)],
        commitments: vec![Field::from(3u64)],
        tx_hash: None,
    };
    let ragequit = PendingOp::Ragequit {
        commitment: Field::from(4u64),
        nullifier: Field::from(5u64),
    };
    let rotation = PendingOp::Rotation {
        from_index: 0,
        to_index: 1,
        old_leaf: Field::from(6u64),
        new_leaf: Field::from(7u64),
    };
    for r in [Revert::InvalidEthAmount, Revert::TransferFromFailed] {
        assert!(!r.may_have_landed(), "{r:?}");
        assert!(r.may_have_landed_for(&deposit), "{r:?}");
        for op in [&transact, &ragequit, &rotation] {
            assert!(!r.may_have_landed_for(op), "{r:?} {op:?}");
        }
        assert!(r.to_string().contains("reconcile"), "{r}");
    }
    assert_eq!(
        decode_revert(&bytes("7939f424")),
        Revert::TransferFromFailed
    );
    // The general signals hold for every operation.
    for r in [
        Revert::CommitmentAlreadyUsed,
        Revert::NullifierAlreadySpent,
        Revert::AuthPolicyAlreadySet,
        Revert::LeafDoesNotExist,
    ] {
        for op in [&deposit, &transact, &ragequit, &rotation] {
            assert!(r.may_have_landed_for(op), "{r:?} {op:?}");
        }
    }
    for r in [
        Revert::InvalidAspRoot,
        Revert::BelowMinAmount,
        Revert::AssetNotEnabled,
        Revert::Empty,
    ] {
        assert!(!r.may_have_landed_for(&deposit), "{r:?}");
    }
}

/// Lifecycle F3 / docs-tests F8: `WrongSiblingNodes` (a rotation: no proof)
/// maps to `KeystoreRootStale`, and `EmptyAssociationSet` (no root yet) to
/// `AspRootStale`; the remedy text the wallet shows must fit both causes —
/// no "re-prove" for a rotation, and "none is published" for an empty
/// registry.
#[test]
fn shared_remedies_read_for_both_causes() {
    let rotation = Revert::WrongSiblingNodes.flow_error().unwrap();
    assert!(matches!(rotation, FlowError::KeystoreRootStale));
    let shown = rotation.to_string();
    assert!(
        shown.contains("rebuild") && !shown.contains("re-prove"),
        "{shown}"
    );
    assert!(shown.contains("tree changed"), "{shown}");
    let shown = Revert::WrongSiblingNodes.to_string();
    assert!(shown.contains("rebuild the rotation"), "{shown}");

    let empty = Revert::EmptyAssociationSet.flow_error().unwrap();
    assert!(matches!(empty, FlowError::AspRootStale));
    let shown = empty.to_string();
    assert!(shown.contains("none is published"), "{shown}");
    assert!(Revert::EmptyAssociationSet
        .to_string()
        .contains("no private spend"));
    // The proof-side causes read the same remedies.
    assert!(Revert::UnknownKeystoreRoot
        .flow_error()
        .unwrap()
        .to_string()
        .contains("expired"));
    assert!(Revert::InvalidAspRoot
        .flow_error()
        .unwrap()
        .to_string()
        .contains("changed"));
}
