//! `v2::flow::deposit`: SDK parity, a real ceremony proof, live Sepolia
//! receipts and the Kao-stricter refusals.
//!
//! Fixtures (`tests/fixtures/v2/flow/deposit/`):
//! - `sdk_vectors.json` — the real `@0xbow/privacy-pools-v2-sdk@1.0.2`
//!   `PoolSessionDeposit.prepareDeposit / prepareDepositFor` with pinned
//!   randomness (`validation/differential-v2/flow-vectors/deposit_sdk.ts`, a
//!   port of the stage-4 `deposit_vector.ts`; cases A–D and failures equal
//!   `spec4/deposit-vectors.json`), plus `ceremonyProof`: case A encoded by
//!   the SDK around a real ceremony proof, and `rlpBoundary`: case A's draws
//!   with the values 0x1, 0x7f, 0x80, 0xff and 0x100.
//! - `ceremony_proof_a.json` — that real proof (bundled ceremony deposit
//!   zkey, `spec4/deposit-data/ceremony_proof_A.txt`).
//! - `live_receipts.json` — Sepolia v9 native, USDC and USDT deposits:
//!   transaction, receipt and block timestamp (read-only RPC).
#![cfg(all(feature = "onchain", feature = "keys-v2"))]

mod v2_common;

use std::future::Future;
use std::path::Path;
use std::str::FromStr;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use ark_bn254::{Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_groth16::Proof;
use privacy_pools::alloy::primitives::{Address as AAddress, Bytes, B256, U256};
use privacy_pools::alloy::providers::ProviderBuilder;
use privacy_pools::alloy::rpc::types::Log;
use privacy_pools::alloy::sol_types::SolCall;
use privacy_pools::alloy::transports::mock::Asserter;
use privacy_pools::v2::abi::{AssetConfig, IEntrypoint};
use privacy_pools::v2::flow::deposit::{
    erc20_approve_calldata, match_deposit, plan_approvals, prepare_deposit, prepare_deposit_for,
    validate_deposit, DepositEntropy, PreparedDeposit, IERC20,
};
use privacy_pools::v2::flow::{FlowError, NoteRecord, NoteStatus};
use privacy_pools::v2::{
    deposit_context, discover, note, ChainEvent, Circuit, CircuitInputs, CircuitStore, Deployment,
    Event, InsertKind, Keys, LogMeta, LogPosition, NotePayload, SealEntropy, Syncer, NATIVE_ASSET,
};
use privacy_pools::{to_alloy_address, Address, Field, Groth16Proof};
use proptest::prelude::*;
use serde_json::Value;

const SDK: &str = include_str!("fixtures/v2/flow/deposit/sdk_vectors.json");
const CEREMONY: &str = include_str!("fixtures/v2/flow/deposit/ceremony_proof_a.json");
const LIVE: &str = include_str!("fixtures/v2/flow/deposit/live_receipts.json");

const ENTRYPOINT: AAddress = Deployment::SEPOLIA.entrypoint;
const USDC: &str = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";

// --- helpers -----------------------------------------------------------------------

fn sdk() -> Value {
    serde_json::from_str(SDK).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn bytes(h: &str) -> Vec<u8> {
    hex::decode(h.strip_prefix("0x").unwrap_or(h)).unwrap()
}

fn fixed<const N: usize>(h: &str) -> [u8; N] {
    bytes(h).try_into().unwrap()
}

fn addr(h: &str) -> Address {
    Address::from_hex(h).unwrap()
}

fn hexfield(h: &str) -> Field {
    Field::from_hex(h).unwrap()
}

fn u128_hex(h: &str) -> u128 {
    u128::from_str_radix(h.trim_start_matches("0x"), 16).unwrap()
}

fn u256_hex(h: &str) -> U256 {
    U256::from_str_radix(h.trim_start_matches("0x"), 16).unwrap()
}

fn cfg(enabled: bool, min: u64, bps: u64) -> AssetConfig {
    AssetConfig {
        enabled,
        minAmount: U256::from(min),
        vettingFeeBPS: U256::from(bps),
        maxRelayFee: U256::MAX,
    }
}

fn case<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

fn keys(v: &Value) -> Keys {
    let k = &v["keys"];
    let keys = Keys::from_signature(&bytes(s(&k["signature"])), addr(s(&k["signer"])), 0).unwrap();
    assert_eq!(
        keys.viewing_public_key(),
        fixed::<32>(s(&k["viewingPublicKey"]))
    );
    keys
}

fn asp_key(v: &Value) -> [u8; 32] {
    fixed(s(&v["asp"]["publicKey"]))
}

/// The SDK's seven pinned draws, in its order.
fn entropy_of(c: &Value) -> DepositEntropy {
    let draws: Vec<u8> = c["randomness"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|d| bytes(s(&d["bytes"])))
        .collect();
    DepositEntropy::from_bytes(&draws.try_into().expect("seven draws, 240 bytes"))
}

/// A proof with arbitrary curve coordinates (the ABI layer never checks
/// them): snarkjs `a = (1, 2)`, `b = ((3, 4), (5, 6))`, `c = (7, 8)`, the
/// SDK vectors' stub prover.
fn stub_proof(signals: &[Field]) -> Groth16Proof {
    let q = |x: u64| Fq::from(x);
    Groth16Proof {
        proof: Proof {
            a: G1Affine::new_unchecked(q(1), q(2)),
            b: G2Affine::new_unchecked(Fq2::new(q(3), q(4)), Fq2::new(q(5), q(6))),
            c: G1Affine::new_unchecked(q(7), q(8)),
        },
        public_signals: signals.iter().map(|f| f.into_fr()).collect(),
    }
}

/// The real ceremony proof of case A (`pB` stored in EVM order `c1, c0`).
fn ceremony_proof() -> Groth16Proof {
    let v: Value = serde_json::from_str(CEREMONY).unwrap();
    let fq = |x: &Value| Fq::from_str(s(x)).unwrap();
    let (a, b, c) = (&v["pA"], &v["pB_evm"], &v["pC"]);
    Groth16Proof {
        proof: Proof {
            a: G1Affine::new_unchecked(fq(&a[0]), fq(&a[1])),
            b: G2Affine::new_unchecked(
                Fq2::new(fq(&b[0][1]), fq(&b[0][0])),
                Fq2::new(fq(&b[1][1]), fq(&b[1][0])),
            ),
            c: G1Affine::new_unchecked(fq(&c[0]), fq(&c[1])),
        },
        public_signals: v["publicSignals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| Fr::from_str(s(x)).unwrap())
            .collect(),
    }
}

fn store() -> CircuitStore {
    CircuitStore::new(Path::new(env!("CARGO_MANIFEST_DIR")).join("artifacts/v2"))
}

fn signals_dec(v: &Value) -> Vec<Field> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| Field::from_decimal(s(x)).unwrap())
        .collect()
}

/// Prepare an SDK vector case through the crate.
fn prepare_case(v: &Value, c: &Value) -> PreparedDeposit {
    let keys = keys(v);
    let i = &c["inputs"];
    let token = addr(s(&i["tokenId"]));
    let value = u128_hex(s(&i["value"]));
    let fee = i["assetConfig"]["vettingFeeBPS"]
        .as_str()
        .map(|b| b.parse().unwrap())
        .unwrap_or(0);
    let cfg = cfg(true, 1, fee);
    if i.get("depositor").is_some() {
        prepare_deposit_for(
            addr(s(&i["depositor"])),
            addr(s(&i["owner"])),
            &fixed(s(&v["keys"]["recipientViewingPublicKey"])),
            token,
            value,
            &cfg,
            &asp_key(v),
            &entropy_of(c),
        )
        .unwrap()
    } else {
        prepare_deposit(
            &keys,
            addr(s(&i["owner"])),
            token,
            value,
            &cfg,
            &asp_key(v),
            &entropy_of(c),
        )
        .unwrap()
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    fn raw() -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    static VTABLE: RawWakerVTable = RawWakerVTable::new(|_| raw(), |_| {}, |_| {}, |_| {});
    // SAFETY: the vtable's functions ignore the (null) data pointer.
    let waker = unsafe { Waker::from_raw(raw()) };
    let mut cx = Context::from_waker(&waker);
    let mut f = std::pin::pin!(f);
    for _ in 0..1_000_000 {
        if let Poll::Ready(out) = f.as_mut().poll(&mut cx) {
            return out;
        }
        std::thread::yield_now();
    }
    panic!("future never completed (mock provider should be immediate)");
}

/// The sealed note's length with a minimal value (`ValueWidth::Minimal`):
/// 164 bytes when the value is below 0x80 (RLP writes such a byte as
/// itself, with no length prefix, like the SDK's `@ethereumjs/rlp`), else
/// 164 plus the value's byte length (`rlpBoundary` vectors).
fn minimal_note_len(value: u128) -> usize {
    if value < 0x80 {
        164
    } else {
        164 + 16 - (value.leading_zeros() / 8) as usize
    }
}

fn invalid(e: FlowError) -> String {
    match e {
        FlowError::Invalid(m) => m,
        other => panic!("expected FlowError::Invalid, got {other:?}"),
    }
}

// --- SDK parity --------------------------------------------------------------------

/// Cases A, A2, B, B2, B3 and C: every value the SDK computes — secrets,
/// note address hash, label, commitment, sealed `NoteData`, context,
/// witness, public signals, ASP ciphertext, `msg.value`, approvals and the
/// deposit calldata (stub proof) — byte-for-byte.
#[test]
fn sdk_cases_reproduce_byte_exact() {
    let v = sdk();
    for name in [
        "A-native-self-minimal",
        "A2-native-self-fee100",
        "B-erc20-fee100-allow0",
        "B2-erc20-fee100-residual",
        "B3-erc20-fee100-sufficient",
        "C-depositFor-evmAddress",
    ] {
        let c = case(&v, name);
        let p = prepare_case(&v, c);
        let pending = &c["pendingNote"];
        assert_eq!(p.note.secret, hexfield(s(&pending["noteSecret"])), "{name}");
        assert_eq!(
            p.deposit_secret,
            hexfield(s(&pending["depositSecret"])),
            "{name}"
        );
        assert_eq!(p.note.owner, addr(s(&pending["ownerAddress"])), "{name}");
        assert_eq!(
            p.note.note_address_hash().unwrap(),
            hexfield(s(&pending["noteAddressHash"])),
            "{name}"
        );
        assert_eq!(p.note.label, hexfield(s(&pending["label"])), "{name}");
        assert_eq!(
            p.commitment().unwrap(),
            hexfield(s(&pending["commitment"])),
            "{name}"
        );
        assert_eq!(
            p.note.precommitment().unwrap(),
            hexfield(s(&c["precommitment"])),
            "{name}"
        );
        // NoteData (hint + sealed payload) and its plaintext.
        assert_eq!(
            p.note_data.hint,
            fixed::<32>(s(&c["noteData"]["hint"])),
            "{name}"
        );
        assert_eq!(p.note_data.data, bytes(s(&c["noteData"]["data"])), "{name}");
        assert_eq!(
            NotePayload::full(&p.note).encode(privacy_pools::v2::ValueWidth::Minimal),
            bytes(s(&c["notePlaintext"])),
            "{name}"
        );
        // Context, witness and public signals.
        assert_eq!(
            p.inputs.context,
            Field::from_decimal(s(&c["contextModP"])).unwrap(),
            "{name}"
        );
        let w = &c["witness"];
        assert_eq!(p.inputs.token, addr(s(&w["tokenId"])), "{name}");
        assert_eq!(p.inputs.value, u128_hex(s(&w["value"])), "{name}");
        assert_eq!(
            p.inputs.context,
            hexfield(s(&w["context"])),
            "{name}: witness context (unreduced in the SDK)"
        );
        assert_eq!(
            p.inputs.note_address_hash,
            hexfield(s(&w["noteAddressHash"])),
            "{name}"
        );
        assert_eq!(
            p.inputs.deposit_secret,
            hexfield(s(&w["depositSecret"])),
            "{name}"
        );
        let signals = signals_dec(&c["pubSignals"]);
        assert_eq!(p.inputs.public_signals().unwrap(), signals, "{name}");
        // ASP ciphertext.
        assert_eq!(
            p.asp_ciphertext,
            bytes(s(&c["aspCiphertext"]["hex"])),
            "{name}"
        );
        // Money and approvals.
        let tx = &c["depositTx"];
        assert_eq!(p.msg_value(), u256_hex(s(&tx["value"])), "{name}");
        let allowance = c["inputs"]["currentAllowance"]
            .as_str()
            .map(|a| U256::from_str(a).unwrap())
            .unwrap_or(U256::ZERO);
        let approvals = p.approvals(ENTRYPOINT, allowance);
        let want: Vec<Vec<u8>> = c["approvalTxs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| bytes(s(&a["data"])))
            .collect();
        assert_eq!(
            approvals
                .iter()
                .map(|a| a.data.to_vec())
                .collect::<Vec<_>>(),
            want,
            "{name}: approvals"
        );
        for (a, w) in approvals.iter().zip(c["approvalTxs"].as_array().unwrap()) {
            assert_eq!(a.to, s(&w["to"]).parse::<AAddress>().unwrap(), "{name}");
            assert_eq!(a.value, U256::ZERO, "{name}");
        }
        // The deposit transaction around the SDK's stub proof.
        let built = p.tx(ENTRYPOINT, &stub_proof(&signals)).unwrap();
        assert_eq!(
            built.to,
            s(&tx["to"]).parse::<AAddress>().unwrap(),
            "{name}"
        );
        assert_eq!(built.value, u256_hex(s(&tx["value"])), "{name}");
        assert_eq!(
            hex::encode(&built.data),
            s(&tx["data"]).trim_start_matches("0x"),
            "{name}: calldata"
        );
    }
}

/// A3 (word-width value, the e2e suites' spelling): Kao always writes the
/// value minimally like the dapp, so the note ciphertext is 25 bytes
/// shorter and the context differs; the note itself is the SDK's.
#[test]
fn sdk_word_width_case_is_a_documented_divergence() {
    let v = sdk();
    let a = prepare_case(&v, case(&v, "A-native-self-minimal"));
    let c = case(&v, "A3-native-self-wordhex");
    let a3 = prepare_case(&v, c);
    assert_eq!(c["noteData"]["dataLen"], 196);
    assert_eq!(a3.note_data.data.len(), 171);
    assert_eq!(a3, a, "same note, same (minimal) ciphertexts as case A");
    assert_eq!(
        a3.commitment().unwrap(),
        hexfield(s(&c["pendingNote"]["commitment"]))
    );
    assert_ne!(
        a3.inputs.context,
        Field::from_decimal(s(&c["contextModP"])).unwrap()
    );
    // ASP ciphertext: the SDK copies the word-width hex into the JSON.
    assert_eq!(c["aspCiphertext"]["len"], 394);
    assert_eq!(a3.asp_ciphertext.len(), 344);
}

/// B4 (token spelled in lowercase by the caller): only the ASP ciphertext,
/// which the SDK fills with the caller's spelling, differs — Kao always
/// writes EIP-55 (same length; invisible on-chain).
#[test]
fn sdk_lowercase_token_case_is_a_documented_divergence() {
    let v = sdk();
    let b = case(&v, "B-erc20-fee100-allow0");
    let b4 = case(&v, "B4-erc20-lowercase-token");
    let p = prepare_case(&v, b4);
    assert_eq!(p.asp_ciphertext, bytes(s(&b["aspCiphertext"]["hex"])));
    assert_ne!(p.asp_ciphertext, bytes(s(&b4["aspCiphertext"]["hex"])));
    assert_eq!(
        p.asp_ciphertext.len() as u64,
        b4["aspCiphertext"]["len"].as_u64().unwrap()
    );
    assert!(s(&b4["aspCiphertext"]["plaintextJson"]).contains(&USDC.to_lowercase()));
    assert_eq!(p.note_data.data, bytes(s(&b4["noteData"]["data"])));
    assert_eq!(
        p.inputs.public_signals().unwrap(),
        signals_dec(&b4["pubSignals"])
    );
}

/// The SDK's prepare-time failures map to `FlowError::Invalid` naming the
/// SDK error.
#[test]
fn sdk_failures_are_refused() {
    let v = sdk();
    let fails = v["failures"].as_array().unwrap();
    assert_eq!(fails[0]["error"], "AssetNotEnabled");
    assert_eq!(fails[1]["error"], "BelowMinimumAmount");
    let e = invalid(validate_deposit(&cfg(false, 0, 0), 0x2386f26fc10000).unwrap_err());
    assert!(e.contains("AssetNotEnabled"), "{e}");
    let e =
        invalid(validate_deposit(&cfg(true, 0x2386f26fc10000, 0), 0x2386f26fc0ffff).unwrap_err());
    assert!(e.contains("BelowMinimumAmount"), "{e}");
    // prepare_deposit fails the same way, before touching the entropy.
    let c = case(&v, "A-native-self-minimal");
    let err = prepare_deposit(
        &keys(&v),
        addr(s(&v["keys"]["signer"])),
        NATIVE_ASSET,
        0x2386f26fc0ffff,
        &cfg(true, 0x2386f26fc10000, 0),
        &asp_key(&v),
        &entropy_of(c),
    )
    .unwrap_err();
    assert!(invalid(err).contains("BelowMinimumAmount"));
}

// --- the real ceremony proof (critique V7) ---------------------------------------------

/// Case A proved with the bundled ceremony zkey: the proof verifies under
/// the ceremony vkey, and `PreparedDeposit::tx` around it is byte-equal to
/// the SDK's `formatForChain` + `encodeDeposit` of the same proof — the
/// `pB` coordinate swap is covered by a real proof, not a stub.
#[test]
fn ceremony_proof_calldata_matches_the_sdk_and_verifies() {
    let v = sdk();
    let proof = ceremony_proof();
    assert!(store()
        .verifier(Circuit::Deposit)
        .unwrap()
        .verify(&proof)
        .unwrap());
    let p = prepare_case(&v, case(&v, "A-native-self-minimal"));
    let tx = p.tx(ENTRYPOINT, &proof).unwrap();
    let sdk_tx = &v["ceremonyProof"]["depositTx"];
    assert_eq!(
        hex::encode(&tx.data),
        s(&sdk_tx["data"]).trim_start_matches("0x")
    );
    let recorded: Value = serde_json::from_str(CEREMONY).unwrap();
    assert_eq!(
        hex::encode(&tx.data),
        s(&recorded["calldata"]).trim_start_matches("0x")
    );
    assert_eq!(tx.value, u256_hex(s(&sdk_tx["value"])));
    // The calldata carries the EVM-ordered pB the SDK computed.
    let call = IEntrypoint::depositCall::abi_decode(&tx.data).unwrap();
    let pb = &v["ceremonyProof"]["evmProof"]["pB"];
    for (i, row) in call._proof.pB.iter().enumerate() {
        for (j, x) in row.iter().enumerate() {
            assert_eq!(x.to_string(), s(&pb[i][j]));
        }
    }
}

/// Prove and verify a fresh deposit (not a vector) with the bundled zkey,
/// then build its transaction; the proof of one deposit can't be attached
/// to another.
#[test]
fn real_prove_verify_and_build_a_deposit() {
    let v = sdk();
    let keys = keys(&v);
    let owner = addr(s(&v["keys"]["signer"]));
    let mut seed = [0u8; DepositEntropy::LEN];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    let usdc = addr(USDC);
    let p = prepare_deposit(
        &keys,
        owner,
        usdc,
        2_500_000,
        &cfg(true, 1, 100),
        &asp_key(&v),
        &DepositEntropy::from_bytes(&seed),
    )
    .unwrap();
    let store = store();
    let proof = store.prove(&p.inputs).unwrap();
    assert!(store
        .verifier(Circuit::Deposit)
        .unwrap()
        .verify(&proof)
        .unwrap());
    let tx = p.tx(ENTRYPOINT, &proof).unwrap();
    assert_eq!(tx.value, U256::ZERO, "ERC-20 deposits send no value");
    assert_eq!(p.cost, U256::from(2_525_000u64));
    assert_eq!(&tx.data[..4], IEntrypoint::depositCall::SELECTOR.as_slice());
    let call = IEntrypoint::depositCall::abi_decode(&tx.data).unwrap();
    assert_eq!(
        call._proof.pubSignals[0],
        privacy_pools::field_to_u256(p.commitment().unwrap())
    );
    // The owner's keys open the note again.
    let payload = keys.open_note(&p.note_data.data).unwrap();
    assert_eq!(payload, NotePayload::full(&p.note));

    // A valid proof of another deposit is refused.
    seed[0] ^= 1;
    let other = prepare_deposit(
        &keys,
        owner,
        usdc,
        2_500_000,
        &cfg(true, 1, 100),
        &asp_key(&v),
        &DepositEntropy::from_bytes(&seed),
    )
    .unwrap();
    let e = invalid(other.tx(ENTRYPOINT, &proof).unwrap_err());
    assert!(e.contains("public signal 0"), "{e}");
}

// --- validation and refusals -------------------------------------------------------

#[test]
fn validate_deposit_checks_config_and_adds_the_fee_on_top() {
    assert_eq!(
        validate_deposit(&cfg(true, 1, 0), 10).unwrap(),
        U256::from(10u64)
    );
    assert_eq!(
        validate_deposit(&cfg(true, 1, 100), 2_000_000).unwrap(),
        U256::from(2_020_000u64)
    );
    // Floor: 199 * 100 / 10000 = 1.99 -> 1.
    assert_eq!(
        validate_deposit(&cfg(true, 1, 100), 199).unwrap(),
        U256::from(200u64)
    );
    // The largest value and fee never overflow.
    let max = u128::MAX;
    let want = U256::from(max) + U256::from(max) * U256::from(9_999u64) / U256::from(10_000u64);
    assert_eq!(validate_deposit(&cfg(true, 1, 9_999), max).unwrap(), want);
    // Exactly the minimum is fine; one below is not.
    assert!(validate_deposit(&cfg(true, 500, 0), 500).is_ok());
    assert!(validate_deposit(&cfg(true, 500, 0), 499).is_err());
    // An impossible minimum.
    let huge = AssetConfig {
        minAmount: U256::MAX,
        ..cfg(true, 0, 0)
    };
    assert!(validate_deposit(&huge, max).is_err());
    // Zero value even when the (invalid) config allows it.
    let e = invalid(validate_deposit(&cfg(true, 0, 0), 0).unwrap_err());
    assert!(e.contains("non-zero"), "{e}");
    // A fee of 100% or more is not a config the Entrypoint can hold.
    assert!(validate_deposit(&cfg(true, 1, 10_000), 10).is_err());
    let e = invalid(validate_deposit(&cfg(true, 1, 10_001), 10).unwrap_err());
    assert!(e.contains("bps"), "{e}");
    // Disabled wins over everything else, as in the SDK.
    assert!(
        invalid(validate_deposit(&cfg(false, 0, 10_001), 0).unwrap_err())
            .contains("AssetNotEnabled")
    );
}

#[test]
fn prepare_refuses_bad_owner_token_entropy_and_keys() {
    let v = sdk();
    let keys = keys(&v);
    let owner = addr(s(&v["keys"]["signer"]));
    let asp = asp_key(&v);
    let good = entropy_of(case(&v, "A-native-self-minimal"));
    let ok = cfg(true, 1, 0);
    let prep = |owner: Address, token: Address, asp: &[u8; 32], e: &DepositEntropy| {
        prepare_deposit(&keys, owner, token, 1_000, &ok, asp, e)
    };
    assert!(prep(owner, NATIVE_ASSET, &asp, &good).is_ok());
    assert!(invalid(prep(Address::ZERO, NATIVE_ASSET, &asp, &good).unwrap_err()).contains("owner"));
    assert!(invalid(prep(owner, Address::ZERO, &asp, &good).unwrap_err()).contains("token"));

    // Every all-zero draw is refused.
    let zeroings: [fn(&mut DepositEntropy); 7] = [
        |e| e.note_secret = [0; 48],
        |e| e.deposit_secret = [0; 48],
        |e| e.seal.ephemeral_secret = [0; 32],
        |e| e.seal.nonce = [0; 24],
        |e| e.seal.hint = [0; 32],
        |e| e.asp_ephemeral_secret = [0; 32],
        |e| e.asp_nonce = [0; 24],
    ];
    for (i, zero) in zeroings.iter().enumerate() {
        let mut e = good;
        zero(&mut e);
        let msg = invalid(prep(owner, NATIVE_ASSET, &asp, &e).unwrap_err());
        assert!(msg.contains("all zero"), "draw {i}: {msg}");
    }
    // Draws that must be independent.
    let mut e = good;
    e.deposit_secret = e.note_secret;
    assert!(invalid(prep(owner, NATIVE_ASSET, &asp, &e).unwrap_err()).contains("equal"));
    let mut e = good;
    e.asp_ephemeral_secret = e.seal.ephemeral_secret;
    assert!(invalid(prep(owner, NATIVE_ASSET, &asp, &e).unwrap_err()).contains("equal"));

    // An unusable ASP key: zero, or a low-order point (non-contributory).
    assert!(matches!(
        prep(owner, NATIVE_ASSET, &[0; 32], &good),
        Err(FlowError::Crate(_))
    ));
    let mut low_order = [0u8; 32];
    low_order[0] = 1; // u = 1 is a small-order point on Curve25519
    assert!(matches!(
        prep(owner, NATIVE_ASSET, &low_order, &good),
        Err(FlowError::Crate(_))
    ));

    // depositFor: not to yourself, and only to a published viewing key.
    let recipient = addr(s(&v["keys"]["recipient"]));
    let rvk: [u8; 32] = fixed(s(&v["keys"]["recipientViewingPublicKey"]));
    assert!(prepare_deposit_for(
        owner,
        recipient,
        &rvk,
        NATIVE_ASSET,
        1_000,
        &ok,
        &asp,
        &good
    )
    .is_ok());
    assert!(invalid(
        prepare_deposit_for(owner, owner, &rvk, NATIVE_ASSET, 1_000, &ok, &asp, &good).unwrap_err()
    )
    .contains("own address"));
    assert!(invalid(
        prepare_deposit_for(
            owner,
            recipient,
            &[0; 32],
            NATIVE_ASSET,
            1_000,
            &ok,
            &asp,
            &good
        )
        .unwrap_err()
    )
    .contains("ViewingKeyUnregistered"));
}

/// Fields of a `PreparedDeposit` are public: `tx` re-checks that they still
/// describe one deposit before building calldata (the context binding in
/// particular, which would otherwise revert `ProofContextMismatch`).
#[test]
fn tx_refuses_a_tampered_prepared_deposit_or_a_foreign_proof() {
    let v = sdk();
    let c = case(&v, "A-native-self-minimal");
    let p = prepare_case(&v, c);
    let proof = stub_proof(&p.inputs.public_signals().unwrap());
    assert!(p.tx(ENTRYPOINT, &proof).is_ok());

    let mut t = p.clone();
    t.note_data.hint[0] ^= 1;
    assert!(invalid(t.tx(ENTRYPOINT, &proof).unwrap_err()).contains("ProofContextMismatch"));
    let mut t = p.clone();
    t.note_data.data.push(0);
    assert!(invalid(t.tx(ENTRYPOINT, &proof).unwrap_err()).contains("ProofContextMismatch"));
    let mut t = p.clone();
    t.note.value += 1;
    assert!(invalid(t.tx(ENTRYPOINT, &proof).unwrap_err()).contains("do not match its note"));
    let mut t = p.clone();
    t.deposit_secret = Field::from(7u64);
    assert!(t.tx(ENTRYPOINT, &proof).is_err());
    let mut t = p.clone();
    t.cost = U256::from(t.note.value) * U256::from(2u64);
    assert!(invalid(t.tx(ENTRYPOINT, &proof).unwrap_err()).contains("fee"));
    let mut t = p.clone();
    t.cost = U256::from(t.note.value - 1);
    assert!(t.tx(ENTRYPOINT, &proof).is_err());
    let mut t = p.clone();
    t.asp_ciphertext.clear();
    assert!(invalid(t.tx(ENTRYPOINT, &proof).unwrap_err()).contains("ASP"));
    // Review F6 (mutant D08): the minimum is `ephPub(32) ‖ nonce(24) ‖
    // tag(16)` = 72 bytes; a truncated ciphertext below it is refused.
    let mut t = p.clone();
    t.asp_ciphertext.truncate(10);
    assert!(invalid(t.tx(ENTRYPOINT, &proof).unwrap_err()).contains("ASP"));
    let mut t = p.clone();
    t.asp_ciphertext.truncate(71);
    assert!(invalid(t.tx(ENTRYPOINT, &proof).unwrap_err()).contains("ASP"));
    let mut t = p.clone();
    t.asp_ciphertext.truncate(72);
    assert!(
        t.tx(ENTRYPOINT, &proof).is_ok(),
        "72 bytes is the shortest sealed box"
    );

    // Proofs that are not of these inputs.
    let mut signals = p.inputs.public_signals().unwrap();
    for i in 0..signals.len() {
        let mut bumped = signals.clone();
        bumped[i] = Field::from(1u64);
        let e = invalid(p.tx(ENTRYPOINT, &stub_proof(&bumped)).unwrap_err());
        assert!(e.contains(&format!("signal {i}")), "{e}");
    }
    signals.push(Field::ZERO);
    assert!(invalid(p.tx(ENTRYPOINT, &stub_proof(&signals)).unwrap_err()).contains("5 public"));
    assert!(p.tx(AAddress::ZERO, &proof).is_err());
}

#[test]
fn entropy_splits_in_the_sdk_draw_order_and_debug_is_redacted() {
    let v = sdk();
    let c = case(&v, "A-native-self-minimal");
    let draws: Vec<Vec<u8>> = c["randomness"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| bytes(s(&d["bytes"])))
        .collect();
    assert_eq!(
        draws.iter().map(Vec::len).collect::<Vec<_>>(),
        [48, 48, 32, 24, 32, 32, 24]
    );
    let e = entropy_of(c);
    assert_eq!(e.note_secret.as_slice(), draws[0].as_slice());
    assert_eq!(e.deposit_secret.as_slice(), draws[1].as_slice());
    assert_eq!(
        e.seal,
        SealEntropy {
            ephemeral_secret: fixed(&hex::encode(&draws[2])),
            nonce: fixed(&hex::encode(&draws[3])),
            hint: fixed(&hex::encode(&draws[4])),
        }
    );
    assert_eq!(e.asp_ephemeral_secret.as_slice(), draws[5].as_slice());
    assert_eq!(e.asp_nonce.as_slice(), draws[6].as_slice());
    assert_eq!(DepositEntropy::LEN, 240);
    assert_eq!(format!("{e:?}"), "DepositEntropy { .. }");

    let p = prepare_case(&v, c);
    let dbg = format!("{p:?}");
    let secret = hex::encode(p.note.secret.to_bytes_be());
    let dsecret = hex::encode(p.deposit_secret.to_bytes_be());
    assert!(!dbg.contains(&secret) && !dbg.contains(&p.note.secret.to_decimal()));
    assert!(!dbg.contains(&dsecret) && !dbg.contains(&p.deposit_secret.to_decimal()));
}

// --- approvals ---------------------------------------------------------------------

#[test]
fn plan_approvals_is_the_sdk_planner() {
    let token = USDC.parse::<AAddress>().unwrap();
    let amounts = |current: u64, needed: u64| -> Vec<U256> {
        plan_approvals(token, ENTRYPOINT, U256::from(current), U256::from(needed))
            .iter()
            .map(|tx| {
                assert_eq!(tx.to, token);
                assert_eq!(tx.value, U256::ZERO);
                let call = IERC20::approveCall::abi_decode(&tx.data).unwrap();
                assert_eq!(call.spender, ENTRYPOINT);
                call.amount
            })
            .collect()
    };
    let u = |x: u64| U256::from(x);
    assert_eq!(amounts(0, 2_020_000), [u(2_020_000)]);
    assert_eq!(amounts(5, 2_020_000), [u(0), u(2_020_000)]);
    assert_eq!(amounts(2_019_999, 2_020_000), [u(0), u(2_020_000)]);
    assert!(amounts(2_020_000, 2_020_000).is_empty());
    assert!(amounts(3_000_000, 2_020_000).is_empty());
    assert!(amounts(0, 0).is_empty());
    // Never unlimited, even from a huge residual short of a huge need.
    let big = plan_approvals(token, ENTRYPOINT, U256::MAX - U256::from(1u64), U256::MAX);
    assert_eq!(big.len(), 2);
    // Native ETH needs none.
    assert!(plan_approvals(
        to_alloy_address(NATIVE_ASSET),
        ENTRYPOINT,
        U256::ZERO,
        U256::from(1u64)
    )
    .is_empty());
    // The selector and encoding.
    let data = erc20_approve_calldata(ENTRYPOINT, u(2_020_000));
    assert_eq!(
        hex::encode(&data),
        "095ea7b3000000000000000000000000eb3e3961008952348445513e418ad6f43c23ca9a\
         00000000000000000000000000000000000000000000000000000000001ed2a0"
    );
}

#[test]
fn erc20_allowance_reads_through_the_provider() {
    let syncer = Syncer::new(Deployment::SEPOLIA);
    let token = USDC.parse::<AAddress>().unwrap();
    let owner = "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF"
        .parse::<AAddress>()
        .unwrap();
    let asserter = Asserter::new();
    let provider = ProviderBuilder::new().connect_mocked_client(asserter.clone());
    asserter.push_success(&Bytes::from(
        U256::from(2_020_000u64).to_be_bytes::<32>().to_vec(),
    ));
    let got = block_on(syncer.erc20_allowance(&provider, token, owner, ENTRYPOINT)).unwrap();
    assert_eq!(got, U256::from(2_020_000u64));
    // An RPC error surfaces as a chain error.
    asserter.push_failure_msg("boom");
    let e = block_on(syncer.erc20_allowance(&provider, token, owner, ENTRYPOINT)).unwrap_err();
    assert!(matches!(e, privacy_pools::Error::Chain(_)), "{e:?}");
    // Native ETH: refused without a request.
    let e = block_on(syncer.erc20_allowance(
        &provider,
        to_alloy_address(NATIVE_ASSET),
        owner,
        ENTRYPOINT,
    ))
    .unwrap_err();
    assert!(matches!(e, privacy_pools::Error::Input(_)));
    assert!(asserter.read_q().is_empty(), "no response left unread");
}

// --- receipts and discovery --------------------------------------------------------

struct LiveDeposit {
    tx_from: AAddress,
    tx_value: U256,
    input: Vec<u8>,
    events: Vec<ChainEvent>,
    raw_logs: Vec<Log>,
}

fn live(name: &str) -> LiveDeposit {
    let v: Value = serde_json::from_str(LIVE).unwrap();
    let d = &v[name];
    let raw_logs: Vec<Log> = d["receipt"]["logs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| serde_json::from_value(l.clone()).unwrap())
        .collect();
    let syncer = Syncer::new(Deployment::SEPOLIA);
    let events = raw_logs
        .iter()
        .filter_map(|l| syncer.decode(l).unwrap())
        .collect();
    LiveDeposit {
        tx_from: s(&d["tx"]["from"]).parse().unwrap(),
        tx_value: u256_hex(s(&d["tx"]["value"])),
        input: bytes(s(&d["tx"]["input"])),
        events,
        raw_logs,
    }
}

fn decode_events(logs: &[Log]) -> Vec<ChainEvent> {
    let syncer = Syncer::new(Deployment::SEPOLIA);
    logs.iter()
        .filter_map(|l| syncer.decode(l).unwrap())
        .collect()
}

/// Live native, USDC and USDT (9 logs, `Approval`s first) deposits: the
/// matcher finds the `PoolVault.Deposited` by emitter, topic and commitment
/// whatever the token logs around it, and binds it to its leaf.
#[test]
fn match_deposit_on_live_receipts() {
    for (name, n_logs, deposited_index) in
        [("native", 7, 0x4b), ("usdc", 7, 0xd7), ("usdt", 9, 0x19)]
    {
        let d = live(name);
        assert_eq!(d.raw_logs.len(), n_logs, "{name}");
        let call = IEntrypoint::depositCall::abi_decode(&d.input).unwrap();
        let commitment = privacy_pools::u256_to_field(call._proof.pubSignals[0]);
        // Only LeavesInserted, Note and Deposited are the deployment's tracked
        // events here: token / native-transfer / Entrypoint / ASP logs drop out.
        assert_eq!(d.events.len(), 3, "{name}");
        let meta = match_deposit(&d.events, commitment).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(meta.position.log_index, deposited_index, "{name}");
        // Order doesn't matter, nor do duplicates of the same logs.
        let mut rev = d.events.clone();
        rev.reverse();
        assert_eq!(match_deposit(&rev, commitment), Some(meta), "{name}");
        let mut twice = d.events.clone();
        twice.extend(d.events.clone());
        assert_eq!(match_deposit(&twice, commitment), Some(meta), "{name}");
        // Without block timestamps the pairing is still checked.
        let stripped: Vec<Log> = d
            .raw_logs
            .iter()
            .cloned()
            .map(|mut l| {
                l.block_timestamp = None;
                l
            })
            .collect();
        let bare = match_deposit(&decode_events(&stripped), commitment).unwrap();
        assert_eq!(
            (bare.position, bare.tx_hash, bare.block_timestamp),
            (meta.position, meta.tx_hash, None),
            "{name}"
        );
        // Another commitment is not there.
        assert_eq!(match_deposit(&d.events, Field::from(1u64)), None, "{name}");
        // Missing or forged LeavesInserted: refused.
        let no_leaves: Vec<ChainEvent> = d
            .events
            .iter()
            .filter(|e| !matches!(e.event, Event::LeavesInserted { .. }))
            .cloned()
            .collect();
        assert_eq!(match_deposit(&no_leaves, commitment), None, "{name}");
        let mut wrong_ts = d.events.clone();
        for e in &mut wrong_ts {
            e.meta.block_timestamp = e.meta.block_timestamp.map(|t| t + 1);
        }
        assert_eq!(match_deposit(&wrong_ts, commitment), None, "{name}");
        // The same commitment claimed by a second transaction: ambiguous.
        let mut forged = d.events.clone();
        for e in d.events.clone() {
            let mut e = e;
            e.meta.tx_hash = [0x77; 32];
            e.meta.position.log_index += 1000;
            forged.push(e);
        }
        assert_eq!(match_deposit(&forged, commitment), None, "{name}");
        // A LeavesInserted with two leaves is not a deposit's.
        let mut two = d.events.clone();
        for e in &mut two {
            if let Event::LeavesInserted { leaves, .. } = &mut e.event {
                leaves.push(Field::from(5u64));
            }
        }
        assert_eq!(match_deposit(&two, commitment), None, "{name}");
    }
}

/// What Kao prepares for a live deposit's token and value has the dapp's
/// on-chain shape: same selector, calldata length, note ciphertext length
/// (minimal value width), ASP ciphertext length and `msg.value` under the
/// live fee config (ETH 0 bps, USDC 100 bps), and the cost is the live
/// `value + fee` of the receipt's `Entrypoint.Deposited`. The live USDT
/// deposit (block 11,826,229) came from another client that writes the
/// value as a 32-byte word (196-byte note, 394-byte ASP ciphertext): Kao
/// keeps the dapp's minimal form, used by every deposit since block
/// 12,000,000 (deposit spec R4).
#[test]
fn kao_deposits_have_the_live_on_chain_shape() {
    let v = sdk();
    let keys = keys(&v);
    let e = entropy_of(case(&v, "A-native-self-minimal"));
    for (name, bps, word_width) in [
        ("native", 0u64, false),
        ("usdc", 100, false),
        ("usdt", 0, true),
    ] {
        let d = live(name);
        let call = IEntrypoint::depositCall::abi_decode(&d.input).unwrap();
        let signals = &call._proof.pubSignals;
        let token = privacy_pools::from_alloy_address(AAddress::from_word(B256::from(
            signals[1].to_be_bytes::<32>(),
        )));
        let value: u128 = signals[2].try_into().unwrap();
        let live_nd = privacy_pools::v2::NoteData {
            hint: call._noteData.hint.0,
            data: call._noteData.data.to_vec(),
        };
        assert_eq!(
            privacy_pools::field_to_u256(deposit_context(&live_nd)),
            signals[3],
            "{name}: live context binding"
        );
        assert_ne!(live_nd.hint, [0; 32], "{name}: live hints are random");
        // The receipt's Entrypoint.Deposited: depositor = tx.from, and the fee.
        let ep = d
            .raw_logs
            .iter()
            .find(|l| l.address() == ENTRYPOINT)
            .unwrap()
            .log_decode::<IEntrypoint::Deposited>()
            .unwrap()
            .inner
            .data;
        assert_eq!(ep._depositor, d.tx_from, "{name}");
        assert_eq!(ep._value, U256::from(value), "{name}");

        let owner = addr(s(&v["keys"]["signer"]));
        let p = prepare_deposit(
            &keys,
            owner,
            token,
            value,
            &cfg(true, 1, bps),
            &asp_key(&v),
            &e,
        )
        .unwrap();
        assert_eq!(p.cost, ep._value + ep._fee, "{name}: value + fee");
        let tx = p
            .tx(ENTRYPOINT, &stub_proof(&p.inputs.public_signals().unwrap()))
            .unwrap();
        assert_eq!(tx.data[..4], d.input[..4], "{name}: selector");
        assert_eq!(tx.value, d.tx_value, "{name}: msg.value");
        assert_eq!(
            p.note_data.data.len(),
            minimal_note_len(value),
            "{name}: minimal note"
        );
        let digits = format!("{value:x}").len();
        assert_eq!(
            p.asp_ciphertext.len(),
            330 + digits,
            "{name}: minimal ASP JSON"
        );
        if word_width {
            assert_eq!(live_nd.data.len(), 196, "{name}");
            assert_eq!(call._aspCiphertext.len(), 330 + 64, "{name}");
            assert_eq!(tx.data.len() + 96, d.input.len(), "{name}");
        } else {
            assert_eq!(
                p.note_data.data.len(),
                live_nd.data.len(),
                "{name}: note length"
            );
            assert_eq!(
                p.asp_ciphertext.len(),
                call._aspCiphertext.len(),
                "{name}: ASP ciphertext length"
            );
            assert_eq!(tx.data.len(), d.input.len(), "{name}: calldata length");
        }
    }
}

/// Prepared → (synthetic) chain → verified activity → `discover`: the
/// wallet finds its own deposit with the commitment it prepared, and the
/// record starts `Pending`.
#[test]
fn a_prepared_deposit_is_discovered_after_insertion() {
    let v = sdk();
    let keys = keys(&v);
    let owner = addr(s(&v["keys"]["signer"]));
    let p = prepare_case(&v, case(&v, "A-native-self-minimal"));
    let meta = |log_index: u64| LogMeta {
        position: LogPosition {
            block: 100,
            log_index,
        },
        tx_hash: [0xab; 32],
        block_timestamp: Some(1_793_101_920),
    };
    let commitment = p.commitment().unwrap();
    let events = vec![
        ChainEvent {
            meta: meta(1),
            event: Event::Note {
                hint: p.note_data.hint,
                data: p.note_data.data.clone(),
            },
        },
        ChainEvent {
            meta: meta(2),
            event: Event::Deposited {
                commitment,
                asset: p.note.token,
                value: p.note.value,
            },
        },
    ];
    let (logs, _tree, activity) = v2_common::anchored(events);
    let found = discover(&keys, owner, &logs, &activity).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].commitment, commitment);
    assert_eq!(found[0].note, p.note);
    assert_eq!(found[0].inserted.kind, InsertKind::Deposit);
    assert_eq!(
        found[0].nullifier,
        note::nullifier_hash(keys.nullifying_key(), commitment).unwrap()
    );
    let record = NoteRecord::from_discovered(&found[0]);
    assert_eq!(record.status, NoteStatus::Pending);
    // The synthetic receipt matches too.
    let receipt: Vec<ChainEvent> = logs.events().to_vec();
    assert_eq!(
        match_deposit(&receipt, commitment).map(|m| m.tx_hash),
        Some([0xab; 32])
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Any entropy and value: the note opens with the owner's viewing key to
    /// its full payload, the context binds the `NoteData`, and the
    /// transaction builds around a proof of exactly these inputs.
    #[test]
    fn prepare_round_trips(seed in prop::collection::vec(any::<u8>(), DepositEntropy::LEN), value in prop_oneof![1u128..=0x100, 1u128..], bps in 0u64..10_000, native in any::<bool>()) {
        let v = sdk();
        let keys = keys(&v);
        let owner = addr(s(&v["keys"]["signer"]));
        let e = DepositEntropy::from_bytes(&seed.try_into().unwrap());
        let token = if native { NATIVE_ASSET } else { addr(USDC) };
        let p = match prepare_deposit(&keys, owner, token, value, &cfg(true, 1, bps), &asp_key(&v), &e) {
            Ok(p) => p,
            // Random draws can only fail the degenerate-entropy checks.
            Err(FlowError::Invalid(m)) => { prop_assert!(m.contains("entropy")); return Ok(()); }
            Err(other) => return Err(TestCaseError::fail(format!("{other:?}"))),
        };
        prop_assert_eq!(keys.open_note(&p.note_data.data), Some(NotePayload::full(&p.note)));
        prop_assert_eq!(p.inputs.context, deposit_context(&p.note_data));
        prop_assert_eq!(p.cost, privacy_pools::v2::abi::deposit_cost(value, U256::from(bps)));
        let tx = p.tx(ENTRYPOINT, &stub_proof(&p.inputs.public_signals().unwrap())).unwrap();
        prop_assert_eq!(tx.value, if native { p.cost } else { U256::ZERO });
        prop_assert_eq!(p.note_data.data.len(), minimal_note_len(value));
    }
}

// --- adversarial review (A4) ---------------------------------------------------------

/// A Groth16Proof from on-chain calldata parts (EVM `pB` is `[c1, c0]`).
fn proof_from_evm(
    pa: &[U256; 2],
    pb: &[[U256; 2]; 2],
    pc: &[U256; 2],
    signals: &[U256],
) -> Groth16Proof {
    let fq = |x: &U256| Fq::from_str(&x.to_string()).unwrap();
    Groth16Proof {
        proof: Proof {
            a: G1Affine::new_unchecked(fq(&pa[0]), fq(&pa[1])),
            b: G2Affine::new_unchecked(
                Fq2::new(fq(&pb[0][1]), fq(&pb[0][0])),
                Fq2::new(fq(&pb[1][1]), fq(&pb[1][0])),
            ),
            c: G1Affine::new_unchecked(fq(&pc[0]), fq(&pc[1])),
        },
        public_signals: signals
            .iter()
            .map(|x| Fr::from_str(&x.to_string()).unwrap())
            .collect(),
    }
}

/// The approval amounts of a plan, in order.
fn approval_amounts(plan: &[privacy_pools::v2::flow::TxRequest]) -> Vec<U256> {
    plan.iter()
        .map(|a| IERC20::approveCall::abi_decode(&a.data).unwrap().amount)
        .collect()
}

/// Critique L1 (review finding A4-R2): the three live deposits' calldata
/// re-encodes byte-exact from its decoded parts — decode, rebuild a
/// `Groth16Proof` (EVM `pB` swapped back), re-encode with the crate.
#[test]
fn review_a4r2_live_deposit_calldata_reencodes_byte_exact() {
    for name in ["native", "usdc", "usdt"] {
        let d = live(name);
        let call = IEntrypoint::depositCall::abi_decode(&d.input).unwrap();
        let pr = &call._proof;
        let proof = proof_from_evm(&pr.pA, &pr.pB, &pr.pC, &pr.pubSignals);
        let nd = privacy_pools::v2::NoteData {
            hint: call._noteData.hint.0,
            data: call._noteData.data.to_vec(),
        };
        let ours =
            privacy_pools::v2::abi::deposit_calldata(&proof, &nd, &call._aspCiphertext).unwrap();
        assert_eq!(hex::encode(&ours), hex::encode(&d.input), "{name}");
    }
}

/// Critique X16 (review finding A4-R1): the asset config read right before
/// signing is applied with `refresh_cost`, after proving and after the
/// approvals are mined, without re-proving or re-preparing. The refreshed
/// deposit is exactly the SDK's deposit prepared under the new config with
/// the same draws (native: case A at 0 bps refreshed to 100 bps is case A2;
/// ERC-20: case B prepared at 0 bps is case B once refreshed to 100 bps),
/// and the approvals re-plan from the mined allowance.
#[test]
fn review_a4r1_refresh_cost_applies_the_config_read_before_signing() {
    let v = sdk();
    let keys = keys(&v);
    let owner = addr(s(&v["keys"]["signer"]));

    // Native: prepared and proved under 0 bps; the fee moves to 100 bps.
    let a2 = case(&v, "A2-native-self-fee100");
    let mut p = prepare_case(&v, case(&v, "A-native-self-minimal"));
    let proof = stub_proof(&p.inputs.public_signals().unwrap());
    let stale = p.tx(ENTRYPOINT, &proof).unwrap();
    let approved = u256_hex(s(&a2["depositTx"]["value"]));
    // The raise needs the user again (review SEC-7): refused under the
    // prepare-time approval, applied once the new total is approved.
    let before = p.clone();
    let m = invalid(p.refresh_cost(&cfg(true, 1, 100), p.cost).unwrap_err());
    assert!(m.contains("re-confirm"), "{m}");
    assert_eq!(p, before);
    assert!(
        p.refresh_cost(&cfg(true, 1, 100), approved).unwrap(),
        "cost changed"
    );
    // The same proof still fits; only msg.value changes, to the SDK's A2.
    let tx = p.tx(ENTRYPOINT, &proof).unwrap();
    assert_eq!(tx.data, stale.data, "the fee is not in the calldata");
    assert_ne!(tx.value, stale.value);
    assert_eq!(tx.value, u256_hex(s(&a2["depositTx"]["value"])));
    assert_eq!(
        hex::encode(&tx.data),
        s(&a2["depositTx"]["data"]).trim_start_matches("0x")
    );
    assert_eq!(p, prepare_case(&v, a2), "= prepared under the new config");
    // The same config again: no change.
    assert!(!p.refresh_cost(&cfg(true, 1, 100), approved).unwrap());
    // A lower fee changes the cost too (msg.value is strict equality).
    assert!(p.refresh_cost(&cfg(true, 1, 0), approved).unwrap());
    assert_eq!(p.tx(ENTRYPOINT, &proof).unwrap().value, stale.value);

    // ERC-20: prepared under 0 bps, its approval mined; the fee moves to 100 bps.
    let b = case(&v, "B-erc20-fee100-allow0");
    let mut q = prepare_deposit(
        &keys,
        owner,
        addr(USDC),
        2_000_000,
        &cfg(true, 1, 0),
        &asp_key(&v),
        &entropy_of(b),
    )
    .unwrap();
    assert_eq!(
        approval_amounts(&q.approvals(ENTRYPOINT, U256::ZERO)),
        [U256::from(2_000_000u64)]
    );
    let mined = q.cost;
    assert!(q.approvals(ENTRYPOINT, mined).is_empty());
    assert!(q
        .refresh_cost(&cfg(true, 1, 100), U256::from(2_020_000u64))
        .unwrap());
    // Re-planned over the mined (now short, non-zero) allowance: [0, new cost].
    assert_eq!(
        approval_amounts(&q.approvals(ENTRYPOINT, mined)),
        [U256::ZERO, U256::from(2_020_000u64)]
    );
    assert_eq!(q, prepare_case(&v, b), "= the SDK's case B");
    let tx = q
        .tx(ENTRYPOINT, &stub_proof(&q.inputs.public_signals().unwrap()))
        .unwrap();
    assert_eq!(tx.value, U256::ZERO);
    assert_eq!(
        hex::encode(&tx.data),
        s(&b["depositTx"]["data"]).trim_start_matches("0x")
    );

    // A config the deposit can't be sent under is refused and changes nothing.
    for (bad, want) in [
        (cfg(false, 1, 100), "not enabled"),
        (cfg(true, 2_000_001, 100), "below minimum"),
        (cfg(true, 1, 10_000), "not below"),
    ] {
        let before = q.clone();
        let m = invalid(q.refresh_cost(&bad, U256::MAX).unwrap_err());
        assert!(m.contains(want), "{m}");
        assert_eq!(q, before, "{want}");
    }
}

/// Review finding A4-R3: a minimal value below 0x80 is a single RLP byte
/// with no length prefix, so its sealed note is 164 bytes, not 165 (the
/// proptest's former `164 + k` oracle was wrong there, and its uniform
/// strategy never drew such a value). The SDK's `rlpBoundary` vectors pin
/// the boundary byte-exact: note ciphertext, plaintext, ASP ciphertext,
/// `msg.value` and calldata for 0x1, 0x7f, 0x80, 0xff and 0x100.
#[test]
fn review_a4r3_minimal_values_around_the_rlp_single_byte_rule() {
    let v = sdk();
    let cases = v["rlpBoundary"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for c in cases {
        let name = s(&c["name"]);
        let value = u128_hex(s(&c["inputs"]["value"]));
        let p = prepare_case(&v, c);
        let len = c["noteData"]["dataLen"].as_u64().unwrap() as usize;
        assert_eq!(p.note_data.data.len(), len, "{name}");
        assert_eq!(minimal_note_len(value), len, "{name}: the oracle");
        assert_eq!(p.note_data.data, bytes(s(&c["noteData"]["data"])), "{name}");
        assert_eq!(
            NotePayload::full(&p.note).encode(privacy_pools::v2::ValueWidth::Minimal),
            bytes(s(&c["notePlaintext"])),
            "{name}"
        );
        assert_eq!(
            p.asp_ciphertext,
            bytes(s(&c["aspCiphertext"]["hex"])),
            "{name}"
        );
        let signals = signals_dec(&c["pubSignals"]);
        assert_eq!(p.inputs.public_signals().unwrap(), signals, "{name}");
        let tx = p.tx(ENTRYPOINT, &stub_proof(&signals)).unwrap();
        assert_eq!(tx.value, u256_hex(s(&c["depositTx"]["value"])), "{name}");
        assert_eq!(
            hex::encode(&tx.data),
            s(&c["depositTx"]["data"]).trim_start_matches("0x"),
            "{name}: calldata"
        );
    }
    assert_eq!(minimal_note_len(1), 164);
    assert_eq!(minimal_note_len(0x7f), 164);
    assert_eq!(minimal_note_len(0x80), 165);
    assert_eq!(minimal_note_len(u128::MAX), 180);
}

/// Review SEC-7: `refresh_cost` adopted any vetting fee below 100% — a
/// 1_000_000 wei deposit approved at 50 bps (1_005_000) was sent for
/// 1_999_900 after a raise to 9_999 bps, with no user decision. A cost above
/// the approved total is now refused, typed, with nothing changed; the
/// wallet re-confirms and passes the new approval.
#[test]
fn review_sec7_refresh_cost_never_exceeds_the_approved_total() {
    let v = sdk();
    let a = case(&v, "A-native-self-minimal");
    let mut p = prepare_deposit(
        &keys(&v),
        addr(s(&v["keys"]["signer"])),
        NATIVE_ASSET,
        1_000_000,
        &cfg(true, 1, 50),
        &asp_key(&v),
        &entropy_of(a),
    )
    .unwrap();
    let approved = p.cost;
    assert_eq!(approved, U256::from(1_005_000u64));
    let proof = stub_proof(&p.inputs.public_signals().unwrap());

    // The fee is raised to 99.99% after the user approved 1_005_000.
    let before = p.clone();
    let e = p.refresh_cost(&cfg(true, 1, 9_999), approved).unwrap_err();
    let m = invalid(e);
    assert!(
        m.contains("1999900") && m.contains("1005000") && m.contains("re-confirm"),
        "{m}"
    );
    assert_eq!(p, before, "nothing changes");
    assert_eq!(p.tx(ENTRYPOINT, &proof).unwrap().value, approved);
    // One wei above the approval is refused too.
    let mut q = p.clone();
    assert!(q
        .refresh_cost(&cfg(true, 1, 50), approved - U256::from(1u8))
        .is_err());
    // Within the approval: unchanged, or lowered, applied without asking.
    assert!(!p.refresh_cost(&cfg(true, 1, 50), approved).unwrap());
    assert!(p.refresh_cost(&cfg(true, 1, 10), approved).unwrap());
    assert_eq!(p.cost, U256::from(1_001_000u64));
    // Re-confirmed by the user: the new total is the new cap.
    assert!(p
        .refresh_cost(&cfg(true, 1, 9_999), U256::from(1_999_900u64))
        .unwrap());
    assert_eq!(
        p.tx(ENTRYPOINT, &proof).unwrap().value,
        U256::from(1_999_900u64)
    );
}
