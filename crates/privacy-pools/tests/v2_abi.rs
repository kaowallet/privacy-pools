//! v2 on-chain ABI (`onchain`): selectors and topics vs `cast sig` /
//! `cast sig-event`, `transact_proof` regrouping, byte-exact re-encoding of
//! LIVE Sepolia v9 calldata, `deposit_cost`, the relay / keystore builder
//! guards, `verifier_key` vs the live `PoolVault.verifiers` mapping, and
//! `Syncer::decode` over real logs.
//!
//! Fixtures (`tests/fixtures/v2/`): `sepolia_calldata.json` (tx inputs from
//! `eth_getTransactionByHash`, decoded with `cast calldata-decode`, and
//! `verifiers(key)` read at block 11983700), `sepolia_logs.json` (raw
//! `eth_getLogs` objects with independently decoded fields) and
//! `sepolia_keystore_ops.txt` (every keystore tree log).
#![cfg(feature = "onchain")]

mod v2_common;

use std::str::FromStr;

use ark_bn254::{Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_groth16::Proof;
use privacy_pools::alloy::primitives::{address, keccak256, Address as AAddress, B256, U256};
use privacy_pools::alloy::rpc::types::Log;
use privacy_pools::alloy::sol_types::{SolCall, SolEvent};
use privacy_pools::v2::abi::{
    self, deposit_calldata, deposit_cost, ragequit_calldata, relay_calldata,
    set_auth_policy_calldata, set_viewing_key_calldata, transact_calldata, transact_proof,
    update_auth_policy_calldata, verifier_key, IASPRegistry, IEntrypoint, IKeystore, IPoolVault,
    IPrivacyPoolRelay,
};
use privacy_pools::v2::{
    deposit_context, note, payout_routing_data, transact_context, ChainEvent, ChainLogs, Circuit,
    Deployment, Event, NoteData, Syncer, TransactParams, KEYSTORE_MAX_DEPTH,
};
use privacy_pools::{Address, Error, Field, Groth16Proof, LeanImt};
use serde_json::Value;

const CALLDATA: &str = include_str!("fixtures/v2/sepolia_calldata.json");
const LOGS: &str = include_str!("fixtures/v2/sepolia_logs.json");
const KEYSTORE_OPS: &str = include_str!("fixtures/v2/sepolia_keystore_ops.txt");

fn calldata() -> Value {
    serde_json::from_str(CALLDATA).unwrap()
}

fn bytes(h: &str) -> Vec<u8> {
    hex::decode(h.strip_prefix("0x").unwrap_or(h)).unwrap()
}

fn b32(h: &str) -> [u8; 32] {
    bytes(h).try_into().unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn dec(v: &Value) -> Field {
    Field::from_decimal(s(v)).unwrap()
}

fn addr(h: &str) -> Address {
    Address::from_hex(h).unwrap()
}

/// A `Groth16Proof` from on-chain proof calldata (`pB` limbs are `c1, c0`).
fn proof_from_calldata(proof: &Value, signals: &[&str]) -> Groth16Proof {
    let fq = |v: &Value| Fq::from_str(s(v)).unwrap();
    let (a, b, c) = (&proof[0], &proof[1], &proof[2]);
    Groth16Proof {
        proof: Proof {
            a: G1Affine::new_unchecked(fq(&a[0]), fq(&a[1])),
            b: G2Affine::new_unchecked(
                Fq2::new(fq(&b[0][1]), fq(&b[0][0])),
                Fq2::new(fq(&b[1][1]), fq(&b[1][0])),
            ),
            c: G1Affine::new_unchecked(fq(&c[0]), fq(&c[1])),
        },
        public_signals: signals.iter().map(|x| Fr::from_str(x).unwrap()).collect(),
    }
}

/// A proof with arbitrary coordinates (the ABI layer never checks the curve)
/// and public signals `1, 2, …, n`.
fn dummy_proof(n: usize) -> Groth16Proof {
    let q = |x: u64| Fq::from(x);
    Groth16Proof {
        proof: Proof {
            a: G1Affine::new_unchecked(q(1), q(2)),
            b: G2Affine::new_unchecked(Fq2::new(q(3), q(4)), Fq2::new(q(5), q(6))),
            c: G1Affine::new_unchecked(q(7), q(8)),
        },
        public_signals: (1..=n as u64).map(Fr::from).collect(),
    }
}

fn u(x: u64) -> U256 {
    U256::from(x)
}

// --- selectors and topics ------------------------------------------------------------

/// Every bound function's selector, as `cast sig` computes it from the
/// v1.0.2 interface signature.
#[test]
fn selectors_match_cast_sig() {
    let cases: &[([u8; 4], &str, &str)] = &[
        (IPoolVault::transactCall::SELECTOR, "85afaff4", "transact"),
        (IPoolVault::ragequitCall::SELECTOR, "769284c2", "ragequit"),
        (
            IPoolVault::isKnownRootCall::SELECTOR,
            "a6232a93",
            "isKnownRoot",
        ),
        (IPoolVault::rootsCall::SELECTOR, "c2b40ae4", "roots"),
        (
            IPoolVault::currentRootIndexCall::SELECTOR,
            "90eeb02b",
            "currentRootIndex",
        ),
        (
            IPoolVault::rootHistorySizeCall::SELECTOR,
            "4f802cc3",
            "rootHistorySize",
        ),
        (
            IPoolVault::commitmentsCall::SELECTOR,
            "49ce8997",
            "commitments",
        ),
        (
            IPoolVault::spentNullifiersCall::SELECTOR,
            "811608fd",
            "spentNullifiers",
        ),
        (IPoolVault::keystoreCall::SELECTOR, "772a0001", "keystore"),
        (
            IPoolVault::aspRegistryCall::SELECTOR,
            "014154c8",
            "aspRegistry",
        ),
        (
            IPoolVault::depositVerifierCall::SELECTOR,
            "26120c88",
            "depositVerifier",
        ),
        (
            IPoolVault::ragequitVerifierCall::SELECTOR,
            "5b62be4f",
            "ragequitVerifier",
        ),
        (IPoolVault::verifiersCall::SELECTOR, "efe1c950", "verifiers"),
        (IPoolVault::pausedCall::SELECTOR, "5c975abb", "paused"),
        (
            IEntrypoint::depositCall::SELECTOR,
            "5dc67ea4",
            "Entrypoint.deposit",
        ),
        (IEntrypoint::assetsCall::SELECTOR, "f11b8188", "assets"),
        (
            IEntrypoint::poolVaultCall::SELECTOR,
            "4b47002c",
            "poolVault",
        ),
        (
            IKeystore::setAuthPolicyCall::SELECTOR,
            "735aeddc",
            "setAuthPolicy",
        ),
        (
            IKeystore::setAuthPolicyWithSigCall::SELECTOR,
            "e6c97c2b",
            "setAuthPolicyWithSig",
        ),
        (
            IKeystore::updateAuthPolicyCall::SELECTOR,
            "8e0b26e3",
            "updateAuthPolicy",
        ),
        (
            IKeystore::setViewingKeyCall::SELECTOR,
            "73897d65",
            "setViewingKey",
        ),
        (
            IKeystore::currentRootCall::SELECTOR,
            "fdab463d",
            "currentRoot",
        ),
        (
            IKeystore::previousRootsCall::SELECTOR,
            "fb12c4bc",
            "previousRoots",
        ),
        (
            IKeystore::keystoreRootLivenessCall::SELECTOR,
            "f7a8f72f",
            "keystoreRootLiveness",
        ),
        (
            IKeystore::isKnownRootCall::SELECTOR,
            "a6232a93",
            "Keystore.isKnownRoot",
        ),
        (
            IKeystore::nullifyingKeysCall::SELECTOR,
            "696f0061",
            "nullifyingKeys",
        ),
        (
            IKeystore::viewingKeysCall::SELECTOR,
            "03bb850a",
            "viewingKeys",
        ),
        (
            IASPRegistry::registerLabelCall::SELECTOR,
            "35604e87",
            "registerLabel",
        ),
        (
            IASPRegistry::latestASPRootCall::SELECTOR,
            "36149de2",
            "latestASPRoot",
        ),
        (
            IASPRegistry::latestIPFSCIDCall::SELECTOR,
            "210f34f0",
            "latestIPFSCID",
        ),
        (
            IASPRegistry::associationSetsCall::SELECTOR,
            "ddb6afa9",
            "associationSets",
        ),
        (IPrivacyPoolRelay::relayCall::SELECTOR, "ace97342", "relay"),
        (
            IPrivacyPoolRelay::relayBatchCall::SELECTOR,
            "c4056d6b",
            "relayBatch",
        ),
        (
            IPrivacyPoolRelay::registerAndRelayCall::SELECTOR,
            "aaa7a340",
            "registerAndRelay",
        ),
        (
            IPrivacyPoolRelay::relayAndAnnounceCall::SELECTOR,
            "c4c87453",
            "relayAndAnnounce",
        ),
        (IPrivacyPoolRelay::POOLCall::SELECTOR, "7535d246", "POOL"),
        (
            IPrivacyPoolRelay::ENTRYPOINTCall::SELECTOR,
            "e8eb3cc6",
            "ENTRYPOINT",
        ),
    ];
    for (got, want, name) in cases {
        assert_eq!(hex::encode(got), *want, "{name}");
    }
}

/// Every bound event's topic0, as `cast sig-event` computes it.
#[test]
fn event_topics_match_cast_sig_event() {
    let cases: &[(B256, &str, &str)] = &[
        (
            IPoolVault::LeavesInserted::SIGNATURE_HASH,
            "71efc8d0e20326390b50623dcb30bcaa5f572ec195c93b9aa78779e2da452947",
            "LeavesInserted",
        ),
        (
            IPoolVault::Note::SIGNATURE_HASH,
            "f91eecda0527fb78e7a77f32ebf4f2b99a7ee58727e00050d9c1e9a6c7f10741",
            "Note",
        ),
        (
            IPoolVault::Deposited::SIGNATURE_HASH,
            "ed45e0df2bf0e287a792a7b79b19292af5cbab76cc8819049bf37aa067bf8501",
            "PoolVault.Deposited",
        ),
        (
            IPoolVault::Transacted::SIGNATURE_HASH,
            "10763cc44bf9290f53ec1afd9f70684d93fe62b7d1956d9a18410ae38da9d048",
            "Transacted",
        ),
        (
            IPoolVault::Ragequit::SIGNATURE_HASH,
            "507455b25c1a4595720da5b6a8f6b76e4aa36db987a63b47266112d3cbf2e103",
            "Ragequit",
        ),
        (
            IEntrypoint::Deposited::SIGNATURE_HASH,
            "f5681f9d0db1b911ac18ee83d515a1cf1051853a9eae418316a2fdf7dea427c5",
            "Entrypoint.Deposited",
        ),
        (
            IKeystore::LeafInserted::SIGNATURE_HASH,
            "cb249c8292372bd11f567786635483fca9e635030baafca55ff1a8940141d221",
            "LeafInserted",
        ),
        (
            IKeystore::LeafUpdated::SIGNATURE_HASH,
            "1a55748e50dfa0d2cd84f9107dc6c3f3dba3758de858289c1e9ff80318f7efcf",
            "LeafUpdated",
        ),
        (
            IKeystore::RootSuperseded::SIGNATURE_HASH,
            "cd04b9375290da66da4bb3483c0db4137c29a53612518a58d28b1b5780409d7e",
            "RootSuperseded",
        ),
        (
            IKeystore::AuthPolicySet::SIGNATURE_HASH,
            "b4ee8d3465bf3f6a10d98aaacfe5182818740ee7527ce0d60b039d381e854773",
            "AuthPolicySet",
        ),
        (
            IKeystore::AuthPolicyUpdated::SIGNATURE_HASH,
            "0ed010b673dadbcbc5c3cd7061f311226282bfee27c28a77a062e6e4944e5d31",
            "AuthPolicyUpdated",
        ),
        (
            IKeystore::ViewingKeySet::SIGNATURE_HASH,
            "9c75a803e347607503973ae12ae2ec4b172a73215c0e166147f948901ef43ea9",
            "ViewingKeySet",
        ),
        (
            IASPRegistry::ASPRootUpdated::SIGNATURE_HASH,
            "2effd619afa1b348e26a571cc56deb6372df0594824958af70b3341ef3a1d095",
            "ASPRootUpdated",
        ),
        (
            IASPRegistry::LabelRegistered::SIGNATURE_HASH,
            "4482ecab5f8791b4727cce36d0203847bc2f5fd14788bf277967cc9fcc4d2ad5",
            "LabelRegistered",
        ),
        (
            IPrivacyPoolRelay::Relayed::SIGNATURE_HASH,
            "d1b9445f341fec280e18122a3b33b6fe749accb395541acf5d202550b3a9b320",
            "Relayed",
        ),
    ];
    for (got, want, name) in cases {
        assert_eq!(hex::encode(got), *want, "{name}");
    }
}

#[test]
fn sepolia_deployment_is_v9() {
    let d = Deployment::SEPOLIA;
    assert_eq!(
        d.pool_vault,
        address!("09b94d3127019298757A6ceeB7911922085f7C01")
    );
    assert_eq!(
        d.entrypoint,
        address!("EB3e3961008952348445513e418ad6F43C23ca9a")
    );
    assert_eq!(
        d.keystore,
        address!("6d264aCb9C3A7A3105c29470AfE2F5F1EC203C73")
    );
    assert_eq!(
        d.asp_registry,
        address!("35D29EFDCf067599ab4A53cf40229477f0b1cA9c")
    );
    assert_eq!(d.deploy_block, 10_932_354);
}

// --- proof structs ------------------------------------------------------------------------

#[test]
fn transact_proof_regroups_flat_signals() {
    for (n, m) in [(1u8, 1u8), (1, 2), (2, 1), (1, 5), (5, 1), (3, 4), (5, 5)] {
        let p = transact_proof(&dummy_proof(n as usize + m as usize + 6), n, m).unwrap();
        let (n, m) = (n as usize, m as usize);
        let sig = |range: std::ops::RangeInclusive<usize>| -> Vec<U256> {
            range.map(|x| u(x as u64)).collect()
        };
        let mut want = vec![sig(1..=n), sig(n + 1..=n + m)];
        want.extend((n + m + 1..=n + m + 6).map(|x| vec![u(x as u64)]));
        assert_eq!(p.pubSignals, want, "{n}x{m}");
        assert_eq!(p.pubSignals.len(), 8);
        // Points: pB limbs swapped to c1, c0 (the EVM pairing order).
        assert_eq!(p.pA, [u(1), u(2)]);
        assert_eq!(p.pB, [[u(4), u(3)], [u(6), u(5)]]);
        assert_eq!(p.pC, [u(7), u(8)]);
    }
    // Shapes with no circuit, and signal counts that do not match the shape.
    for (n, m) in [(0u8, 1u8), (1, 0), (6, 1), (1, 6), (0, 0)] {
        assert!(matches!(
            transact_proof(&dummy_proof(n as usize + m as usize + 6), n, m),
            Err(Error::Input(_))
        ));
    }
    for len in [7, 9, 0] {
        assert!(matches!(
            transact_proof(&dummy_proof(len), 1, 1),
            Err(Error::Input(_))
        ));
    }
    // Deposit and ragequit structs are fixed-size.
    let d = abi::deposit_proof(&dummy_proof(4)).unwrap();
    assert_eq!(d.pubSignals, [u(1), u(2), u(3), u(4)]);
    assert!(abi::deposit_proof(&dummy_proof(5)).is_err());
    let r = abi::ragequit_proof(&dummy_proof(7)).unwrap();
    assert_eq!(r.pubSignals, [1, 2, 3, 4, 5, 6, 7].map(u));
    assert!(abi::ragequit_proof(&dummy_proof(4)).is_err());
}

// --- LIVE calldata, byte for byte -----------------------------------------------------------

/// `PrivacyPoolRelay.relay` of tx 0x77b605… (a 1x1 USDC withdrawal) and the
/// same arguments as `PoolVault.transact` (what the SDK's `encodeTransact`
/// produces); its context public signal is the reduced keccak of the params
/// and note data.
#[test]
fn live_relay_1x1_calldata_reencodes_byte_exact() {
    let v = &calldata()["relay_1x1"];
    let input = bytes(s(&v["input"]));
    assert_eq!(input.len(), 1796);
    assert_eq!(hex::encode(keccak256(&input)), s(&v["keccak"])[2..]);

    let signals: Vec<&str> = v["proof"][3]
        .as_array()
        .unwrap()
        .iter()
        .map(|inner| s(&inner[0]))
        .collect();
    let proof = proof_from_calldata(&v["proof"], &signals);
    let params = TransactParams {
        processor: addr(s(&v["params"][0])),
        data: bytes(s(&v["params"][1])),
    };
    let notes: Vec<NoteData> = v["note_data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|nd| NoteData {
            hint: b32(s(&nd[0])),
            data: bytes(s(&nd[1])),
        })
        .collect();
    assert_eq!(params.processor, addr(s(&v["to"])));

    let relay = relay_calldata(&proof, 1, 1, &params, &notes).unwrap();
    assert_eq!(hex::encode(&relay), hex::encode(&input));
    let transact = transact_calldata(&proof, 1, 1, &params, &notes).unwrap();
    assert_eq!(&transact[..4], &[0x85, 0xaf, 0xaf, 0xf4]);
    assert_eq!(&transact[4..], &input[4..]);

    // The routing data and the proof's context.
    assert_eq!(
        params.data,
        payout_routing_data(
            addr("0xf1107c1852c78937d07ea05c71a3abb30277951f"),
            addr("0x77cb7415a79fad0d2287540d0cda8049b212ebd6"),
            21_000,
            0
        )
    );
    assert_eq!(
        transact_context(&params, &notes),
        Field::from_decimal(signals[7]).unwrap()
    );
    assert_eq!(
        signals[7],
        "14242585615582858005899801436833057092465326589952613119362743995795028460200"
    );
}

/// `Entrypoint.deposit` of the first LIVE deposit (tx 0x1f4b33…, 0.01 ETH at
/// 0 bps): proof, NoteData and the 344-byte ASP ciphertext.
#[test]
fn live_deposit_calldata_reencodes_byte_exact() {
    let v = &calldata()["deposit"];
    let input = bytes(s(&v["input"]));
    assert_eq!(input.len(), 1124);
    assert_eq!(hex::encode(keccak256(&input)), s(&v["keccak"])[2..]);
    let signals: Vec<&str> = v["proof"][3].as_array().unwrap().iter().map(s).collect();
    let proof = proof_from_calldata(&v["proof"], &signals);
    let nd = NoteData {
        hint: b32(s(&v["note_data"][0])),
        data: bytes(s(&v["note_data"][1])),
    };
    let asp = bytes(s(&v["asp_ciphertext"]));
    assert_eq!((nd.data.len(), asp.len()), (171, 344));
    let got = deposit_calldata(&proof, &nd, &asp).unwrap();
    assert_eq!(hex::encode(&got), hex::encode(&input));
    assert_eq!(
        deposit_context(&nd),
        Field::from_decimal(signals[3]).unwrap()
    );
    // msg.value = value + fee at 0 bps.
    assert_eq!(
        deposit_cost(10_000_000_000_000_000, U256::ZERO),
        U256::from_str(s(&v["value"])).unwrap()
    );
}

/// `PoolVault.ragequit` of the first LIVE ragequit (tx 0xf4f2f9…).
#[test]
fn live_ragequit_calldata_reencodes_byte_exact() {
    let v = &calldata()["ragequit"];
    let input = bytes(s(&v["input"]));
    let signals: Vec<&str> = v["proof"][3].as_array().unwrap().iter().map(s).collect();
    assert_eq!(signals.len(), 7);
    let proof = proof_from_calldata(&v["proof"], &signals);
    assert_eq!(
        hex::encode(ragequit_calldata(&proof).unwrap()),
        hex::encode(&input)
    );
    // pubSignals[3] is the owner (the sender).
    assert_eq!(
        Field::from_decimal(signals[3]).unwrap(),
        addr(s(&v["from"])).to_field()
    );
}

/// The keystore tree as it stood before the LIVE `updateAuthPolicy` (tx
/// 0x104944…, 503 leaves): the account leaf's LeanIMT proof is exactly the
/// tx's siblings (8 real, zero-padded to 18), so the builder reproduces the tx.
#[test]
fn live_update_auth_policy_calldata_from_the_rebuilt_keystore() {
    let v = &calldata()["update_auth_policy"];
    let input = bytes(s(&v["input"]));
    let sent: Vec<Field> = v["siblings"].as_array().unwrap().iter().map(dec).collect();
    assert_eq!(sent.len(), KEYSTORE_MAX_DEPTH);

    let mut tree = LeanImt::new();
    for line in KEYSTORE_OPS.lines().filter(|l| !l.starts_with('#')) {
        let w: Vec<&str> = line.split_whitespace().collect();
        if w[2] == "U" {
            assert_eq!(w[3], "501");
            break;
        }
        tree.insert(Field::from_hex(w[4]).unwrap()).unwrap();
    }
    assert_eq!(tree.size(), 503);
    let proof = tree.generate_proof(501).unwrap();
    assert_eq!(proof.siblings.len(), 8);
    assert_eq!(proof.siblings[..], sent[..8]);
    assert!(sent[8..].iter().all(|&x| x == Field::ZERO));

    let old = dec(&v["old_auth_digest"]);
    let new = dec(&v["new_auth_digest"]);
    let got = update_auth_policy_calldata(old, new, &proof.siblings).unwrap();
    assert_eq!(hex::encode(&got), hex::encode(&input));
    // Passing the padded 18 gives the same bytes.
    assert_eq!(update_auth_policy_calldata(old, new, &sent).unwrap(), got);
}

/// `Keystore.setAuthPolicy` and `setViewingKey` of the first LIVE account.
#[test]
fn live_keystore_registration_calldata_reencodes_byte_exact() {
    let v = calldata();
    let sa = &v["set_auth_policy"];
    let (auth, nkh) = (dec(&sa["auth_digest"]), dec(&sa["nullifying_key_hash"]));
    assert_eq!(
        hex::encode(set_auth_policy_calldata(auth, nkh)),
        s(&sa["input"])[2..]
    );
    // Its keystore leaf is the first LIVE LeafInserted leaf.
    assert_eq!(
        note::keystore_leaf(addr(s(&sa["from"])), nkh, auth).unwrap(),
        Field::from_decimal(
            "12714657408585916455247318712904679748412145744141229044453999878047377851126"
        )
        .unwrap()
    );
    let vk = &v["set_viewing_key"];
    assert_eq!(
        hex::encode(set_viewing_key_calldata(&b32(s(&vk["viewing_key"])))),
        s(&vk["input"])[2..]
    );
}

// --- builders -------------------------------------------------------------------------------

#[test]
fn deposit_cost_adds_the_fee_rounded_down() {
    let cases: &[(u128, u64, u128)] = &[
        (10_000_000_000_000_000, 0, 10_000_000_000_000_000),
        (1_000_000, 100, 1_010_000), // USDC at the live 100 bps
        (199, 50, 199),              // 199·50/10000 = 0.995 → 0
        (201, 50, 202),              // 1.005 → 1
        (9_999, 1, 9_999),
        (10_000, 1, 10_001),
        (19_999, 1, 20_000), // 1.9999 → 1
        (0, 9_999, 0),
        (1, 9_999, 1),
        (12_345_678, 9_999, 24_690_121), // 12345678 + floor(12344.443…·1000)
    ];
    for &(value, bps, want) in cases {
        assert_eq!(
            deposit_cost(value, u(bps)),
            U256::from(want),
            "{value} @ {bps}"
        );
    }
    // = floor(value·(10000 + bps) / 10000), without overflow at u128::MAX.
    for bps in [0u64, 1, 37, 100, 5_000, 9_999] {
        for value in [u128::MAX, u128::MAX - 1, 1 << 100, 3, 7_777_777] {
            let want = U256::from(value) * u(10_000 + bps) / u(10_000);
            assert_eq!(deposit_cost(value, u(bps)), want, "{value} @ {bps}");
        }
    }
}

#[test]
fn relay_calldata_rejects_a_zero_recipient() {
    let relay = addr("0x762665Dc7aAeeA25DC1759AEBef1F61730497f6e");
    let proof = dummy_proof(8);
    let notes = [NoteData {
        hint: [1; 32],
        data: vec![2; 100],
    }];
    let params = |recipient: Address| TransactParams {
        processor: relay,
        data: payout_routing_data(
            recipient,
            addr("0x77cb7415a79fad0d2287540d0cda8049b212ebd6"),
            21_000,
            0,
        ),
    };
    assert!(matches!(
        relay_calldata(&proof, 1, 1, &params(Address::ZERO), &notes),
        Err(Error::Input(_))
    ));
    // Data that is not a PayoutRouting.
    for data in [vec![], vec![0u8; 64]] {
        let p = TransactParams {
            processor: relay,
            data,
        };
        assert!(matches!(
            relay_calldata(&proof, 1, 1, &p, &notes),
            Err(Error::Input(_))
        ));
    }
    let ok = relay_calldata(
        &proof,
        1,
        1,
        &params(addr("0xf1107c1852c78937d07ea05c71a3abb30277951f")),
        &notes,
    )
    .unwrap();
    assert_eq!(&ok[..4], &IPrivacyPoolRelay::relayCall::SELECTOR);
    // A plain transact has no routing data to check.
    let direct = TransactParams {
        processor: relay,
        data: vec![],
    };
    assert!(transact_calldata(&proof, 1, 1, &direct, &notes).is_ok());
}

#[test]
fn update_auth_policy_pads_siblings_to_18_and_rejects_19() {
    let (old, new) = (Field::from(5u64), Field::from(6u64));
    for k in 0..=KEYSTORE_MAX_DEPTH {
        let sib: Vec<Field> = (1..=k as u64).map(Field::from).collect();
        let cd = update_auth_policy_calldata(old, new, &sib).unwrap();
        let call = IKeystore::updateAuthPolicyCall::abi_decode(&cd).unwrap();
        assert_eq!(call._oldAuthDigest, u(5));
        assert_eq!(call._updatedAuthDigest, u(6));
        assert_eq!(call._siblingNodes.len(), 18, "{k} siblings");
        let want: Vec<U256> = (1..=18)
            .map(|x| if x <= k as u64 { u(x) } else { U256::ZERO })
            .collect();
        assert_eq!(call._siblingNodes, want);
        // selector ‖ old ‖ new ‖ offset ‖ length 18 ‖ 18 words
        assert_eq!(cd.len(), 4 + 32 * (4 + 18));
    }
    let nineteen = vec![Field::from(1u64); KEYSTORE_MAX_DEPTH + 1];
    assert!(matches!(
        update_auth_policy_calldata(old, new, &nineteen),
        Err(Error::Input(_))
    ));
}

/// `verifier_key(n, m)` is the key the live `PoolVault.verifiers` mapping
/// resolves: every published shape has a verifier whose snarkjs selector is
/// `verifyProof(uint[2], uint[2][2], uint[2], uint[n + m + 6])`; 6x1 has none.
#[test]
fn verifier_key_matches_the_live_verifiers() {
    // cast sig "verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[k])"
    let verify_selector = |k: usize| match k {
        8 => "0xc9219a7a",
        9 => "0xc542c93b",
        10 => "0xf3bb70f6",
        11 => "0xb9c6ea87",
        12 => "0x8cbac0fa",
        13 => "0xf143a75e",
        14 => "0x8d15f88f",
        15 => "0xf054a9a3",
        16 => "0xc82febf5",
        _ => unreachable!(),
    };
    let v = calldata();
    let rows = v["verifiers"].as_array().unwrap();
    assert_eq!(rows.len(), 26);
    for row in rows {
        let (n, m) = (
            row["n"].as_u64().unwrap() as u8,
            row["m"].as_u64().unwrap() as u8,
        );
        assert_eq!(
            format!("0x{}", hex::encode(verifier_key(n, m))),
            s(&row["key"]),
            "{n}x{m}"
        );
        let verifier = AAddress::from_str(s(&row["verifier"])).unwrap();
        if n <= 5 {
            assert_ne!(verifier, AAddress::ZERO, "{n}x{m}");
            let k = Circuit::Transact {
                inputs: n,
                outputs: m,
            }
            .num_public();
            assert_eq!(k, n as usize + m as usize + 6);
            assert_eq!(s(&row["selector"]), verify_selector(k), "{n}x{m}");
        } else {
            assert_eq!(verifier, AAddress::ZERO, "{n}x{m} is unsupported");
        }
    }
    // The spec's pinned keys.
    assert_eq!(
        hex::encode(verifier_key(1, 1)),
        "cc69885fda6bcc1a4ace058b4a62bf5e179ea78fd58a1ccd71c22cc9b688792f"
    );
    assert_eq!(
        hex::encode(verifier_key(5, 5)),
        "458b30c2d72bfd2c6317304a4594ecbafe5f729d3111b65fdc3a33bd48e5432d"
    );
}

// --- Syncer::decode over LIVE logs ----------------------------------------------------------

fn num(v: &Value) -> u64 {
    match v {
        Value::Number(n) => n.as_u64().unwrap(),
        Value::String(x) => x.parse().unwrap(),
        _ => panic!("not a number: {v}"),
    }
}

fn u128_of(v: &Value) -> u128 {
    s(v).parse().unwrap()
}

fn fields(v: &Value) -> Vec<Field> {
    v.as_array().unwrap().iter().map(dec).collect()
}

/// The event `Syncer::decode` must produce, from the independently decoded
/// fields (`None` for logs it does not track).
fn expected_event(kind: &str, d: &Value) -> Option<Event> {
    Some(match kind {
        "LeavesInserted" => Event::LeavesInserted {
            leaves: fields(&d["newLeaves"]),
            root: dec(&d["root"]),
            start_index: num(&d["startIndex"]),
        },
        "Note" => Event::Note {
            hint: b32(s(&d["hint"])),
            data: bytes(s(&d["data"])),
        },
        "PoolVault.Deposited" => Event::Deposited {
            commitment: dec(&d["outputCommitment"]),
            asset: addr(s(&d["asset"])),
            value: u128_of(&d["depositedValue"]),
        },
        "Transacted" => Event::Transacted {
            commitments: fields(&d["outputCommitments"]),
            nullifiers: fields(&d["nullifierHashes"]),
            asset: addr(s(&d["asset"])),
            withdrawn: u128_of(&d["withdrawnValue"]),
            caller: addr(s(&d["caller"])),
        },
        "Ragequit" => Event::Ragequit {
            ragequitter: addr(s(&d["ragequitter"])),
            asset: addr(s(&d["asset"])),
            value: u128_of(&d["value"]),
            commitment: dec(&d["commitment"]),
            nullifier: dec(&d["nullifierHash"]),
            label: dec(&d["label"]),
        },
        "LeafInserted" => Event::KeystoreLeafInserted {
            leaf: dec(&d["leaf"]),
            root: dec(&d["root"]),
            index: num(&d["leafIndex"]),
        },
        "LeafUpdated" => Event::KeystoreLeafUpdated {
            leaf: dec(&d["leaf"]),
            root: dec(&d["root"]),
            index: num(&d["leafIndex"]),
        },
        "AuthPolicySet" => Event::AuthPolicy {
            account: addr(s(&d["account"])),
            auth_digest: dec(&d["authDigest"]),
            nullifying_key_hash: Some(dec(&d["nullifyingKeyHash"])),
        },
        "AuthPolicyUpdated" => Event::AuthPolicy {
            account: addr(s(&d["account"])),
            auth_digest: dec(&d["authDigest"]),
            nullifying_key_hash: None,
        },
        "RootSuperseded" => Event::KeystoreRootSuperseded {
            old_root: dec(&d["oldRoot"]),
            new_root: dec(&d["newRoot"]),
            valid_until: num(&d["oldRootValidUntil"]),
        },
        "ViewingKeySet" => Event::ViewingKeySet {
            account: addr(s(&d["account"])),
            viewing_key: b32(s(&d["newViewingKey"])),
        },
        "ASPRootUpdated" => Event::AspRootUpdated {
            root: dec(&d["root"]),
            ipfs_cid: bytes(s(&d["ipfsCID"])),
        },
        "Entrypoint.Deposited"
        | "LabelRegistered"
        | "Relayed"
        | "VerifierConfigured"
        | "Upgraded" => return None,
        other => panic!("unexpected event kind {other}"),
    })
}

fn live_logs() -> Vec<(String, String, Log, Value)> {
    let v: Value = serde_json::from_str(LOGS).unwrap();
    v["logs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| {
            (
                s(&l["case"]).to_string(),
                s(&l["event"]).to_string(),
                serde_json::from_value::<Log>(l["raw"].clone()).unwrap(),
                l["decoded"].clone(),
            )
        })
        .collect()
}

#[test]
fn syncer_decodes_live_logs() {
    let syncer = Syncer::new(Deployment::SEPOLIA);
    let mut decoded: Vec<ChainEvent> = Vec::new();
    let mut tracked = 0;
    for (case, kind, log, d) in live_logs() {
        let got = syncer.decode(&log).unwrap();
        let want = expected_event(&kind, &d);
        match (got, want) {
            (None, None) => {}
            (Some(ce), Some(event)) => {
                assert_eq!(ce.event, event, "{case} {kind}");
                assert_eq!(Some(ce.meta.position.block), log.block_number);
                assert_eq!(Some(ce.meta.position.log_index), log.log_index);
                assert_eq!(Some(B256::from(ce.meta.tx_hash)), log.transaction_hash);
                assert_eq!(ce.meta.block_timestamp, log.block_timestamp);
                assert!(ce.meta.block_timestamp.is_some());
                tracked += 1;
                decoded.push(ce);
            }
            (got, want) => panic!("{case} {kind}: decoded {got:?}, expected {want:?}"),
        }
    }
    assert_eq!(tracked, 23);

    // What a wallet derives from them.
    let mut logs = ChainLogs::new();
    logs.extend(decoded);
    let first_depositor = addr("0xe907104f230f8acd39bea89e62492101f71b25ee");
    assert_eq!(
        logs.auth_digest(first_depositor),
        Some(
            Field::from_decimal(
                "1711798412209514934859143837160498689226970591735542496558602049060533403362"
            )
            .unwrap()
        )
    );
    assert_eq!(
        logs.auth_digest(addr("0xbbac37f2af8a6db2f6b18f2f820d834003a0bfdb")),
        Some(
            Field::from_decimal(
                "1172293114371962305760342241710261228922550470633856321775424962808119755403"
            )
            .unwrap()
        )
    );
    assert_eq!(
        logs.viewing_key(first_depositor),
        Some(b32(
            "c1819d6e61b98552e93a090cb6b7ab571f34b140c9b76a2d3281a42881fc7f20"
        ))
    );
    // Every live deposit, transact and ragequit inserted exactly the leaves
    // its values imply at its block's timestamp (deposit [c], transact
    // [outputs.., nullifiers..], ragequit [n]) — the rule
    // `ChainLogs::state_activity` anchors bodies with.
    let mut paired = 0;
    let events = logs.events();
    for (i, e) in events.iter().enumerate() {
        let Some(want) = v2_common::leaves_of(&e.event, e.meta.block_timestamp.unwrap()) else {
            continue;
        };
        let inserted = events[..i]
            .iter()
            .rev()
            .find(|p| matches!(p.event, Event::LeavesInserted { .. }))
            .unwrap();
        assert_eq!(inserted.meta.tx_hash, e.meta.tx_hash);
        let Event::LeavesInserted { leaves, .. } = &inserted.event else {
            unreachable!()
        };
        assert_eq!(leaves, &want, "{:?}", e.meta.position);
        paired += 1;
    }
    assert_eq!(paired, 5); // 2 deposits, 2 transacts, 1 ragequit
                           // 5 Notes in chain order, one of them an empty EMPTY_NOTE_DATA log (block 10994936).
    let notes: Vec<usize> = logs.notes().map(|(_, _, d)| d.len()).collect();
    assert_eq!(notes, [171, 0, 195, 195, 196]);
}

#[test]
fn syncer_decode_ignores_other_contracts_and_rejects_bad_logs() {
    let logs = live_logs();
    let (_, _, li, _) = logs
        .iter()
        .find(|(c, k, ..)| c == "first_deposit" && k == "LeavesInserted")
        .unwrap();

    // The same log for another deployment's pool is not ours.
    let other = Deployment {
        pool_vault: address!("00000000000000000000000000000000000000aa"),
        ..Deployment::SEPOLIA
    };
    assert_eq!(Syncer::new(other).decode(li).unwrap(), None);

    let syncer = Syncer::new(Deployment::SEPOLIA);
    // A pending log (no block number / log index) is refused.
    let mut pending = li.clone();
    pending.block_number = None;
    assert!(matches!(syncer.decode(&pending), Err(Error::Chain(_))));
    let mut pending = li.clone();
    pending.log_index = None;
    assert!(matches!(syncer.decode(&pending), Err(Error::Chain(_))));
    // A tracked topic with truncated data is a decode error, not a skip.
    let mut cut = li.clone();
    let data = cut.inner.data.data.clone();
    cut.inner.data = privacy_pools::alloy::primitives::LogData::new_unchecked(
        cut.inner.data.topics().to_vec(),
        data.slice(..64),
    );
    assert!(matches!(syncer.decode(&cut), Err(Error::Chain(_))));
    // No topics at all: nothing to decode.
    let mut anon = li.clone();
    anon.inner.data = privacy_pools::alloy::primitives::LogData::new_unchecked(vec![], data);
    assert_eq!(syncer.decode(&anon).unwrap(), None);
    // A missing block timestamp is carried as None.
    let mut no_ts = li.clone();
    no_ts.block_timestamp = None;
    assert_eq!(
        syncer.decode(&no_ts).unwrap().unwrap().meta.block_timestamp,
        None
    );
}

// --- latest_asp_root under different providers --------------------------------------------

/// An empty registry reverts `ASPRegistry_EmptyAssociationSet()`: `None`,
/// whether the revert comes as `data` (geth, anvil) or only in the message
/// (helios). Any other revert, or a transport error, is an error.
#[test]
fn latest_asp_root_reads_the_empty_set_revert_in_every_form() {
    use privacy_pools::alloy::providers::RootProvider;
    use privacy_pools::alloy::rpc::client::RpcClient;
    use privacy_pools::alloy::transports::mock::Asserter;
    let asserter = Asserter::new();
    let provider = RootProvider::new(RpcClient::mocked(asserter.clone()));
    let syncer = Syncer::new(Deployment::SEPOLIA);
    let fail = |error: serde_json::Value| {
        asserter.push_failure(serde_json::from_value(error).unwrap());
    };
    let read = || futures_lite_block_on(syncer.latest_asp_root(&provider, None));

    fail(serde_json::json!({"code": 3, "message": "execution reverted", "data": "0xb89692d7"}));
    assert_eq!(read().unwrap(), None);
    fail(serde_json::json!({"code": 1, "message": "execution reverted: b89692d7"}));
    assert_eq!(read().unwrap(), None);
    // Another custom error (ASPRegistry_EmptyASPRoot) is not "empty".
    fail(serde_json::json!({"code": 1, "message": "execution reverted: 5f3a5d0e"}));
    assert!(read().is_err());
    fail(serde_json::json!({"code": -32000, "message": "header not found"}));
    assert!(read().is_err());
    // A root.
    asserter.push_success(&format!("0x{:064x}", 7));
    assert_eq!(read().unwrap(), Some(Field::from(7u64)));
}

fn futures_lite_block_on<F: std::future::Future>(future: F) -> F::Output {
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake, Waker};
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
