//! Register-and-withdraw (`v2::flow::registration`) against the real SDK
//! (`@0xbow/privacy-pools-v2-sdk@1.0.2`, vectors from
//! `validation/differential-v2/flow-vectors/registration_sdk.ts`): the
//! authorization and its typed data, the deadline rule, the predicted
//! keystore tree and the relay body.
#![cfg(all(feature = "onchain", feature = "keys-v2"))]

use std::path::Path;
use std::str::FromStr;

use ark_bn254::{Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_groth16::Proof;
use privacy_pools::alloy::primitives::Address as AlloyAddress;
use privacy_pools::v2::flow::registration::*;
use privacy_pools::v2::flow::relayer::{ProofJson, RelayerInfo, WithdrawQuote};
use privacy_pools::v2::flow::{FlowError, FlowResult};
use privacy_pools::v2::{
    set_auth_policy_typed_data, transact_context, CircuitInputs, Deployment, Keys, KeystoreTree,
    NoteData, OutputNote, SetAuthPolicy, TransactInput, TransactInputs, TransactParams,
};
use privacy_pools::{from_alloy_address, poseidon, Address, Field, Groth16Proof, MerkleProof};
use serde_json::Value;

fn sdk() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/v2/flow/registration/sdk_vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn addr(hex: &str) -> Address {
    Address::from_hex(hex).unwrap()
}

fn unhex(h: &str) -> Vec<u8> {
    hex::decode(h.trim_start_matches("0x")).unwrap()
}

fn invalid_message(r: FlowResult<impl std::fmt::Debug>) -> String {
    match r {
        Err(FlowError::Invalid(m)) => m,
        other => panic!("expected Invalid, got {other:?}"),
    }
}

/// The generator's pinned clock.
const NOW: u64 = 1_794_409_376_000;
const ETH: &str = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";
const BOB: &str = "0x2222222222222222222222222222222222222222";
const MAX_TREE: u64 = 1 << 18;

fn keys(v: &Value) -> Keys {
    Keys::from_signature(&unhex(s(&v["signature"])), addr(s(&v["owner"])), 0).unwrap()
}

/// The Sepolia deployment (the vectors' Keystore and chain).
fn deployment(v: &Value) -> Deployment {
    let d = Deployment::SEPOLIA;
    assert_eq!(
        d.keystore,
        s(&v["keystore"]).parse::<AlloyAddress>().unwrap()
    );
    assert_eq!(d.chain_id, v["chainId"].as_u64().unwrap());
    d
}

fn info(v: &Value) -> RelayerInfo {
    RelayerInfo {
        url: "https://relayer.example".into(),
        chain_id: 11_155_111,
        signer: s(&v["signer"]).parse().unwrap(),
        relay: s(&v["relay"]).parse().unwrap(),
    }
}

fn policy(v: &Value, deadline: u64) -> SetAuthPolicy {
    registration_policy(
        &keys(v),
        addr(s(&v["owner"])),
        &deployment(v),
        deadline,
        NOW,
    )
    .unwrap()
}

#[test]
fn the_authorization_is_the_sdks_typed_data() {
    let v = sdk();
    let cases = v["typedData"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for c in cases {
        let deadline: u64 = s(&c["deadline"]).parse().unwrap();
        // Deadline 1 is in the past: build that one by hand.
        let p = SetAuthPolicy {
            deadline,
            ..policy(&v, u64::MAX)
        };
        let ours = set_auth_policy_typed_data(&p);
        let theirs = &c["typedData"];
        for key in ["domain", "primaryType", "message"] {
            assert_eq!(ours[key], theirs[key], "{key}");
        }
        assert_eq!(
            ours["types"]["SetAuthPolicy"],
            theirs["types"]["SetAuthPolicy"]
        );
        assert_eq!(
            ours["types"]["EIP712Domain"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| s(&f["name"]))
                .collect::<Vec<_>>(),
            ["name", "version", "chainId", "verifyingContract"]
        );
        assert_eq!(format!("0x{}", hex::encode(p.digest())), s(&c["digest"]));
    }
}

#[test]
fn the_deadline_rule_is_the_sdks() {
    let v = sdk();
    let cases = v["deadlines"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    let owner = addr(s(&v["owner"]));
    for c in cases {
        let deadline: u64 = s(&c["deadline"]).parse().unwrap();
        let got = registration_policy(&keys(&v), owner, &deployment(&v), deadline, NOW);
        assert_eq!(got.is_ok(), s(&c["sdk"]) == "accept", "{c}");
        if let Err(e) = got {
            assert!(matches!(e, FlowError::Invalid(m) if m.contains("expired")));
        }
    }
    // The clock is read in whole seconds, as the SDK's is.
    let at = NOW / 1000 + 1;
    registration_policy(&keys(&v), owner, &deployment(&v), at, NOW + 999).unwrap();
    assert!(registration_policy(&keys(&v), owner, &deployment(&v), at, NOW + 1000).is_err());
}

#[test]
fn a_signed_registration_is_for_this_deployment() {
    let v = sdk();
    let p = policy(&v, NOW / 1000 + 600);
    let d = deployment(&v);
    let signed = SignedRegistration::new(p, &[7; 65], &d).unwrap();
    assert_eq!((signed.policy(), signed.signature()), (&p, &[7u8; 65][..]));
    // An ERC-1271 signature has any length; only an empty one is refused,
    // as the SDK refuses an unsigned registration.
    SignedRegistration::new(p, &[1; 200], &d).unwrap();
    assert_eq!(s(&v["unsigned"]["error"]), "InvalidTransactParams");
    assert!(invalid_message(SignedRegistration::new(p, &[], &d)).contains("unsigned"));
    let other_chain = Deployment { chain_id: 1, ..d };
    let other_keystore = Deployment {
        keystore: BOB.parse().unwrap(),
        ..d
    };
    for other in [other_chain, other_keystore] {
        assert!(
            invalid_message(SignedRegistration::new(p, &[7; 65], &other))
                .contains("another keystore or chain")
        );
    }
}

fn rnd(i: u64) -> Field {
    poseidon(&[Field::from(0x4e6_u64), Field::from(i)]).unwrap()
}

#[test]
fn the_predicted_tree_appends_the_accounts_leaf() {
    let v = sdk();
    let k = keys(&v);
    let owner = addr(s(&v["owner"]));
    let p = policy(&v, NOW / 1000 + 600);
    let leaf = k.keystore_leaf(owner).unwrap();
    let mut tree = KeystoreTree::new();
    for i in 0..3u64 {
        let mut next = tree.tree().clone();
        next.insert(rnd(i)).unwrap();
        tree.apply_leaf_inserted(rnd(i), next.root().unwrap(), i)
            .unwrap();
    }
    let pending = pending_keystore(&p, &tree, MAX_TREE).unwrap();
    assert_eq!(pending.leaves().len(), 4);
    assert_eq!(pending.leaves()[3], leaf);
    assert_eq!(pending.leaves()[..3], tree.tree().leaves()[..]);
    assert_ne!(pending.root(), tree.root());
    // The tree itself is untouched.
    assert_eq!(tree.size(), 3);
    // Full, or already registered.
    assert!(pending_keystore(&p, &tree, 3).is_err());
    pending_keystore(&p, &tree, 4).unwrap();
    let mut registered = tree.clone();
    registered
        .apply_leaf_inserted(leaf, pending.root().unwrap(), 3)
        .unwrap();
    assert!(
        invalid_message(pending_keystore(&p, &registered, MAX_TREE)).contains("already registered")
    );
}

// --- body --------------------------------------------------------------------------

fn stub_merkle(root: Field) -> MerkleProof {
    MerkleProof {
        root,
        leaf: Field::ZERO,
        index: 0,
        siblings: vec![],
    }
}

/// A `1x1` plan of `owner` and `keys` with the given public `amountOut`,
/// token and context; notes and roots are arbitrary and never proven.
fn planned(owner: Address, k: &Keys, amount_out: u128, context: Field) -> TransactInputs {
    TransactInputs {
        state_root: rnd(101),
        keystore_root: rnd(102),
        asp_root: rnd(103),
        amount_out,
        token_out: addr(ETH),
        context,
        owner,
        nullifying_key: k.nullifying_key(),
        revocable_key: k.revocable_key(),
        keystore_proof: stub_merkle(rnd(102)),
        token: addr(ETH),
        inputs: vec![TransactInput {
            note_secret: rnd(110),
            value: 1,
            label: rnd(106),
            timestamp: 1_760_000_000,
            state_proof: stub_merkle(rnd(101)),
            asp_proof: stub_merkle(rnd(103)),
        }],
        outputs: vec![OutputNote {
            note_address_hash: rnd(120),
            value: 1,
            label: rnd(106),
        }],
    }
}

fn proof_from_decimal(p: &Value, signals: Vec<Fr>) -> Groth16Proof {
    let fq = |v: &Value| Fq::from_str(s(v)).unwrap();
    let g1 = |a: &Value| G1Affine::new_unchecked(fq(&a[0]), fq(&a[1]));
    let b = &p["pi_b"];
    Groth16Proof {
        proof: Proof {
            a: g1(&p["pi_a"]),
            b: G2Affine::new_unchecked(
                Fq2::new(fq(&b[0][0]), fq(&b[0][1])),
                Fq2::new(fq(&b[1][0]), fq(&b[1][1])),
            ),
            c: g1(&p["pi_c"]),
        },
        public_signals: signals,
    }
}

fn spelled(p: &Groth16Proof) -> String {
    format!(
        "\"publicSignals\":{}",
        serde_json::to_string(&ProofJson::from_proof(p).public_signals).unwrap()
    )
}

struct Body {
    info: RelayerInfo,
    quote: WithdrawQuote,
    note_data: Vec<NoteData>,
    proved: TransactInputs,
    proof: Groth16Proof,
    sdk_proof: Groth16Proof,
    signed: SignedRegistration,
}

fn body_case(v: &Value) -> Body {
    let c = &v["body"];
    let info = info(v);
    let quote = WithdrawQuote::parse(&serde_json::to_vec(&c["response"]).unwrap()).unwrap();
    let note_data: Vec<NoteData> = c["noteData"]
        .as_array()
        .unwrap()
        .iter()
        .map(|nd| NoteData {
            hint: unhex(s(&nd["hint"])).try_into().unwrap(),
            data: unhex(s(&nd["data"])),
        })
        .collect();
    let sdk_signals: Vec<Fr> = c["publicSignals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| Fr::from_str(s(x)).unwrap())
        .collect();
    let params = TransactParams {
        processor: from_alloy_address(info.relay),
        data: quote.fee_commitment.data.bytes().to_vec(),
    };
    let context = transact_context(&params, &note_data);
    assert_eq!(Field::from(sdk_signals[7]), context);
    let k = keys(v);
    let proved = planned(
        addr(s(&v["owner"])),
        &k,
        quote.amount_out().unwrap(),
        context,
    );
    let signals = proved
        .public_signals()
        .unwrap()
        .iter()
        .map(|f| f.0)
        .collect();
    let deadline: u64 = s(&c["deadline"]).parse().unwrap();
    let signed = SignedRegistration::new(
        policy(v, deadline),
        &unhex(s(&c["walletSignature"])),
        &deployment(v),
    )
    .unwrap();
    Body {
        info,
        quote,
        note_data,
        proved,
        proof: proof_from_decimal(&c["proof"], signals),
        sdk_proof: proof_from_decimal(&c["proof"], sdk_signals),
        signed,
    }
}

fn build(b: &Body, now_ms: u64) -> FlowResult<RegisterAndWithdrawalBody> {
    register_and_withdrawal_body(
        &b.info,
        &b.proof,
        &b.note_data,
        &b.quote.fee_commitment,
        &b.proved,
        &b.signed,
        now_ms,
    )
}

/// The SDK's body through the builder, for a plan of the vector's shape,
/// amount, token and context: the text is the SDK's with only
/// `publicSignals` swapped for the plan's.
#[test]
fn the_relay_body_is_byte_identical_to_the_sdk() {
    let v = sdk();
    let c = &v["body"];
    let b = body_case(&v);
    let body = build(&b, NOW).unwrap();
    let sdk_json = s(&c["json"]);
    assert_eq!(sdk_json.matches(&spelled(&b.sdk_proof)).count(), 1);
    assert_eq!(
        body.to_json(),
        sdk_json.replace(&spelled(&b.sdk_proof), &spelled(&b.proof))
    );
    assert_eq!(b.info.register_and_withdrawal_relay_url(), s(&c["url"]));
    assert_eq!(
        body.to_value()["registration"],
        c["registration"],
        "the registration the SDK posts"
    );
    // What the SDK's request schema refuses cannot be built here: the fields
    // are typed.
    for r in v["rejected"].as_array().unwrap() {
        assert_eq!(s(&r["sdk"]), "reject");
        assert_eq!(r["posted"].as_u64().unwrap(), 0);
    }
}

#[test]
fn a_bundle_that_would_revert_is_never_built() {
    let v = sdk();
    let b = body_case(&v);
    let deadline = b.signed.policy().deadline;
    build(&b, deadline * 1000 - 1).unwrap_err(); // the fee commitment expired first
                                                 // The authorization expired (commitment still live).
    let mut long_quote = body_case(&v);
    long_quote.quote.fee_commitment.expiration = u64::MAX;
    build(&long_quote, deadline * 1000 - 1).unwrap();
    assert!(invalid_message(build(&long_quote, deadline * 1000)).contains("expired"));

    // A registration for other keys or another account than the proof's.
    let d = deployment(&v);
    let p = *b.signed.policy();
    let sig = b.signed.signature().to_vec();
    let with = |policy: SetAuthPolicy| Body {
        signed: SignedRegistration::new(policy, &sig, &d).unwrap(),
        ..body_case(&v)
    };
    for other in [
        SetAuthPolicy {
            account: addr(BOB),
            ..p
        },
        SetAuthPolicy {
            auth_digest: rnd(1),
            ..p
        },
        SetAuthPolicy {
            nullifying_key_hash: rnd(2),
            ..p
        },
    ] {
        assert!(invalid_message(build(&with(other), NOW))
            .contains("not for the account and keys the proof spends with"));
    }
    // The keys rotated since signing: the digest no longer matches.
    let mut rotated = body_case(&v);
    rotated.proved.revocable_key = keys(&v).with_revocable_key_index(1).revocable_key();
    assert!(build(&rotated, NOW).is_err());

    // Every withdrawal-body check still runs.
    let mut foreign = body_case(&v);
    foreign.proof.public_signals[0] += Fr::from(1u8);
    assert!(invalid_message(build(&foreign, NOW)).contains("nullifier 0"));
    let mut other_data = body_case(&v);
    other_data.note_data[0].hint = [9; 32];
    assert!(invalid_message(build(&other_data, NOW)).contains("context"));
    assert!(matches!(
        build(&b, b.quote.fee_commitment.expiration),
        Err(FlowError::QuoteRejected(_))
    ));
}
