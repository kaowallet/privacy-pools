//! Stealth withdrawal (`v2::flow::stealth`) against the real SDK
//! (`@0xbow/privacy-pools-v2-sdk@1.0.2`, vectors from
//! `validation/differential-v2/flow-vectors/stealth_sdk.ts`): the ERC-5564
//! scheme-1 derivation, the relay-and-announce body and the receipt check.
#![cfg(all(feature = "onchain", feature = "keys-v2"))]

use std::path::Path;
use std::str::FromStr;

use ark_bn254::{Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_groth16::Proof;
use privacy_pools::alloy::primitives::{Address as AlloyAddress, LogData, U256};
use privacy_pools::alloy::rpc::types::Log;
use privacy_pools::alloy::sol_types::SolEvent;
use privacy_pools::v2::abi::IERC5564Announcer;
use privacy_pools::v2::flow::relayer::{ProofJson, RelayerInfo, WithdrawQuote};
use privacy_pools::v2::flow::stealth::*;
use privacy_pools::v2::flow::{FlowError, FlowResult};
use privacy_pools::v2::{
    transact_context, CircuitInputs, NoteData, OutputNote, TransactInput, TransactInputs,
    TransactParams,
};
use privacy_pools::{from_alloy_address, poseidon, Address, Field, Groth16Proof, MerkleProof};
use serde_json::Value;

fn sdk() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/v2/flow/stealth/sdk_vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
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

const NOW: u64 = 1_794_409_376_000;
const ETH: &str = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";
const BOB: &str = "0x2222222222222222222222222222222222222222";

fn derivation(d: &Value) -> (MetaAddress, StealthPayment) {
    let meta = MetaAddress::new(
        &unhex(s(&d["spendingPubKey"])),
        &unhex(s(&d["viewingPubKey"])),
    )
    .unwrap();
    let entropy: [u8; 32] = unhex(s(&d["ephemeralPrivateKey"])).try_into().unwrap();
    (meta, StealthPayment::derive(&meta, &entropy).unwrap())
}

#[test]
fn derivations_are_the_sdks() {
    let v = sdk();
    assert_eq!(v["schemeCanonical"].as_u64().unwrap(), SCHEME_SECP256K1);
    assert_eq!(
        CANONICAL_ANNOUNCER,
        s(&v["announcer"]).parse::<AlloyAddress>().unwrap()
    );
    let cases = v["derivations"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    let mut addresses = Vec::new();
    for d in cases {
        let name = s(&d["name"]);
        let (meta, p) = derivation(d);
        // The SDK's sender derives this address, and its receiver finds it.
        assert_eq!(
            p.stealth_address,
            Address::from_hex(s(&d["stealthAddress"])).unwrap(),
            "{name}"
        );
        assert_eq!(d["scanned"], d["stealthAddress"], "{name}");
        let f = &d["fields"];
        assert_eq!(
            p.ephemeral_pub_key[..],
            unhex(s(&f["ephemeralPubKey"]))[..],
            "{name}"
        );
        assert_eq!(p.metadata()[..], unhex(s(&f["metadata"]))[..], "{name}");
        assert_eq!(
            u64::from(p.view_tag),
            d["announcement"]["viewTag"].as_u64().unwrap()
        );
        // The 66-byte form is the same meta-address.
        let both = [&meta.spending_key()[..], &meta.viewing_key()[..]].concat();
        assert_eq!(MetaAddress::from_bytes(&both).unwrap(), meta);
        addresses.push(p.stealth_address);
    }
    // A fresh ephemeral key gives the same recipient another address.
    assert_eq!(cases[0]["spendingPubKey"], cases[2]["spendingPubKey"]);
    addresses.sort_by_key(|a| a.0);
    addresses.dedup();
    assert_eq!(addresses.len(), 7);
}

#[test]
fn bad_keys_and_entropy_are_refused() {
    let v = sdk();
    let bad = v["badKeys"].as_array().unwrap();
    assert_eq!(bad.len(), 5);
    for c in bad {
        assert_eq!(s(&c["sdk"]), "reject");
        let got = MetaAddress::new(
            &unhex(s(&c["spendingPubKey"])),
            &unhex(s(&c["viewingPubKey"])),
        );
        assert!(matches!(got, Err(FlowError::Invalid(_))), "{c}");
    }
    assert!(invalid_message(MetaAddress::from_bytes(&[2; 65])).contains("66 bytes"));
    let (meta, _) = derivation(&v["derivations"][0]);
    // Not a scalar in 1..n: zero, n itself, all ones.
    let n = unhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    for entropy in [[0u8; 32], n.clone().try_into().unwrap(), [0xff; 32]] {
        assert!(invalid_message(StealthPayment::derive(&meta, &entropy)).contains("draw again"));
    }
    let mut below = n;
    below[31] -= 1;
    StealthPayment::derive(&meta, &below.try_into().unwrap()).unwrap();
}

// --- body --------------------------------------------------------------------------

fn rnd(i: u64) -> Field {
    poseidon(&[Field::from(0x57ea_u64), Field::from(i)]).unwrap()
}

fn stub_merkle(root: Field) -> MerkleProof {
    MerkleProof {
        root,
        leaf: Field::ZERO,
        index: 0,
        siblings: vec![],
    }
}

/// A `1x1` plan with the given public `amountOut` and context; notes, keys
/// and roots are arbitrary and never proven.
fn planned(amount_out: u128, context: Field) -> TransactInputs {
    let eth = Address::from_hex(ETH).unwrap();
    TransactInputs {
        state_root: rnd(1),
        keystore_root: rnd(2),
        asp_root: rnd(3),
        amount_out,
        token_out: eth,
        context,
        owner: Address::from_hex(BOB).unwrap(),
        nullifying_key: rnd(4),
        revocable_key: rnd(5),
        keystore_proof: stub_merkle(rnd(2)),
        token: eth,
        inputs: vec![TransactInput {
            note_secret: rnd(10),
            value: 1,
            label: rnd(6),
            timestamp: 1_760_000_000,
            state_proof: stub_merkle(rnd(1)),
            asp_proof: stub_merkle(rnd(3)),
        }],
        outputs: vec![OutputNote {
            note_address_hash: rnd(20),
            value: 1,
            label: rnd(6),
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
    payment: StealthPayment,
}

fn body_case(v: &Value) -> Body {
    let c = &v["body"];
    let info = RelayerInfo {
        url: "https://relayer.example".into(),
        chain_id: 11_155_111,
        signer: s(&v["signer"]).parse().unwrap(),
        relay: s(&v["relay"]).parse().unwrap(),
    };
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
    let proved = planned(quote.amount_out().unwrap(), context);
    let signals = proved
        .public_signals()
        .unwrap()
        .iter()
        .map(|f| f.0)
        .collect();
    let (_, payment) = derivation(&v["derivations"][c["derivation"].as_u64().unwrap() as usize]);
    Body {
        info,
        quote,
        note_data,
        proved,
        proof: proof_from_decimal(&c["proof"], signals),
        sdk_proof: proof_from_decimal(&c["proof"], sdk_signals),
        payment,
    }
}

fn build(b: &Body, now_ms: u64) -> FlowResult<RelayAndAnnounceBody> {
    relay_and_announce_body(
        &b.info,
        &b.proof,
        &b.note_data,
        &b.quote.fee_commitment,
        &b.proved,
        &b.payment,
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
    assert_eq!(b.info.relay_and_announce_relay_url(), s(&c["url"]));
    assert_eq!(
        body.to_value()["announcement"],
        v["derivations"][0]["fields"]
    );
}

#[test]
fn an_announcement_for_another_address_is_never_built() {
    let v = sdk();
    let b = body_case(&v);
    // A payment the withdrawal does not fund (the contract would revert
    // AnnouncementRecipientMismatch).
    let (_, other) = derivation(&v["derivations"][1]);
    let mismatched = Body {
        payment: other,
        ..body_case(&v)
    };
    assert!(invalid_message(build(&mismatched, NOW)).contains("not the announced stealth address"));
    // Every withdrawal-body check still runs.
    let mut foreign = body_case(&v);
    foreign.proof.public_signals[0] += Fr::from(1u8);
    assert!(invalid_message(build(&foreign, NOW)).contains("nullifier 0"));
    assert!(matches!(
        build(&b, b.quote.fee_commitment.expiration),
        Err(FlowError::QuoteRejected(_))
    ));
}

// --- receipt -----------------------------------------------------------------------

fn announcement_log(emitter: AlloyAddress, e: &IERC5564Announcer::Announcement) -> Log {
    Log {
        inner: privacy_pools::alloy::primitives::Log {
            address: emitter,
            data: LogData::new_unchecked(
                vec![
                    IERC5564Announcer::Announcement::SIGNATURE_HASH,
                    e.schemeId.into(),
                    e.stealthAddress.into_word(),
                    e.caller.into_word(),
                ],
                e.encode_data().into(),
            ),
        },
        ..Default::default()
    }
}

#[test]
fn the_receipt_must_carry_the_announcement() {
    let v = sdk();
    let (_, p) = derivation(&v["derivations"][0]);
    let (_, other) = derivation(&v["derivations"][1]);
    let relay: AlloyAddress = s(&v["relay"]).parse().unwrap();
    let event = |p: &StealthPayment| IERC5564Announcer::Announcement {
        schemeId: U256::from(1),
        stealthAddress: AlloyAddress::from(p.stealth_address.0),
        caller: relay,
        ephemeralPubKey: p.ephemeral_pub_key.to_vec().into(),
        metadata: p.metadata().to_vec().into(),
    };
    let verify = |logs: &[Log]| verify_announced(logs, &p, relay, CANONICAL_ANNOUNCER);
    let good = announcement_log(CANONICAL_ANNOUNCER, &event(&p));
    verify(std::slice::from_ref(&good)).unwrap();
    // Other payments' announcements in the same receipt do not matter.
    verify(&[
        announcement_log(CANONICAL_ANNOUNCER, &event(&other)),
        good.clone(),
    ])
    .unwrap();

    assert!(invalid_message(verify(&[])).contains("0 announcements"));
    assert!(invalid_message(verify(&[good.clone(), good.clone()])).contains("2 announcements"));
    let mut removed = good.clone();
    removed.removed = true;
    assert!(verify(&[removed]).is_err());
    // From another announcer, or for another address only.
    assert!(verify(&[announcement_log(relay, &event(&p))]).is_err());
    assert!(verify(&[announcement_log(CANONICAL_ANNOUNCER, &event(&other))]).is_err());

    type Change = fn(&mut IERC5564Announcer::Announcement);
    let changes: [(&str, Change); 4] = [
        ("scheme", |e| e.schemeId = U256::from(0xfffe)),
        ("not the relay", |e| e.caller = BOB.parse().unwrap()),
        ("ephemeral key", |e| e.ephemeralPubKey = vec![2; 33].into()),
        ("view tag", |e| e.metadata = vec![0, 0].into()),
    ];
    for (what, change) in changes {
        let mut e = event(&p);
        change(&mut e);
        let m = invalid_message(verify(&[announcement_log(CANONICAL_ANNOUNCER, &e)]));
        assert!(m.contains(what), "{what}: {m}");
    }
}

/// Poll a future on this thread (the mocked transport never waits on I/O).
fn block_on<F: std::future::Future>(f: F) -> F::Output {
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
    let mut f = std::pin::pin!(f);
    loop {
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::park(),
        }
    }
}

#[test]
fn syncer_reads_the_relays_announcer() {
    use privacy_pools::alloy::providers::{mock::Asserter, ProviderBuilder};
    use privacy_pools::v2::{Deployment, Syncer};
    let relay: AlloyAddress = s(&sdk()["relay"]).parse().unwrap();
    let syncer = Syncer::new(Deployment::SEPOLIA);
    let asserter = Asserter::new();
    asserter.push_success(&format!(
        "0x{}",
        hex::encode(CANONICAL_ANNOUNCER.into_word())
    ));
    let provider = ProviderBuilder::new().connect_mocked_client(asserter);
    assert_eq!(
        block_on(syncer.relay_announcer(&provider, relay)).unwrap(),
        CANONICAL_ANNOUNCER
    );
    // A relay without the entry point: an error, not a default.
    let asserter = Asserter::new();
    asserter.push_failure_msg("execution reverted");
    let provider = ProviderBuilder::new().connect_mocked_client(asserter);
    assert!(block_on(syncer.relay_announcer(&provider, relay)).is_err());
}
