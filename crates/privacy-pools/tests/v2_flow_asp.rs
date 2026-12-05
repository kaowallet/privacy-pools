//! `v2::flow::asp`: strict ASP leaf parsing, the root-verified association
//! set, label membership and proofs, the ASP service's request shapes, and
//! the optional IPFS path — against the real SDK's verdicts
//! (`tests/fixtures/v2/flow/asp/`, each file names its source) and the saved
//! live Sepolia v9 set.
#![cfg(all(feature = "onchain", feature = "keys-v2"))]

use std::time::Instant;

use privacy_pools::v2::flow::asp::{
    parse_label_status, parse_leaf, parse_leaves, parse_public_key, parse_registry_cid,
    verify_ipfs_leaves, AspService, AssociationSet, LabelStatus, CODEC_JSON, CODEC_RAW,
    MAX_ASSOCIATION_SET_LEAVES, MAX_LEAVES_BODY_BYTES,
};
use privacy_pools::v2::flow::FlowError;
use privacy_pools::v2::{note, Deployment, ASP_MAX_DEPTH};
use privacy_pools::{Field, LeanImt};
use proptest::prelude::*;
use serde_json::Value;
use sha2::{Digest, Sha256};

const P: &str = "21888242871839275222246405745257275088548364400416034343698204186575808495617";

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/v2/flow/asp/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn json_fixture(name: &str) -> Value {
    serde_json::from_slice(&fixture(name)).unwrap()
}

fn dec(s: &str) -> Field {
    Field::from_decimal(s).unwrap()
}

fn dec_list(v: &Value) -> Vec<Field> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| dec(x.as_str().unwrap()))
        .collect()
}

fn hexf(s: &str) -> Field {
    Field::from_hex(s).unwrap()
}

/// `{"leaves":["…",…]}` exactly as the live ASP serializes it.
fn render_body(leaves: &[Field]) -> Vec<u8> {
    let mut s = String::from("{\"leaves\":[");
    for (i, l) in leaves.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push('"');
        s.push_str(&l.to_decimal());
        s.push('"');
    }
    s.push_str("]}");
    s.into_bytes()
}

/// The saved live Sepolia v9 set: leaves (served order) and its metadata.
fn live_set() -> (Vec<Field>, Value) {
    let bin = fixture("sepolia_v9_leaves.bin");
    assert_eq!(bin.len() % 32, 0);
    let leaves = bin.chunks(32).map(Field::from_bytes_be).collect();
    (leaves, json_fixture("sepolia_v9_set.json"))
}

fn is_invalid<T: std::fmt::Debug>(r: Result<T, FlowError>) -> String {
    match r {
        Err(FlowError::Invalid(m)) => m,
        other => panic!("expected FlowError::Invalid, got {other:?}"),
    }
}

fn is_mismatch<T: std::fmt::Debug>(r: Result<T, FlowError>) -> String {
    match r {
        Err(FlowError::Crate(privacy_pools::Error::Chain(m))) => {
            assert!(m.contains("root mismatch"), "{m}");
            m
        }
        other => panic!("expected a root mismatch, got {other:?}"),
    }
}

// --- the live Sepolia v9 set ---------------------------------------------------------

#[test]
fn live_sepolia_set_parses_and_verifies_against_the_onchain_root() {
    let (leaves, meta) = live_set();
    assert_eq!(leaves.len() as u64, meta["count"].as_u64().unwrap());

    // The re-rendered body is byte-for-byte the served one.
    let body = render_body(&leaves);
    assert_eq!(body.len() as u64, meta["servedBodyBytes"].as_u64().unwrap());
    assert_eq!(
        hex::encode(Sha256::digest(&body)),
        meta["servedBodySha256"].as_str().unwrap()
    );

    let parsed = parse_leaves(&body).unwrap();
    assert_eq!(parsed, leaves);

    let root = dec(meta["onchainLatestASPRoot"].as_str().unwrap());
    assert_eq!(dec(meta["sdkRoot"].as_str().unwrap()), root);
    let t = Instant::now();
    let set = AssociationSet::verify(parsed, root).unwrap();
    eprintln!(
        "live set: {} leaves built and verified in {:?}",
        set.len(),
        t.elapsed()
    );
    assert_eq!(set.root(), root);
    assert_eq!(set.tree().root(), Some(root));
    assert_eq!(set.len(), leaves.len());
    assert!(!set.is_empty());
    assert_eq!(set.leaves(), leaves.as_slice());
    assert!(meta["sdkVerdict"]
        .as_str()
        .unwrap()
        .contains(&leaves.len().to_string()));

    // Every served leaf is found at its own position (they are distinct).
    for (i, &leaf) in leaves.iter().enumerate().step_by(997) {
        assert!(set.contains_leaf(leaf));
        let proof = set.tree().generate_proof(i).unwrap();
        assert_eq!(proof.root, root);
    }

    // Served order is significant and never re-sorted.
    let mut reversed = leaves.clone();
    reversed.reverse();
    let built = AssociationSet::build(reversed).unwrap();
    assert_eq!(
        built.rebuilt_root(),
        Some(dec(meta["reversedOrderRoot"].as_str().unwrap()))
    );
    assert!(!built.matches(root));
    is_mismatch(built.verify(root));

    // A different on-chain root (the one that superseded it) is rejected.
    is_mismatch(AssociationSet::verify(
        leaves.clone(),
        dec("21015671581318437363121179664705699248728364259876365901951683979474425693478"),
    ));
}

#[test]
fn mismatch_retry_reuses_the_build() {
    // asp.md §4.2 A.4: on a mismatch the wallet re-reads latestASPRoot once and
    // retries against the same build.
    let (leaves, meta) = live_set();
    let root = dec(meta["onchainLatestASPRoot"].as_str().unwrap());
    let stale =
        dec("21015671581318437363121179664705699248728364259876365901951683979474425693478");
    let built = AssociationSet::build(leaves).unwrap();
    assert_eq!(built.len(), 27_930);
    assert!(!built.is_empty());
    assert!(!built.matches(stale));
    assert!(built.matches(root));
    assert_eq!(built.verify(root).unwrap().root(), root);
}

#[test]
fn live_ragequit_labels_membership_matches_the_sdk() {
    // Real labels from the 291 Sepolia v9 Ragequit events, against the saved
    // set: the crate's P(label) lookup agrees with the SDK's, label by label.
    let (leaves, meta) = live_set();
    let set = AssociationSet::verify(leaves, dec(meta["onchainLatestASPRoot"].as_str().unwrap()))
        .unwrap();
    let fx = json_fixture("sepolia_v9_ragequit_labels.json");
    let labels = dec_list(&fx["labels"]);
    let sdk: Vec<bool> = fx["sdkLabelHashInSet"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b.as_bool().unwrap())
        .collect();
    assert_eq!(labels.len(), 291);
    let mut approved = 0;
    for (label, sdk_in) in labels.iter().zip(&sdk) {
        let ours = set.contains_label(*label).unwrap();
        assert_eq!(ours, *sdk_in, "label {}", label.to_decimal());
        assert_eq!(ours, set.require_label(*label).is_ok());
        assert_eq!(ours, set.proof_for_label(*label).unwrap().is_some());
        if ours {
            approved += 1;
            let proof = set.proof_for_label(*label).unwrap().unwrap();
            assert_eq!(proof.leaf, note::asp_leaf(*label).unwrap());
            assert_eq!(proof.root, set.root());
            assert!(proof.depth() <= ASP_MAX_DEPTH);
            assert_eq!(
                privacy_pools::v2::binary_merkle_root(proof.leaf, proof.index, &proof.siblings)
                    .unwrap(),
                set.root()
            );
        } else {
            match set.require_label(*label) {
                Err(FlowError::LabelNotApproved { label: l }) => assert_eq!(l, *label),
                other => panic!("{other:?}"),
            }
        }
    }
    assert_eq!(approved, 289);
    // A label hash is not a label: looking up the leaf as a label misses.
    assert!(!set.contains_label(set.leaves()[0]).unwrap());
}

#[test]
fn level_wise_build_equals_per_insert() {
    // C-d / V10: the batch build gives the same tree as zk-kit insertMany.
    let (leaves, _) = live_set();
    for n in [1usize, 2, 3, 4, 5, 7, 8, 9, 1023, 1024, 1025, 4097] {
        let slice = &leaves[..n];
        let batch = LeanImt::from_leaves(slice).unwrap();
        let mut one_by_one = LeanImt::new();
        one_by_one.insert_many(slice).unwrap();
        assert_eq!(batch.root(), one_by_one.root(), "n = {n}");
        let set = AssociationSet::build(slice.to_vec()).unwrap();
        assert_eq!(set.rebuilt_root(), one_by_one.root());
        for i in [0, n / 2, n - 1] {
            assert_eq!(
                batch.generate_proof(i).unwrap(),
                one_by_one.generate_proof(i).unwrap()
            );
        }
    }
}

// --- strict parsing vs the SDK -------------------------------------------------------

#[test]
fn leaf_spellings_kao_rejects_everything_the_sdk_rejects() {
    let v = json_fixture("sdk_vectors.json");
    let mut accepted = vec![];
    for case in v["leafSpellings"].as_array().unwrap() {
        let input = &case["input"];
        let body = format!("{{\"leaves\":[{input}]}}");
        let ours = parse_leaves(body.as_bytes());
        let sdk = &case["aspClient"];
        if sdk.get("error").is_some() {
            assert!(ours.is_err(), "SDK rejects {input}, Kao must too");
        }
        if let Ok(fields) = &ours {
            assert_eq!(fields.len(), 1);
            assert_eq!(fields[0], hexf(sdk.as_str().unwrap()), "{input}");
            accepted.push(input.as_str().unwrap().to_string());
        }
    }
    // Only the canonical spellings: decimal and 0x-hex below p (p - 1 is the
    // largest; p, p + 5 are refused).
    assert_eq!(
        accepted,
        vec![
            "123",
            "0x7b",
            "21888242871839275222246405745257275088548364400416034343698204186575808495616"
        ],
        "every other spelling the SDK takes is a documented strictness divergence"
    );
}

#[test]
fn leaves_bodies_kao_rejects_everything_the_sdk_rejects() {
    let v = json_fixture("sdk_schemas.json");
    let root = dec(v["leavesChainRoot"].as_str().unwrap());
    let mut kao_ok = vec![];
    for case in v["leaves"].as_array().unwrap() {
        let body = case["body"].as_str().unwrap();
        let ours = parse_leaves(body.as_bytes()).and_then(|l| AssociationSet::verify(l, root));
        match (&case["sdk"]["ok"], &ours) {
            (Value::Null, Ok(_)) => panic!("SDK rejects {body:?}, Kao accepted it"),
            (expected, Ok(set)) => {
                assert_eq!(set.leaves(), dec_list(expected).as_slice(), "{body}");
                kao_ok.push(body.to_string());
            }
            (_, Err(_)) => {}
        }
    }
    assert_eq!(
        kao_ok,
        vec![
            r#"{"leaves":["1","2","3"]}"#,
            r#" { "leaves" : [ "1" , "2" , "3" ] } "#,
            r#"{"leaves":["0x1","0x02","0x0000000000000000000000000000000000000000000000000000000000000003"]}"#,
            r#"{"leaves":["1","2","3"],"root":"x","count":3}"#,
        ],
        "the SDK also accepts a duplicate `leaves` key, numbers, non-canonical spellings and \
         values >= p (documented divergences)"
    );
}

#[test]
fn parse_leaves_strictness() {
    let ok = |body: &str| parse_leaves(body.as_bytes()).unwrap();
    assert_eq!(ok(r#"{"leaves":[]}"#), Vec::<Field>::new());
    assert_eq!(ok(r#"{"leaves":["0"]}"#), vec![Field::ZERO]);
    assert_eq!(ok(r#"{"leaves":["0x0"]}"#), vec![Field::ZERO]);
    assert_eq!(ok(r#"{"leaves":["12"]}"#), vec![Field::from(12u64)]);
    let p_minus_1 = "21888242871839275222246405745257275088548364400416034343698204186575808495616";
    assert_eq!(
        ok(&format!(r#"{{"leaves":["{p_minus_1}"]}}"#))[0].to_decimal(),
        p_minus_1
    );
    assert_eq!(
        ok(r#"{"leaves":["0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000"]}"#)
            [0]
        .to_decimal(),
        p_minus_1
    );
    assert_eq!(
        ok(r#"{"leaves":["0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000000"]}"#)
            [0]
        .to_decimal(),
        p_minus_1,
        "hex digits in either case"
    );

    for bad in [
        r#"{"leaves":["-1"]}"#,
        r#"{"leaves":[""]}"#,
        r#"{"leaves":[" 1"]}"#,
        r#"{"leaves":["1 "]}"#,
        r#"{"leaves":["+1"]}"#,
        r#"{"leaves":["01"]}"#,
        r#"{"leaves":["00"]}"#,
        r#"{"leaves":["0b1"]}"#,
        r#"{"leaves":["0o7"]}"#,
        r#"{"leaves":["0X1"]}"#,
        r#"{"leaves":["0x"]}"#,
        r#"{"leaves":["0xg"]}"#,
        r#"{"leaves":["1e3"]}"#,
        r#"{"leaves":["1.0"]}"#,
        r#"{"leaves":["٣"]}"#,
        r#"{"leaves":[1]}"#,
        r#"{"leaves":[1.0]}"#,
        r#"{"leaves":[null]}"#,
        r#"{"leaves":[true]}"#,
        r#"{"leaves":[["1"]]}"#,
        r#"{"leaves":[{"v":"1"}]}"#,
        r#"{"leaves":"1"}"#,
        r#"{"leaves":null}"#,
        r#"{"leaves":["1"],"leaves":["1"]}"#,
        r#"{"leaf":["1"]}"#,
        r#"{}"#,
        r#"[]"#,
        r#"["1"]"#,
        r#""leaves""#,
        r#"null"#,
        r#"{"leaves":["1"]} {}"#,
        r#"{"leaves":["1"]"#,
        r#"{"leaves":["1",]}"#,
        "",
    ] {
        is_invalid(parse_leaves(bad.as_bytes()));
    }
    // p, p + 5 and 2^256 - 1 are rejected, never reduced.
    for v in [
        P.to_string(),
        "21888242871839275222246405745257275088548364400416034343698204186575808495622".into(),
        "115792089237316195423570985008687907853269984665640564039457584007913129639935".into(),
        "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001".into(),
        "0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001".into(),
        format!("0x{}", "f".repeat(64)),
        format!("0x0{}", "1".repeat(64)),
        "9".repeat(78),
    ] {
        let m = is_invalid(parse_leaves(format!(r#"{{"leaves":["{v}"]}}"#).as_bytes()));
        assert!(m.contains("leaf 0"), "{m}");
    }
    // Unknown keys (any JSON) are ignored; whitespace is fine.
    assert_eq!(
        ok("{\"meta\":{\"a\":[1,{\"b\":null}]},\n \"leaves\" :\t[\"7\" ] , \"x\":1}"),
        vec![Field::from(7u64)]
    );
    // The error names the offending element.
    let m = is_invalid(parse_leaves(br#"{"leaves":["1","2","x"]}"#));
    assert!(m.contains("leaf 2"), "{m}");
    // Single-leaf parser.
    assert_eq!(parse_leaf("0x7b").unwrap(), Field::from(123u64));
    is_invalid(parse_leaf("0123"));
}

#[test]
fn leaf_count_is_capped_without_parsing_the_extra_leaf() {
    // Exactly 2^18 leaves parse.
    let mut body = String::from("{\"leaves\":[");
    for i in 0..MAX_ASSOCIATION_SET_LEAVES {
        if i > 0 {
            body.push(',');
        }
        body.push_str("\"0\"");
    }
    let exact = format!("{body}]}}");
    assert_eq!(
        parse_leaves(exact.as_bytes()).unwrap().len(),
        MAX_ASSOCIATION_SET_LEAVES
    );
    // One more is refused by count, before the extra element is parsed as a
    // leaf (it is malformed, and the error does not mention it).
    let over = format!("{body},\"not a leaf\"]}}");
    let m = is_invalid(parse_leaves(over.as_bytes()));
    assert!(m.contains("more than 262144 leaves"), "{m}");
    assert!(!m.contains("not a leaf"), "{m}");
    // build() refuses more than 2^18 too (the SDK's tooManyLeaves vector).
    let v = json_fixture("sdk_vectors.json");
    assert_eq!(
        v["rootCheck"]["tooManyLeaves"]["n"].as_u64().unwrap() as usize,
        MAX_ASSOCIATION_SET_LEAVES + 1
    );
    is_invalid(AssociationSet::build(vec![
        Field::ZERO;
        MAX_ASSOCIATION_SET_LEAVES + 1
    ]));
}

#[test]
fn body_size_is_capped_before_parsing() {
    let mut body = vec![b' '; MAX_LEAVES_BODY_BYTES + 1];
    body[0] = b'{';
    let m = is_invalid(parse_leaves(&body));
    assert!(m.contains("bytes"), "{m}");
}

// --- root check vectors (asp.md §3.3) -------------------------------------------------

#[test]
fn root_check_vectors() {
    let v = json_fixture("sdk_vectors.json");
    let rc = &v["rootCheck"];
    let leaves = |xs: &Value| dec_list(xs);
    let good = dec(rc["goodRoot"].as_str().unwrap());

    // match
    let set = AssociationSet::verify(leaves(&rc["match"]["leaves"]), good).unwrap();
    assert_eq!(set.len(), 3);
    // mismatch against 0x3e7, reported with both roots
    let m = is_mismatch(AssociationSet::verify(
        leaves(&rc["match"]["leaves"]),
        Field::from(0x3e7u64),
    ));
    assert!(m.contains("999") && m.contains("over 3 leaves"), "{m}");
    // reordered: rejected (and the SDK's message names the reordered root)
    let mut rev = leaves(&rc["match"]["leaves"]);
    rev.reverse();
    let built = AssociationSet::build(rev).unwrap();
    let sdk_msg = rc["reordered"]["error"].as_str().unwrap();
    let got_hex = sdk_msg
        .split("got ")
        .nth(1)
        .unwrap()
        .split(' ')
        .next()
        .unwrap();
    assert_eq!(built.rebuilt_root(), Some(hexf(got_hex)));
    is_mismatch(built.verify(good));
    // empty vs a non-zero root: rejected
    is_mismatch(AssociationSet::verify(vec![], good));
    // empty vs a zero root: the SDK accepts 0 leaves; Kao never accepts an
    // empty set (the registry cannot publish root 0) — documented divergence.
    assert_eq!(rc["emptyVsZeroRoot"]["accepted"], 0);
    is_mismatch(AssociationSet::verify(vec![], Field::ZERO));
    // duplicates are kept and part of the root; lookups use the first one
    let dup = leaves(&rc["duplicates"]["accepted"]);
    let set = AssociationSet::verify(dup, dec(rc["duplicates"]["root"].as_str().unwrap())).unwrap();
    assert_eq!(set.len(), 3);
    assert!(set.contains_leaf(Field::from(1u64)));
    // an unreduced leaf (p + 5) hashes like 5 in the SDK; Kao refuses it at parse
    assert_eq!(rc["unreducedLeafRoot"]["equal"], true);
    is_invalid(parse_leaves(
        br#"{"leaves":["21888242871839275222246405745257275088548364400416034343698204186575808495622"]}"#,
    ));
}

#[test]
fn proofs_match_the_sdk() {
    let v = json_fixture("sdk_vectors.json");
    let pv = &v["proofs"];
    let leaves = dec_list(&pv["leaves"]);
    let root = dec(pv["root"].as_str().unwrap());
    let labels = dec_list(&pv["labels"]);
    for (label, leaf) in labels.iter().zip(&leaves) {
        assert_eq!(note::asp_leaf(*label).unwrap(), *leaf);
    }
    let set = AssociationSet::verify(leaves.clone(), root).unwrap();
    for p in pv["proofs"].as_array().unwrap() {
        let label = dec(p["label"].as_str().unwrap());
        let proof = set.proof_for_label(label).unwrap().unwrap();
        assert_eq!(
            set.position_of_label(label).unwrap(),
            Some(p["leafPosition"].as_u64().unwrap() as usize)
        );
        assert_eq!(proof.leaf, dec(p["labelHash"].as_str().unwrap()));
        assert_eq!(proof.index, p["index"].as_u64().unwrap());
        assert_eq!(proof.depth() as u64, p["depth"].as_u64().unwrap());
        assert_eq!(proof.siblings, dec_list(&p["siblings"]));
        assert_eq!(proof.root, dec(p["root"].as_str().unwrap()));
        // zero-padded to the circuit's 18, like MerkleService.padSiblings
        let mut padded = proof.siblings.clone();
        padded.resize(ASP_MAX_DEPTH, Field::ZERO);
        assert_eq!(padded, dec_list(&p["paddedSiblings"]));
    }
    // duplicate leaf -> first occurrence (zk-kit indexOf)
    let dup = vec![leaves[0], leaves[1], leaves[0]];
    let dup_root = LeanImt::from_leaves(&dup).unwrap().root().unwrap();
    let set = AssociationSet::verify(dup, dup_root).unwrap();
    assert_eq!(set.position_of_label(labels[0]).unwrap(), Some(0));
    assert_eq!(
        set.proof_for_label(labels[0]).unwrap().unwrap().index,
        pv["duplicateFirstIndex"].as_u64().unwrap()
    );
    // not in the set (the SDK's LabelNotInSet) -> None / LabelNotApproved
    let set = AssociationSet::verify(leaves, root).unwrap();
    let missing = Field::from(66u64);
    assert!(pv["notInSet"]
        .as_str()
        .unwrap()
        .contains(&hex::encode(note::asp_leaf(missing).unwrap().to_bytes_be())));
    assert_eq!(set.proof_for_label(missing).unwrap(), None);
    assert_eq!(set.position_of_label(missing).unwrap(), None);
    assert!(matches!(
        set.require_label(missing),
        Err(FlowError::LabelNotApproved { label }) if label == missing
    ));
}

// --- the ASP service ----------------------------------------------------------------

#[test]
fn service_urls_match_the_sdk() {
    let v = json_fixture("sdk_schemas.json");
    for u in v["urls"].as_array().unwrap() {
        let base = u["base"].as_str().unwrap();
        let svc = AspService::new(base, &Deployment::SEPOLIA).unwrap();
        assert_eq!(svc.leaves_url(), u["leaves"].as_str().unwrap(), "{base}");
        assert_eq!(svc.public_key_url(), u["publicKey"].as_str().unwrap());
        // no-store on the leaves read only
        assert_eq!(u["leavesOptions"]["cache"], "no-store");
        assert!(u["publicKeyOptions"].is_null());
        assert!(!svc.base_url.ends_with('/'));
        assert_eq!(svc.chain_id, 11_155_111);
        assert_eq!(svc.entrypoint, Deployment::SEPOLIA.entrypoint);
        assert_eq!(svc.public_key, None);
    }
    // The spec's SDK wire vector.
    let w = json_fixture("sdk_vectors.json");
    let svc = AspService::new("https://asp.example/", &Deployment::SEPOLIA).unwrap();
    assert_eq!(
        svc.leaves_url(),
        w["wire"]["calls"][1]["url"].as_str().unwrap()
    );
    assert_eq!(
        svc.public_key_url(),
        w["wire"]["calls"][3]["url"].as_str().unwrap()
    );
    // The label-status URL is keyed by P(label) in decimal (opt-in only).
    let label = Field::from(0xffu64);
    assert_eq!(
        svc.label_status_url(label).unwrap(),
        format!(
            "https://asp.example/labels/{}/status",
            note::asp_leaf(label).unwrap().to_decimal()
        )
    );
}

/// The transport headers the wallet's HTTP client owns (the rustdoc of
/// `AspService::leaves_request_headers`).
const TRANSPORT_HEADERS: [&str; 4] = ["host", "connection", "user-agent", "accept-encoding"];

#[test]
fn request_headers_match_the_node_sdk_profile() {
    let v = json_fixture("sdk_vectors.json");
    let seen = &v["nodeHeaders"]["seen"];
    assert_eq!(
        seen[0]["url"].as_str().unwrap().split('?').next(),
        Some("/association-set/leaves")
    );
    assert_eq!(seen[1]["url"], "/public-key");
    let node_leaves = &seen[0]["headers"];
    let node_pk = &seen[1]["headers"];
    // Both directions and the order: Kao's list is exactly Node's
    // application-level headers. serde_json sorts object keys, so the wire
    // order comes from the fixture text (recorded in arrival order).
    let raw = String::from_utf8(fixture("sdk_vectors.json")).unwrap();
    let seen_at = raw.find("\"nodeHeaders\"").unwrap();
    for (i, ours) in [
        AspService::leaves_request_headers(),
        AspService::public_key_request_headers(),
    ]
    .iter()
    .enumerate()
    {
        let url = seen[i]["url"].as_str().unwrap();
        let start = seen_at + raw[seen_at..].find(&format!("\"{url}\"")).unwrap();
        let end = start + raw[start..].find('}').unwrap();
        let mut node: Vec<(usize, &str, &str)> = seen[i]["headers"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|(k, _)| !TRANSPORT_HEADERS.contains(&k.as_str()))
            .map(|(k, val)| {
                let at = raw[start..end].find(&format!("\"{k}\":")).unwrap();
                (at, k.as_str(), val.as_str().unwrap())
            })
            .collect();
        node.sort();
        let node: Vec<(&str, &str)> = node.into_iter().map(|(_, k, val)| (k, val)).collect();
        assert_eq!(ours.to_vec(), node, "{url}");
    }
    for &(k, val) in AspService::leaves_request_headers() {
        assert_eq!(node_leaves[k].as_str(), Some(val), "leaves header {k}");
    }
    for &(k, val) in AspService::public_key_request_headers() {
        assert_eq!(node_pk[k].as_str(), Some(val), "public-key header {k}");
    }
    let has = |h: &[(&str, &str)], name: &str| h.iter().any(|(k, _)| *k == name);
    assert!(has(AspService::leaves_request_headers(), "cache-control"));
    assert!(has(AspService::leaves_request_headers(), "pragma"));
    assert!(!has(
        AspService::public_key_request_headers(),
        "cache-control"
    ));
    assert!(!has(AspService::public_key_request_headers(), "pragma"));
    assert!(node_pk.get("cache-control").is_none());
    // Bun sends content-type too (the SDK's HTTPClient default).
    assert_eq!(
        v["adversarial"]["wire"][0]["headers"]["content-type"],
        "application/json"
    );
}

#[test]
fn service_url_policy() {
    let d = Deployment::SEPOLIA;
    for ok in [
        "https://api-dev.0xbow.io",
        "https://api-dev.0xbow.io/",
        "https://asp.example:8443/api/v2",
        "http://localhost:3000",
        "http://127.0.0.1/",
        "http://[::1]:8080/",
        "http://LOCALHOST",
    ] {
        let svc = AspService::new(ok, &d).unwrap_or_else(|e| panic!("{ok}: {e}"));
        assert!(!svc.base_url.ends_with('/'));
    }
    let custom = AspService::for_pool("https://asp.example/", 1, d.entrypoint).unwrap();
    assert_eq!(
        custom.leaves_url(),
        "https://asp.example/association-set/leaves?chainId=1\
         &entrypoint=0xEB3e3961008952348445513e418ad6F43C23ca9a"
    );
    for bad in [
        "",
        "https://",
        "https:///path",
        "http://asp.example",
        "http://127.0.0.2",
        "http://localhost.evil.com",
        "http://[::2]",
        "ftp://asp.example",
        "asp.example",
        "HTTPS://asp.example",
        "https://asp.example?chainId=1",
        "https://asp.example/#x",
        "https://user:pw@asp.example",
        "https://asp .example",
        "https://asp.example\n",
    ] {
        is_invalid(AspService::new(bad, &d));
    }
}

/// Security SEC-4: the ASP and relayer base URLs now follow one rule
/// (`asp::check_service_url`, shared with `relayer::details_url` /
/// `relayer_info`). Sharing it made it the stricter of the two everywhere:
/// besides plain http to a non-loopback host, a backslash, credentials or an
/// `@` anywhere, and anything but printable ASCII (Unicode format characters,
/// an IDN not in punycode) are refused for both services.
#[test]
fn service_url_rule_is_shared_with_the_relayer() {
    use privacy_pools::v2::flow::relayer::details_url;
    let d = Deployment::SEPOLIA;
    for bad in [
        "http://asp.example",
        "https://asp.example/a\\b",
        "https://asp.example/@x",
        "https://asp\u{e9}.example",
        "https://asp.example/\u{202e}x",
        "https://asp.example/\u{200b}",
        "https://asp.example\t",
    ] {
        is_invalid(AspService::new(bad, &d));
        assert!(details_url(bad, d.chain_id).is_err(), "{bad:?}");
    }
    for ok in [
        "https://asp.example",
        "https://xn--asp-9la.example/v1",
        "http://localhost:3000/",
        "http://[::1]",
    ] {
        AspService::new(ok, &d).unwrap_or_else(|e| panic!("{ok}: {e}"));
        details_url(ok, d.chain_id).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
}

#[test]
fn public_key_vectors_match_the_sdk() {
    let v = json_fixture("sdk_schemas.json");
    for case in v["publicKey"].as_array().unwrap() {
        let body = case["body"].as_str().unwrap();
        let ours = parse_public_key(body.as_bytes());
        match case["sdk"]["ok"].as_str() {
            Some(hex_key) => {
                let key = ours.unwrap_or_else(|e| panic!("{body}: {e}"));
                assert_eq!(format!("0x{}", hex::encode(key)), hex_key);
            }
            None => {
                is_invalid(ours);
            }
        }
    }
    // The dev ASP's body.
    let bodies = json_fixture("dev_asp_bodies.json");
    let key = parse_public_key(bodies["bodies"]["publicKey"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(
        hex::encode(key),
        "18656ba6d7862cb11d995afe20bf8761edee05ec28aa29bfbcf31ebd19dede71"
    );
    // Pinning.
    let svc = AspService::new("https://api-dev.0xbow.io", &Deployment::SEPOLIA).unwrap();
    is_invalid(svc.pinned_public_key());
    is_invalid(svc.clone().with_public_key([0; 32]));
    let pinned = svc.with_public_key(key).unwrap();
    assert_eq!(pinned.pinned_public_key().unwrap(), &key);
    // A key set directly on the public field is still checked when used.
    let mut raw = pinned.clone();
    raw.public_key = Some([0; 32]);
    is_invalid(raw.pinned_public_key());
    // Oversized bodies are refused before parsing.
    is_invalid(parse_public_key(&vec![b' '; 5000]));
}

#[test]
fn label_status_vectors_match_the_sdk() {
    let v = json_fixture("sdk_schemas.json");
    for case in v["labelStatus"].as_array().unwrap() {
        let body = case["body"].as_str().unwrap();
        let ours = parse_label_status(body.as_bytes());
        match &case["sdk"]["ok"] {
            Value::Null => {
                is_invalid(ours);
            }
            ok => {
                let (status, ts) = ours.unwrap_or_else(|e| panic!("{body}: {e}"));
                assert_eq!(status.as_str(), ok["status"].as_str().unwrap());
                assert_eq!(ts, ok["timestamp"].as_u64());
            }
        }
    }
    let bodies = json_fixture("dev_asp_bodies.json");
    let b = &bodies["bodies"];
    assert_eq!(
        parse_label_status(b["statusApproved"].as_str().unwrap().as_bytes()).unwrap(),
        (LabelStatus::Approved, None)
    );
    assert_eq!(
        parse_label_status(b["statusUnknown"].as_str().unwrap().as_bytes()).unwrap(),
        (LabelStatus::Unknown, None)
    );
    // The 404 body of an unknown route is not a status.
    is_invalid(parse_label_status(
        b["health404"].as_str().unwrap().as_bytes(),
    ));
    // ...and neither is the root body.
    is_invalid(parse_label_status(b["root"].as_str().unwrap().as_bytes()));
}

// --- IPFS ---------------------------------------------------------------------------

#[test]
fn ipfs_cids_kao_accepts_only_file_digest_codecs() {
    let v = json_fixture("sdk_schemas.json");
    let body = v["ipfs"]["body"].as_str().unwrap().as_bytes();
    for case in v["ipfs"]["cids"].as_array().unwrap() {
        let kind = case["kind"].as_str().unwrap();
        let cid_text = case["cid"].as_str().unwrap();
        // The SDK accepts every one of these (its digest check ignores the codec).
        assert_eq!(case["verifyBytesAgainstCID"], "accepted", "{kind}");
        let parsed = parse_registry_cid(cid_text.as_bytes());
        match kind {
            "raw" | "json" => {
                let cid = parsed.unwrap();
                assert_eq!(cid.as_str(), cid_text);
                assert_eq!(
                    cid.codec,
                    if kind == "raw" { CODEC_RAW } else { CODEC_JSON }
                );
                assert_eq!(cid.digest, <[u8; 32]>::from(Sha256::digest(body)));
                let leaves = verify_ipfs_leaves(body, &cid).unwrap();
                assert_eq!(leaves, dec_list(&case["getLeaves"]["ok"]));
                assert_eq!(
                    cid.gateway_url("https://gw.example/ipfs/"),
                    format!("https://gw.example/ipfs/{cid_text}")
                );
                // a tampered body fails the digest (the SDK's CIDDigestMismatch)
                is_invalid(verify_ipfs_leaves(br#"{"leaves":["1","2","4"]}"#, &cid));
            }
            // dag-json / dag-pb / CIDv0 / non-base32: stricter than the SDK.
            _ => {
                is_invalid(parsed);
            }
        }
    }
    assert!(v["ipfs"]["tamperedRaw"]
        .as_str()
        .unwrap()
        .starts_with("CIDDigestMismatch"));

    // The SDK's own vectors: the Sepolia placeholder, and a raw CID over a body
    // with a JSON-number leaf (the SDK's IPFS schema takes numbers; Kao's
    // strict parser does not).
    let s = json_fixture("sdk_vectors.json");
    let ipfs = &s["ipfs"];
    assert!(ipfs["sepoliaCid"]
        .as_str()
        .unwrap()
        .starts_with("InvalidCIDFormat"));
    is_invalid(parse_registry_cid(
        ipfs["sepoliaCidString"].as_str().unwrap().as_bytes(),
    ));
    let cid = parse_registry_cid(ipfs["rawCid"].as_str().unwrap().as_bytes()).unwrap();
    let numeric = br#"{"leaves":["1","0x2",3]}"#;
    assert_eq!(dec_list(&ipfs["ok"]["leaves"]).len(), 3);
    let m = is_invalid(verify_ipfs_leaves(numeric, &cid));
    assert!(m.contains("leaf 2"), "{m}");
    is_invalid(verify_ipfs_leaves(br#"{"leaves":["1","0x2",4]}"#, &cid));
    // Not UTF-8 / empty / garbage.
    is_invalid(parse_registry_cid(&[0xff, 0xfe]));
    is_invalid(parse_registry_cid(b""));
    is_invalid(parse_registry_cid(b"b"));
    is_invalid(parse_registry_cid(b"bafkrei"));
}

// --- property tests -----------------------------------------------------------------

fn arb_field() -> impl Strategy<Value = Field> {
    prop::array::uniform32(any::<u8>()).prop_map(|b| Field::from_bytes_be(&b))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn canonical_spellings_roundtrip(f in arb_field()) {
        prop_assert_eq!(parse_leaf(&f.to_decimal()).unwrap(), f);
        let be = f.to_bytes_be();
        prop_assert_eq!(parse_leaf(&format!("0x{}", hex::encode(be))).unwrap(), f);
        let minimal = hex::encode(be).trim_start_matches('0').to_string();
        let minimal = if minimal.is_empty() { "0".to_string() } else { minimal };
        prop_assert_eq!(parse_leaf(&format!("0x{minimal}")).unwrap(), f);
        // a leading zero, a sign or a space makes it non-canonical
        let d = f.to_decimal();
        let zero_padded = format!("0{d}");
        let plus = format!("+{d}");
        let spaced = format!(" {d}");
        for bad in [zero_padded, plus, spaced] {
            prop_assert!(parse_leaf(&bad).is_err());
        }
    }

    #[test]
    fn arbitrary_bodies_never_panic(body in prop::collection::vec(any::<u8>(), 0..256)) {
        let _ = parse_leaves(&body);
        let _ = parse_public_key(&body);
        let _ = parse_label_status(&body);
        let _ = parse_registry_cid(&body);
    }

    #[test]
    fn served_leaves_roundtrip_through_the_body(leaves in prop::collection::vec(arb_field(), 0..40)) {
        let body = render_body(&leaves);
        prop_assert_eq!(parse_leaves(&body).unwrap(), leaves.clone());
        if let Some(root) = LeanImt::from_leaves(&leaves).unwrap().root() {
            let set = AssociationSet::verify(leaves.clone(), root).unwrap();
            for (i, l) in leaves.iter().enumerate() {
                // first occurrence wins
                let first = leaves.iter().position(|x| x == l).unwrap();
                prop_assert!(first <= i);
                prop_assert!(set.contains_leaf(*l));
            }
        }
    }
}

// --- review findings (adversarial review; each reproduces one finding) ------------------

/// A1 (fixed): the header lists once lacked `accept-language: *` and
/// `sec-fetch-mode: cors`, which the Node SDK's `fetch` sends on every ASP
/// call, so a Kao request matched neither the Node profile nor the Bun one.
/// Every non-transport header Node sends must be in Kao's list with its
/// value, and nothing else.
#[test]
fn review_a1_request_headers_cover_every_node_sdk_header() {
    let v = json_fixture("sdk_vectors.json");
    let seen = &v["nodeHeaders"]["seen"];
    let kao = [
        AspService::leaves_request_headers(),
        AspService::public_key_request_headers(),
    ];
    for (i, ours) in kao.iter().enumerate() {
        let node = seen[i]["headers"].as_object().unwrap();
        for (name, value) in node {
            if TRANSPORT_HEADERS.contains(&name.as_str()) {
                continue;
            }
            assert!(
                ours.iter()
                    .any(|(k, val)| *k == name.as_str() && Some(*val) == value.as_str()),
                "the Node SDK sends `{name}: {value}` on {}, Kao's header list does not",
                seen[i]["url"]
            );
        }
        // And nothing Node does not send.
        for (k, val) in ours.iter() {
            assert_eq!(node.get(*k).and_then(Value::as_str), Some(*val), "{k}");
        }
    }
}

/// Loopback is judged on the exact host: trailing junk after an IPv6 host or
/// a second colon is refused, not read as `[::1]` / `localhost`.
#[test]
fn service_url_host_and_port_are_parsed_exactly() {
    use privacy_pools::v2::flow::relayer::details_url;
    for ok in [
        "http://localhost",
        "http://localhost:8545",
        "http://127.0.0.1:3000/v1",
        "http://[::1]:8080",
        "https://relayer.example.org",
        "https://relayer.example.org:443/base",
    ] {
        assert!(details_url(ok, 1).is_ok(), "{ok}");
    }
    for bad in [
        "http://[::1]evil.com",
        "http://localhost:80:evil",
        "http://localhost:",
        "http://localhost:8o",
        "http://[::1",
        "https://:443",
        "http://relayer.anvil.localhost",
    ] {
        assert!(details_url(bad, 1).is_err(), "{bad}");
    }
}

/// The text of the raw-codec CIDv1 of `body` (sha2-256), as an ASP would
/// publish it in `updateASPRoot(root, cid)`.
fn raw_cid_of(body: &[u8]) -> String {
    let mut bytes = vec![0x01, CODEC_RAW as u8, 0x12, 0x20];
    bytes.extend_from_slice(&Sha256::digest(body));
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::from("b");
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Audit finding: a LeanIMT root does not commit to the leaf count or to
/// leaf-versus-node, so a server can serve inner nodes in place of leaves and
/// still rebuild `latestASPRoot` — the root alone, a whole inner level, or the
/// honest leaves with a right-hand run collapsed. Such a list must verify for
/// what it is (every real leaf in it is in the set) but never prove a label
/// absent.
#[test]
fn a_root_match_does_not_prove_the_list_is_whole() {
    let labels: Vec<Field> = (1..=8u64).map(|i| Field::from(1_000 + i)).collect();
    let leaves: Vec<Field> = labels.iter().map(|l| note::asp_leaf(*l).unwrap()).collect();
    let node = |range: std::ops::Range<usize>| {
        LeanImt::from_leaves(&leaves[range])
            .unwrap()
            .root()
            .unwrap()
    };
    let root = node(0..8);

    let honest = AssociationSet::verify(leaves.clone(), root).unwrap();
    assert!(
        !honest.is_complete(),
        "a root match alone is not completeness"
    );
    for l in &labels {
        assert_eq!(honest.label_approval(*l).unwrap(), Some(true));
    }

    let forged: Vec<(&str, Vec<Field>, usize)> = vec![
        ("the root as the only leaf", vec![root], 0),
        (
            "a whole inner level",
            vec![node(0..2), node(2..4), node(4..6), node(6..8)],
            0,
        ),
        (
            "the last four leaves collapsed into their node",
            [&leaves[..4], &[node(4..8)]].concat(),
            4,
        ),
        (
            "the last two leaves collapsed",
            [&leaves[..6], &[node(6..8)]].concat(),
            6,
        ),
    ];
    for (what, served, kept) in forged {
        let body = render_body(&served);
        let set = AssociationSet::verify(parse_leaves(&body).unwrap(), root)
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(set.root(), root, "{what}");
        assert!(!set.is_complete(), "{what}");
        for (i, l) in labels.iter().enumerate() {
            if i < kept {
                // Real leaves left in the list are still provably in the set,
                // with the proof the honest list gives.
                assert_eq!(set.label_approval(*l).unwrap(), Some(true), "{what}");
                assert_eq!(
                    set.proof_for_label(*l).unwrap(),
                    honest.proof_for_label(*l).unwrap(),
                    "{what}"
                );
            } else {
                // A hidden label is unknown, never "not approved".
                assert!(!set.contains_label(*l).unwrap(), "{what}");
                assert_eq!(set.label_approval(*l).unwrap(), None, "{what}");
            }
        }
    }
}

/// Absence is believed from a list authenticated by the on-chain CID, or one
/// the wallet declares complete — and a CID-bound body cannot be swapped for
/// a collapsed list.
#[test]
fn completeness_comes_from_the_onchain_cid_or_the_wallets_own_trust() {
    let labels: Vec<Field> = (1..=8u64).map(|i| Field::from(2_000 + i)).collect();
    let leaves: Vec<Field> = labels.iter().map(|l| note::asp_leaf(*l).unwrap()).collect();
    let root = LeanImt::from_leaves(&leaves).unwrap().root().unwrap();
    let outsider = Field::from(9_999u64);

    let body = render_body(&leaves);
    let cid = parse_registry_cid(raw_cid_of(&body).as_bytes()).unwrap();
    let set = AssociationSet::verify_ipfs(&body, &cid, root).unwrap();
    assert!(set.is_complete());
    assert_eq!(set.label_approval(labels[0]).unwrap(), Some(true));
    assert_eq!(set.label_approval(outsider).unwrap(), Some(false));

    // The collapsed list rebuilds the root but is not the committed file.
    let collapsed = render_body(&[root]);
    is_invalid(AssociationSet::verify_ipfs(&collapsed, &cid, root));
    // The committed file against another root is a mismatch.
    is_mismatch(AssociationSet::verify_ipfs(&body, &cid, outsider));

    let trusted = AssociationSet::verify(leaves, root).unwrap();
    assert_eq!(trusted.label_approval(outsider).unwrap(), None);
    let trusted = trusted.assume_complete();
    assert!(trusted.is_complete());
    assert_eq!(trusted.label_approval(outsider).unwrap(), Some(false));
}
