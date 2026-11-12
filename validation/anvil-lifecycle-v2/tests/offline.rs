//! Offline: revert decoding, deployed.json, selectors / roles / keys, the mock ASP, and the
//! bare-verifier calldata (no node needed).

use std::collections::BTreeSet;
use std::path::PathBuf;

use alloy::primitives::{address, b256, Address as AlloyAddress, U256};
use alloy::sol_types::{Panic, Revert as ErrorString, SolCall, SolError};
use anvil_lifecycle_v2::actors::Actor;
use anvil_lifecycle_v2::checks::{role, verify_proof_selector, IHarnessAdmin};
use anvil_lifecycle_v2::deployed::Deployed;
use anvil_lifecycle_v2::lifecycle::asp::{MockAsp, MOCK_CID};
use anvil_lifecycle_v2::lifecycle::ops::minimal_len;
use anvil_lifecycle_v2::reverts::{self, decode, name_of, selector, Revert, ERRORS};
use anvil_lifecycle_v2::tier0::VerifierArgs;
use privacy_pools::v2::{abi, asp_ciphertext, note, seal, Circuit, Note, NATIVE_ASSET};
use privacy_pools::{Field, LeanImt};

// --- revert selectors ---------------------------------------------------------------------------

#[test]
fn revert_selectors_match_the_spec() {
    // local-chain.md §4.2 table + its verification (`cast sig` values).
    let pinned = [
        ("PoolVault_InvalidASPRoot", "bc158616"),
        ("ASPRegistry_EmptyAssociationSet", "b89692d7"),
        ("PoolVault_UnknownKeystoreRoot", "67837531"),
        ("PoolVault_UnknownStateRoot", "aece4b7d"),
        ("PoolVault_NullifierAlreadySpent", "66f527f1"),
        ("PoolVault_InvalidProcessor", "bf5488bb"),
        ("PoolVault_ProofContextMismatch", "59dfbba8"),
        ("PoolVault_InvalidOwnerAddress", "7db3fe30"),
        ("Entrypoint_InvalidETHAmount", "add8ac22"),
        ("Keystore_SignatureExpired", "fae4046b"),
        ("Keystore_InvalidSignature", "0ae65d93"),
        ("PoolVault_CommitmentAlreadyUsed", "d5c4014d"),
        ("EnforcedPause", "d93c0665"),
        (
            "TransactVerifierRouter_UnsupportedCircuitConfiguration",
            "1d317139",
        ),
        ("TransferFromFailed", "7939f424"),
    ];
    for (name, sel) in pinned {
        let sig = ERRORS
            .iter()
            .find(|s| s.starts_with(&format!("{name}(")))
            .unwrap();
        assert_eq!(hex::encode(selector(sig)), sel, "{name}");
        assert_eq!(name_of(selector(sig)), Some(name));
    }
    // Every entry is a well-formed signature and the selectors are collision-free.
    let sels: BTreeSet<[u8; 4]> = ERRORS.iter().map(|s| selector(s)).collect();
    assert_eq!(sels.len(), ERRORS.len());
    assert!(ERRORS.iter().all(|s| s.ends_with(')') && s.contains('(')));
    // The crate's own binding agrees.
    assert_eq!(
        abi::IASPRegistry::ASPRegistry_EmptyAssociationSet::SELECTOR,
        selector("ASPRegistry_EmptyAssociationSet()")
    );
}

#[test]
fn revert_decoding() {
    assert_eq!(decode(&[]), Revert::Empty);
    assert_eq!(decode(&[1, 2, 3]), Revert::Malformed(vec![1, 2, 3]));
    assert_eq!(
        decode(&[0xde, 0xad, 0xbe, 0xef]),
        Revert::Unknown([0xde, 0xad, 0xbe, 0xef])
    );
    let msg = ErrorString {
        reason: "nope".into(),
    }
    .abi_encode();
    assert_eq!(decode(&msg), Revert::Message("nope".into()));
    let panic = Panic {
        code: U256::from(0x11),
    }
    .abi_encode();
    assert_eq!(decode(&panic), Revert::Panic(U256::from(0x11)));
    let sel = selector("TransactVerifierRouter_UnsupportedCircuitConfiguration(uint256,uint256)");
    let mut data = sel.to_vec();
    data.extend(U256::from(1).to_be_bytes::<32>());
    data.extend(U256::from(7).to_be_bytes::<32>());
    let r = decode(&data);
    assert_eq!(
        r.name(),
        Some("TransactVerifierRouter_UnsupportedCircuitConfiguration")
    );
    assert!(matches!(&r, Revert::Named { args, .. } if args.len() == 64));
    assert_eq!(
        decode(&selector("EnforcedPause()")).to_string(),
        "EnforcedPause()"
    );
    assert_eq!(reverts::decode(&sel[..2]).name(), None);
}

// --- selectors, keys, roles ---------------------------------------------------------------------

#[test]
fn verifier_selectors_and_keys() {
    // local-chain.md §2.2.
    assert_eq!(hex::encode(verify_proof_selector(4)), "5fe8c13b");
    assert_eq!(hex::encode(verify_proof_selector(7)), "c894e757");
    let transact = [
        "c9219a7a", "c542c93b", "f3bb70f6", "b9c6ea87", "8cbac0fa", "f143a75e", "8d15f88f",
        "f054a9a3", "c82febf5",
    ];
    for (i, sel) in transact.iter().enumerate() {
        assert_eq!(hex::encode(verify_proof_selector(8 + i)), *sel);
    }
    // The live Sepolia router uses the same selector per shape.
    let map = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/sepolia-v9-verifiers/verifiers.txt"),
    )
    .unwrap();
    let mut shapes = 0;
    for line in map.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let circuit = Circuit::from_name(parts[0]).unwrap();
        if let [_, _, sel] = parts[..] {
            assert_eq!(
                sel,
                format!(
                    "0x{}",
                    hex::encode(verify_proof_selector(circuit.num_public()))
                )
            );
            shapes += 1;
        }
    }
    assert_eq!(shapes, 25);
    assert_eq!(
        abi::verifier_key(1, 1),
        b256!("cc69885fda6bcc1a4ace058b4a62bf5e179ea78fd58a1ccd71c22cc9b688792f")
    );
    assert_eq!(
        role("POSTMAN_ROLE"),
        b256!("67bf1f13d02b19255ab652c6b587de65b84296a60f6aee2d0db7817882a1270f")
    );
    assert_eq!(
        role("DEPOSITOR_ROLE"),
        b256!("8f4f2da22e8ac8f11e15f9fc141cddbb5deea8800186560abb6e68c5496619a9")
    );
    assert_eq!(
        hex::encode(IHarnessAdmin::updateASPRootCall::SELECTOR),
        "5bced48c"
    );
}

#[test]
fn verifier_pins_cover_the_27_circuits() {
    let sums = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("verifiers.SHA256SUMS"),
    )
    .unwrap();
    let listed: BTreeSet<String> = sums
        .lines()
        .map(|l| {
            let (hash, path) = l.split_once("  ").unwrap();
            assert_eq!(hash.len(), 64);
            assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
            path.strip_suffix("/groth16_verifier.sol")
                .unwrap()
                .to_string()
        })
        .collect();
    let all: BTreeSet<String> = Circuit::all().map(|c| c.name()).collect();
    assert_eq!(listed, all);
}

// --- deployed.json -------------------------------------------------------------------------------

const DEPLOYED: &str = r#"{
  "chainId": 31337,
  "accessRouter": "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9",
  "keystore": "0x5FC8d32690cc91D4c39d9d3abcBD16989F875707",
  "aspRegistry": "0xa513E6E4b8f2a923D98304ec87F64353C4D5C853",
  "poolVault": "0x851356ae760d987E095750cCeb3bC6014560891C",
  "entrypoint": "0x95401dc811bb5740090279Ba06cfA8fcF6113778",
  "relay": "0x70e0bA845a1A0F2DA3359C97E0285013525FFC49",
  "postman": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
  "mockErc20": "0x0E801D84Fa97b50751Dbf25036d067dCf18858bF",
  "deployBlock": 2
}"#;

#[test]
fn deployed_json_is_strict() {
    let d = Deployed::parse(DEPLOYED).unwrap();
    let dep = d.deployment();
    assert_eq!(
        dep.pool_vault,
        address!("851356ae760d987E095750cCeb3bC6014560891C")
    );
    assert_eq!((dep.chain_id, dep.deploy_block), (31337, 2));
    assert_eq!(dep.keystore, d.keystore);
    assert_eq!(dep.asp_registry, d.asp_registry);
    assert_eq!(dep.entrypoint, d.entrypoint);

    let extra = DEPLOYED.replace("\"deployBlock\"", "\"extra\": 1, \"deployBlock\"");
    assert!(Deployed::parse(&extra).is_err(), "unknown field");
    let zero = DEPLOYED.replace(
        "0x0E801D84Fa97b50751Dbf25036d067dCf18858bF",
        &AlloyAddress::ZERO.to_string(),
    );
    assert!(Deployed::parse(&zero).is_err(), "zero address");
    let dup = DEPLOYED.replace(
        "0x70e0bA845a1A0F2DA3359C97E0285013525FFC49",
        "0x851356ae760d987E095750cCeb3bC6014560891C",
    );
    assert!(Deployed::parse(&dup).is_err(), "relay == poolVault");
    let missing = DEPLOYED.replace("\"chainId\": 31337,", "");
    assert!(Deployed::parse(&missing).is_err(), "missing field");
    assert!(Deployed::parse("not json").is_err());
}

// --- mock ASP ----------------------------------------------------------------------------------

fn asp() -> MockAsp {
    MockAsp::new(Actor::anvil("asp", 5).unwrap().v2_keys().unwrap())
}

#[test]
fn mock_asp_links_ciphertexts_to_deposits() {
    let asp = asp();
    let owner = Actor::anvil("alice", 1).unwrap().addr();
    let token =
        privacy_pools::Address(address!("0E801D84Fa97b50751Dbf25036d067dCf18858bF").into_array());
    for (token, value) in [
        (NATIVE_ASSET, 1u128),
        (NATIVE_ASSET, 10u128.pow(18)),
        (token, u128::MAX),
    ] {
        let (secret, dsecret) = (Field::from(123u64), Field::from(456u64));
        let n = Note::deposit(owner, token, value, secret, dsecret).unwrap();
        let ct = asp_ciphertext(
            n.note_address_hash().unwrap(),
            token,
            value,
            dsecret,
            &asp.public_key(),
            &[7; 32],
            &[9; 24],
        )
        .unwrap();
        let reg = asp.open_registration(&ct).unwrap();
        assert_eq!(
            (reg.label, reg.commitment, reg.token, reg.value),
            (n.label, n.commitment().unwrap(), token, value)
        );
        assert_eq!(ct.len(), 330 + format!("{value:x}").len());
        // Tampered or foreign ciphertexts do not open.
        let mut bad = ct.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(asp.open_registration(&bad).is_err());
        let other = MockAsp::new(Actor::anvil("bob", 4).unwrap().v2_keys().unwrap());
        assert!(other.open_registration(&ct).is_err());
    }
    // Strict plaintext: extra keys, lowercase token ids and non-zero metadata are refused.
    let nah = format!("0x{}", "11".repeat(32));
    let ds = format!("0x{}", "22".repeat(32));
    let ok = format!(
        r#"{{"noteAddressHash":"{nah}","tokenId":"{}","value":"0x1","depositSecret":"{ds}","metadata":"0x0"}}"#,
        NATIVE_ASSET.to_checksum()
    );
    let sealed = |pt: &str| seal(pt.as_bytes(), &asp.public_key(), &[3; 32], &[4; 24]).unwrap();
    assert!(asp.open_registration(&sealed(&ok)).is_ok());
    let extra = ok.replace("}", r#","x":"1"}"#);
    assert!(asp.open_registration(&sealed(&extra)).is_err());
    let lower = ok.replace(
        &NATIVE_ASSET.to_checksum(),
        &NATIVE_ASSET.to_checksum().to_lowercase(),
    );
    assert!(asp.open_registration(&sealed(&lower)).is_err());
    let meta = ok.replace(r#""metadata":"0x0""#, r#""metadata":"0x1""#);
    assert!(asp.open_registration(&sealed(&meta)).is_err());
}

#[test]
fn mock_asp_publishes_the_leanimt_root_of_label_leaves() {
    let mut asp = asp();
    assert!(asp.publish_calldata().is_err(), "an empty set has no root");
    let labels = [Field::from(5u64), Field::from(6u64), Field::from(7u64)];
    for l in labels {
        asp.approve(l).unwrap();
    }
    assert!(asp.approve(labels[0]).is_err());
    let leaves: Vec<Field> = labels.iter().map(|&l| note::asp_leaf(l).unwrap()).collect();
    let (root, data) = asp.publish_calldata().unwrap();
    assert_eq!(Some(root), LeanImt::from_leaves(&leaves).unwrap().root());
    let call = IHarnessAdmin::updateASPRootCall::abi_decode(&data).unwrap();
    assert_eq!(call._aspRoot, privacy_pools::field_to_u256(root));
    assert_eq!(call._ipfsCID.as_ref(), MOCK_CID);
    // The crate's association-set check accepts exactly this root.
    privacy_pools::v2::association_set(&leaves, root).unwrap();
}

// --- bare-verifier calldata ----------------------------------------------------------------------

#[test]
fn verifier_args_match_the_crate_proof_structs() {
    let provers = anvil_lifecycle_v2::proving::Provers::load().unwrap();
    let alice = Actor::anvil("alice", 1).unwrap();
    let proofs = anvil_lifecycle_v2::tier0::synthetic_proofs(&provers, &alice).unwrap();
    assert_eq!(proofs.len(), 3);
    for (circuit, proof) in &proofs {
        let args = VerifierArgs::from_proof(proof).unwrap();
        // The bare call carries the same (swapped) pA/pB/pC the PoolVault calldata does.
        let (a, b, c) = match circuit {
            Circuit::Deposit => {
                let p = abi::deposit_proof(proof).unwrap();
                (p.pA, p.pB, p.pC)
            }
            Circuit::Ragequit => {
                let p = abi::ragequit_proof(proof).unwrap();
                (p.pA, p.pB, p.pC)
            }
            Circuit::Transact { .. } => {
                let p = abi::transact_proof(proof, 1, 1).unwrap();
                (p.pA, p.pB, p.pC)
            }
        };
        assert_eq!((args.a, args.b, args.c), (a, b, c));
        assert_eq!(args.signals.len(), circuit.num_public());
        let cd = args.calldata();
        assert_eq!(cd.len(), 4 + 32 * (8 + circuit.num_public()));
        assert_eq!(cd[..4], verify_proof_selector(circuit.num_public()));
        let un = args.unswapped_b();
        assert_ne!(un.b, args.b);
        assert_eq!(un.unswapped_b(), args);
        // The snarkjs JSON (unswapped) order is what unswapped_b() produces.
        let js = proof.to_snarkjs_json();
        assert_eq!(un.b[0][0].to_string(), js["pi_b"][0][0].as_str().unwrap());
        assert_eq!(un.b[1][1].to_string(), js["pi_b"][1][1].as_str().unwrap());
    }
}

#[test]
fn minimal_value_width() {
    assert_eq!(minimal_len(0), 1);
    assert_eq!(minimal_len(1), 1);
    assert_eq!(minimal_len(0xff), 1);
    assert_eq!(minimal_len(0x100), 2);
    assert_eq!(minimal_len(10u128.pow(18)), 8);
    assert_eq!(minimal_len(u128::MAX), 16);
}

#[test]
fn actors_derive_reproducible_keys() {
    let a = Actor::anvil("alice", 1).unwrap();
    assert_eq!(
        a.address(),
        address!("70997970C51812dc3A010C7d01b50e0d17dc79C8")
    );
    let k1 = a.v2_keys().unwrap();
    let k2 = a.v2_keys().unwrap();
    assert_eq!(k1, k2);
    assert_ne!(k1, Actor::anvil("bob", 4).unwrap().v2_keys().unwrap());
    assert!(Actor::anvil("none", 10).is_err());
}

// --- review findings (adversarial review of the A7 harness) --------------------------------------
//
// Each test reproduces one finding and passes now that it is fixed. Tests that need tools, a
// cache or a node print why they are skipped when that is missing (`cargo test` stays offline):
//   * A7-01: `anvil` + `forge` on PATH and the rendered verifiers (`./verify-onchain.sh` or
//     `./setup.sh` run once); it starts its own anvil.
//   * A7-02, A7-07: `RPC_URL` to a node with the deployed.json stack. lifecycle.sh runs both against
//     its fresh stack after the lifecycle; by hand: `KEEP_ANVIL=1 ANVIL_PORT=28745 ./lifecycle.sh`,
//     then `RPC_URL=http://127.0.0.1:28745 cargo test --release review_`.
//   * A7-04: `./setup.sh` run once (.work/.deps-ok exists); it re-runs setup.sh.

mod review {
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};

    use alloy::primitives::{address, Address as AlloyAddress, B256, U256};
    use alloy::providers::Provider;
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use anvil_lifecycle_v2::actors::Actor;
    use anvil_lifecycle_v2::chain::{CallOutcome, Chain};
    use anvil_lifecycle_v2::checks;
    use anvil_lifecycle_v2::deployed::Deployed;
    use anvil_lifecycle_v2::lifecycle::asp::MockAsp;
    use anvil_lifecycle_v2::lifecycle::ops::{deposit_note_data_len, minimal_len};
    use anvil_lifecycle_v2::proving::Provers;
    use anvil_lifecycle_v2::tier0::{self, call_verifier, VerifierArgs};
    use anvil_lifecycle_v2::vk::BN254_SCALAR_MODULUS;
    use privacy_pools::v2::{
        abi, seal, Circuit, Note, NotePayload, SealEntropy, SetAuthPolicy, ValueWidth, NATIVE_ASSET,
    };
    use privacy_pools::{from_alloy_address, Field};

    fn here() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    /// `RPC_URL` (a node running the deployed.json stack), or `None` (test skipped).
    fn rpc_url(test: &str) -> Option<String> {
        let url = std::env::var("RPC_URL").ok();
        if url.is_none() {
            eprintln!("{test}: skipped (set RPC_URL to a node running the deployed.json stack)");
        }
        url
    }

    /// Whether `tool --version` runs.
    fn on_path(tool: &str) -> bool {
        Command::new(tool)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// A child process killed on drop (a test-local anvil).
    struct Kill(Child);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    async fn local_anvil() -> (Kill, String) {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let guard = Kill(
            Command::new("anvil")
                .args(["--port", &port.to_string(), "--silent"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("anvil on PATH"),
        );
        let rpc = format!("http://127.0.0.1:{port}");
        let probe = Chain::connect(&rpc, &[&Actor::anvil("deployer", 0).unwrap()]).unwrap();
        for _ in 0..100 {
            if probe.head().await.is_ok() {
                return (guard, rpc);
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("anvil did not start");
    }

    /// `forge create` `source` (a Groth16Verifier) on `rpc`; returns its address.
    fn forge_create(project: &Path, file: &str, source: &str, rpc: &str) -> AlloyAddress {
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(
            project.join("foundry.toml"),
            "[profile.default]\nsrc = \"src\"\nout = \"out\"\noptimizer = true\noptimizer_runs = 10000\n",
        )
        .unwrap();
        std::fs::write(project.join("src").join(file), source).unwrap();
        let out = Command::new("forge")
            .current_dir(project)
            .env("FOUNDRY_FFI", "false")
            .args([
                "create",
                &format!("src/{file}:Groth16Verifier"),
                "--rpc-url",
                rpc,
                "--private-key",
                anvil_lifecycle_v2::actors::ANVIL_KEYS[0],
                "--broadcast",
            ])
            .output()
            .expect("forge on PATH");
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let addr = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("Deployed to: "))
            .unwrap_or_else(|| {
                panic!(
                    "forge create failed: {text}{}",
                    String::from_utf8_lossy(&out.stderr)
                )
            });
        addr.parse().unwrap()
    }

    /// A7-01 (major, fixed): Tier 0's former "signal = r" control did not exercise the template's
    /// `checkField` — a verifier WITHOUT `checkField` also returns false for it (`r·IC = 0·IC`
    /// differs from the real signal's term). The malleable input is `s + r`, which such a verifier
    /// ACCEPTS — and PoolVault keys `spentNullifiers` by the raw uint256 with no canonicality
    /// check of its own (PoolVault.sol:170-173, 212-213), so `nullifier + r` is a double spend.
    /// `check_verifier` now sends `s + r` for every signal and rejects such a verifier.
    #[tokio::test]
    async fn review_a7_01_tier0_rejects_a_verifier_without_check_field() {
        let test = "review_a7_01";
        let Some(rendered) = [
            ".work/tier0/src/deposit/groth16_verifier.sol",
            ".work/monorepo/packages/circuits/build/deposit/groth16_verifier.sol",
        ]
        .into_iter()
        .map(|p| here().join(p))
        .find(|p| p.is_file()) else {
            eprintln!("{test}: skipped (run ./verify-onchain.sh or ./setup.sh once: no rendered verifier)");
            return;
        };
        if !on_path("anvil") || !on_path("forge") {
            eprintln!("{test}: skipped (needs anvil and forge on PATH)");
            return;
        }
        let source = std::fs::read_to_string(&rendered).unwrap();
        let check = "                if iszero(lt(v, r)) {\n                    mstore(0, 0)\n                    return(0, 0x20)\n                }";
        assert_eq!(source.matches(check).count(), 1, "template checkField body");
        let no_check = source.replace(check, "                pop(v)");

        let (_anvil, rpc) = local_anvil().await;
        let project = std::env::temp_dir().join(format!("review-a7-01-{}", std::process::id()));
        let real = forge_create(&project, "Real.sol", &source, &rpc);
        let malleable = forge_create(&project, "NoCheck.sol", &no_check, &rpc);
        let _ = std::fs::remove_dir_all(&project);

        let alice = Actor::anvil("alice", 1).unwrap();
        let chain = Chain::connect(&rpc, &[&alice]).unwrap();
        let provers = Provers::load().unwrap();
        let proofs = tier0::synthetic_proofs(&provers, &alice).unwrap();
        let (_, proof) = proofs.iter().find(|(c, _)| *c == Circuit::Deposit).unwrap();
        let good = VerifierArgs::from_proof(proof).unwrap();
        let mut plus_r = good.clone();
        plus_r.signals[0] += BN254_SCALAR_MODULUS;

        // The ceremony verifier rejects s + r; the one without checkField accepts it.
        assert!(!call_verifier(&chain, real, &plus_r).await.unwrap());
        assert!(call_verifier(&chain, malleable, &plus_r).await.unwrap());
        // The real verifier passes the harness's checks (sanity) …
        tier0::check_verifier(&chain, Circuit::Deposit, real, proof)
            .await
            .unwrap();
        // … and so must NOT the malleable one.
        assert!(
            tier0::check_verifier(&chain, Circuit::Deposit, malleable, proof)
                .await
                .is_err(),
            "Tier 0 accepted a verifier without checkField (signal + r is a fresh nullifier)"
        );
    }

    /// A7-02 (minor, fixed): `checks::run` checked roles on `deployed.json`'s `accessRouter`
    /// without anchoring it to the stack: any contract that answers `hasRole` with true passed
    /// "wiring … roles". It now requires `ACCESS_ROUTER()` of PoolVault / Keystore / ASPRegistry /
    /// Entrypoint to be that address (and a stranger to hold no role).
    #[tokio::test]
    async fn review_a7_02_checks_anchor_the_access_router() {
        let Some(rpc) = rpc_url("review_a7_02") else {
            return;
        };
        let d = Deployed::load(&Deployed::default_path()).unwrap();
        let deployer = Actor::anvil("deployer", 0).unwrap();
        let chain = Chain::connect(&rpc, &[&deployer]).unwrap();
        // runtime: mstore(0, 1); return(0, 32) — "true" for every call.
        let fake = address!("000000000000000000000000000000000000dEaD");
        let _: serde_json::Value = chain
            .provider
            .raw_request(
                "anvil_setCode".into(),
                (fake, "0x600160005260206000f3".to_string()),
            )
            .await
            .unwrap();
        let wrong = Deployed {
            access_router: fake,
            ..d
        };
        assert!(
            checks::run(&chain, &wrong, None).await.is_err(),
            "post-deploy checks passed with an access router the stack does not use"
        );
    }

    /// A7-03 (minor, fixed): the documented default invocation `anvil-lifecycle-v2` (no
    /// arguments, `[all]` is optional per main.rs and the usage text) panicked on `args[1..]`.
    #[test]
    fn review_a7_03_cli_without_arguments_does_not_panic() {
        let dir = std::env::temp_dir().join(format!("review-a7-03-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let deployed = dir.join("deployed.json");
        std::fs::write(&deployed, super::DEPLOYED).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_anvil-lifecycle-v2"))
            .env("DEPLOYED", &deployed)
            .env("RPC_URL", "http://127.0.0.1:9") // nothing listens: a clean error is expected
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("panicked") && out.status.code() != Some(101),
            "no-argument run panicked: {stderr}"
        );
    }

    /// Restores a file's bytes on drop.
    struct Restore(PathBuf, Vec<u8>);
    impl Drop for Restore {
        fn drop(&mut self) {
            std::fs::write(&self.0, &self.1).unwrap();
        }
    }

    /// A7-04 (minor, fixed): once `.work/.deps-ok` / `.clone-ok` existed, setup.sh never
    /// re-verified the 7 dependency pins nor the clone's working tree (only `rev-parse HEAD`): a
    /// modified pinned dep or a modified tracked file of the v1.0.2 clone still gave
    /// `[setup] ok`. Every run now re-checks node_modules (NM_TREE) and the clone
    /// (verify_clone.py); added files are refused too.
    #[test]
    fn review_a7_04_setup_rechecks_the_cached_work_tree() {
        let con = here().join(".work/monorepo/packages/contracts");
        if !here().join(".work/.deps-ok").exists() {
            eprintln!("review_a7_04: skipped (run ./setup.sh once first)");
            return;
        }
        let setup_fails = || {
            let status = Command::new(here().join("setup.sh"))
                .current_dir(here())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            !status.success()
        };
        for target in [
            con.join("node_modules/forge-std/README.md"), // pinned by tree hash
            con.join("README.md"),                        // tracked at 1ee57b03
        ] {
            let original = std::fs::read(&target).unwrap();
            let _restore = Restore(target.clone(), original.clone());
            let mut tampered = original;
            tampered.extend_from_slice(b"\ntampered\n");
            std::fs::write(&target, tampered).unwrap();
            assert!(
                setup_fails(),
                "setup.sh accepted a modified {}",
                target.display()
            );
        }
        /// Removes a file on drop.
        struct Remove(PathBuf);
        impl Drop for Remove {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        for added in [
            con.join("src/Extra.sol"), // untracked source forge would compile
            con.join("node_modules/forge-std/src/Extra.sol"), // a file inside a pinned dep
        ] {
            let _remove = Remove(added.clone());
            std::fs::write(&added, "contract Extra {}").unwrap();
            assert!(
                setup_fails(),
                "setup.sh accepted an added {}",
                added.display()
            );
        }
    }

    /// A7-05 (minor, fixed): scripts/tree_hash.py (the only pin of the forge-std and Safe
    /// archives) did not hash symlinks to directories (`os.walk` lists them in `dirs` and does
    /// not follow them), so a directory symlink added to the extracted tree left the pin
    /// unchanged. It now records every symlink, directory and the owner-x bit (and setup.sh
    /// verifies each tarball before it reaches node_modules).
    #[test]
    fn review_a7_05_tree_hash_covers_directory_symlinks() {
        let root = std::env::temp_dir().join(format!("review-a7-05-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let tree = root.join("tree");
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(tree.join("src")).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(tree.join("src/Lib.sol"), "contract Lib {}").unwrap();
        std::fs::write(elsewhere.join("Evil.sol"), "contract Evil {}").unwrap();
        let hash = |dir: &Path| -> String {
            let out = Command::new("python3")
                .arg("-I")
                .arg(here().join("scripts/tree_hash.py"))
                .arg(dir)
                .output()
                .expect("python3");
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap()
        };
        let before = hash(&tree);
        std::os::unix::fs::symlink(&elsewhere, tree.join("lib")).unwrap();
        let after = hash(&tree);
        assert_ne!(
            before, after,
            "adding a directory symlink did not change the tree hash"
        );
        std::fs::remove_file(tree.join("lib")).unwrap();
        assert_eq!(hash(&tree), before, "the hash is a function of the tree");
        std::fs::create_dir(tree.join("empty")).unwrap();
        assert_ne!(
            hash(&tree),
            before,
            "an empty directory is part of the tree"
        );
        std::fs::remove_dir(tree.join("empty")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let lib = tree.join("src/Lib.sol");
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_ne!(hash(&tree), before, "the owner-x bit is part of the tree");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A7-06 (minor, fixed): `MockAsp::open_registration` was documented as strict ("canonical
    /// hex"), but accepted uppercase hex, leading zeros, a `+` sign, any `noteAddressHash` /
    /// `depositSecret` length and values >= p (silently reduced by `Field::from_bytes_be`). The
    /// SDK writes lowercase minimal `value` and 64-digit lowercase hashes (asp.md §3.8), so an
    /// SDK-divergent spelling from the crate (e.g. uppercase, same length) passed the harness.
    #[test]
    fn review_a7_06_mock_asp_rejects_non_canonical_plaintexts() {
        let asp = MockAsp::new(Actor::anvil("asp", 5).unwrap().v2_keys().unwrap());
        let token = NATIVE_ASSET.to_checksum();
        let nah = format!("0x{}", "11".repeat(32));
        let ds = format!("0x{}", "22".repeat(32));
        let nah_plus_p = format!(
            "0x{:064x}",
            U256::from_be_slice(&[0x11; 32]) + BN254_SCALAR_MODULUS
        );
        let pt = |nah: &str, value: &str, ds: &str| {
            format!(
                r#"{{"noteAddressHash":"{nah}","tokenId":"{token}","value":"{value}","depositSecret":"{ds}","metadata":"0x0"}}"#
            )
        };
        let sealed = |p: &str| seal(p.as_bytes(), &asp.public_key(), &[3; 32], &[4; 24]).unwrap();
        assert!(asp
            .open_registration(&sealed(&pt(&nah, "0xde0b6b3a7640000", &ds)))
            .is_ok());
        // The canonical edges are still accepted: value 0x0 and u128::MAX, p - 1, and a hash with
        // hex letters (< p) in lowercase.
        let p_minus_1 = format!("0x{:064x}", BN254_SCALAR_MODULUS - U256::from(1));
        let lettered = format!("0a{}", "bc".repeat(31));
        for (n, v, d) in [
            (nah.as_str(), "0x0", ds.as_str()),
            (&format!("0x{lettered}"), "0x1", &ds),
            (&nah, &format!("0x{:x}", u128::MAX), &ds),
            (&p_minus_1, "0x1", &p_minus_1),
        ] {
            assert!(asp.open_registration(&sealed(&pt(n, v, d))).is_ok(), "{v}");
        }
        for (what, p) in [
            ("uppercase value", pt(&nah, "0xDE0B6B3A7640000", &ds)),
            (
                "value with a leading zero",
                pt(&nah, "0x0de0b6b3a7640000", &ds),
            ),
            ("value with a + sign", pt(&nah, "0x+1", &ds)),
            (
                // (the review's version upper-cased "0x1111…", which has no letters: a no-op)
                "uppercase noteAddressHash",
                pt(&format!("0x{}", lettered.to_uppercase()), "0x1", &ds),
            ),
            ("short noteAddressHash", pt("0x11", "0x1", &ds)),
            (
                "33-byte depositSecret",
                pt(&nah, "0x1", &format!("0x{}", "22".repeat(33))),
            ),
            ("noteAddressHash + p", pt(&nah_plus_p, "0x1", &ds)),
            (
                "depositSecret = p",
                pt(&nah, "0x1", &format!("0x{BN254_SCALAR_MODULUS:064x}")),
            ),
            ("empty value", pt(&nah, "0x", &ds)),
            ("value without 0x", pt(&nah, "1", &ds)),
            (
                "value of 2^128",
                pt(&nah, &format!("0x1{}", "0".repeat(32)), &ds),
            ),
        ] {
            assert!(
                asp.open_registration(&sealed(&p)).is_err(),
                "{what} accepted: {p}"
            );
        }
    }

    /// A7-07 (minor, fixed; demonstrating): `Keystore_SignatureExpired` and relayed registration
    /// were never run, although the crate's existing `SetAuthPolicy::digest` and
    /// `abi::set_auth_policy_with_sig_calldata` work on this stack, and the local v1.0.2 Keystore
    /// is the only place they can be validated (Sepolia v9's Keystore lacks the selector). The
    /// lifecycle now registers Bob this way (`register_bob_relayed`: expired deadline, wrong
    /// signer, unsigned deadline, replay); this test shows the same on a fresh account by
    /// `eth_call` only.
    #[tokio::test]
    async fn review_a7_07_relayed_registration_and_expired_signature() {
        let Some(rpc) = rpc_url("review_a7_07") else {
            return;
        };
        let d = Deployed::load(&Deployed::default_path()).unwrap();
        let relayer = Actor::anvil("relayer", 2).unwrap();
        // anvil dev account 6 (never registered by the lifecycle)
        let carol = Actor {
            name: "carol",
            signer: "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e"
                .parse::<PrivateKeySigner>()
                .unwrap(),
        };
        let chain = Chain::connect(&rpc, &[&relayer, &carol]).unwrap();
        let keys = carol.v2_keys().unwrap();
        let now = chain
            .block_timestamp(chain.head().await.unwrap())
            .await
            .unwrap();
        let call = |deadline: u64| {
            let policy = SetAuthPolicy {
                keystore: from_alloy_address(d.keystore),
                chain_id: d.chain_id,
                account: carol.addr(),
                auth_digest: keys.auth_digest().unwrap(),
                nullifying_key_hash: keys.nullifying_key_hash().unwrap(),
                deadline,
            };
            let sig = carol
                .signer
                .sign_hash_sync(&B256::from(policy.digest()))
                .unwrap()
                .as_bytes();
            abi::set_auth_policy_with_sig_calldata(&policy, &sig)
        };
        chain
            .expect_revert(
                "setAuthPolicyWithSig with an expired deadline",
                relayer.address(),
                d.keystore,
                call(now - 1),
                U256::ZERO,
                "Keystore_SignatureExpired",
            )
            .await
            .unwrap();
        assert!(matches!(
            chain
                .call(relayer.address(), d.keystore, call(now + 3600), U256::ZERO)
                .await
                .unwrap(),
            CallOutcome::Returned(_)
        ));
    }

    /// A7-08 (nit, fixed): `check_deposit_receipt` skipped the NoteData length check for values
    /// < 0x80, so the 16 tiny deposits of the state-root step were never size-checked. The
    /// expected size is exact there too: RLP writes a single byte < 0x80 without a header, so
    /// `|data| = 164 + k - 1 = 164`; the harness now checks `deposit_note_data_len` for every
    /// deposit.
    #[test]
    fn review_a7_08_small_value_deposit_note_data_size_is_exact() {
        let keys = Actor::anvil("alice", 1).unwrap().v2_keys().unwrap();
        let owner = Actor::anvil("alice", 1).unwrap().addr();
        let entropy = SealEntropy {
            ephemeral_secret: [1; 32],
            nonce: [2; 24],
            hint: [3; 32],
        };
        for value in (1u128..=16).chain([0x7f, 0x80, 0xff, 0x100, 10u128.pow(18)]) {
            let note = Note::deposit(
                owner,
                NATIVE_ASSET,
                value,
                Field::from(9u64),
                Field::from(8u64),
            )
            .unwrap();
            let nd = NotePayload::full(&note)
                .seal(ValueWidth::Minimal, &keys.viewing_public_key(), &entropy)
                .unwrap();
            let expected = 164 + minimal_len(value) - usize::from(value < 0x80);
            assert_eq!(nd.data.len(), expected, "value {value:#x}");
            assert_eq!(deposit_note_data_len(value), expected, "value {value:#x}");
        }
    }
}

// --- the mock ASP's IPFS CIDs ------------------------------------------------------------------

/// `cid_v1_raw` (the harness's own encoder) against IPFS's well-known raw-leaf CIDs, and the
/// crate's `parse_registry_cid` / `verify_ipfs_leaves` against it.
#[test]
fn cid_v1_raw_matches_ipfs_and_the_crate() {
    use anvil_lifecycle_v2::lifecycle::flow_api::{cid_v1_raw, leaves_body};
    use privacy_pools::v2::flow::asp::{parse_registry_cid, verify_ipfs_leaves, CODEC_RAW};
    use sha2::{Digest, Sha256};
    // `ipfs add --cid-version 1 --raw-leaves` of the empty file and of "hello world".
    assert_eq!(
        cid_v1_raw(b""),
        "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
    );
    assert_eq!(
        cid_v1_raw(b"hello world"),
        "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e"
    );
    let leaves = vec![
        privacy_pools::Field::from(7u64),
        privacy_pools::Field::from(11u64),
    ];
    let body = leaves_body(&leaves);
    let cid = parse_registry_cid(cid_v1_raw(body.as_bytes()).as_bytes()).unwrap();
    assert_eq!(cid.codec, CODEC_RAW);
    assert_eq!(
        cid.digest,
        <[u8; 32]>::from(Sha256::digest(body.as_bytes()))
    );
    assert_eq!(verify_ipfs_leaves(body.as_bytes(), &cid).unwrap(), leaves);
    assert!(verify_ipfs_leaves(b"{\"leaves\":[\"7\"]}", &cid).is_err());
    // The pre-flow lifecycle's (and upstream mock-asp's) placeholder is refused.
    assert!(parse_registry_cid(b"mock").is_err());
}
