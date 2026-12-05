//! Offline: the vk-in-code check on recorded runtime codes (fixtures/SOURCES.txt).

use std::collections::BTreeSet;
use std::path::PathBuf;

use alloy::primitives::U256;
use anvil_lifecycle_v2::vk::{
    check_constants, crate_vkey, matching_circuits, parse_code_hex, push_immediates,
    vkey_constants, vkey_in_code, vkey_json_in_code, VkConstant, BN254_BASE_MODULUS,
};
use privacy_pools::v2::Circuit;
use serde_json::Value;

fn fixture(dir: &str, circuit: Circuit) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(dir)
        .join(format!("{}.code", circuit.name()));
    parse_code_hex(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn names(prefix: &str, constants: &[VkConstant]) -> BTreeSet<String> {
    constants
        .iter()
        .filter(|c| c.name.starts_with(prefix))
        .map(|c| c.name.clone())
        .collect()
}

#[test]
fn crate_vkeys_are_pinned_and_complete() {
    let mut shared: Option<Vec<U256>> = None;
    let mut deltas = BTreeSet::new();
    for circuit in Circuit::all() {
        let constants = vkey_constants(&crate_vkey(circuit).unwrap()).unwrap();
        // alpha 2 + beta, gamma, delta 4 each + 2 per IC point (nPublic + 1 points)
        assert_eq!(
            constants.len(),
            14 + 2 * (circuit.num_public() + 1),
            "{}",
            circuit.name()
        );
        assert!(constants.iter().all(|c| c.value < BN254_BASE_MODULUS));
        // alpha, beta (phase 1) and gamma (the G2 generator) are shared by all 27 keys…
        let common: Vec<U256> = constants[..10].iter().map(|c| c.value).collect();
        match &shared {
            None => shared = Some(common),
            Some(s) => assert_eq!(s, &common, "{} alpha/beta/gamma", circuit.name()),
        }
        // …delta is per circuit, which is what makes the check discriminate.
        let delta: Vec<U256> = constants[10..14].iter().map(|c| c.value).collect();
        assert!(deltas.insert(delta), "{} shares a delta", circuit.name());
    }
    assert_eq!(deltas.len(), 27);
}

#[test]
fn local_deploy_embeds_exactly_its_own_ceremony_key() {
    // 27 x 27: each deployed verifier embeds its own circuit's vkey and no other.
    for circuit in Circuit::all() {
        let code = fixture("local-v1.0.2-verifiers", circuit);
        assert!(vkey_in_code(&code, circuit).unwrap(), "{}", circuit.name());
        assert_eq!(
            matching_circuits(&code).unwrap(),
            vec![circuit],
            "{}",
            circuit.name()
        );
        let constants = vkey_constants(&crate_vkey(circuit).unwrap()).unwrap();
        assert!(check_constants(&code, &constants)
            .iter()
            .all(|c| c.push && c.raw));
    }
}

#[test]
fn sepolia_v9_verifiers_embed_only_the_shared_gamma() {
    // Matches spec4/verify-local-chain/vk_constants_in_sepolia_code.txt: for every circuit only
    // the 4 vk_gamma_2 constants are present, as PUSH immediates or anywhere in the code.
    for circuit in Circuit::all() {
        let code = fixture("sepolia-v9-verifiers", circuit);
        let constants = vkey_constants(&crate_vkey(circuit).unwrap()).unwrap();
        let checks = check_constants(&code, &constants);
        let pushed: BTreeSet<String> = checks
            .iter()
            .filter(|c| c.push)
            .map(|c| c.name.clone())
            .collect();
        let raw: BTreeSet<String> = checks
            .iter()
            .filter(|c| c.raw)
            .map(|c| c.name.clone())
            .collect();
        assert_eq!(
            pushed,
            names("vk_gamma_2", &constants),
            "{}",
            circuit.name()
        );
        assert_eq!(raw, pushed, "{}", circuit.name());
        assert!(!vkey_in_code(&code, circuit).unwrap());
        assert!(matching_circuits(&code).unwrap().is_empty());
    }
}

#[test]
fn push_walker_reads_immediates_not_data_bytes() {
    // PUSH32 whose data holds the bytes of `PUSH1 0xab`: 0xab is not an immediate of the code,
    // though a raw substring search finds it.
    let mut code = vec![0x7f, 0x60, 0xab];
    code.extend([0x11; 30]);
    code.push(0x00); // STOP
    let set = push_immediates(&code);
    assert_eq!(set.len(), 1);
    assert!(!set.contains(&U256::from(0xab)));
    let c = VkConstant {
        name: "x".into(),
        value: U256::from(0xab),
    };
    let r = &check_constants(&code, &[c])[0];
    assert!(!r.push && r.raw);

    // Minimal PUSH2 and zero-padded PUSH32 encodings of one value both count.
    let v = U256::from(0x01ff);
    assert!(push_immediates(&[0x61, 0x01, 0xff]).contains(&v));
    let mut p32 = vec![0x7f];
    p32.extend(v.to_be_bytes::<32>());
    assert!(push_immediates(&p32).contains(&v));

    // PUSH0 pushes zero; a PUSH truncated by the end of the code pushes nothing.
    assert!(push_immediates(&[0x5f]).contains(&U256::ZERO));
    assert!(push_immediates(&[0x7f, 0x01, 0x02]).is_empty());
    assert!(push_immediates(&[]).is_empty());
    // Opcodes after a PUSH's data are decoded again.
    assert_eq!(
        push_immediates(&[0x60, 0x01, 0x60, 0x02, 0x01]),
        [U256::from(1), U256::from(2)].into_iter().collect()
    );
}

#[test]
fn constant_check_needs_every_coordinate() {
    // The deposit vkey with one IC coordinate changed is not in the deposit verifier.
    let code = fixture("local-v1.0.2-verifiers", Circuit::Deposit);
    let mut vk: Value = serde_json::from_slice(&crate_vkey(Circuit::Deposit).unwrap()).unwrap();
    assert!(vkey_json_in_code(&code, &serde_json::to_vec(&vk).unwrap()).unwrap());
    vk["IC"][4][1] = Value::String("12345".into());
    assert!(!vkey_json_in_code(&code, &serde_json::to_vec(&vk).unwrap()).unwrap());
}

#[test]
fn vkey_parser_is_strict() {
    let good: Value = serde_json::from_slice(&crate_vkey(Circuit::Ragequit).unwrap()).unwrap();
    let q = BN254_BASE_MODULUS.to_string();
    type Mutation = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, Mutation)> = vec![
        ("protocol", Box::new(|v| v["protocol"] = "plonk".into())),
        ("curve", Box::new(|v| v["curve"] = "bls12381".into())),
        ("nPublic", Box::new(|v| v["nPublic"] = 6.into())),
        (
            "IC missing",
            Box::new(|v| v.as_object_mut().unwrap().remove("IC").map(|_| ()).unwrap()),
        ),
        (
            "coordinate = q",
            Box::new(move |v| v["vk_alpha_1"][0] = q.clone().into()),
        ),
        (
            "leading zero",
            Box::new(|v| v["vk_delta_2"][0][0] = "0123".into()),
        ),
        ("signed", Box::new(|v| v["IC"][0][0] = "-1".into())),
        ("number, not string", Box::new(|v| v["IC"][0][1] = 7.into())),
        (
            "G1 not affine",
            Box::new(|v| v["vk_alpha_1"][2] = "0".into()),
        ),
        (
            "G2 not affine",
            Box::new(|v| v["vk_beta_2"][2] = serde_json::json!(["0", "1"])),
        ),
        (
            "G2 pair short",
            Box::new(|v| v["vk_gamma_2"][1] = serde_json::json!(["1"])),
        ),
        ("not JSON", Box::new(|v| *v = Value::Null)),
    ];
    assert!(vkey_constants(&serde_json::to_vec(&good).unwrap()).is_ok());
    for (what, mutate) in cases {
        let mut v = good.clone();
        mutate(&mut v);
        let bytes = if v.is_null() {
            b"{".to_vec()
        } else {
            serde_json::to_vec(&v).unwrap()
        };
        assert!(vkey_constants(&bytes).is_err(), "{what} accepted");
    }
}

#[test]
fn code_hex_parsing() {
    assert_eq!(parse_code_hex(" 0x6001\n").unwrap(), vec![0x60, 0x01]);
    assert_eq!(parse_code_hex("6001").unwrap(), vec![0x60, 0x01]);
    assert!(parse_code_hex("0x600").is_err());
    assert!(parse_code_hex("0xzz").is_err());
}
