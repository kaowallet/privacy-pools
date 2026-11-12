//! What a v2 proof or signature is bound to, vs the official SDK
//! (`@0xbow/privacy-pools-v2-sdk@1.0.2` with viem 2.45.3):
//!
//! - `deposit_context` / `transact_context` vs `EvmContextHashService`
//!   (`computeDepositContext` / `computeTransactContext`). The SDK returns the
//!   raw keccak; the public signal is that value mod p, which is what we return.
//! - `payout_routing_data` vs `EvmPayoutRoutingCodec.encode`.
//! - The SecretDerivation payload vs the sample app's
//!   `buildSecretDerivationPayload` (`apps/sample-web/src/secretDerivationPayload.ts`)
//!   hashed with viem `hashTypedData`.
//! - `SetAuthPolicy::digest` vs `buildSetAuthPolicyTypedData` + `hashTypedData`.
//!
//! Every hex / decimal output below was computed by the SDK or viem.

use num_bigint::BigUint;
use privacy_pools::v2::{
    address_hash, deposit_context, payout_routing_data, secret_derivation_digest,
    secret_derivation_typed_data, transact_context, NoteData, SetAuthPolicy, TransactParams,
    APP_IDENTIFIER, SECRET_DERIVATION_PURPOSE,
};
use privacy_pools::{Address, Field};
use serde_json::Value;
use sha3::{Digest, Keccak256};

fn addr(hex: &str) -> Address {
    Address::from_hex(hex).unwrap()
}

fn f(hex: &str) -> Field {
    Field::from_hex(hex).unwrap()
}

fn b32(hex: &str) -> [u8; 32] {
    hex::decode(hex.trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap()
}

fn hex32(b: [u8; 32]) -> String {
    format!("0x{}", hex::encode(b))
}

/// `0x00…0i` as a 32-byte hint.
fn hint(i: u8) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[31] = i;
    h
}

fn nd(hint: [u8; 32], data: Vec<u8>) -> NoteData {
    NoteData { hint, data }
}

fn keccak(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// `keccak256(0x1901 ‖ domainSeparator ‖ structHash)`.
fn eip712(domain_separator: &str, struct_hash: &str) -> [u8; 32] {
    keccak(&[&[0x19, 0x01][..], &b32(domain_separator), &b32(struct_hash)].concat())
}

/// Assert `got` is the SDK's raw keccak reduced mod p, and that the pinned
/// reduced decimal agrees. `reduces` says whether the raw value is ≥ p.
fn assert_context(got: Field, raw: &str, reduced: &str, reduces: bool, what: &str) {
    assert_eq!(got.to_decimal(), reduced, "{what}: reduced context");
    assert_eq!(got, f(raw), "{what}: raw keccak mod p");
    let raw_int = BigUint::parse_bytes(raw.trim_start_matches("0x").as_bytes(), 16).unwrap();
    assert_eq!(
        raw_int.to_str_radix(10) != reduced,
        reduces,
        "{what}: raw ≥ p"
    );
}

// --- deposit context -----------------------------------------------------------

#[test]
fn empty_note_data_is_the_sdk_constant() {
    assert_eq!(NoteData::EMPTY, NoteData::default());
    assert_eq!(NoteData::EMPTY.hint, [0; 32]);
    assert!(NoteData::EMPTY.data.is_empty());
}

/// `computeDepositContext(noteData)` = `keccak256(abi.encode(noteData))`;
/// data lengths 0, 4, 31, 32, 33 and 145 bytes cover every padding case.
#[test]
fn deposit_context_matches_sdk() {
    let cases = [
        (
            NoteData::EMPTY,
            "0x197c6df7c087e8e1cdf2a3b0fa558425f3e2b9c661fe0398a28cb4e1d1ec04c5",
            "11527669220348676330058847276948081716653813296218464560370598519590609487045",
            false,
        ),
        (
            nd(hint(1), vec![0xde, 0xad, 0xbe, 0xef]),
            "0xdff9b599cacd8509b584f97dff9d3d5ddf95d3dbefa0e50119fea0f7b4863b91",
            "13753992028159359391741229201425788375280109280580968860228943722858544511885",
            true,
        ),
        (
            nd([0xab; 32], vec![0xaa; 31]),
            "0x2ad67d72aca3c98ead06902c7a188b107c37ba00e35c4b33e545c4e42e8ad2b4",
            "19376110722268123801697400354627197031192169833105046629211549845573906125492",
            false,
        ),
        (
            nd([0xab; 32], vec![0xbb; 32]),
            "0xc6b6d2dd740a0fdce787f2b24ec909782818bc419935b2e12a43abef0e414378",
            "2327994035020714501259583897605249841741339855542112590330386759464559657844",
            true,
        ),
        (
            nd([0xab; 32], vec![0xcc; 33]),
            "0x16b751c6cbf01aba55a840b64535cacfee35d0ae6c0c90e5bc92a128b68611e3",
            "10274780082687003440207100654378291447932181626847113319137702529009902293475",
            false,
        ),
        (
            nd([0xff; 32], (0..145u8).collect()),
            "0x476c8f7e32d2a14fd3115b1e1751cf3c02762087ea809fecd2db299ac339e66a",
            "10417779212601837762235575815145367873271216747475752138182463260737345807977",
            true,
        ),
    ];
    for (i, (note_data, raw, reduced, reduces)) in cases.iter().enumerate() {
        assert_context(
            deposit_context(note_data),
            raw,
            reduced,
            *reduces,
            &format!("deposit case {i}"),
        );
    }
}

/// Context spec vector 2: the on-chain / public-signal value is the reduced one.
#[test]
fn deposit_context_spec_vector_is_reduced() {
    let ctx = deposit_context(&nd(hint(1), vec![0xde, 0xad, 0xbe, 0xef]));
    assert_eq!(
        hex32(ctx.to_bytes_be()),
        "0x1e687bce46070462d443e2a3f997dbe93ec632ba08bb22bc0a76caa7f4863b8d"
    );
}

// --- payout routing ------------------------------------------------------------

/// `EvmPayoutRoutingCodec.encode({recipient, feeRecipient, feeAmount, nativeGas})`.
#[test]
fn payout_routing_data_matches_sdk() {
    let cases = [
        (
            addr("0x4444444444444444444444444444444444444444"),
            addr("0x5555555555555555555555555555555555555555"),
            10,
            0,
            "00000000000000000000000044444444444444444444444444444444444444440000000000000000000000005555555555555555555555555555555555555555000000000000000000000000000000000000000000000000000000000000000a0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            Address([0; 20]),
            Address([0; 20]),
            0,
            0,
            "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            Address([0xff; 20]),
            Address([0xff; 20]),
            u128::MAX,
            u128::MAX,
            "000000000000000000000000ffffffffffffffffffffffffffffffffffffffff000000000000000000000000ffffffffffffffffffffffffffffffffffffffff00000000000000000000000000000000ffffffffffffffffffffffffffffffff00000000000000000000000000000000ffffffffffffffffffffffffffffffff",
        ),
        (
            addr("0xa513E6E4b8f2a923D98304ec87F64353C4D5C853"),
            addr("0x8ba1f109551bD432803012645Ac136ddd64DBA72"),
            2_500_000_000_000_000,
            1_000_000_000_000_000,
            "000000000000000000000000a513e6e4b8f2a923d98304ec87f64353c4d5c8530000000000000000000000008ba1f109551bd432803012645ac136ddd64dba720000000000000000000000000000000000000000000000000008e1bc9bf0400000000000000000000000000000000000000000000000000000038d7ea4c68000",
        ),
    ];
    for (recipient, fee_recipient, fee, gas, encoded) in cases {
        let data = payout_routing_data(recipient, fee_recipient, fee, gas);
        assert_eq!(data.len(), 128);
        assert_eq!(hex::encode(&data), encoded);
    }
}

// --- transact context ----------------------------------------------------------

fn sdk_routing() -> Vec<u8> {
    payout_routing_data(Address([0x44; 20]), Address([0x55; 20]), 10, 0)
}

/// `computeTransactContext({processor, data}, noteData[])` =
/// `keccak256(abi.encode(transactParams, noteData))`, for 0, 1, 2, 3 and 5
/// `NoteData` and params / note data of 0, 1, 4, 31, 32, 33, 64, 65, 72, 128,
/// 129 and 133 bytes.
#[test]
fn transact_context_matches_sdk() {
    let relay_data = payout_routing_data(
        addr("0xa513E6E4b8f2a923D98304ec87F64353C4D5C853"),
        addr("0x8ba1f109551bD432803012645Ac136ddd64DBA72"),
        2_500_000_000_000_000,
        1_000_000_000_000_000,
    );
    let params = |processor: Address, data: Vec<u8>| TransactParams { processor, data };
    let cases = [
        (
            params(Address([0; 20]), vec![]),
            vec![],
            "0x040e793d1736cf7b964cc5ee2dd81d8ac7c882c450c2f26dca4c4827a9cf1179",
            "1834824011549401720359439231535317014469175737737651947319993176943280198009",
            false,
        ),
        (
            params(Address([0x88; 20]), sdk_routing()),
            vec![],
            "0x1f97e1cc8d50fa180c0188b90217b5ddb8768baf76213b64ed20d0bb50b93fd9",
            "14290050620502287150791697741595146969103084780225624373429674735836419669977",
            false,
        ),
        (
            params(Address([0x88; 20]), sdk_routing()),
            vec![
                nd(hint(1), vec![]),
                nd(hint(2), vec![0xde, 0xad, 0xbe, 0xef]),
            ],
            "0x4ed7e3aa4f243baccb85c7aed5f4d314f99dd757160e19f413410ee8af8cd202",
            "13773602724529087052150177961838644857706956437848197831189011538205704245761",
            true,
        ),
        (
            params(Address([0x88; 20]), vec![]),
            vec![nd([0xab; 32], vec![])],
            "0x361de3a85865da2cea3e88d639f9b4c41c51d3ce14f628eaab27f122dfd64c33",
            "2589460751536825686093418347004947792803728141373071384385140590460139883570",
            true,
        ),
        (
            params(
                addr("0xa513E6E4b8f2a923D98304ec87F64353C4D5C853"),
                vec![0x11; 31],
            ),
            vec![
                nd(hint(3), vec![0xaa; 31]),
                nd(hint(4), vec![0xbb; 32]),
                nd(hint(5), vec![0xcc; 33]),
            ],
            "0xf7caa9fc0c9e4907cbb0ce4b6d81982edcf7b6f39c14a1aac82d50a3bceab511",
            "2638135538323685464244466750375532880373954954227664950635546644152530416908",
            true,
        ),
        (
            params(Address([0xff; 20]), vec![0x22; 33]),
            vec![
                nd([0x01; 32], vec![0xaa; 72]),
                nd([0x02; 32], vec![]),
                nd([0x03; 32], vec![0xbb; 1]),
                nd([0x04; 32], vec![0xcc; 64]),
                nd([0x05; 32], vec![0xdd; 65]),
            ],
            "0xfaa827970d11129eab7fca4ea137eae0575d89b35c15341e8fc96fd97097c206",
            "3934101333938544228135201332510627037565652069275796147579574479751243874817",
            true,
        ),
        (
            params(
                addr("0x8ba1f109551bD432803012645Ac136ddd64DBA72"),
                relay_data,
            ),
            vec![
                nd([0x0e; 32], vec![0xe1; 133]),
                nd([0x0f; 32], vec![0xf1; 129]),
            ],
            "0x385e185869e0933957bb579e1ad6576064a8731174720eec7c424f815371a084",
            "3607528298450615796674752301708567219359788292854258553931826712427174666371",
            true,
        ),
    ];
    for (i, (params, note_data, raw, reduced, reduces)) in cases.iter().enumerate() {
        assert_context(
            transact_context(params, note_data),
            raw,
            reduced,
            *reduces,
            &format!("transact case {i}"),
        );
    }
}

/// Order and count of the note data are bound: swapping or dropping an entry,
/// or moving bytes between params and note data, changes the context.
#[test]
fn transact_context_binds_order_and_count() {
    let params = TransactParams {
        processor: Address([0x88; 20]),
        data: sdk_routing(),
    };
    let a = nd(hint(1), vec![]);
    let b = nd(hint(2), vec![0xde, 0xad, 0xbe, 0xef]);
    let base = transact_context(&params, &[a.clone(), b.clone()]);
    assert_ne!(base, transact_context(&params, &[b.clone(), a.clone()]));
    assert_ne!(base, transact_context(&params, std::slice::from_ref(&a)));
    assert_ne!(
        base,
        transact_context(&params, &[a.clone(), b.clone(), NoteData::EMPTY])
    );
    let other_processor = TransactParams {
        processor: Address([0x89; 20]),
        ..params.clone()
    };
    assert_ne!(base, transact_context(&other_processor, &[a, b]));
    // A deposit context is not a transact context of the same note data.
    assert_ne!(
        deposit_context(&NoteData::EMPTY),
        transact_context(
            &TransactParams {
                processor: Address([0; 20]),
                data: vec![]
            },
            &[NoteData::EMPTY]
        )
    );
}

// --- SecretDerivation (sample-app payload) ---------------------------------------

/// The sample app's purpose string and the SDK's `APP_IDENTIFIER`.
#[test]
fn secret_derivation_constants_match_sample_app() {
    assert_eq!(APP_IDENTIFIER, "TODO-privacy-pools-v2");
    assert_eq!(
        SECRET_DERIVATION_PURPOSE,
        "This signature is used to deterministically derive application-specific secrets \
         from your master seed. It is not a transaction and will not cost any gas."
    );
    // salt = keccak256(toHex(APP_IDENTIFIER)), i.e. of the UTF-8 bytes.
    assert_eq!(
        hex32(keccak(APP_IDENTIFIER.as_bytes())),
        "0xee8b26979e200ad660eafc892b7846a5003a1aa9cc786183c9ebae06edf10fb7"
    );
}

/// `(signer, keccak256(toBytes(signer)), viem hashStruct, viem hashTypedData)`.
const SECRET_DERIVATION: [(&str, &str, &str, &str); 5] = [
    (
        "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        "0xe9707d0e6171f728f7473c24cc0432a9b07eaaf1efed6a137a4a8c12c79552d9",
        "0x3a5c49387c958c99ab109f639eca9cd225c20c9f82abeb1842f82f6cf739927b",
        "0x6194bee11bf2ce4cba775b50abf3ba6beb3d4c6a71f764a91d04af35ccdd9593",
    ),
    (
        "0x0000000000000000000000000000000000000000",
        "0x5380c7b7ae81a58eb98d9c78de4a1fd7fd9535fc953ed2be602daaa41767312a",
        "0x33f3a85e8b14af5cc62bfc193d419fbe24732acd4691932769968cc3d824e6ea",
        "0x26a52951bcaba3405b875f5b44c90d0c7faa5b142cc582eb58f86ad37b625d20",
    ),
    (
        "0xffffffffffffffffffffffffffffffffffffffff",
        "0xd3b5b90cebf74d639049264c331b8cfaadb9a1b2ec320816b39e30081310200a",
        "0x92b5e55ac263d8e6294c20921bd1a3be557eceb131d56bc2071cabd46d92b96b",
        "0x1d8027b37711a521200115d6448eb7c1954128cefa6dbedcfb054a1338dba629",
    ),
    (
        "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF",
        "0x07b2adcfe18406ff7246f44d41408f7bc77391a1928be4fdde6b51a6c9c543f5",
        "0x3aadb53061462da73c85a2d8d29527264fe2a71fa8670bf63b6308bc447cd80e",
        "0x0d50ef1c1e1a30186cf636852235489b7ec1efd956c27a6aa3a8944f4dc9e4db",
    ),
    (
        "0x8ba1f109551bD432803012645Ac136ddd64DBA72",
        "0xcb58a439d9ee3ebec19823b0ffc280e7579adf4c576e2f04e91f5ca64a8c23d8",
        "0xe15e754b58be2be75a17585ee38feb9ce76279b9673895910214acd777a3efa9",
        "0x0779c6255aafd5018c962a89e219f708face6777176ced12fc70e4cb53bc7f2d",
    ),
];

/// viem `hashDomain` of the sample-app domain (the same for every signer).
const SECRET_DERIVATION_DOMAIN_SEPARATOR: &str =
    "0x459f8ffc21ad34e9ecadcbf58a7f52e2da9a726ffae5d300a0bce34183efb314";

#[test]
fn address_hash_matches_sample_app() {
    for (signer, address_hash_hex, _, _) in SECRET_DERIVATION {
        assert_eq!(
            hex32(address_hash(addr(signer))),
            address_hash_hex,
            "{signer}"
        );
    }
}

#[test]
fn secret_derivation_digest_matches_viem() {
    for (signer, _, struct_hash, digest) in SECRET_DERIVATION {
        assert_eq!(
            hex32(eip712(SECRET_DERIVATION_DOMAIN_SEPARATOR, struct_hash)),
            digest,
            "pinned vector is self-consistent"
        );
        assert_eq!(
            hex32(secret_derivation_digest(addr(signer))),
            digest,
            "{signer}"
        );
    }
}

/// `JSON.stringify(buildSecretDerivationPayload(0xf39F…2266))` from the sample app.
const SAMPLE_APP_PAYLOAD_ANVIL0: &str = r#"{"domain":{"name":"Standardized Secret Derivation","version":"1","verifyingContract":"0x0000000000000000000000000000000000000000","salt":"0xee8b26979e200ad660eafc892b7846a5003a1aa9cc786183c9ebae06edf10fb7"},"message":{"purpose":"This signature is used to deterministically derive application-specific secrets from your master seed. It is not a transaction and will not cost any gas.","addressHash":"0xe9707d0e6171f728f7473c24cc0432a9b07eaaf1efed6a137a4a8c12c79552d9"},"primaryType":"SecretDerivation","types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"verifyingContract","type":"address"},{"name":"salt","type":"bytes32"}],"SecretDerivation":[{"name":"purpose","type":"string"},{"name":"addressHash","type":"bytes32"}]}}"#;

/// The `eth_signTypedData_v4` JSON is exactly the sample app's payload.
#[test]
fn secret_derivation_typed_data_matches_sample_app() {
    let reference: Value = serde_json::from_str(SAMPLE_APP_PAYLOAD_ANVIL0).unwrap();
    for (signer, address_hash_hex, _, _) in SECRET_DERIVATION {
        let mut expected = reference.clone();
        expected["message"]["addressHash"] = Value::String(address_hash_hex.into());
        assert_eq!(
            secret_derivation_typed_data(addr(signer)),
            expected,
            "{signer}"
        );
    }
}

// --- SetAuthPolicy -----------------------------------------------------------------

struct Sap {
    keystore: &'static str,
    chain_id: u64,
    account: &'static str,
    auth_digest: &'static str,
    nullifying_key_hash: &'static str,
    deadline: u64,
    domain_separator: &'static str,
    struct_hash: &'static str,
    digest: &'static str,
}

const SET_AUTH_POLICY: [Sap; 5] = [
    // keys.md vector (keystoreEip712.test.ts inputs).
    Sap {
        keystore: "0x1111111111111111111111111111111111111111",
        chain_id: 8453,
        account: "0x2222222222222222222222222222222222222222",
        auth_digest: "0xabc",
        nullifying_key_hash: "0xdef",
        deadline: 0x1234,
        domain_separator: "0x7e835a46008d7eb8464e5dfa6b8909139c64c81e7e855aa3ae9d19f8d493cd8f",
        struct_hash: "0x5ec11190f32a9805b7090e30bce0094dc4385837195c5217ec628525e11c4478",
        digest: "0x26c80aff0f0caa8e3fa4485ab4e0f0efa74f5816f9a8021ab080b366d05fc53d",
    },
    // context.md vector 9: Sepolia keystore, nk = 1 / rk = 2 for 0x1111…11.
    Sap {
        keystore: "0x6d264aCb9C3A7A3105c29470AfE2F5F1EC203C73",
        chain_id: 11155111,
        account: "0x1111111111111111111111111111111111111111",
        auth_digest: "0x065e2c6cc08a36c4a943286bc91c216054a1981eb4f7570f67394ef8937a21b8",
        nullifying_key_hash: "0x29176100eaa962bdc1fe6c654d6a3c130e96a4d1168b33848b897dc502820133",
        deadline: 1_700_000_000,
        domain_separator: "0x0e53427b3a632c123a5a8598b4dee78e762578feade8ea4dceaefaf785c09f6f",
        struct_hash: "0x1511969ffb1e410597af6f4876f2a777f99a557d657b1c53bb72b56835134943",
        digest: "0x1f286b65df32fb4b4d54009ed8537c8b82b818563707ae21b69bd8681f2cc20e",
    },
    // Extremes: 0xff…ff keystore, zero account, authDigest = p - 1, deadline 0.
    Sap {
        keystore: "0xffffffffffffffffffffffffffffffffffffffff",
        chain_id: 1,
        account: "0x0000000000000000000000000000000000000000",
        auth_digest: "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000",
        nullifying_key_hash: "0x01",
        deadline: 0,
        domain_separator: "0x98dd2b62eb9e3ade351c3964ad499ff9b663c8ee470ad510e9d84afa9ac65cb2",
        struct_hash: "0xa856ccfed58acb076482651f888db555e65355800fd7143df68c74b31f6c2300",
        digest: "0x822134e8ab2516f652e4edae87a62de7061d2dd6973c9d31924eeafc89338634",
    },
    // The SDK-derived keys of anvil #0 / #1 (see `v2_keys.rs`), deadline u64::MAX.
    Sap {
        keystore: "0x6d264aCb9C3A7A3105c29470AfE2F5F1EC203C73",
        chain_id: 11155111,
        account: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        auth_digest: "0x1da2be14704fa8742dc67c0cc37ea96d07ab29fbff3971838a47c1f827a85ee1",
        nullifying_key_hash: "0x2a78bae4fd082c216416b9050c60cf4791e556c6a269c9929dec5e5cd8a00b6a",
        deadline: u64::MAX,
        domain_separator: "0x0e53427b3a632c123a5a8598b4dee78e762578feade8ea4dceaefaf785c09f6f",
        struct_hash: "0x62cdc23e5d8607eafdfc459b636c08a94711299fe3b814ef1efbc0a953daf7cc",
        digest: "0xb57edd40d1e6b48d68687fce15ce11a18b377edcbadbaddd9c9d75e1176aef80",
    },
    Sap {
        keystore: "0x6d264aCb9C3A7A3105c29470AfE2F5F1EC203C73",
        chain_id: 11155111,
        account: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        auth_digest: "0x15eb1bd018ae5541008b5036934ce7f6d5c240488235970fe6025d9c1c430790",
        nullifying_key_hash: "0x154a64d13d8bfd9e484d96da5b349e3ea0dbade8cca6a5860ae79c67eec07b47",
        deadline: u64::MAX,
        domain_separator: "0x0e53427b3a632c123a5a8598b4dee78e762578feade8ea4dceaefaf785c09f6f",
        struct_hash: "0x1355c397a2d0fadf432d96f499da37d105d87029d974ae6247e858882eccef47",
        digest: "0x4c08e57803153b98f2c46b0a2b49178f8794d0acdb13d48606bcbd9e90ff526b",
    },
];

fn set_auth_policy(s: &Sap) -> SetAuthPolicy {
    SetAuthPolicy {
        keystore: addr(s.keystore),
        chain_id: s.chain_id,
        account: addr(s.account),
        auth_digest: f(s.auth_digest),
        nullifying_key_hash: f(s.nullifying_key_hash),
        deadline: s.deadline,
    }
}

#[test]
fn set_auth_policy_digest_matches_sdk() {
    for s in &SET_AUTH_POLICY {
        assert_eq!(
            hex32(eip712(s.domain_separator, s.struct_hash)),
            s.digest,
            "pinned vector is self-consistent"
        );
        assert_eq!(
            hex32(set_auth_policy(s).digest()),
            s.digest,
            "{} on chain {}",
            s.account,
            s.chain_id
        );
    }
}

/// Every field of the policy is part of the signed digest.
#[test]
fn set_auth_policy_binds_every_field() {
    let base = set_auth_policy(&SET_AUTH_POLICY[1]);
    let digest = base.digest();
    let one = Field::from(1u8);
    for changed in [
        SetAuthPolicy {
            keystore: Address([0x12; 20]),
            ..base
        },
        SetAuthPolicy {
            chain_id: base.chain_id + 1,
            ..base
        },
        SetAuthPolicy {
            account: Address([0x12; 20]),
            ..base
        },
        SetAuthPolicy {
            auth_digest: Field::new(base.auth_digest.into_fr() + one.into_fr()),
            ..base
        },
        SetAuthPolicy {
            nullifying_key_hash: Field::new(base.nullifying_key_hash.into_fr() + one.into_fr()),
            ..base
        },
        SetAuthPolicy {
            deadline: base.deadline + 1,
            ..base
        },
    ] {
        assert_ne!(changed.digest(), digest, "{changed:?}");
    }
}

// --- PayoutRouting ------------------------------------------------------------------------

#[test]
fn payout_routing_decodes_only_canonical_encodings() {
    use privacy_pools::v2::PayoutRouting;
    let r = PayoutRouting {
        recipient: Address([0x11; 20]),
        fee_recipient: Address([0x22; 20]),
        fee_amount: 12_345,
        native_gas: u128::MAX,
    };
    let enc = r.encode();
    assert_eq!(enc.len(), 128);
    assert_eq!(PayoutRouting::decode_strict(&enc).unwrap(), r);
    // Wrong length, dirty address padding, amounts at or above 2^128.
    assert!(PayoutRouting::decode_strict(&enc[..127]).is_err());
    let mut longer = enc.clone();
    longer.push(0);
    assert!(PayoutRouting::decode_strict(&longer).is_err());
    for (byte, what) in [
        (0, "recipient"),
        (32 + 11, "fee recipient"),
        (64 + 15, "fee"),
        (96, "gas"),
    ] {
        let mut bad = enc.clone();
        bad[byte] = 1;
        assert!(PayoutRouting::decode_strict(&bad).is_err(), "{what}");
    }
}
