//! v2 key derivation vs vectors from the official SDK (`@0xbow/privacy-pools-v2-sdk`
//! 1.0.2, `CryptoService.deriveKeysFromSignature`; inputs from upstream
//! `packages/evm-sdk/test/services/CryptoService.derivation.test.ts`).
#![cfg(feature = "keys-v2")]

use privacy_pools::v2::Keys;
use privacy_pools::{Address, Field};

fn signer() -> Address {
    Address::from_hex("0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF").unwrap()
}

fn sig(hex_sig: &str) -> Vec<u8> {
    hex::decode(hex_sig.trim_start_matches("0x")).unwrap()
}

fn f(hex: &str) -> Field {
    Field::from_hex(hex).unwrap()
}

/// `0x` + `ab`×64 + `1b` (r = s = 0xabab…, high-s, v = 27).
fn fixture_sig() -> Vec<u8> {
    sig(&format!("{}1b", "ab".repeat(64)))
}

#[test]
fn derivation_matches_sdk_fixture() {
    let keys = Keys::from_signature(&fixture_sig(), signer(), 0).unwrap();
    assert_eq!(
        keys.nullifying_key(),
        f("0x0f22e94df31b8aec2307d0cdbd63420864ead3910473bd50d19466604d244b4c")
    );
    assert_eq!(
        keys.revocable_key(),
        f("0x28b5c9202aa1a12bcd2a90d068b92a65d5ea279fdf8cb4b0c08606902a4239f0")
    );
    assert_eq!(
        hex::encode(keys.viewing_private_key()),
        "48d658ea285c22de3b72ddf39db4fac84af799f193b2e9c5cbfc4a4cd612ca68"
    );
    assert_eq!(
        hex::encode(keys.viewing_public_key()),
        "561d14ec99193812f74cf728aff2bcffdc2c762548ef2ba96f9d3fc684d5403b"
    );
}

#[test]
fn revocable_key_rotation_matches_sdk() {
    let keys = Keys::from_signature(&fixture_sig(), signer(), 0).unwrap();
    for (n, rk) in [
        (
            1,
            "0x00266a7c2b66da29b4d2bc58b34bd4f4f9dd06567db4da2bfe2e1435cbe295dd",
        ),
        (
            5,
            "0x095e31d4a5c4eb33f31105727f604966b4fee9f24c8c046b11bf3c8ded278662",
        ),
        (
            10,
            "0x1f46a65f65b24a0e1fe6d6d33d9de1188221fa8a4ec3e603df82caa99fbbd2cb",
        ),
        (
            u64::MAX,
            "0x05cc8f3a7c519deba8d9e5436b439d45da29ca1da7a34681c718d3e789c28b62",
        ),
    ] {
        let rotated = keys.with_revocable_key_index(n);
        assert_eq!(rotated.revocable_key(), f(rk), "n = {n}");
        assert_eq!(rotated.revocable_key_index(), n);
        assert_eq!(rotated.nullifying_key(), keys.nullifying_key());
        assert_eq!(rotated.viewing_public_key(), keys.viewing_public_key());
        assert_eq!(
            Keys::from_signature(&fixture_sig(), signer(), n).unwrap(),
            rotated
        );
    }
}

/// r with a leading zero byte must stay a 32-byte IKM.
#[test]
fn leading_zero_r_is_kept() {
    let s = sig(&format!("00{}{}1b", "ab".repeat(31), "ab".repeat(32)));
    let keys = Keys::from_signature(&s, signer(), 0).unwrap();
    assert_eq!(
        keys.nullifying_key(),
        f("0x2431374186a6cb7cee62d59e00899f0ab938f3320a328653ade86bee255b6b76")
    );
    assert_eq!(
        keys.revocable_key(),
        f("0x112f290af3b7279a67da244589eaac9c546ffa678d68dd2174dddee7c5fb700f")
    );
    assert_eq!(
        hex::encode(keys.viewing_public_key()),
        "ba6a04617f1b64fe4a29658851d3f94ba02cb771bd5d4139336d5af5763ba106"
    );
}

#[test]
fn s_and_v_do_not_affect_keys_and_bad_signatures_are_rejected() {
    let base = Keys::from_signature(&fixture_sig(), signer(), 0).unwrap();
    for v in ["00", "01", "1b", "1c"] {
        let mut s = fixture_sig();
        s[64] = u8::from_str_radix(v, 16).unwrap();
        s[40] ^= 0x01; // a different (still valid) s
        assert_eq!(Keys::from_signature(&s, signer(), 0).unwrap(), base);
    }
    let n = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    for bad in [
        format!("{}{}1b", "00".repeat(32), "ab".repeat(32)), // r = 0
        format!("{}{}1b", "ab".repeat(32), "00".repeat(32)), // s = 0
        format!("{n}{}1b", "ab".repeat(32)),                 // r = n
        format!("{}{n}1b", "ab".repeat(32)),                 // s = n
        format!("{}02", "ab".repeat(64)),                    // v = 2
        format!("{}25", "ab".repeat(64)),                    // v = 37 (EIP-155)
        "ab".repeat(64),                                     // 64 bytes
        format!("{}1b00", "ab".repeat(64)),                  // 66 bytes
    ] {
        assert!(
            Keys::from_signature(&sig(&bad), signer(), 0).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn debug_does_not_print_private_keys() {
    let keys = Keys::from_signature(&fixture_sig(), signer(), 0).unwrap();
    let dbg = format!("{keys:?}");
    assert!(!dbg.contains("48d658ea285c22de"));
    assert!(dbg.contains("561d14ec99193812"));
}

// --- end to end: a real wallet signature -----------------------------------------

/// A real signer end to end: anvil's well-known dev keys sign the sample app's
/// SecretDerivation payload (`apps/sample-web/src/secretDerivationPayload.ts`)
/// with viem 2.45.3 `signTypedData` (RFC 6979, so the signature is
/// reproducible), and the SDK's `deriveKeysFromSignature` derives the keys.
/// The Rust digest must be what was signed, and the Rust keys what the SDK got.
mod end_to_end {
    use super::{f, sig};
    use privacy_pools::v2::{secret_derivation_digest, Keys, SetAuthPolicy};
    use privacy_pools::Address;

    struct Vector {
        private_key: &'static str,
        address: &'static str,
        digest: &'static str,
        signature: &'static str,
        nullifying_key: &'static str,
        revocable_key: &'static str,
        viewing_private_key: &'static str,
        viewing_public_key: &'static str,
        /// Revocable keys at rotation indices 1, 2 and u64::MAX.
        rotated: [&'static str; 3],
        nullifying_key_hash: &'static str,
        auth_digest: &'static str,
        keystore_leaf: &'static str,
        /// `SetAuthPolicy` digest for the Sepolia keystore, deadline u64::MAX.
        set_auth_policy: &'static str,
    }

    const VECTORS: [Vector; 2] = [
        Vector {
            private_key: "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
            address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            digest: "0x6194bee11bf2ce4cba775b50abf3ba6beb3d4c6a71f764a91d04af35ccdd9593",
            signature: "0x12b47dedd2debdb58e88e122e1204825dab8148fb110a2b7a8278030e9431e2b4e1928ae18b28d1d2ccf8a92d6b79455abfdb23206e60cfcae132343bd0b35f81c",
            nullifying_key: "0x0a15aaf565245178ef1d964c6a732f90b65f4572a82f991e2df938c5adcc4a19",
            revocable_key: "0x15f69b3bca3eb466d8c7596a323b04396d481b757753c0b8c175bb4a20a305df",
            viewing_private_key: "982766dd998afeba3bcfad41f644026882a055181a0e53ddab05412369f55e46",
            viewing_public_key: "749af022bf7d52cad93609b35c81e020a5373fffbc2a7f193a4e910151b8cb61",
            rotated: [
                "0x0ff5562ef1d8742719e6ca40ed843aa31ea4d0fa9759c6886b547e86b97fd4b0",
                "0x08150c3a8e2cc30462b374a0f96f280d5575605766def161ffb10914a5929449",
                "0x119b79c83ae632be034e43ed6504a3804413d7482d76710d3c84aaa42f348419",
            ],
            nullifying_key_hash: "0x2a78bae4fd082c216416b9050c60cf4791e556c6a269c9929dec5e5cd8a00b6a",
            auth_digest: "0x1da2be14704fa8742dc67c0cc37ea96d07ab29fbff3971838a47c1f827a85ee1",
            keystore_leaf: "0x11105ee811a810f2b639ddbb281800edcf908686d28344361c0750e7639c0b18",
            set_auth_policy: "0xb57edd40d1e6b48d68687fce15ce11a18b377edcbadbaddd9c9d75e1176aef80",
        },
        Vector {
            private_key: "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
            address: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
            digest: "0x9fc18c1307afa93edce66248c0572c3dba11c7bd38f56e2cf7d5b3eee4df7406",
            signature: "0x3ea8047239030ec7f7e6cb6a5edf3a876a79f17957f37aff687c47852681a2017c5d1f6f013b5d715bfe22f613417edfa75e74552e58292d13ff2fa1a3815b111b",
            nullifying_key: "0x05408dbe7e0bd52fdbd7331f89ad7bd9e00a481c76e0e9e06bdfe11762b24bbe",
            revocable_key: "0x062fff5d6cac324bd33fd0d88456c3fde04a1e49b3b5e565e406bd585cc9e710",
            viewing_private_key: "0832a04725f94ad21e0a308ef43fe0e93106a0b2c318f5603e46b63bcda00156",
            viewing_public_key: "5b34ff95fb3a8a87a0969eb0222ce943a40b55b2efe9212eb1aa4d187e6e2f0a",
            rotated: [
                "0x29ae82c4ac57a404ee722cb9866d151b0afed325cd6feb3362576efe0decd954",
                "0x2e8056f36f38f35feaded53e89a9a1b6caf4992154641134140f01545effbb98",
                "0x1bbc8f4109def52f16fd66ddb92925959f1c1156ab5a367889941b0333f41a07",
            ],
            nullifying_key_hash: "0x154a64d13d8bfd9e484d96da5b349e3ea0dbade8cca6a5860ae79c67eec07b47",
            auth_digest: "0x15eb1bd018ae5541008b5036934ce7f6d5c240488235970fe6025d9c1c430790",
            keystore_leaf: "0x26f1f69e74ffbb9ca3f02a7eea5f1e99a932c0d1545af4b15e343a2b4cc44144",
            set_auth_policy: "0x4c08e57803153b98f2c46b0a2b49178f8794d0acdb13d48606bcbd9e90ff526b",
        },
    ];

    #[test]
    fn anvil_signatures_derive_the_sdk_keys() {
        for v in &VECTORS {
            let signer = Address::from_hex(v.address).unwrap();
            let who = v.private_key;

            // What the wallet signs.
            assert_eq!(
                format!("0x{}", hex::encode(secret_derivation_digest(signer))),
                v.digest,
                "{who}: SecretDerivation digest"
            );

            // What the SDK derives from the signature.
            let signature = sig(v.signature);
            assert_eq!(signature.len(), 65);
            let keys = Keys::from_signature(&signature, signer, 0).unwrap();
            assert_eq!(keys.nullifying_key(), f(v.nullifying_key), "{who}: nk");
            assert_eq!(keys.revocable_key(), f(v.revocable_key), "{who}: rk");
            assert_eq!(keys.revocable_key_index(), 0);
            assert_eq!(
                hex::encode(keys.viewing_private_key()),
                v.viewing_private_key,
                "{who}: viewing private key"
            );
            assert_eq!(
                hex::encode(keys.viewing_public_key()),
                v.viewing_public_key,
                "{who}: viewing public key"
            );
            for (n, rk) in [1, 2, u64::MAX].into_iter().zip(v.rotated) {
                assert_eq!(
                    keys.with_revocable_key_index(n).revocable_key(),
                    f(rk),
                    "{who}: rk at n = {n}"
                );
                assert_eq!(
                    Keys::from_signature(&signature, signer, n)
                        .unwrap()
                        .revocable_key(),
                    f(rk)
                );
            }

            // Keystore registration values.
            assert_eq!(
                keys.nullifying_key_hash().unwrap(),
                f(v.nullifying_key_hash),
                "{who}: P(nk)"
            );
            assert_eq!(
                keys.auth_digest().unwrap(),
                f(v.auth_digest),
                "{who}: P(0, rk)"
            );
            assert_eq!(
                keys.keystore_leaf(signer).unwrap(),
                f(v.keystore_leaf),
                "{who}: keystore leaf"
            );
            let policy = SetAuthPolicy {
                keystore: Address::from_hex("0x6d264aCb9C3A7A3105c29470AfE2F5F1EC203C73").unwrap(),
                chain_id: 11155111,
                account: signer,
                auth_digest: keys.auth_digest().unwrap(),
                nullifying_key_hash: keys.nullifying_key_hash().unwrap(),
                deadline: u64::MAX,
            };
            assert_eq!(
                format!("0x{}", hex::encode(policy.digest())),
                v.set_auth_policy,
                "{who}: SetAuthPolicy digest"
            );

            // The keys come from r alone: a different v (or s) gives the same keys,
            // a different signer address does not.
            let mut flipped_v = signature.clone();
            flipped_v[64] = if signature[64] == 27 { 28 } else { 27 };
            assert_eq!(Keys::from_signature(&flipped_v, signer, 0).unwrap(), keys);
            assert_ne!(
                Keys::from_signature(&signature, Address([0x12; 20]), 0)
                    .unwrap()
                    .nullifying_key(),
                keys.nullifying_key()
            );
        }
    }
}
