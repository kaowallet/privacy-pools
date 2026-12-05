//! v2 note sealing / opening and payload RLP (`keys-v2`).
//!
//! The SDK vectors (C1 deposit + ASP ciphertext, C2 transact, C3 payment
//! request, V2 odd-length deposit value, legacy v1, aliasing, RLP edges) were
//! computed with the published `@0xbow/privacy-pools-v2-sdk@1.0.2`
//! (`generateNoteData` / `generatePaymentRequestNoteData` /
//! `utils.encodeASPCipherText` with only the ephemeral key and nonce pinned,
//! `scanCatchAll` / `scanPaymentRequests` / `decodeNotePayload`), and
//! re-derived byte-exactly in Python.
#![cfg(feature = "keys-v2")]

mod v2_common;

use privacy_pools::v2::{
    asp_ciphertext, deposit_context, discover, note, open, seal, transact_context, ChainEvent,
    ChainLogs, Event, Keys, LogMeta, LogPosition, Note, NoteData, NotePayload, OutputNote,
    SealEntropy, TransactParams, ValueWidth, NATIVE_ASSET,
};
use privacy_pools::{Address, Field};
use v2_common::{anchored, pos, with_leaves};

fn keys() -> Keys {
    let sig = hex::decode(format!("{}1b", "ab".repeat(64))).unwrap();
    let signer = Address::from_hex("0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF").unwrap();
    Keys::from_signature(&sig, signer, 0).unwrap()
}

fn entropy(seed: u8) -> SealEntropy {
    SealEntropy {
        ephemeral_secret: [seed; 32],
        nonce: [seed.wrapping_add(1); 24],
        hint: [seed.wrapping_add(2); 32],
    }
}

/// Legacy v1 plaintext from the SDK vectors decodes as a full payload.
#[test]
fn legacy_v1_payload_decodes() {
    let pt = hex::decode(
        "f85b01a011111111111111111111111111111111111111111111111111111111111111118203e894eeeeeeeeee\
         eeeeeeeeeeeeeeeeeeeeeeeeeeeeeea0153f797f8ff37b68d669a8518436956c09473c6fddfb08091e58c61b09\
         9fbd59",
    )
    .unwrap();
    assert_eq!(
        NotePayload::decode(&pt).unwrap(),
        NotePayload::Full {
            note_secret: Field::from_bytes_be(&[0x11; 32]),
            value: 1000,
            token: Address([0xee; 20]),
            label: Field::from_hex(
                "0x153f797f8ff37b68d669a8518436956c09473c6fddfb08091e58c61b099fbd59"
            )
            .unwrap(),
        }
    );

    // The SDK reads the version as a number, so `0x00…01` (10 bytes, from the
    // harness) is still version 1; more than 8 significant bytes is not.
    let wide = |version: &[u8]| {
        let mut items = vec![0x80 + version.len() as u8];
        items.extend_from_slice(version);
        items.extend_from_slice(&pt[3..]);
        let mut out = vec![0xf8, items.len() as u8];
        out.extend(items);
        out
    };
    let mut ten = [0u8; 10];
    ten[9] = 1;
    assert_eq!(
        NotePayload::decode(&wide(&ten)).unwrap(),
        NotePayload::decode(&pt).unwrap()
    );
    assert!(NotePayload::decode(&wide(&[1; 9])).is_err());
}

#[test]
fn seal_open_round_trip_and_widths() {
    let k = keys();
    let note = Note::deposit(
        Address([0x42; 20]),
        NATIVE_ASSET,
        10_000_000_000_000_000,
        Field::from(7u64),
        Field::from(9u64),
    )
    .unwrap();
    let payload = NotePayload::full(&note);
    // FULL with a 7-byte value: 99-byte plaintext, 171-byte note data (as the
    // SDK's deposits); a full word: 124 / 196 (as its transact outputs).
    assert_eq!(payload.encode(ValueWidth::Minimal).len(), 99);
    assert_eq!(payload.encode(ValueWidth::Word).len(), 124);
    for (width, len) in [(ValueWidth::Minimal, 171), (ValueWidth::Word, 196)] {
        let nd = payload
            .seal(width, &k.viewing_public_key(), &entropy(5))
            .unwrap();
        assert_eq!(nd.data.len(), len);
        assert_eq!(nd.hint, [7; 32]);
        assert_eq!(k.open_note(&nd.data), Some(payload));
    }
    // Not for another key, and tampering breaks the tag.
    let nd = payload
        .seal(ValueWidth::Word, &k.viewing_public_key(), &entropy(5))
        .unwrap();
    assert_eq!(open(&nd.data, &[0x09; 32]), None);
    let mut tampered = nd.data.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(k.open_note(&tampered), None);
    // Zero and low-order recipient keys are refused.
    assert!(seal(b"x", &[0; 32], &[1; 32], &[0; 24]).is_err());
    let mut low_order = [0u8; 32];
    low_order[0] = 1;
    assert!(seal(b"x", &low_order, &[1; 32], &[0; 24]).is_err());
}

#[test]
fn rlp_is_strict() {
    let good = NotePayload::Full {
        note_secret: Field::from(1u64),
        value: 0,
        token: NATIVE_ASSET,
        label: Field::from(2u64),
    }
    .encode(ValueWidth::Minimal);
    assert!(NotePayload::decode(&good).is_ok());
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(NotePayload::decode(&trailing).is_err());
    // A single byte < 0x80 written with a 0x81 prefix is non-canonical.
    assert!(NotePayload::decode(&[0xc4, 0x81, 0x02, 0x01, 0x80]).is_err());
    assert!(NotePayload::decode(&[]).is_err());
    assert!(NotePayload::decode(&[0xc0]).is_err());
}

#[test]
fn discover_finds_only_inserted_notes() {
    let k = keys();
    let owner = Address([0x42; 20]);
    let note = Note::deposit(owner, NATIVE_ASSET, 5, Field::from(1u64), Field::from(2u64)).unwrap();
    let other =
        Note::deposit(owner, NATIVE_ASSET, 6, Field::from(3u64), Field::from(4u64)).unwrap();
    let meta = |block, log_index| LogMeta {
        position: LogPosition { block, log_index },
        tx_hash: [block as u8; 32],
        block_timestamp: Some(1_000 + block),
    };
    let sealed = |n: &Note, seed| {
        NotePayload::full(n)
            .seal(ValueWidth::Minimal, &k.viewing_public_key(), &entropy(seed))
            .unwrap()
    };
    let mut events = Vec::new();
    for (block, n, inserted) in [(1, &note, true), (2, &other, false)] {
        let nd = sealed(n, block as u8);
        events.push(ChainEvent {
            meta: meta(block, 0),
            event: Event::Note {
                hint: nd.hint,
                data: nd.data,
            },
        });
        if inserted {
            events.push(ChainEvent {
                meta: meta(block, 1),
                event: Event::Deposited {
                    commitment: n.commitment().unwrap(),
                    asset: NATIVE_ASSET,
                    value: n.value,
                },
            });
        }
    }
    let (logs, tree, activity) = anchored(events.clone());
    let found = privacy_pools::v2::discover(&k, owner, &logs, &activity).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].note, note);
    assert_eq!(found[0].inserted.timestamp, 1_001);
    assert_eq!(found[0].inserted.leaf_index, 0);
    assert_eq!(
        tree.tree().leaves()[0],
        note.commitment_leaf(1_001).unwrap()
    );
    assert_eq!(found[0].spent, None);
    assert_eq!(
        found[0].nullifier,
        note.nullifier_hash(k.nullifying_key()).unwrap()
    );

    // A `Deposited` log alone (no leaf in the tree) is not enough: a log
    // source cannot invent a note by adding one.
    let forged = ChainEvent {
        meta: meta(3, 1),
        event: Event::Deposited {
            commitment: other.commitment().unwrap(),
            asset: NATIVE_ASSET,
            value: other.value,
        },
    };
    let mut logs = with_leaves(events);
    logs.extend([forged]);
    let tree = logs.state_tree().unwrap();
    assert!(logs.state_activity(&tree).is_err());
}

// --- SDK vectors ------------------------------------------------------------------------

/// Account B of the SDK vectors (same recipe as A).
fn keys_b() -> Keys {
    let sig = hex::decode(format!("{}1b", "cd".repeat(64))).unwrap();
    Keys::from_signature(&sig, owner_b(), 0).unwrap()
}

fn owner_a() -> Address {
    Address::from_hex("0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF").unwrap()
}

fn owner_b() -> Address {
    Address::from_hex("0x000000000000000000000000000000000000b0b0").unwrap()
}

fn bytes(h: &str) -> Vec<u8> {
    hex::decode(h.strip_prefix("0x").unwrap_or(h)).unwrap()
}

fn fx(h: &str) -> Field {
    Field::from_hex(h).unwrap()
}

/// `n` consecutive bytes starting at `first` (the vectors' `0x0102…` style).
fn run<const N: usize>(first: u8) -> [u8; N] {
    std::array::from_fn(|i| first.wrapping_add(i as u8))
}

fn field_run(first: u8) -> Field {
    Field::from_bytes_be(&run::<32>(first))
}

/// The C1 / C2 label: `P(P(nah_C1, ETH, 1e16, 0), depositSecret_C1)`.
const LABEL_C1: &str = "0x16a22483a5f8699777ad5f2dd16a7248efcda59dd2fa39357debcbfce7be4516";

const C1_DATA: &str = "64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d484666162636465666768696a6b6c6d6e6f707172737475767778507b203108cd85823fe70b6a66cc87555a4901f886cd4ea4f011ba9ee10be2e598e1ab34cdbc7c4cff43e1b4b8f30d7661bd6536545931b8fe13be626f714ce4ecda6c1eb90539138f934cc0b6b7f5132f3edf12ed1e3d09b1bc3159c243adc17e1c6aff1b12ac4c6dbbeb3c29f08d2351d686";

#[test]
fn sdk_account_keys() {
    let (a, b) = (keys(), keys_b());
    assert_eq!(
        hex::encode(a.viewing_private_key()),
        "48d658ea285c22de3b72ddf39db4fac84af799f193b2e9c5cbfc4a4cd612ca68"
    );
    assert_eq!(
        hex::encode(a.viewing_public_key()),
        "561d14ec99193812f74cf728aff2bcffdc2c762548ef2ba96f9d3fc684d5403b"
    );
    assert_eq!(
        a.nullifying_key(),
        fx("0x0f22e94df31b8aec2307d0cdbd63420864ead3910473bd50d19466604d244b4c")
    );
    assert_eq!(
        hex::encode(b.viewing_private_key()),
        "50bccef8cca1a07f3390d3dc7c1c1b8115e764a23460224714d936a55d2d124b"
    );
    assert_eq!(
        hex::encode(b.viewing_public_key()),
        "b2929d165f30d44e34d910d67fa87627bd776ddea56e1c507de433c7cebd5878"
    );
    assert_eq!(
        b.nullifying_key(),
        fx("0x25fec9065d879a37912655f412c808c2df1f49383c56b9cf2aefcdc3795da3f1")
    );
}

/// C1: a self-deposit's NoteData (FULL, minimal 7-byte value), its context,
/// and discovery by account A only.
#[test]
fn c1_deposit_note_data_matches_sdk() {
    let (a, b) = (keys(), keys_b());
    let note = Note::deposit(
        owner_a(),
        NATIVE_ASSET,
        0x2386f26fc10000,
        field_run(0x01),
        field_run(0x21),
    )
    .unwrap();
    assert_eq!(
        note.note_address_hash().unwrap(),
        fx("0x005768cac1047796c665cfc40377ac318a57418807b938ffce99a50b538c193c")
    );
    assert_eq!(note.label, fx(LABEL_C1));
    let commitment = fx("0x2ae5467d510a74e353a2a05244a7f7cf1ff28b8c5c77a99b6297552ec9793e87");
    assert_eq!(note.commitment().unwrap(), commitment);

    let payload = NotePayload::full(&note);
    assert_eq!(
        hex::encode(payload.encode(ValueWidth::Minimal)),
        "f8610201a00102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20872386f26fc1000094eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeea016a22483a5f8699777ad5f2dd16a7248efcda59dd2fa39357debcbfce7be4516"
    );
    let nd = payload
        .seal(
            ValueWidth::Minimal,
            &a.viewing_public_key(),
            &SealEntropy {
                ephemeral_secret: run(0x41),
                nonce: run(0x61),
                hint: run(0x81),
            },
        )
        .unwrap();
    assert_eq!(nd.hint, run::<32>(0x81));
    assert_eq!(hex::encode(&nd.data), C1_DATA);
    assert_eq!(nd.data.len(), 171);
    assert_eq!(
        deposit_context(&nd),
        fx("0x0017bdbf7ac18bd2c22554ac40bf797e0e5174f7bbee70d221369d931c20628d")
    );

    // The SDK's bytes open for A (and only A) to the same payload.
    let sdk = bytes(C1_DATA);
    assert_eq!(a.open_note(&sdk), Some(payload));
    assert_eq!(b.open_note(&sdk), None);
    let (logs, _, activity) = anchored([
        ChainEvent {
            meta: meta_at(0xa1, 1),
            event: Event::Note {
                hint: nd.hint,
                data: sdk.clone(),
            },
        },
        ChainEvent {
            meta: meta_at(0xa1, 2),
            event: Event::Deposited {
                commitment,
                asset: NATIVE_ASSET,
                value: note.value,
            },
        },
    ]);
    let found = discover(&a, owner_a(), &logs, &activity).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].note, found[0].commitment), (note, commitment));
    assert!(discover(&b, owner_b(), &logs, &activity)
        .unwrap()
        .is_empty());
}

fn meta_at(block: u64, log_index: u64) -> LogMeta {
    LogMeta {
        position: LogPosition { block, log_index },
        tx_hash: [block as u8; 32],
        block_timestamp: Some(1_000 + block),
    }
}

const C1_ASP: &str = "489cebba7a166c619835fe12eedc581dbfc1b36de10c830e4f0bc1c48734864b1112131415161718191a1b1c1d1e1f20212223242526272895fbeefd1a5bd32ace1c5b24b2b0e306e1dab6aaf797d2dde8d85fd0fb3e553c86c09f2408993db4edf07eb09b3a7d8af125ae785afe3889ce129b5c6e1a3e52c468bc156fe5ab7f254bbe73da6214cb648d21adb395691c86b16fad83a3f09ca050c879378cb134a68e27e5cd5c9c336cd30b4b1a55001fc46c3c54b53bc4ce7f5c8d51bb703883343f60f81a3d27beb3f11c3ec870343f0036e74b06e1088868396fedc0657eda24ba089fd0369a1a450777326509121b1f91cb84ec0d51de98466a9c4663a96c51d1ac0ef0c304dbc1151e6e0ff371dc0a1d31ee4ca90a6db1c50b9a005c8f7a4de65d2ca3a64928fabc3f0da2b36893795cd36332b6cd89bdb63828cdb59cd91fe45a35a009d42627ae0d18dae5bf834b922af89ef2ce6d";
const C1_ASP_JSON: &str = r#"{"noteAddressHash":"0x005768cac1047796c665cfc40377ac318a57418807b938ffce99a50b538c193c","tokenId":"0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE","value":"0x2386f26fc10000","depositSecret":"0x2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40","metadata":"0x0"}"#;
const V2_ASP: &str = "5dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22404142434445464748494a4b4c4d4e4f50515253545556574cfcccc35834500e9ce41c6e0d1c3dec0aa089888757f7f38d752b2911e0b60360fcf1db213af845c844221314d5b86b400e0cdcc9f5fe6836635df1eec80813ee59cfc186b7bdae3292c662d291c64ab24d1b26d6768a5896123ba120f2770a922d87c1c22ce0f73e6316bd1897dac0be80ab031dc77541ccb7197724ec00bc0ab3ad6abf300fa2fa41ac71eb7cd3602e486cc7c59c1e26a226c91608fa3a4e20263d56e4d93d4dda2481d4f14ad1585fc705c0c90490584d1cfe311e7f508414139d5c09b85f3af23c5f529d268516746499a1fcbb0152d7d475301ea7245025a7403514f68d54cacf5ac2df0641c9231858d2a6f48d631819f9665c73c5e26775d1f4022aaa5a3d9cc050e037871c76177675f464bc9e07d4383870f3449e6b";
const V2_ASP_JSON: &str = r#"{"noteAddressHash":"0x0f318b707ae479b9a4f3424c53fe880c5e35c2c81c7de34d9d187e28c2f41dfb","tokenId":"0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE","value":"0xde0b6b3a7640000","depositSecret":"0x2222222222222222222222222222222222222222222222222222222222222222","metadata":"0x0"}"#;

/// The C1 and V2 ASP ciphertexts, as `asp_ciphertext` builds them.
fn rust_asp_ciphertexts() -> [Vec<u8>; 2] {
    let c1 = asp_ciphertext(
        fx("0x005768cac1047796c665cfc40377ac318a57418807b938ffce99a50b538c193c"),
        NATIVE_ASSET,
        0x2386f26fc10000,
        field_run(0x21),
        &bytes("3a553d74792d727efa9b9a4cde3da1ad93f1a2d0c09cb639b1a3c0fda14cbe24")
            .try_into()
            .unwrap(),
        &run(0xe1),
        &run(0x11),
    )
    .unwrap();
    let v2 = asp_ciphertext(
        fx("0x0f318b707ae479b9a4f3424c53fe880c5e35c2c81c7de34d9d187e28c2f41dfb"),
        NATIVE_ASSET,
        1_000_000_000_000_000_000,
        Field::from_bytes_be(&[0x22; 32]),
        &bytes("f77ff4b10788bfdca62ca0bb160d427cf5762d85f2b5cad6807ec9c3febbde09")
            .try_into()
            .unwrap(),
        &[0x03; 32],
        &run(0x40),
    )
    .unwrap();
    [c1, v2]
}

/// The SDK's ASP ciphertexts open with the ASP key to its JSON; ours carry
/// the same ephemeral key and nonce, are as long (344 / 345 bytes, like the
/// real Sepolia deposit's LabelRegistered) and open to the same JSON up to
/// the case of the token address.
#[test]
fn asp_ciphertext_opens_to_the_sdk_json() {
    let c1_priv: [u8; 32] = run(0xc1);
    let v2_priv = [0x0a; 32];
    let sdk = [bytes(C1_ASP), bytes(V2_ASP)];
    let json = [C1_ASP_JSON, V2_ASP_JSON];
    assert_eq!(open(&sdk[0], &c1_priv).unwrap(), json[0].as_bytes());
    assert_eq!(open(&sdk[1], &v2_priv).unwrap(), json[1].as_bytes());
    assert_eq!((sdk[0].len(), json[0].len()), (344, 272));
    assert_eq!(open(&sdk[0], &v2_priv), None);

    let ours = rust_asp_ciphertexts();
    for (i, (ct, key)) in ours.iter().zip([c1_priv, v2_priv]).enumerate() {
        assert_eq!(ct.len(), sdk[i].len(), "vector {i}");
        assert_eq!(
            ct[..56],
            sdk[i][..56],
            "ephemeral key and nonce, vector {i}"
        );
        let pt = String::from_utf8(open(ct, &key).unwrap()).unwrap();
        assert!(pt.eq_ignore_ascii_case(json[i]), "vector {i}: {pt}");
    }
}

/// Byte-exact against the SDK (whose JSON carries the token id as the caller
/// spelled it: the EIP-55 form `0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE`).
#[test]
fn asp_ciphertext_matches_sdk_bytes() {
    let [c1, v2] = rust_asp_ciphertexts();
    assert_eq!(hex::encode(c1), C1_ASP);
    assert_eq!(hex::encode(v2), V2_ASP);
}

/// The SDK writes the token id exactly as its caller spelled it (lowercase
/// in, lowercase out); `asp_ciphertext` takes an `Address` and always writes
/// EIP-55, like the SDK's own `NATIVE_ASSET_ADDRESS`. The ASP's decoder is
/// case-insensitive, so the spelling only changes the ciphertext bytes.
#[test]
fn asp_ciphertext_writes_the_checksummed_token() {
    let [c1, _] = rust_asp_ciphertexts();
    let asp_private: [u8; 32] = std::array::from_fn(|i| 0xc1 + i as u8);
    let plaintext = open(&c1, &asp_private).expect("ASP opens its ciphertext");
    let json: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
    assert_eq!(
        json["tokenId"],
        "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE"
    );
    assert_eq!(
        NATIVE_ASSET.to_checksum(),
        "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE"
    );
}

/// C2: a 1-in / 2-out transact's NoteData (change to self, recipient to B,
/// both FULL with 32-byte values) and its context; each account finds only
/// its own note.
#[test]
fn c2_transact_note_data_matches_sdk() {
    let (a, b) = (keys(), keys_b());
    let label = fx(LABEL_C1);
    let change = Note {
        owner: owner_a(),
        secret: field_run(0x02),
        token: NATIVE_ASSET,
        value: 6_000_000_000_000_000,
        label,
    };
    let recipient = Note {
        owner: owner_b(),
        secret: field_run(0x03),
        token: NATIVE_ASSET,
        value: 4_000_000_000_000_000,
        label,
    };
    let change_data = "0233f006ef4bed144ea0a5bb46c7067c7c2acec5f8cc811f3df59fdcd5ac76147172737475767778797a7b7c7d7e7f808182838485868788d5753616ae261f11400ca4d5d5264cae55a6e2888269eb72a4f472973886f4d7e935efe3b019440436947e3e63c47de251b42f054407c202e166a026143e1c4ee2b57c1d803fa65c220dbba1a2d9cafdee9e777dd16c2ff76ad352902608e9da3ded6e8f0be67cad1b330dbc30eeaa9704c55e2dc89384250e6343be2c5f74adb72b66861632518da671bfd1";
    let recipient_data = "99552ddf292b964e9b21f22a67cbbe31e0e1e6666baad080e48e563eb9c4c31772737475767778797a7b7c7d7e7f80818283848586878889cf3c4e93af8b770693022903819a832aa85bc970c549ca3725bc5445b4fab97e1f51b4ebcb2bbe887aad225c7b5f183ad35696f3e6d58800f27cac4dee6306ebe23c7fe459dba8744f91d1d47e357fa17d0f13d560ebdd57bcf4ac8e51e0b4159dd4119c48b09a43b8a32a06c78e423d3a0d5e474e496e41035c097a990a2a2aea0bda859fb014dda7533428";

    let cp = NotePayload::full(&change);
    assert_eq!(
        hex::encode(cp.encode(ValueWidth::Word)),
        "f87a0201a002030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021a0000000000000000000000000000000000000000000000000001550f7dca7000094eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeea016a22483a5f8699777ad5f2dd16a7248efcda59dd2fa39357debcbfce7be4516"
    );
    let change_nd = cp
        .seal(
            ValueWidth::Word,
            &a.viewing_public_key(),
            &SealEntropy {
                ephemeral_secret: run(0x51),
                nonce: run(0x71),
                hint: run(0x91),
            },
        )
        .unwrap();
    assert_eq!(hex::encode(&change_nd.data), change_data);
    let rp = NotePayload::full(&recipient);
    let recipient_nd = rp
        .seal(
            ValueWidth::Word,
            &b.viewing_public_key(),
            &SealEntropy {
                ephemeral_secret: run(0x52),
                nonce: run(0x72),
                hint: run(0x92),
            },
        )
        .unwrap();
    assert_eq!(hex::encode(&recipient_nd.data), recipient_data);
    assert_eq!((change_nd.data.len(), recipient_nd.data.len()), (196, 196));

    let params = TransactParams {
        processor: owner_a(),
        data: vec![],
    };
    assert_eq!(
        transact_context(&params, &[change_nd.clone(), recipient_nd.clone()]),
        fx("0x19363f1ca2eaf3a545bbc76ef6779f2ba60517f5bfabf4652454cd5c3ba52de8")
    );

    let cc = fx("0x04e442813344c5ade115b080301550aab561cbd0b9ce0aa2637b0b5220f8f86b");
    let rc = fx("0x2e8dd39bbba667e35bcaa4a865d0e70ab8a7c227bf2cbbe556f55d176dcd8a09");
    assert_eq!(change.commitment().unwrap(), cc);
    assert_eq!(recipient.commitment().unwrap(), rc);
    assert_eq!(
        recipient.note_address_hash().unwrap(),
        fx("0x1870073aa771212e3a74c30599d2b1c39c964fc54ce227deb7d97436d5a3ff55")
    );
    // The sender only knows the recipient's address hash: same commitment.
    let out = OutputNote {
        note_address_hash: recipient.note_address_hash().unwrap(),
        value: recipient.value,
        label,
    };
    assert_eq!(out.commitment(NATIVE_ASSET).unwrap(), rc);

    let (sdk_change, sdk_recipient) = (bytes(change_data), bytes(recipient_data));
    assert_eq!(a.open_note(&sdk_change), Some(cp));
    assert_eq!(a.open_note(&sdk_recipient), None);
    assert_eq!(b.open_note(&sdk_recipient), Some(rp));
    assert_eq!(b.open_note(&sdk_change), None);

    // Discovery over the transact's logs (LeavesInserted, Note, Note, Transacted).
    let mut events = vec![
        ChainEvent {
            meta: meta_at(0xb1, 2),
            event: Event::Note {
                hint: recipient_nd.hint,
                data: sdk_recipient,
            },
        },
        ChainEvent {
            meta: meta_at(0xb1, 1),
            event: Event::Note {
                hint: change_nd.hint,
                data: sdk_change,
            },
        },
        ChainEvent {
            meta: meta_at(0xb1, 3),
            event: Event::Transacted {
                commitments: vec![cc, rc],
                nullifiers: vec![Field::from(77u64)],
                asset: Address::ZERO,
                withdrawn: 0,
                caller: owner_a(),
            },
        },
    ];
    let (logs, _, activity) = anchored(events.clone());
    let fa = discover(&a, owner_a(), &logs, &activity).unwrap();
    assert_eq!(fa.len(), 1);
    assert_eq!((fa[0].note, fa[0].commitment), (change, cc));
    assert_eq!(fa[0].announced.position.log_index, pos(1));
    assert_eq!(fa[0].inserted.meta.position.log_index, pos(3));
    // Leaves: [cc, rc, n77]; the change output is the first.
    assert_eq!(fa[0].inserted.leaf_index, 0);
    assert_eq!(fa[0].spent, None);
    assert_eq!(
        change.nullifier_hash(a.nullifying_key()).unwrap(),
        fx("0x110f9eb874fd7b441b22768f009040e8f2faf881e304f90959ffbf62f5cf690e")
    );
    assert_eq!(
        fa[0].nullifier,
        change.nullifier_hash(a.nullifying_key()).unwrap()
    );
    let fb = discover(&b, owner_b(), &logs, &activity).unwrap();
    assert_eq!(fb.len(), 1);
    assert_eq!((fb[0].note, fb[0].commitment), (recipient, rc));
    assert_eq!(fb[0].inserted.leaf_index, 1);

    // Once A's change nullifier shows up in a later transact, it is spent.
    let spend = ChainEvent {
        meta: meta_at(0xb9, 0),
        event: Event::Transacted {
            // A transact always creates a note too (here: someone's change).
            commitments: vec![Field::from(4242u64)],
            nullifiers: vec![fa[0].nullifier],
            asset: NATIVE_ASSET,
            withdrawn: change.value,
            caller: owner_a(),
        },
    };
    events.push(spend.clone());
    let (logs, _, activity) = anchored(events);
    let spent = discover(&a, owner_a(), &logs, &activity).unwrap()[0].spent;
    let spent = spent.expect("spent");
    assert_eq!(spent.meta.position.block, 0xb9);
    assert_eq!(spent.timestamp, 1_000 + 0xb9);
    // Leaves: [cc, rc, n77, c4242, n_change].
    assert_eq!(spent.leaf_index, 4);

    // Dropping that `Transacted` but keeping its `LeavesInserted` (a source
    // hiding the spend) fails instead of showing the note unspent.
    let mut hidden = ChainLogs::new();
    hidden.extend(
        logs.events()
            .iter()
            .filter(|e| {
                e.meta.position
                    != LogPosition {
                        block: 0xb9,
                        log_index: pos(0),
                    }
            })
            .cloned(),
    );
    let tree = hidden.state_tree().unwrap();
    assert!(hidden.state_activity(&tree).is_err());
}

/// C3: a payment-request (BLIND) note sealed to the request's key with the
/// request tag as hint: the payload decodes to the slot's address hash, and
/// neither B's viewing key nor catch-all discovery picks it up.
#[test]
fn c3_payment_request_blind_payload() {
    let b = keys_b();
    let plaintext = "f87a0202a0084a7087fb803cb5cefddd215ef3c42ca03a401632869fddec77cf48f1ff5777a0000000000000000000000000000000000000000000000000000e35fa931a000094eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeea016a22483a5f8699777ad5f2dd16a7248efcda59dd2fa39357debcbfce7be4516";
    let data = "755fe1dba8a3cdbe3aaa1f2961c41edcf34341c922431b98f45d2d8c56c90b7e737475767778797a7b7c7d7e7f808182838485868788898a7619c2243d871d86039ac0f277bafb4ba30aa21278fce93ef2b59e5aa82f5ced54ac6f0fe0f61a555f5bd0063349983691571782991bcba402c5280da60ff045a3ab7e94a30f97a84ad604925b61a422d3c770f4aea62fd0c2d63f1b1ad2ce0a480593785673362ff2ea43d404206f0fc9b8cbe2b96edb31faad10a0476d2cc493d8af985185272ebc311f96";
    let tag: [u8; 32] = bytes("1aedbca735cd96d6e07fb428d492269a6825120935df27472c0d65a974e65dd8")
        .try_into()
        .unwrap();
    let pay_priv: [u8; 32] =
        bytes("9055881b1a9a3d62df2d47259ebc90215a325a10c50a067a66651d5ee644ce55")
            .try_into()
            .unwrap();
    let pay_pub: [u8; 32] =
        bytes("80a8ca9ede9e21739348ef7b899e760fb205f08e7d4bf9fca436efe82b7a892d")
            .try_into()
            .unwrap();
    let slot_secret = field_run(0x04);
    let slot_nah = fx("0x084a7087fb803cb5cefddd215ef3c42ca03a401632869fddec77cf48f1ff5777");
    assert_eq!(
        note::note_address_hash(owner_b(), slot_secret).unwrap(),
        slot_nah
    );

    let blind = NotePayload::Blind {
        note_address_hash: slot_nah,
        value: 4_000_000_000_000_000,
        token: NATIVE_ASSET,
        label: fx(LABEL_C1),
    };
    assert_eq!(NotePayload::decode(&bytes(plaintext)).unwrap(), blind);
    assert_eq!(hex::encode(blind.encode(ValueWidth::Word)), plaintext);
    let nd = blind
        .seal(
            ValueWidth::Word,
            &pay_pub,
            &SealEntropy {
                ephemeral_secret: run(0x53),
                nonce: run(0x73),
                hint: tag,
            },
        )
        .unwrap();
    assert_eq!((nd.hint, hex::encode(&nd.data)), (tag, data.to_string()));

    let sdk = bytes(data);
    let opened = open(&sdk, &pay_priv).unwrap();
    assert_eq!(hex::encode(&opened), plaintext);
    assert_eq!(NotePayload::decode(&opened).unwrap(), blind);
    assert_eq!(b.open_note(&sdk), None, "not for B's viewing key");

    // The recipient rebuilds the note from its slot secret.
    let commitment = fx("0x1be8dc6325312ba7f800999397b1509100fcdcb13edea34abdf904cccedc985c");
    let note = Note {
        owner: owner_b(),
        secret: slot_secret,
        token: NATIVE_ASSET,
        value: 4_000_000_000_000_000,
        label: fx(LABEL_C1),
    };
    assert_eq!(note.commitment().unwrap(), commitment);

    // Catch-all discovery skips BLIND payloads, even ones sealed to its key.
    let to_b = blind
        .seal(
            ValueWidth::Word,
            &b.viewing_public_key(),
            &SealEntropy {
                ephemeral_secret: run(0x53),
                nonce: run(0x73),
                hint: tag,
            },
        )
        .unwrap();
    assert_eq!(b.open_note(&to_b.data), Some(blind));
    let (logs, _, activity) = anchored([
        ChainEvent {
            meta: meta_at(0xc1, 1),
            event: Event::Note {
                hint: tag,
                data: sdk,
            },
        },
        ChainEvent {
            meta: meta_at(0xc1, 2),
            event: Event::Note {
                hint: tag,
                data: to_b.data,
            },
        },
        ChainEvent {
            meta: meta_at(0xc1, 3),
            event: Event::Transacted {
                commitments: vec![commitment],
                nullifiers: vec![Field::from(1u64)],
                asset: Address::ZERO,
                withdrawn: 0,
                caller: owner_a(),
            },
        },
    ]);
    assert!(discover(&b, owner_b(), &logs, &activity)
        .unwrap()
        .is_empty());
}

/// V2: a deposit whose value the caller wrote with an odd number of nibbles
/// (`0xde0b6b3a7640000`): the SDK pads it to 8 bytes, as the minimal width does.
#[test]
fn v2_odd_length_deposit_value_matches_sdk() {
    let a = keys();
    let note = Note::deposit(
        owner_a(),
        NATIVE_ASSET,
        1_000_000_000_000_000_000,
        Field::from_bytes_be(&[0x11; 32]),
        Field::from_bytes_be(&[0x22; 32]),
    )
    .unwrap();
    assert_eq!(
        note.note_address_hash().unwrap(),
        fx("0x0f318b707ae479b9a4f3424c53fe880c5e35c2c81c7de34d9d187e28c2f41dfb")
    );
    assert_eq!(
        note.label,
        fx("0x153f797f8ff37b68d669a8518436956c09473c6fddfb08091e58c61b099fbd59")
    );
    let commitment = fx("0x218ef31efc14b64be6c35ee7274b65728d84492edb1e748c47844dad26dbcddf");
    assert_eq!(note.commitment().unwrap(), commitment);
    let payload = NotePayload::full(&note);
    assert_eq!(
        hex::encode(payload.encode(ValueWidth::Minimal)),
        "f8620201a01111111111111111111111111111111111111111111111111111111111111111880de0b6b3a764000094eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeea0153f797f8ff37b68d669a8518436956c09473c6fddfb08091e58c61b099fbd59"
    );
    let data = "ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d59202122232425262728292a2b2c2d2e2f30313233343536373f94e7606cee49c94a05e04d76550ec8f53909bb156b72995242dadb21efa25bdf01cfb18bf2f4cac0a279016ab3e172161453d0b128a7b76814694070b917045e6c73ae1da1fbf3df8f1e00e2dad1baddd19678af9981e64668e056af095490c5344ba7d6888bcb58fe2f3da4c6818e543dc5e6";
    let nd = payload
        .seal(
            ValueWidth::Minimal,
            &a.viewing_public_key(),
            &SealEntropy {
                ephemeral_secret: [0x02; 32],
                nonce: run(0x20),
                hint: [0xbb; 32],
            },
        )
        .unwrap();
    assert_eq!(hex::encode(&nd.data), data);
    assert_eq!(nd.data.len(), 172);
    assert_eq!(
        deposit_context(&nd),
        fx("0x0de758c68649fdaafdada065525eabc8e8c58cecdcb2c017b0d2317eb9622d3b")
    );
    assert_eq!(a.open_note(&bytes(data)), Some(payload));
    assert_eq!(
        note.nullifier_hash(a.nullifying_key()).unwrap(),
        fx("0x22d8d22fa852280f8060a8ac87c82b78ca965c60aa99df20407454ebabceb873")
    );
}

/// Legacy v1 plaintext sealed like the SDK vector: byte-exact, and catch-all
/// opens it to the note with commitment 0x2612…3e16.
#[test]
fn legacy_v1_note_data_matches_sdk() {
    let a = keys();
    let pt = bytes("f85b01a011111111111111111111111111111111111111111111111111111111111111118203e894eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeea0153f797f8ff37b68d669a8518436956c09473c6fddfb08091e58c61b099fbd59");
    let data = "f5b2d6e60f9477e310c2982daaa6c9136c108a1777c5947e448fa37d68174557c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7ebfdbaf45bc510b3d87ed5b4ccc1a0fb1445e1f6cc4d0aa97135912f53c8961fd1fe2fa914be25a2b9ab3524c88b1b43b4563f31532560461296fafdfd2a9f00bc5c038086cd87ed71d9692f075be74c566ce7ef16aae04f0b5ae45c59e89ea31eecfaa09acb39659195849c23";
    let sealed = seal(&pt, &a.viewing_public_key(), &[0x06; 32], &run(0xc0)).unwrap();
    assert_eq!(hex::encode(&sealed), data);
    assert_eq!(sealed.len(), 165);
    let Some(NotePayload::Full {
        note_secret,
        value,
        token,
        label,
    }) = a.open_note(&bytes(data))
    else {
        panic!("legacy note not opened");
    };
    assert_eq!((value, token), (1000, NATIVE_ASSET));
    let note = Note {
        owner: owner_a(),
        secret: note_secret,
        token,
        value,
        label,
    };
    assert_eq!(
        note.commitment().unwrap(),
        fx("0x2612951ceef55964dbd7ed5a0d4bdc80b227719617fb1f23212f057a98ab3e16")
    );
}

// --- RLP: aliasing and edge cases ---------------------------------------------------------

/// A plain RLP list of byte strings (test-side encoder, short forms only
/// for items; long-form list header up to 255 bytes).
fn rlp(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for it in items {
        match it.len() {
            1 if it[0] < 0x80 => body.push(it[0]),
            n @ 0..=55 => {
                body.push(0x80 + n as u8);
                body.extend_from_slice(it);
            }
            n => {
                assert!(n < 256);
                body.extend_from_slice(&[0xb8, n as u8]);
                body.extend_from_slice(it);
            }
        }
    }
    let mut out = match body.len() {
        n @ 0..=55 => vec![0xc0 + n as u8],
        n => {
            assert!(n < 256);
            vec![0xf8, n as u8]
        }
    };
    out.extend(body);
    out
}

/// `X + p` as 32 big-endian bytes (X small enough not to overflow).
fn plus_p(x: &[u8; 32]) -> [u8; 32] {
    const P: [u8; 32] = [
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58,
        0x5d, 0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00,
        0x00, 0x01,
    ];
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let s = x[i] as u16 + P[i] as u16 + carry;
        out[i] = s as u8;
        carry = s >> 8;
    }
    assert_eq!(carry, 0);
    out
}

fn word(x: u128) -> [u8; 32] {
    Field::from(x).to_bytes_be()
}

const LABEL_BASE: &str = "153f797f8ff37b68d669a8518436956c09473c6fddfb08091e58c61b099fbd59";

/// The SDK's aliasing vector: a FULL payload whose secret, value or label is
/// written as `X + p` (value also as `5p + X` over 40 bytes) gives the same
/// commitment as `X`. Rust reduces each to the field and keeps the reduced
/// value — never the raw `X + p`.
#[test]
fn aliased_payload_fields_reduce_to_the_same_note() {
    let label = bytes(LABEL_BASE);
    let secret = word(5);
    let value = word(1000);
    let tok = [0xee; 20];
    let base = NotePayload::decode(&rlp(&[&[2], &[1], &secret, &value, &tok, &label])).unwrap();
    let NotePayload::Full {
        note_secret,
        value: v,
        token,
        label: l,
    } = base
    else {
        panic!()
    };
    let note = Note {
        owner: owner_a(),
        secret: note_secret,
        token,
        value: v,
        label: l,
    };
    let base_commitment = fx("0x1de98c38fec308aa449374efc3ad24cd0a93115544d0cb856fb98439e6b993a6");
    assert_eq!(note.commitment().unwrap(), base_commitment);
    assert_eq!(
        hex::encode(plus_p(&value)),
        "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f00003e9"
    );

    let label32: [u8; 32] = label.clone().try_into().unwrap();
    let five_p_plus_1000 =
        bytes("0000000000000000f1f5883e65f820d099915c908786b9d1c903896a609f32d65369cbe3b00003ed");
    assert_eq!(five_p_plus_1000.len(), 40);
    let variants: [(&str, Vec<u8>); 4] = [
        (
            "secret + p",
            rlp(&[&[2], &[1], &plus_p(&secret), &value, &tok, &label]),
        ),
        (
            "value + p",
            rlp(&[&[2], &[1], &secret, &plus_p(&value), &tok, &label]),
        ),
        (
            "label + p",
            rlp(&[&[2], &[1], &secret, &value, &tok, &plus_p(&label32)]),
        ),
        (
            "value 5p + X, 40 bytes",
            rlp(&[&[2], &[1], &secret, &five_p_plus_1000, &tok, &label]),
        ),
    ];
    for (what, pt) in variants {
        assert_eq!(NotePayload::decode(&pt).unwrap(), base, "{what}");
    }
    // And through encryption, as a scanner sees it.
    let a = keys();
    let pt = rlp(&[
        &[2],
        &[1],
        &plus_p(&secret),
        &plus_p(&value),
        &tok,
        &plus_p(&label32),
    ]);
    let sealed = seal(&pt, &a.viewing_public_key(), &[9; 32], &[8; 24]).unwrap();
    assert_eq!(a.open_note(&sealed), Some(base));
}

/// The value must reduce below 2^128 (the circuit's range): the SDK keeps a
/// 40-byte `0xff…` value raw, the Rust rule refuses it.
#[test]
fn payload_value_must_reduce_below_2_pow_128() {
    let secret = [0x11; 32];
    let tok = [0xee; 20];
    let label = bytes(LABEL_BASE);
    let full =
        |value: &[u8]| NotePayload::decode(&rlp(&[&[2], &[1], &secret, value, &tok, &label]));
    let value_of = |r: privacy_pools::Result<NotePayload>| match r.unwrap() {
        NotePayload::Full { value, .. } => value,
        NotePayload::Blind { .. } => panic!(),
    };
    assert_eq!(value_of(full(&[0xff; 16])), u128::MAX);
    assert_eq!(value_of(full(&word(u128::MAX))), u128::MAX);
    assert_eq!(value_of(full(&[0x00])), 0);
    assert_eq!(value_of(full(&[0x00; 32])), 0);
    assert_eq!(value_of(full(&[0x03, 0xe8])), 1000);
    assert_eq!(value_of(full(&[0x00, 0x00, 0x03, 0xe8])), 1000); // leading zeros kept by TS
    let mut two_128 = vec![1u8];
    two_128.extend([0u8; 16]);
    assert!(full(&two_128).is_err());
    // p + 2^128 reduces to 2^128: still out of range.
    assert!(full(&bytes(
        "30644e72e131a029b85045b68181585e2833e84879b9709143e1f593f0000001"
    ))
    .is_err());
    assert!(full(&[0xff; 40]).is_err(), "SDK valueHuge");
}

#[test]
fn rlp_edge_cases() {
    let s = [0x11u8; 32];
    let tok = [0xee; 20];
    let label = bytes(LABEL_C1);
    let v = [0x03, 0xe8];
    let ok = NotePayload::Full {
        note_secret: Field::from_bytes_be(&s),
        value: 1000,
        token: NATIVE_ASSET,
        label: fx(LABEL_C1),
    };
    let dec = |items: &[&[u8]]| NotePayload::decode(&rlp(items));
    // The canonical forms, and our encoder agrees with the test encoder.
    assert_eq!(dec(&[&[2], &[1], &s, &v, &tok, &label]).unwrap(), ok);
    assert_eq!(dec(&[&[1], &s, &v, &tok, &label]).unwrap(), ok);
    assert_eq!(
        ok.encode(ValueWidth::Minimal),
        rlp(&[&[2], &[1], &s, &v, &tok, &label])
    );
    // Non-minimal version / kind strings are accepted, as the SDK's
    // Number(hex) does (verNonMinimal, kindNonMinimal, v1NonMinimal).
    assert_eq!(dec(&[&[0, 2], &[1], &s, &v, &tok, &label]).unwrap(), ok);
    assert_eq!(dec(&[&[2], &[0, 1], &s, &v, &tok, &label]).unwrap(), ok);
    assert_eq!(dec(&[&[0, 1], &s, &v, &tok, &label]).unwrap(), ok);
    // An empty version (verZeroLen), unknown versions and kinds.
    assert!(dec(&[&[], &[1], &s, &v, &tok, &label]).is_err());
    assert!(dec(&[&[0], &[1], &s, &v, &tok, &label]).is_err());
    assert!(dec(&[&[3], &[1], &s, &v, &tok, &label]).is_err());
    assert!(dec(&[&[2], &[3], &s, &v, &tok, &label]).is_err());
    assert!(dec(&[&[2], &[0], &s, &v, &tok, &label]).is_err());
    assert!(dec(&[&[2], &[], &s, &v, &tok, &label]).is_err());
    // An empty value (0x80) is refused; a single zero byte is zero.
    assert!(dec(&[&[2], &[1], &s, &[], &tok, &label]).is_err());
    assert!(dec(&[&[1], &s, &[], &tok, &label]).is_err());
    // Wrong widths: secret / label not 32 bytes, token not 20 (tokenShort,
    // secretShort), for v2 FULL, BLIND and v1.
    for (what, items) in [
        (
            "secret 31",
            vec![&[2u8][..], &[1], &s[..31], &v, &tok, &label],
        ),
        ("secret 33", vec![&[2], &[1], &[0x11; 33], &v, &tok, &label]),
        ("token 19", vec![&[2], &[1], &s, &v, &tok[..19], &label]),
        ("token 21", vec![&[2], &[1], &s, &v, &[0xee; 21], &label]),
        ("token 32", vec![&[2], &[1], &s, &v, &s, &label]),
        ("label 31", vec![&[2], &[1], &s, &v, &tok, &label[..31]]),
        ("label 33", vec![&[2], &[1], &s, &v, &tok, &[0x16; 33]]),
        ("blind nah 31", vec![&[2], &[2], &s[..31], &v, &tok, &label]),
        (
            "blind token 19",
            vec![&[2], &[2], &s, &v, &tok[..19], &label],
        ),
        ("v1 secret 31", vec![&[1], &s[..31], &v, &tok, &label]),
        ("v1 token 19", vec![&[1], &s, &v, &tok[..19], &label]),
    ] {
        assert!(dec(&items).is_err(), "{what}");
    }
    // Wrong item counts (extraField, a kind-less v2 list, short lists).
    assert!(dec(&[&[2], &[1], &s, &v, &tok, &label, &[0]]).is_err());
    assert!(dec(&[&[2], &s, &v, &tok, &label]).is_err());
    assert!(dec(&[&[1], &s, &v, &tok, &label, &[0]]).is_err());
    assert!(dec(&[&[2], &[1], &s, &v, &tok]).is_err());
    assert!(dec(&[&[2]]).is_err());
    // Not a flat list of strings: nested list, a bare string, trailing or
    // missing bytes, non-canonical long-form headers.
    let good = rlp(&[&[2], &[1], &s, &v, &tok, &label]);
    let mut nested = good.clone();
    nested[0] += 1;
    nested.push(0xc0);
    assert!(NotePayload::decode(&nested).is_err());
    assert!(NotePayload::decode(&good[2..]).is_err());
    assert!(NotePayload::decode(&good[..good.len() - 1]).is_err());
    let mut long_short = vec![0xf8, 0x05];
    long_short.extend(rlp(&[&[2], &[1], &[1], &[1]])[1..].iter());
    assert!(
        NotePayload::decode(&long_short).is_err(),
        "long form for < 56"
    );
    let mut padded_len = vec![0xf9, 0x00, (good.len() - 2) as u8];
    padded_len.extend(&good[2..]);
    assert!(
        NotePayload::decode(&padded_len).is_err(),
        "leading zero length"
    );
    let mut header_overrun = good.clone();
    header_overrun[1] += 1;
    assert!(NotePayload::decode(&header_overrun).is_err());
}

/// The SDK's BLIND decoder wants the exact strings `0x02, 0x02`
/// (blindNonMinimal: `['0x0002', '0x02', …]` is rejected), and its FULL
/// decoder rejects kind 2 — so that payload decodes nowhere in the SDK.
#[test]
fn blind_payload_with_non_minimal_version_is_rejected_like_the_sdk() {
    let items: [&[u8]; 6] = [
        &[0, 2],
        &[2],
        &[0x11; 32],
        &[0x03, 0xe8],
        &[0xee; 20],
        &[0x16; 32],
    ];
    assert!(NotePayload::decode(&rlp(&items)).is_err());
    let items: [&[u8]; 6] = [
        &[2],
        &[0, 2],
        &[0x11; 32],
        &[0x03, 0xe8],
        &[0xee; 20],
        &[0x16; 32],
    ];
    assert!(NotePayload::decode(&rlp(&items)).is_err());
}

/// `open` needs at least ephemeral key + nonce + tag (72 bytes): shorter data
/// (an EMPTY_NOTE_DATA log, a 32-byte stub) is never ours, and a 72-byte
/// ciphertext of an empty plaintext opens to nothing decodable.
#[test]
fn open_rejects_short_and_empty_payloads() {
    let a = keys();
    for len in [0, 1, 32, 33, 71] {
        assert_eq!(
            open(&vec![0x5a; len], &a.viewing_private_key()),
            None,
            "{len}"
        );
    }
    let empty = seal(&[], &a.viewing_public_key(), &[3; 32], &[4; 24]).unwrap();
    assert_eq!(empty.len(), 72);
    assert_eq!(open(&empty, &a.viewing_private_key()), Some(vec![]));
    assert_eq!(a.open_note(&empty), None);
    // A low-order ephemeral key in the data is refused silently (the SDK's
    // catch-all returns no note for it).
    let mut low = bytes(C1_DATA);
    low[..32].copy_from_slice(&[0; 32]);
    low[0] = 1;
    assert_eq!(a.open_note(&low), None);
    let mut zero = bytes(C1_DATA);
    zero[..32].copy_from_slice(&[0; 32]);
    assert_eq!(a.open_note(&zero), None);
    // An EMPTY note-data deposit has the SDK's pinned context.
    assert_eq!(
        deposit_context(&NoteData::EMPTY),
        fx("0x197c6df7c087e8e1cdf2a3b0fa558425f3e2b9c661fe0398a28cb4e1d1ec04c5")
    );
}
