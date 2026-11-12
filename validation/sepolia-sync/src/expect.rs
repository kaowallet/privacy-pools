//! Expected Sepolia v9 values, from the independently collected inventory
//! (stage-3 spec `live.md` §2–§3 and its TEST VECTORS, corpus pinned to block
//! 11 983 700, re-checked through 11 984 356 with no new logs). The live scan
//! covers more blocks, so these are compared on the events at or before
//! [`INVENTORY_BLOCK`] only.

/// Block the inventory was pinned to.
pub const INVENTORY_BLOCK: u64 = 11_983_700;

/// Logs per decoded event kind (`AuthPolicy` = 980 `AuthPolicySet` + 1
/// `AuthPolicyUpdated`).
pub const EVENT_COUNTS: &[(&str, usize)] = &[
    ("LeavesInserted", 7383),
    ("Note", 8402),
    ("Deposited", 4320),
    ("Transacted", 2775),
    ("Ragequit", 288),
    ("KeystoreLeafInserted", 980),
    ("KeystoreLeafUpdated", 1),
    ("AuthPolicy", 981),
    ("ViewingKeySet", 958),
    ("AspRootUpdated", 3545),
];

pub const STATE_SIZE: usize = 12_076;
pub const STATE_DEPTH: usize = 14;
pub const STATE_ROOT: &str =
    "1391811406378427076395770852356963082445058192430878638412014038275531270736";
pub const KEYSTORE_SIZE: usize = 980;
pub const KEYSTORE_DEPTH: usize = 10;
pub const KEYSTORE_ROOT: &str =
    "3100695194415238841242457465514096300937792530583429327225751726527024096218";
/// `latestASPRoot()` at the inventory block (last `ASPRootUpdated`, block 11983355).
pub const LATEST_ASP_ROOT: &str =
    "1919344981089614197858552068371536754512007587368912791335703138760215733745";
pub const DISTINCT_ASP_ROOTS: usize = 3088;

/// State roots after the 1st..5th insert (test vector "full tree rebuild").
pub const FIRST_STATE_ROOTS: [&str; 5] = [
    "2720880266936563487072759752354309907853307836104811367560305101393907633937",
    "3628531689826600364000064829963873542975315253176180648821778211517589473727",
    "9309331898718127548988171115670549016516368016797368712657171707680205807434",
    "11548127366960851578253888687987556144135791768481884423945120502844819038272",
    "4600096712199737048082372999842411001548649554896570303853807855953063352868",
];

/// `Note` logs with a zero hint and empty data (EMPTY_NOTE_DATA).
pub const EMPTY_NOTES: usize = 6;
pub const DISTINCT_HINTS: usize = 8395;
/// Deposit Notes: 165–172 B, plus these many at 196 B (and the empty ones).
pub const DEPOSIT_NOTES_196: usize = 15;
/// Transact Notes: 195–196 B, plus these many at 171 B.
pub const TRANSACT_NOTES_171: usize = 2;
/// Per `Transacted`: Notes == outputs, one fewer, more.
pub const NOTES_VS_OUTPUTS: (usize, usize, usize) = (2729, 46, 0);

/// `transact_NxM` shapes (N nullifiers x M outputs).
pub const SHAPES: &[((usize, usize), usize)] = &[
    ((1, 1), 1438),
    ((1, 2), 993),
    ((2, 2), 108),
    ((3, 2), 63),
    ((2, 1), 61),
    ((4, 2), 47),
    ((2, 3), 30),
    ((5, 2), 8),
    ((5, 5), 8),
    ((2, 4), 7),
    ((3, 1), 4),
    ((4, 4), 4),
    ((3, 3), 3),
    ((3, 4), 1),
];
/// `Transacted` with `asset == address(0)` (internal transfers).
pub const ZERO_ASSET_TRANSACTS: usize = 18;

/// `Transacted.caller`: (address, count); everyone else sums to [`OTHER_CALLERS`].
pub const CALLERS: &[(&str, usize)] = &[
    ("7430cc030d7eb8c83e76cd983996982c8c054204", 1314), // relay2 (undocumented PrivacyPoolRelay)
    ("4ba5ff376865b370790a56276c63e7984dcff1f7", 1246), // relayer EOA, direct transact
    ("762665dc7aaeea25dc1759aebef1f61730497f6e", 184),  // documented PrivacyPoolRelay
];
pub const OTHER_CALLERS: usize = 31;

/// Keystore `LeafUpdated` (key rotation) test vector.
pub const UPDATED_ACCOUNT: &str = "bbac37f2af8a6db2f6b18f2f820d834003a0bfdb";
pub const UPDATED_INDEX: usize = 501;
pub const UPDATED_LEAF: &str =
    "10355855006895478600353005998056761750074232979278013558077526325186834350637";

/// Keystore root liveness (`keystoreRootLiveness()`), seconds.
pub const KEYSTORE_LIVENESS: u64 = 1200;
/// PoolVault root ring size (`rootHistorySize()`).
pub const ROOT_HISTORY: usize = 16;

/// `Entrypoint.assets(asset)`: (asset, enabled, minAmount, vettingFeeBPS);
/// `maxRelayFee` is `type(uint256).max` for all three.
pub const ASSETS: &[(&str, &str, bool, u64, u64)] = &[
    (
        "ETH",
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        true,
        1,
        0,
    ),
    (
        "USDC",
        "1c7d4b196cb0c7b01d743fbc6116a902379c7238",
        true,
        1,
        100,
    ),
    (
        "USDT",
        "aa8e23fb1079ea71e0a56f48a2aa51851d8433d0",
        true,
        1,
        0,
    ),
];

// --- stage 5: flow sections (9–14) ---------------------------------------------

/// `PoolVault.maxStateTreeSize()` and `Keystore.maxKeystoreTreeSize()` on
/// Sepolia v9 (stage-3 inventory; `gates::DeploymentParams` docs).
pub const MAX_STATE_TREE_SIZE: u64 = 4_194_304;
pub const MAX_KEYSTORE_TREE_SIZE: u64 = 262_144;

/// The 27 verifiers `PoolVault` calls (spec4 `rpc/verifiers.txt`: name,
/// address, the selector `verifiers(key)` registers — none for deposit /
/// ragequit, which use the fixed interface).
#[rustfmt::skip]
pub const VERIFIERS: &[(&str, &str, Option<&str>)] = &[
    ("deposit", "0x6b780f56aa1007AbD19980Cef5b8a68a74F34d06", None),
    ("ragequit", "0x03b81C5620A5A736cC7084337BD0eBE272ff6f0a", None),
    ("transact_1x1", "0x88Fe44b518A0887dcB7518aF91Dd0C7d85A53c73", Some("0xc9219a7a")),
    ("transact_1x2", "0xF1336106259d64164170741223C48122cC1A02Df", Some("0xc542c93b")),
    ("transact_1x3", "0xe4ACeBeD8fdad6569CD09C659887BB95F484B6D0", Some("0xf3bb70f6")),
    ("transact_1x4", "0xB03e7c25e120F0b108417ceAE4Fb5222F5620Ef7", Some("0xb9c6ea87")),
    ("transact_1x5", "0x06A03fBF0e81E2FDB64DaBab41E62793731F313f", Some("0x8cbac0fa")),
    ("transact_2x1", "0xe6211B250F09CEE27a11CA7E249DEf275210A5b6", Some("0xc542c93b")),
    ("transact_2x2", "0x52C90dC1C2141d3e9E62cdbCf35C08e71c61A2f5", Some("0xf3bb70f6")),
    ("transact_2x3", "0x893756EB749E72F9137ab34B58a8856f0056a9ca", Some("0xb9c6ea87")),
    ("transact_2x4", "0x41e3F39b1e29c40Bb891dC112B7b4FAd483ea860", Some("0x8cbac0fa")),
    ("transact_2x5", "0x9C8275b6F1c539AA1caBEBEF46Ab7d00ad6C810C", Some("0xf143a75e")),
    ("transact_3x1", "0x8f306312E64D32a8b4A801b96F1b92254913a111", Some("0xf3bb70f6")),
    ("transact_3x2", "0x62Cd502B06B4225967DfF693e44FC40E1b23Bb8C", Some("0xb9c6ea87")),
    ("transact_3x3", "0x41200b842fD36EcfbE5BdEef8d01c9232aa5DdD1", Some("0x8cbac0fa")),
    ("transact_3x4", "0xE09F650fff06a11094ab939220BBC144f518AccE", Some("0xf143a75e")),
    ("transact_3x5", "0xA36E4e67538f25DD2986DEF9f1C42C9A95E4cE99", Some("0x8d15f88f")),
    ("transact_4x1", "0x49C27CC52Bb15E65CE97803FE983bb74e6776Ab3", Some("0xb9c6ea87")),
    ("transact_4x2", "0x4622879E7Aa55c48E6BA09bdb4fF162F74F1e30F", Some("0x8cbac0fa")),
    ("transact_4x3", "0x6e744C97d927eC21C18157521A5C839C8257D7A6", Some("0xf143a75e")),
    ("transact_4x4", "0x321383f91bDD467e51eD2d24817f1881060D108F", Some("0x8d15f88f")),
    ("transact_4x5", "0xBbf961a12F3463263318e3BD7F37C4E7C50201eE", Some("0xf054a9a3")),
    ("transact_5x1", "0xDD0D817Fb1F27e9cA39b0761464be489A6554941", Some("0x8cbac0fa")),
    ("transact_5x2", "0xF0624087bf3050088703C321dd3B4E630cC4D0c8", Some("0xf143a75e")),
    ("transact_5x3", "0x86Efa456807A6C0AB268826D5e6C5E3427ffFBdc", Some("0x8d15f88f")),
    ("transact_5x4", "0x81b66Ace1EcBaFE31A087748B1544d26b94fFda0", Some("0xf054a9a3")),
    ("transact_5x5", "0x0271aa7acfc43B5A264C1205609487795a084880", Some("0xc82febf5")),
];

/// The two `PrivacyPoolRelay`s bound to the deployment (`Transacted.caller`):
/// v1.0.2 (`relay`, `relayBatch`, …) and the older relay-only one.
pub const RELAY_FULL: &str = "7430cc030d7eb8c83e76cd983996982c8c054204";
pub const RELAY_ONLY: &str = "762665dc7aaeea25dc1759aebef1f61730497f6e";
/// The relayer EOA (an EOA: a non-relay address for the negative control).
pub const RELAYER_EOA: &str = "4ba5ff376865b370790a56276c63e7984dcff1f7";
/// `PrivacyPoolRelay.MAX_BATCH()` of the v1.0.2 relay.
pub const MAX_BATCH: u64 = 10;

/// The association set saved from the dev ASP (crate fixture
/// `asp/sepolia_v9_leaves.bin` + `sepolia_v9_set.json`): its on-chain root,
/// the block that root was published at, the leaf count, and the root of
/// the reversed order.
pub const ASP_FIXTURE_ROOT: &str =
    "17487514550067157293656329672022830043945803744856628088503653484412345835037";
pub const ASP_FIXTURE_BLOCK: u64 = 12_109_525;
pub const ASP_FIXTURE_SUPERSEDED_AT: u64 = 12_112_676;
pub const ASP_FIXTURE_COUNT: usize = 27_930;
pub const ASP_FIXTURE_REVERSED_ROOT: &str =
    "13726928600473977446264262622119663146280451622857208080541472799622311938008";
/// The dev ASP the specs name (asp.md §2.5): serves Sepolia v9.
pub const ASP_URL: &str = "https://api-dev.0xbow.io";

/// Recorded live transactions (spec4 L1/L2 vectors; crate fixtures
/// `deposit/live_receipts.json`, `transact/sepolia_spends.json`,
/// `relayer/sepolia_relays.json`, `ragequit/live_receipt.json`).
pub const DEPOSIT_TXS: &[(&str, &str)] = &[
    (
        "native",
        "0x60df6b1ac5638d910e821f9b53c52b313eaa8da0021ca799c3ba6c7ed50bf899",
    ),
    (
        "USDC",
        "0xf2fdaf38142ee0176ec7347382a22787e4084a5cb465b8eba0b3e456dfa44a34",
    ),
    (
        "USDT (9 logs, Approval/Transfer)",
        "0xae0ebec5322328752269959668b1fb0ca35d3ded518007fc9a9b82bbe5caf239",
    ),
];
pub const USDT_DEPOSIT_LOGS: usize = 9;
pub const SPEND_TXS: &[(&str, &str)] = &[
    (
        "relayed withdraw USDT (relay 0x7430cc)",
        "0x229e48570154f3f7a4992662e91b49198e0e36dedf0342b2ee628d5d740e7354",
    ),
    (
        "relayed withdraw native + gas top-up",
        "0xadf4299ad7a8d86f8840395b32d5ad336139205dba1b8dc60fd8d6cfc38ad688",
    ),
    (
        "relayed transfer (relayer EOA transact)",
        "0x9701eb06d918a9d064760bcdb7f94db742cec413cae7bf718a5a313bbdab8485",
    ),
    (
        "self withdraw 1x1",
        "0x169f8ea31326ae5d4d8568d93fd2c04cef9da65432693c6494ef549ced0a2a3d",
    ),
    (
        "self transfer 1x2",
        "0x284813c94de1b376cea38fb8b0ca6f519788b9d001666b999ea92813da78a91b",
    ),
    (
        "old relay withdraw USDC (relay 0x762665)",
        "0x77b6054776d8611cf44e6487197aeca62331a949dd5b9486b3a12d46c4c49eb4",
    ),
    (
        "relayBatch, 3 items",
        "0x245e235cb635bd79b179b2d62e95e7b95f29426116096f4e6c6676f27c89cd12",
    ),
    (
        "relayBatch by a user",
        "0x6cf1d058ab79d532652a46325eada7c83a359289b73e8ca108ca90ae9c5073a2",
    ),
];
/// Native ragequit whose receipt carries Sepolia's `0xff…fe` native-transfer
/// system log.
pub const RAGEQUIT_TX: &str = "0xfbd4b1a30d0b5516939e0c68eeed0c51a3e6e621511546d70666903d9109d806";
