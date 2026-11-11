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
