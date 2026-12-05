//! v2 trees: `LeanImt::update` against `@zk-kit/lean-imt` 2.2.4, the
//! `StateTree` / `KeystoreTree` event checks, rebuilds of the LIVE Sepolia v9
//! trees from their logs, and `association_set`.
//!
//! Fixtures (`tests/fixtures/v2/`):
//! - `leanimt_update.json`: zk-kit `LeanIMT.insert` / `update` (circomlibjs
//!   Poseidon) roots after every op: 1-leaf trees, every index of trees around
//!   depth boundaries (rightmost paths, promoted lone nodes), a LIVE-like
//!   update of 501 of 503 followed by inserts, and a seeded fuzz.
//! - `sepolia_keystore_ops.txt`: all 981 `Keystore.LeafInserted` /
//!   `LeafUpdated` logs up to block 11983700 (one update, at index 501).
//! - `sepolia_state_prefix.txt`: the first 405 `PoolVault.LeavesInserted`
//!   logs (deposits, transacts and the first ragequit).

use privacy_pools::v2::{
    association_set, ChainEvent, ChainLogs, Event, KeystoreTree, LogMeta, LogPosition, StateTree,
    ASP_MAX_DEPTH,
};
use privacy_pools::{poseidon2, verify_inclusion, Error, Field, LeanImt};
use serde_json::Value;

const LEANIMT_UPDATE: &str = include_str!("fixtures/v2/leanimt_update.json");
const KEYSTORE_OPS: &str = include_str!("fixtures/v2/sepolia_keystore_ops.txt");
const STATE_PREFIX: &str = include_str!("fixtures/v2/sepolia_state_prefix.txt");

/// `Keystore.currentRoot()` at block 11983700 (980 leaves).
const LIVE_KEYSTORE_ROOT: &str =
    "3100695194415238841242457465514096300937792530583429327225751726527024096218";

fn hexf(h: &str) -> Field {
    Field::from_hex(h).unwrap()
}

fn dec(d: &str) -> Field {
    Field::from_decimal(d).unwrap()
}

fn meta(block: u64, log_index: u64) -> LogMeta {
    LogMeta {
        position: LogPosition { block, log_index },
        tx_hash: [0; 32],
        block_timestamp: None,
    }
}

fn data_lines(text: &str) -> impl Iterator<Item = Vec<&str>> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split_whitespace().collect())
}

/// The LIVE keystore logs as chain events.
fn keystore_events() -> Vec<ChainEvent> {
    data_lines(KEYSTORE_OPS)
        .map(|w| {
            let (leaf, root, index) = (hexf(w[4]), hexf(w[5]), w[3].parse().unwrap());
            ChainEvent {
                meta: meta(w[0].parse().unwrap(), w[1].parse().unwrap()),
                event: match w[2] {
                    "I" => Event::KeystoreLeafInserted { leaf, root, index },
                    "U" => Event::KeystoreLeafUpdated { leaf, root, index },
                    op => panic!("bad op {op}"),
                },
            }
        })
        .collect()
}

/// The LIVE `LeavesInserted` prefix as chain events.
fn state_events() -> Vec<ChainEvent> {
    data_lines(STATE_PREFIX)
        .map(|w| ChainEvent {
            meta: meta(w[0].parse().unwrap(), w[1].parse().unwrap()),
            event: Event::LeavesInserted {
                start_index: w[2].parse().unwrap(),
                root: hexf(w[3]),
                leaves: w[4..].iter().map(|h| hexf(h)).collect(),
            },
        })
        .collect()
}

fn root_of(t: &LeanImt) -> Field {
    t.root().expect("non-empty tree")
}

/// Every proof of the positions in `at` verifies against the current root.
fn assert_proofs(t: &LeanImt, at: &[usize]) {
    let root = root_of(t);
    for &i in at {
        if i >= t.size() {
            continue;
        }
        let p = t.generate_proof(i).unwrap();
        assert_eq!(p.leaf, t.leaves()[i]);
        assert_eq!(p.root, root);
        assert!(
            verify_inclusion(root, p.leaf, p.index, &p.siblings).unwrap(),
            "proof of leaf {i} (size {})",
            t.size()
        );
    }
}

// --- LeanImt::update vs @zk-kit/lean-imt ----------------------------------------

#[test]
fn lean_imt_update_matches_zk_kit() {
    let v: Value = serde_json::from_str(LEANIMT_UPDATE).unwrap();
    assert!(v["source"].as_str().unwrap().contains("lean-imt 2.2.4"));
    let scenarios = v["scenarios"].as_array().unwrap();
    assert_eq!(scenarios.len(), 17);
    let mut ops_checked = 0;
    for s in scenarios {
        let name = s["name"].as_str().unwrap();
        let base: u64 = s["base"].as_str().unwrap().parse().unwrap();
        let n = s["n"].as_u64().unwrap();
        let mut shadow: Vec<Field> = (0..n).map(|k| Field::from(base + k)).collect();
        let mut t = LeanImt::from_leaves(&shadow).unwrap();
        match s["build_root"].as_str() {
            Some(r) => assert_eq!(root_of(&t), hexf(r), "{name}: build root"),
            None => assert_eq!(t.root(), None),
        }
        for (k, op) in s["ops"].as_array().unwrap().iter().enumerate() {
            let op = op.as_array().unwrap();
            let (touched, root) = match op[0].as_str().unwrap() {
                "i" => {
                    let leaf = dec(op[1].as_str().unwrap());
                    t.insert(leaf).unwrap();
                    shadow.push(leaf);
                    (shadow.len() - 1, op[2].as_str().unwrap())
                }
                "u" => {
                    let i = op[1].as_u64().unwrap() as usize;
                    let leaf = dec(op[2].as_str().unwrap());
                    t.update(i, leaf).unwrap();
                    shadow[i] = leaf;
                    (i, op[3].as_str().unwrap())
                }
                other => panic!("bad op {other}"),
            };
            assert_eq!(root_of(&t), hexf(root), "{name}: root after op {k}");
            assert_eq!(t.leaves(), &shadow[..], "{name}: leaves after op {k}");
            // An updated tree is the tree built from scratch over its leaves.
            assert_eq!(
                LeanImt::from_leaves(&shadow).unwrap().root(),
                t.root(),
                "{name}: rebuild after op {k}"
            );
            let last = t.size() - 1;
            assert_proofs(
                &t,
                &[
                    touched,
                    touched ^ 1,
                    touched.saturating_sub(1),
                    0,
                    last,
                    last / 2,
                ],
            );
            ops_checked += 1;
        }
        assert_eq!(t.size() as u64, s["final_size"].as_u64().unwrap(), "{name}");
        assert_eq!(
            t.depth() as u64,
            s["final_depth"].as_u64().unwrap(),
            "{name}"
        );
    }
    assert_eq!(ops_checked, 377);
}

#[test]
fn lean_imt_update_of_a_one_leaf_tree_replaces_the_root() {
    let mut t = LeanImt::from_leaves(&[Field::from(7u64)]).unwrap();
    t.update(0, Field::from(9u64)).unwrap();
    assert_eq!(
        (t.root(), t.depth(), t.size()),
        (Some(Field::from(9u64)), 0, 1)
    );
    t.insert(Field::from(11u64)).unwrap();
    assert_eq!(
        t.root(),
        Some(poseidon2(Field::from(9u64), Field::from(11u64)).unwrap())
    );
}

/// Updating the rightmost of 5 leaves: the lone node is promoted twice, so the
/// root is `H(H(H(a, b), H(c, d)), e')` with no hashing against a zero.
#[test]
fn lean_imt_update_promotes_lone_rightmost_nodes() {
    let l: Vec<Field> = (1..=5u64).map(Field::from).collect();
    let mut t = LeanImt::from_leaves(&l).unwrap();
    let e = Field::from(55u64);
    t.update(4, e).unwrap();
    let h = |a, b| poseidon2(a, b).unwrap();
    assert_eq!(
        t.root(),
        Some(h(h(h(l[0], l[1]), h(l[2], l[3])), e)),
        "rightmost update"
    );
    let p = t.generate_proof(4).unwrap();
    assert_eq!(p.siblings, vec![h(h(l[0], l[1]), h(l[2], l[3]))]);
    // A left child with a right sibling hashes with it.
    t.update(2, e).unwrap();
    assert_eq!(t.root(), Some(h(h(h(l[0], l[1]), h(e, l[3])), e)));
}

#[test]
fn lean_imt_update_out_of_range_is_rejected() {
    let mut empty = LeanImt::new();
    assert!(matches!(
        empty.update(0, Field::from(1u64)),
        Err(Error::Input(_))
    ));
    let mut t = LeanImt::from_leaves(&[1u64, 2, 3].map(Field::from)).unwrap();
    let before = t.root();
    for i in [3, 4, usize::MAX] {
        assert!(matches!(
            t.update(i, Field::from(9u64)),
            Err(Error::Input(_))
        ));
    }
    assert_eq!(t.root(), before, "a rejected update leaves the tree alone");
    assert_eq!(t.size(), 3);
}

// --- StateTree / KeystoreTree event checks ---------------------------------------

/// Minimal repro of the empty-tree bug that the ignored tests below hit.
#[test]
fn empty_state_and_keystore_trees_are_usable() {
    let s = StateTree::new();
    assert_eq!((s.size(), s.root()), (0, None));
    let k = KeystoreTree::new();
    assert_eq!((k.size(), k.root()), (0, None));
    let mut t = LeanImt::default();
    assert_eq!(t.size(), 0);
    t.insert(Field::from(1u64)).unwrap();
    assert_eq!(t.root(), Some(Field::from(1u64)));
    let logs = ChainLogs::new();
    assert_eq!(logs.state_tree().unwrap().size(), 0);
    assert_eq!(logs.keystore_tree().unwrap().size(), 0);
}

/// The first three LIVE state leaves and the roots their events carry.
fn live_first_leaves() -> ([Field; 3], [Field; 3]) {
    (
        [
            dec("2720880266936563487072759752354309907853307836104811367560305101393907633937"),
            dec("5385380187120495010198330447554850166860427714624775051135984040397385824752"),
            dec("12107658251061196106695879090674868855643919783795643402759430287192175829516"),
        ],
        [
            dec("2720880266936563487072759752354309907853307836104811367560305101393907633937"),
            dec("3628531689826600364000064829963873542975315253176180648821778211517589473727"),
            dec("9309331898718127548988171115670549016516368016797368712657171707680205807434"),
        ],
    )
}

#[test]
fn state_tree_applies_live_first_events() {
    let (l, r) = live_first_leaves();
    let mut t = StateTree::new();
    assert_eq!((t.size(), t.root()), (0, None));
    for i in 0..3 {
        t.apply_leaves_inserted(&[l[i]], r[i], i as u64).unwrap();
        assert_eq!((t.size(), t.root()), (i + 1, Some(r[i])));
    }
    assert_eq!(t.position(l[1]), Some(1));
    let p = t.proof(l[2]).unwrap().unwrap();
    assert!(verify_inclusion(r[2], l[2], p.index, &p.siblings).unwrap());
    assert!(t.proof(Field::from(1u64)).unwrap().is_none());
}

#[test]
fn state_tree_rejects_wrong_start_index() {
    let (l, r) = live_first_leaves();
    // Skipping ahead (a lost log) and starting late are both refused, before
    // anything is inserted.
    let mut t = StateTree::new();
    assert!(matches!(
        t.apply_leaves_inserted(&[l[0]], r[0], 1),
        Err(Error::Chain(_))
    ));
    assert_eq!(t.size(), 0);
    t.apply_leaves_inserted(&[l[0]], r[0], 0).unwrap();
    // Replaying the same event (a duplicated log) is refused too.
    assert!(matches!(
        t.apply_leaves_inserted(&[l[0]], r[0], 0),
        Err(Error::Chain(_))
    ));
    assert!(matches!(
        t.apply_leaves_inserted(&[l[1]], r[1], 2),
        Err(Error::Chain(_))
    ));
    assert_eq!((t.size(), t.root()), (1, Some(r[0])));
    t.apply_leaves_inserted(&[l[1], l[2]], r[2], 1).unwrap();
    assert_eq!(t.root(), Some(r[2]));
}

#[test]
fn state_tree_rejects_wrong_root() {
    let (l, r) = live_first_leaves();
    let mut t = StateTree::new();
    assert!(matches!(
        t.apply_leaves_inserted(&[l[0]], r[1], 0),
        Err(Error::Chain(_))
    ));
    // Right leaves in the wrong order give the wrong root.
    let mut t = StateTree::new();
    assert!(matches!(
        t.apply_leaves_inserted(&[l[1], l[0]], r[1], 0),
        Err(Error::Chain(_))
    ));
    // An empty insert must still match the root.
    let mut t = StateTree::new();
    assert!(t.apply_leaves_inserted(&[], r[0], 0).is_err());
}

#[test]
fn keystore_tree_rejects_wrong_index_root_and_out_of_range_update() {
    let a = Field::from(11u64);
    let b = Field::from(22u64);
    let c = Field::from(33u64);
    let h = |x, y| poseidon2(x, y).unwrap();

    let mut t = KeystoreTree::new();
    // Updating an empty tree, or inserting at the wrong index.
    assert!(matches!(
        t.apply_leaf_updated(a, a, 0),
        Err(Error::Chain(_))
    ));
    assert!(matches!(
        t.apply_leaf_inserted(a, a, 1),
        Err(Error::Chain(_))
    ));
    assert_eq!(t.size(), 0);
    t.apply_leaf_inserted(a, a, 0).unwrap();
    t.apply_leaf_inserted(b, h(a, b), 1).unwrap();
    // A duplicate registration log.
    assert!(matches!(
        t.apply_leaf_inserted(b, h(a, b), 1),
        Err(Error::Chain(_))
    ));
    // Out-of-range updates: at the size, past it, and beyond usize.
    for index in [2, 3, u64::MAX] {
        assert!(matches!(
            t.apply_leaf_updated(c, h(a, c), index),
            Err(Error::Chain(_))
        ));
    }
    assert_eq!((t.size(), t.root()), (2, Some(h(a, b))));
    // In-range update: right index, right root.
    t.apply_leaf_updated(c, h(a, c), 1).unwrap();
    assert_eq!(t.root(), Some(h(a, c)));
    assert_eq!(t.tree().leaves(), &[a, c]);
    // Wrong root on an update and on an insert.
    let mut u = t.clone();
    assert!(matches!(
        u.apply_leaf_updated(b, h(a, c), 1),
        Err(Error::Chain(_))
    ));
    let mut u = t.clone();
    assert!(matches!(
        u.apply_leaf_inserted(b, h(a, c), 2),
        Err(Error::Chain(_))
    ));
}

// --- LIVE Sepolia v9 rebuilds ------------------------------------------------------

/// The LIVE keystore logs replayed on a bare `LeanImt` (the tree `KeystoreTree`
/// wraps): every event's index is the tree size (insert) or below it (update),
/// and every event root is reproduced, through the update at 501 of 503 and
/// the 477 inserts after it.
#[test]
fn live_keystore_roots_with_lean_imt() {
    let mut t = LeanImt::new();
    let mut ops = 0;
    for e in keystore_events() {
        match e.event {
            Event::KeystoreLeafInserted { leaf, root, index } => {
                assert_eq!(index as usize, t.size());
                t.insert(leaf).unwrap();
                assert_eq!(t.root(), Some(root), "insert {index}");
            }
            Event::KeystoreLeafUpdated { leaf, root, index } => {
                assert_eq!((index, t.size()), (501, 503));
                t.update(index as usize, leaf).unwrap();
                assert_eq!(t.root(), Some(root), "update {index}");
            }
            _ => unreachable!(),
        }
        ops += 1;
    }
    assert_eq!(ops, 981);
    assert_eq!((t.size(), t.depth()), (980, 10));
    assert_eq!(t.root(), Some(dec(LIVE_KEYSTORE_ROOT)));
}

/// The LIVE `LeavesInserted` prefix replayed on a bare `LeanImt`.
#[test]
fn live_state_roots_with_lean_imt() {
    let mut t = LeanImt::new();
    for e in state_events() {
        let Event::LeavesInserted {
            leaves,
            root,
            start_index,
        } = e.event
        else {
            unreachable!()
        };
        assert_eq!(start_index as usize, t.size());
        t.insert_many(&leaves).unwrap();
        assert_eq!(t.root(), Some(root), "event at {start_index}");
    }
    assert_eq!(t.size(), 439);
}

#[test]
fn live_keystore_rebuild_reproduces_every_root() {
    let events = keystore_events();
    assert_eq!(events.len(), 981);
    let updates: Vec<_> = events
        .iter()
        .filter(|e| matches!(e.event, Event::KeystoreLeafUpdated { .. }))
        .collect();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].meta.position.block, 11_675_359);

    // Directly, op by op (each root is checked), watching the update.
    let mut t = KeystoreTree::new();
    for e in &events {
        match e.event {
            Event::KeystoreLeafInserted { leaf, root, index } => {
                t.apply_leaf_inserted(leaf, root, index).unwrap()
            }
            Event::KeystoreLeafUpdated { leaf, root, index } => {
                assert_eq!((index, t.size()), (501, 503));
                assert_eq!(
                    t.tree().leaves()[501],
                    dec("8104576916439549311386155452511403308593049258321775039011112807421238998642")
                );
                t.apply_leaf_updated(leaf, root, index).unwrap();
                assert_eq!(
                    t.root(),
                    Some(dec("10012182557547777349073730063409313371091603582872644723990379009138248037731"))
                );
                assert_eq!(
                    t.tree().leaves()[501],
                    dec("10355855006895478600353005998056761750074232979278013558077526325186834350637")
                );
            }
            _ => unreachable!(),
        }
    }
    assert_eq!((t.size(), t.tree().depth()), (980, 10));
    assert_eq!(t.root(), Some(dec(LIVE_KEYSTORE_ROOT)));
    // The first registration: a 1-leaf tree's root is the leaf.
    assert_eq!(
        t.tree().leaves()[0],
        dec("12714657408585916455247318712904679748412145744141229044453999878047377851126")
    );

    // Through ChainLogs, from events handed over in reverse order.
    let mut logs = ChainLogs::new();
    logs.extend(events.iter().rev().cloned());
    let rebuilt = logs.keystore_tree().unwrap();
    assert_eq!(rebuilt.root(), Some(dec(LIVE_KEYSTORE_ROOT)));
    assert_eq!(rebuilt.tree().leaves(), t.tree().leaves());
    // Every member proves against the final root.
    assert_proofs(rebuilt.tree(), &[0, 1, 500, 501, 502, 503, 978, 979]);
}

#[test]
fn live_keystore_rebuild_fails_on_corrupt_or_missing_logs() {
    let events = keystore_events();
    // A wrong root in the middle.
    let mut bad = events.clone();
    if let Event::KeystoreLeafInserted { root, .. } = &mut bad[400].event {
        *root = Field::from(1u64);
    }
    let mut logs = ChainLogs::new();
    logs.extend(bad);
    assert!(matches!(logs.keystore_tree(), Err(Error::Chain(_))));
    // A lost registration log.
    let mut logs = ChainLogs::new();
    logs.extend(
        events
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != 10)
            .map(|(_, e)| e.clone()),
    );
    assert!(matches!(logs.keystore_tree(), Err(Error::Chain(_))));
    // The update applied before the inserts it depends on (re-timestamped).
    let mut moved = events.clone();
    let upd = moved
        .iter()
        .position(|e| matches!(e.event, Event::KeystoreLeafUpdated { .. }))
        .unwrap();
    moved[upd].meta.position = LogPosition {
        block: 1,
        log_index: 0,
    };
    let mut logs = ChainLogs::new();
    logs.extend(moved);
    assert!(matches!(logs.keystore_tree(), Err(Error::Chain(_))));
}

#[test]
fn live_state_prefix_rebuild_reproduces_every_root() {
    let events = state_events();
    assert_eq!(events.len(), 405);
    let mut logs = ChainLogs::new();
    // Hand the events over shuffled; ChainLogs orders them.
    let (even, odd): (Vec<_>, Vec<_>) = events
        .iter()
        .cloned()
        .enumerate()
        .partition(|(i, _)| i % 2 == 0);
    logs.extend(odd.into_iter().map(|(_, e)| e));
    logs.extend(even.into_iter().rev().map(|(_, e)| e));
    let t = logs.state_tree().unwrap();
    assert_eq!(t.size(), 439);
    let Event::LeavesInserted {
        root: last_root, ..
    } = &events.last().unwrap().event
    else {
        unreachable!()
    };
    assert_eq!(t.root(), Some(*last_root));

    // Independent anchors from the LIVE spec: the first five roots, the first
    // relayed transact (3 leaves at 20) and the first ragequit (1 leaf at 434).
    let first_roots = [
        "2720880266936563487072759752354309907853307836104811367560305101393907633937",
        "3628531689826600364000064829963873542975315253176180648821778211517589473727",
        "9309331898718127548988171115670549016516368016797368712657171707680205807434",
        "11548127366960851578253888687987556144135791768481884423945120502844819038272",
        "4600096712199737048082372999842411001548649554896570303853807855953063352868",
    ];
    let mut direct = StateTree::new();
    for e in &events {
        let Event::LeavesInserted {
            leaves,
            root,
            start_index,
        } = &e.event
        else {
            unreachable!()
        };
        direct
            .apply_leaves_inserted(leaves, *root, *start_index)
            .unwrap();
        if direct.size() <= 5 {
            assert_eq!(direct.root(), Some(dec(first_roots[direct.size() - 1])));
        }
        match start_index {
            20 => {
                assert_eq!(leaves.len(), 3);
                assert_eq!(
                    leaves[..],
                    [
                        dec("18383446111727019421716471019839807309350681846041252644594994002053895588932"),
                        dec("675289080428774351748625375587532596241383180864133450530569176082364271106"),
                        dec("7048488970616331996792665307099708430792308596563458984388237601250481748824"),
                    ]
                );
                assert_eq!(
                    direct.root(),
                    Some(dec("20290448170744112964996890766298223253847974290608513667453067495532712470355"))
                );
            }
            434 => {
                assert_eq!(
                    leaves[..],
                    [dec("5224187057175104953340215698773008691157642352895528000849852847722020912295")]
                );
                assert_eq!(
                    direct.root(),
                    Some(dec("6059932457781417560033117190439946838958102293459233041788642083312557688504"))
                );
            }
            _ => {}
        }
    }
    assert_eq!(direct.root(), t.root());
    // Membership proofs for leaves of every kind.
    for leaf in [
        dec("2720880266936563487072759752354309907853307836104811367560305101393907633937"),
        dec("7048488970616331996792665307099708430792308596563458984388237601250481748824"),
        dec("5224187057175104953340215698773008691157642352895528000849852847722020912295"),
    ] {
        let p = t.proof(leaf).unwrap().unwrap();
        assert!(verify_inclusion(t.root().unwrap(), leaf, p.index, &p.siblings).unwrap());
    }
}

// --- association set ------------------------------------------------------------------

#[test]
fn association_set_accepts_only_the_onchain_root() {
    let h = |x, y| poseidon2(x, y).unwrap();
    let l: Vec<Field> = [5u64, 6, 7].map(Field::from).to_vec();
    let root = h(h(l[0], l[1]), l[2]);
    let set = association_set(&l, root).unwrap();
    assert_eq!((set.root(), set.leaves()), (Some(root), &l[..]));
    // Wrong root, re-sorted leaves, a missing or extra leaf: refused.
    assert!(matches!(
        association_set(&l, h(l[0], l[1])),
        Err(Error::Chain(_))
    ));
    assert!(matches!(
        association_set(&[l[1], l[0], l[2]], root),
        Err(Error::Chain(_))
    ));
    assert!(association_set(&l[..2], root).is_err());
    assert!(association_set(&[l[0], l[1], l[2], l[2]], root).is_err());
    // One leaf: its root is the leaf. No leaves: never a valid set.
    assert!(association_set(&l[..1], l[0]).is_ok());
    assert!(association_set(&[], Field::ZERO).is_err());
    assert!(association_set(&[], root).is_err());
    // More leaves than the circuit's 2^18 are refused before hashing.
    let too_many = vec![Field::from(1u64); (1 << ASP_MAX_DEPTH) + 1];
    assert!(matches!(
        association_set(&too_many, root),
        Err(Error::Input(_))
    ));
}

/// A keystore event whose root doesn't check out is rejected without
/// changing the tree, so the next honest event still applies.
#[test]
fn rejected_keystore_events_leave_the_tree_unchanged() {
    use privacy_pools::v2::KeystoreTree;
    use privacy_pools::LeanImt;
    let leaves: Vec<Field> = (1..=3u64).map(Field::from).collect();
    let mut t = KeystoreTree::new();
    let mut shadow = LeanImt::new();
    for (i, &l) in leaves.iter().enumerate() {
        shadow.insert(l).unwrap();
        t.apply_leaf_inserted(l, shadow.root().unwrap(), i as u64)
            .unwrap();
    }
    let before = (t.size(), t.root());
    // Wrong root for an insert, then for an update.
    assert!(t
        .apply_leaf_inserted(Field::from(9u64), Field::from(1u64), 3)
        .is_err());
    assert_eq!((t.size(), t.root()), before);
    assert!(t
        .apply_leaf_updated(Field::from(9u64), Field::from(1u64), 1)
        .is_err());
    assert_eq!((t.size(), t.root()), before);
    // The honest events still apply.
    shadow.update(1, Field::from(9u64)).unwrap();
    t.apply_leaf_updated(Field::from(9u64), shadow.root().unwrap(), 1)
        .unwrap();
    shadow.insert(Field::from(4u64)).unwrap();
    t.apply_leaf_inserted(Field::from(4u64), shadow.root().unwrap(), 3)
        .unwrap();
    assert_eq!(t.root(), shadow.root());
}

/// The keystore tree is updated in place (no copy per event), so a rejected
/// event has to be undone exactly — at every size, including the inserts
/// that would have grown the tree by a level and the empty tree.
#[test]
fn rejected_keystore_events_are_undone_exactly_at_every_size() {
    use privacy_pools::v2::KeystoreTree;
    use privacy_pools::LeanImt;
    let bogus = Field::from(123_456_789u64);
    let mut t = KeystoreTree::new();
    let mut shadow = LeanImt::new();
    for n in 0..=33u64 {
        // A wrong-root insert at the current size, then a wrong-root update of
        // every leaf: each must leave the tree exactly as the shadow.
        assert!(t
            .apply_leaf_inserted(Field::from(7_000 + n), bogus, n)
            .is_err());
        for i in 0..n {
            assert!(t
                .apply_leaf_updated(Field::from(8_000 + i), bogus, i)
                .is_err());
        }
        assert_eq!(t.size(), shadow.size(), "size {n}");
        assert_eq!(t.root(), shadow.root(), "size {n}");
        assert_eq!(t.tree().leaves(), shadow.leaves(), "size {n}");
        for i in 0..n as usize {
            assert_eq!(
                t.tree().generate_proof(i).unwrap(),
                shadow.generate_proof(i).unwrap(),
                "size {n}, leaf {i}"
            );
        }
        // The honest insert still applies.
        let leaf = Field::from(1_000 + n);
        shadow.insert(leaf).unwrap();
        t.apply_leaf_inserted(leaf, shadow.root().unwrap(), n)
            .unwrap();
    }
}
