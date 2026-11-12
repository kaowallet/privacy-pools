//! Section 10 — Account (live): registrations from the verified keystore tree, foreign
//! key detection with a throwaway key family, unregistered accounts,
//! registration / rotation planning checked by read-only `eth_call`
//! preflights against the live Keystore, and keystore-root validity.

use std::collections::HashMap;

use alloy::primitives::{Address as A, B256, U256};
use alloy::providers::Provider;
use alloy::signers::local::PrivateKeySigner;
use alloy::signers::SignerSync;
use anyhow::anyhow;
use privacy_pools::v2::flow::account::{
    check_registration_capacity, check_signature_reproducible, confirm_keystore_status,
    keystore_leaf_position, keystore_root_valid, keystore_status, plan_registration, rotation_tx,
    update_auth_policy_tx, viewing_key_status, DEFAULT_REVOCABLE_KEY_GAP,
};
use privacy_pools::v2::flow::gates::{revert_from_rpc_error, Revert};
use privacy_pools::v2::flow::{FlowError, KeystoreStatus, ViewingKeyStatus};
use privacy_pools::v2::{self, note, Event, Keys};
use privacy_pools::{to_alloy_address, Address, Field};

use crate::expect;
use crate::live::{fe, problems, spread, Ctx};
use crate::raw::{self, cd, u_at, view, w_a, w_u, Call, Out};
use crate::report::Report;

/// A fresh throwaway key family (random secp256k1 signer, its own
/// SecretDerivation signature).
pub fn throwaway() -> anyhow::Result<(PrivateKeySigner, Address, Keys)> {
    let signer = PrivateKeySigner::random();
    let owner = privacy_pools::from_alloy_address(signer.address());
    let sig = signer.sign_hash_sync(&B256::from(v2::secret_derivation_digest(owner)))?;
    let keys = Keys::from_signature(&sig.as_bytes(), owner, 0)?;
    Ok((signer, owner, keys))
}

/// An `AuthPolicySet`: (nullifying-key hash, digest at registration, the
/// `LeafInserted` (leaf, index) of the same tx).
type Registration = (Field, Field, Option<(Field, u64)>);

fn dead() -> A {
    "0x000000000000000000000000000000000000dEaD"
        .parse()
        .unwrap()
}

/// The revert of a raw `eth_call`, checked three ways: the raw data is
/// exactly `want_data` (built by this harness from the error signature), the
/// crate's `revert_from_rpc_error` names `want`, and its `abi_encode()` is
/// the raw data. Returns a problem description, if any.
pub fn check_revert(out: &Out, want: &Revert, want_data: &[u8]) -> Option<String> {
    let Out::Reverted(r) = out else {
        return Some("did not revert".into());
    };
    let decoded = revert_from_rpc_error(&r.error);
    if r.data.as_deref() != Some(want_data) {
        return Some(format!(
            "raw revert data {:?} != expected {}",
            r.data.as_ref().map(|d| raw::hex0x(d)),
            raw::hex0x(want_data)
        ));
    }
    match decoded {
        Some(d) if &d == want && d.abi_encode() == want_data => None,
        other => Some(format!("revert_from_rpc_error = {other:?}, want {want:?}")),
    }
}

pub async fn run<P: Provider>(rep: &mut Report, c: &Ctx<'_, P>) -> anyhow::Result<()> {
    let d = c.d;
    let s = c.syncer;
    let (signer, owner, keys) = throwaway()?;

    // R-a on a local deterministic signer: two signatures match; another
    // signer's does not recover to the owner.
    let digest = B256::from(v2::secret_derivation_digest(owner));
    let a1 = signer.sign_hash_sync(&digest)?.as_bytes();
    let a2 = signer.sign_hash_sync(&digest)?.as_bytes();
    let other = PrivateKeySigner::random()
        .sign_hash_sync(&digest)?
        .as_bytes();
    rep.eq(
        "check_signature_reproducible: RFC 6979 signer Ok, another signer's signature refused",
        (
            check_signature_reproducible(&a1, &a2, owner).is_ok(),
            check_signature_reproducible(&a1, &other, owner).is_err(),
        ),
        (true, true),
    );

    // --- registrations from the logs ------------------------------------------------
    // account -> (nkh, digest at registration, LeafInserted (leaf, index) of that tx)
    let mut regs: Vec<Address> = Vec::new();
    let mut set: HashMap<Address, Registration> = HashMap::new();
    let mut latest: HashMap<Address, Field> = HashMap::new();
    let mut inserted_in_tx: HashMap<[u8; 32], (Field, u64)> = HashMap::new();
    for e in c.logs.events() {
        match &e.event {
            Event::KeystoreLeafInserted { leaf, index, .. } => {
                inserted_in_tx.insert(e.meta.tx_hash, (*leaf, *index));
            }
            Event::AuthPolicy {
                account,
                auth_digest,
                nullifying_key_hash,
            } => {
                if let Some(h) = nullifying_key_hash {
                    regs.push(*account);
                    set.insert(
                        *account,
                        (
                            *h,
                            *auth_digest,
                            inserted_in_tx.get(&e.meta.tx_hash).copied(),
                        ),
                    );
                }
                latest.insert(*account, *auth_digest);
            }
            _ => {}
        }
    }
    let rotated = Address::from_hex(expect::UPDATED_ACCOUNT)?;
    let mut sample = spread(&regs, 12);
    if !sample.contains(&rotated) {
        sample.push(rotated);
    }
    let mut bad_leaf = Vec::new();
    let mut bad_raw = Vec::new();
    let mut bad_status = Vec::new();
    let mut bad_confirm = Vec::new();
    let mut bad_other = Vec::new();
    let mut viewing = (0, 0);
    for &a in &sample {
        let tag = alloy::hex::encode(&a.0[..4]);
        let (nkh, first_digest, ins) = set[&a];
        let digest = latest[&a];
        let leaf = note::keystore_leaf(a, nkh, digest)?;
        let pos = c.keystore.position(leaf);
        // The leaf the hints predict is in the verified tree, at the index of
        // the LeafInserted of the registration tx.
        let first_leaf = note::keystore_leaf(a, nkh, first_digest)?;
        let ok = match (pos, ins) {
            (Some(p), Some((l, i))) => p as u64 == i && l == first_leaf,
            _ => false,
        };
        if !ok {
            bad_leaf.push(format!("{tag}: position {pos:?}, LeafInserted {ins:?}"));
        }
        let raw_nkh = u_at(
            &view(
                c.p,
                d.keystore,
                cd("nullifyingKeys(address)", &[w_a(to_alloy_address(a))]),
                Some(c.head),
            )
            .await?,
            0,
        )?;
        if raw_nkh != U256::from_be_bytes(nkh.to_bytes_be()) {
            bad_raw.push(format!(
                "{tag}: raw nullifyingKeys {raw_nkh} != AuthPolicySet hint"
            ));
        }
        let status = keystore_status(&keys, a, c.keystore, c.logs, DEFAULT_REVOCABLE_KEY_GAP);
        let want = KeystoreStatus::ForeignKeys {
            nullifying_key_hash: Some(nkh),
        };
        match &status {
            Ok(st) if *st == want => {}
            other => bad_status.push(format!("{tag}: {:?}", other.as_ref().map_err(fe))),
        }
        let onchain = s.nullifying_key_hash(c.p, to_alloy_address(a)).await?;
        match status
            .map_err(|e| fe(&e))
            .and_then(|st| confirm_keystore_status(st, &keys, onchain).map_err(|e| fe(&e)))
        {
            Ok(st) if st == want => {}
            other => bad_confirm.push(format!("{tag}: {other:?}")),
        }
        // Other refusals for a foreign account.
        match keystore_leaf_position(&keys, a, c.keystore.tree()) {
            Err(FlowError::NotRegistered) => {}
            other => bad_other.push(format!(
                "{tag}: keystore_leaf_position {:?}",
                other.map_err(|e| fe(&e))
            )),
        }
        let vk = s.viewing_key(c.p, to_alloy_address(a)).await?;
        let raw_vk = raw::word(
            &view(
                c.p,
                d.keystore,
                cd("viewingKeys(address)", &[w_a(to_alloy_address(a))]),
                None,
            )
            .await?,
            0,
        )?;
        let vstatus = viewing_key_status(&keys, vk);
        let want_v = if raw_vk == [0; 32] {
            viewing.0 += 1;
            ViewingKeyStatus::Unset
        } else {
            viewing.1 += 1;
            ViewingKeyStatus::Other(raw_vk)
        };
        if vstatus != want_v {
            bad_other.push(format!(
                "{tag}: viewing_key_status {vstatus:?}, raw {raw_vk:?}"
            ));
        }
        match plan_registration(&keys, d.keystore, want, vstatus) {
            Err(FlowError::ForeignKeys) => {}
            other => bad_other.push(format!(
                "{tag}: plan_registration {:?}",
                other.map_err(|e| fe(&e))
            )),
        }
    }
    let n = sample.len();
    problems(
        rep,
        "registered accounts: P(account, nkh, digest) from the AuthPolicy hints is in the verified keystore tree at its LeafInserted index",
        &bad_leaf,
        format!("{n} of {} accounts (incl. the rotated one)", regs.len()),
    );
    problems(
        rep,
        "  raw nullifyingKeys(account) at head = the AuthPolicySet hint",
        &bad_raw,
        String::new(),
    );
    problems(
        rep,
        "  keystore_status(throwaway keys) = ForeignKeys { Some(nkh) } (foreign keys on real data)",
        &bad_status,
        String::new(),
    );
    problems(
        rep,
        "  confirm_keystore_status(…, on-chain nullifyingKeys) = ForeignKeys { Some(nkh) }",
        &bad_confirm,
        String::new(),
    );
    problems(
        rep,
        "  keystore_leaf_position → NotRegistered; viewing_key_status = raw viewingKeys; plan_registration → ForeignKeys",
        &bad_other,
        format!("viewing keys: {} unset, {} set", viewing.0, viewing.1),
    );

    // The rotated account: its leaf sits at the updated index, the
    // pre-rotation leaf is gone.
    let (nkh_r, first_r, _) = set[&rotated];
    let now_leaf = note::keystore_leaf(rotated, nkh_r, latest[&rotated])?;
    let old_leaf = note::keystore_leaf(rotated, nkh_r, first_r)?;
    rep.eq(
        "rotated account: current leaf at index 501, pre-rotation leaf absent",
        (c.keystore.position(now_leaf), c.keystore.position(old_leaf)),
        (Some(expect::UPDATED_INDEX), None),
    );

    // --- an unregistered address -------------------------------------------------------
    let alloy_owner = to_alloy_address(owner);
    let raw_nkh = u_at(
        &view(
            c.p,
            d.keystore,
            cd("nullifyingKeys(address)", &[w_a(alloy_owner)]),
            Some(c.head),
        )
        .await?,
        0,
    )?;
    let status = keystore_status(&keys, owner, c.keystore, c.logs, DEFAULT_REVOCABLE_KEY_GAP);
    let onchain = s.nullifying_key_hash(c.p, alloy_owner).await?;
    rep.eq(
        "random address: raw nullifyingKeys = 0, keystore_status = Unregistered, confirmed Unregistered",
        (
            raw_nkh,
            status.as_ref().map(|s| *s).map_err(fe),
            status
                .map_err(|e| fe(&e))
                .and_then(|st| confirm_keystore_status(st, &keys, onchain).map_err(|e| fe(&e))),
        ),
        (
            U256::ZERO,
            Ok(KeystoreStatus::Unregistered),
            Ok(KeystoreStatus::Unregistered),
        ),
    );
    let own = keys.nullifying_key_hash()?;
    let foreign = set[&sample[0]].0;
    rep.eq(
        "confirm_keystore_status semantics: Unregistered + own hash → IndexBeyondGap; Registered + foreign hash → error",
        (
            confirm_keystore_status(KeystoreStatus::Unregistered, &keys, Some(own)).map_err(|e| fe(&e)),
            confirm_keystore_status(
                KeystoreStatus::Registered { index: 0, position: 0 },
                &keys,
                Some(foreign),
            )
            .is_err(),
        ),
        (Ok(KeystoreStatus::IndexBeyondGap), true),
    );
    rep.eq(
        "random address: keystore_leaf_position → NotRegistered, rotation_tx → NotRegistered",
        (
            matches!(
                keystore_leaf_position(&keys, owner, c.keystore.tree()),
                Err(FlowError::NotRegistered)
            ),
            matches!(
                rotation_tx(&keys, owner, c.keystore, d.keystore),
                Err(FlowError::NotRegistered)
            ),
        ),
        (true, true),
    );

    // Registration plan = the SDK's two transactions, byte-exact.
    let plan = plan_registration(
        &keys,
        d.keystore,
        KeystoreStatus::Unregistered,
        ViewingKeyStatus::Unset,
    );
    let want_set = cd(
        "setAuthPolicy(uint256,uint256)",
        &[keys.auth_digest()?.to_bytes_be(), own.to_bytes_be()],
    );
    let want_vk = cd("setViewingKey(bytes32)", &[keys.viewing_public_key()]);
    let plan_ok = match &plan {
        Ok(txs) => {
            txs.len() == 2
                && txs.iter().all(|t| t.to == d.keystore && t.value.is_zero())
                && txs[0].data.as_ref() == want_set.as_slice()
                && txs[1].data.as_ref() == want_vk.as_slice()
        }
        Err(_) => false,
    };
    rep.check(
        "plan_registration(Unregistered, Unset) = [setAuthPolicy(digest, nkh), setViewingKey(vpk)] (independent calldata)",
        plan_ok,
        plan.as_ref().err().map(fe).unwrap_or_default(),
    );
    let params = s.params(c.p).await?;
    rep.ok(
        format!(
            "check_registration_capacity(live tree of {}, maxKeystoreTreeSize {})",
            c.keystore.size(),
            params.max_keystore_tree_size
        ),
        check_registration_capacity(c.keystore, params.max_keystore_tree_size)
            .map_err(|e| privacy_pools::Error::Input(fe(&e))),
    );
    // Preflights (eth_call, read-only): both planned transactions succeed
    // from the random address at head; setAuthPolicy from a registered
    // account reverts AuthPolicyAlreadySet.
    let first = raw::call(
        c.p,
        &Call::to(d.keystore, want_set.clone()).from(alloy_owner),
        Some(c.head),
    )
    .await?;
    let second = raw::call(
        c.p,
        &Call::to(d.keystore, want_vk.clone()).from(alloy_owner),
        Some(c.head),
    )
    .await?;
    rep.eq(
        "eth_call at head: the planned setAuthPolicy and setViewingKey succeed from the random address",
        (matches!(first, Out::Ok(_)), matches!(second, Out::Ok(_))),
        (true, true),
    );
    if let Ok(txs) = &plan {
        let pf = s.preflight(c.p, alloy_owner, &txs[0]).await;
        rep.eq(
            "Syncer::preflight(setAuthPolicy from the random address, latest) = None",
            pf.map_err(|e| e.to_string()),
            Ok(None),
        );
    }
    let registered = to_alloy_address(sample[0]);
    let again = raw::call(
        c.p,
        &Call::to(d.keystore, want_set.clone()).from(registered),
        Some(c.head),
    )
    .await?;
    let want_data = raw::sel("Keystore_AuthPolicyAlreadySet()").to_vec();
    let bad = check_revert(&again, &Revert::AuthPolicyAlreadySet, &want_data);
    rep.check(
        "eth_call: setAuthPolicy from a registered account reverts Keystore_AuthPolicyAlreadySet (raw selector = crate decode)",
        bad.is_none(),
        bad.unwrap_or_default(),
    );
    if let Ok(txs) = &plan {
        let pf = s.preflight(c.p, registered, &txs[0]).await;
        rep.eq(
            "  Syncer::preflight → Some(AuthPolicyAlreadySet), may_have_landed",
            pf.map(|r| r.map(|r| (r.may_have_landed(), r)))
                .map_err(|e| e.to_string()),
            Ok(Some((true, Revert::AuthPolicyAlreadySet))),
        );
    }
    // Relayed registration is not deployed: the call reverts with no data.
    let mut with_sig = cd(
        "setAuthPolicyWithSig(address,uint256,uint256,uint256,bytes)",
        &[
            w_a(alloy_owner),
            keys.auth_digest()?.to_bytes_be(),
            own.to_bytes_be(),
            w_u(U256::from(u64::MAX)),
            w_u(U256::from(0xa0)),
            w_u(U256::from(65)),
        ],
    );
    with_sig.extend_from_slice(&a1);
    with_sig.resize(with_sig.len() + (32 - 65 % 32), 0);
    let out = raw::call(
        c.p,
        &Call::to(d.keystore, with_sig).from(dead()),
        Some(c.head),
    )
    .await?;
    let bad = check_revert(&out, &Revert::Empty, &[]);
    rep.check(
        "eth_call: setAuthPolicyWithSig on the v9 Keystore reverts with no data (Revert::Empty), as keystore_supports_relayed_registration says",
        bad.is_none(),
        bad.unwrap_or_default(),
    );

    // --- rotation, preflighted against the live tree --------------------------------------
    let a = sample
        .iter()
        .copied()
        .find(|a| *a != rotated)
        .ok_or_else(|| anyhow!("no account"))?;
    let (nkh, _, _) = set[&a];
    let old = latest[&a];
    let new = Field::from_bytes_be(&rand::random::<[u8; 31]>());
    match update_auth_policy_tx(a, nkh, old, new, c.keystore, d.keystore) {
        Ok(tx) => {
            let data = tx.data.to_vec();
            let head_ok = data.get(..4)
                == Some(&raw::sel("updateAuthPolicy(uint256,uint256,uint256[])")[..])
                && raw::word(&data[4..], 0)? == old.to_bytes_be()
                && raw::word(&data[4..], 1)? == new.to_bytes_be()
                && raw::u_at(&data[4..], 2)? == U256::from(0x60)
                && raw::u_at(&data[4..], 3)? == U256::from(18);
            rep.check(
                "update_auth_policy_tx(real account): updateAuthPolicy(old, new, 18 siblings) (hand-decoded head)",
                head_ok && tx.to == d.keystore,
                format!("{} bytes", data.len()),
            );
            let from = to_alloy_address(a);
            let ok = raw::call(
                c.p,
                &Call::to(d.keystore, data.clone()).from(from),
                Some(c.head),
            )
            .await?;
            rep.check(
                "eth_call at head from the account: the rotation succeeds (the live Keystore accepts the crate's sibling path)",
                matches!(ok, Out::Ok(_)),
                match &ok {
                    Out::Reverted(r) => format!("{:?}", revert_from_rpc_error(&r.error)),
                    _ => String::new(),
                },
            );
            // Negative controls.
            let mut bent = data.clone();
            let last = 4 + 5 * 32 - 1; // low byte of the first sibling
            bent[last] ^= 1;
            let wrong =
                raw::call(c.p, &Call::to(d.keystore, bent).from(from), Some(c.head)).await?;
            let unreg =
                raw::call(c.p, &Call::to(d.keystore, data).from(dead()), Some(c.head)).await?;
            let b1 = check_revert(
                &wrong,
                &Revert::WrongSiblingNodes,
                &raw::sel("WrongSiblingNodes()"),
            );
            let b2 = check_revert(
                &unreg,
                &Revert::AuthPolicyNotSet,
                &raw::sel("Keystore_AuthPolicyNotSet()"),
            );
            let bad: Vec<String> = [
                b1.map(|b| format!("bent sibling: {b}")),
                b2.map(|b| format!("unregistered: {b}")),
            ]
            .into_iter()
            .flatten()
            .collect();
            problems(
                rep,
                "  a bent sibling reverts WrongSiblingNodes (→ KeystoreRootStale); an unregistered sender AuthPolicyNotSet (→ NotRegistered)",
                &bad,
                String::new(),
            );
            let mapped = (
                Revert::WrongSiblingNodes.flow_error().map(|e| fe(&e)),
                Revert::AuthPolicyNotSet.flow_error().map(|e| fe(&e)),
            );
            rep.eq(
                "  Revert::flow_error remedies",
                mapped,
                (
                    Some("KeystoreRootStale".into()),
                    Some("NotRegistered".into()),
                ),
            );
        }
        Err(e) => {
            rep.check("update_auth_policy_tx(real account)", false, fe(&e));
        }
    }
    rep.check(
        "update_auth_policy_tx(new digest == current) is refused before sending",
        matches!(
            update_auth_policy_tx(a, nkh, old, old, c.keystore, d.keystore),
            Err(FlowError::Invalid(_))
        ),
        "",
    );

    // --- keystore-root validity ------------------------------------------------------------
    let current = c.keystore.root().ok_or_else(|| anyhow!("empty keystore"))?;
    rep.eq(
        "keystore_root_valid(current root, head ts) true, (0) false",
        (
            keystore_root_valid(current, c.keystore, c.logs, c.head_ts),
            keystore_root_valid(Field::ZERO, c.keystore, c.logs, c.head_ts),
        ),
        (true, false),
    );
    let superseded = c.logs.events().iter().rev().find_map(|e| match &e.event {
        Event::KeystoreRootSuperseded {
            old_root,
            valid_until,
            ..
        } => Some((*old_root, *valid_until)),
        _ => None,
    });
    if let Some((prev, until)) = superseded {
        let raw_until = u_at(
            &view(
                c.p,
                d.keystore,
                cd("previousRoots(uint256)", &[prev.to_bytes_be()]),
                Some(c.head),
            )
            .await?,
            0,
        )?;
        let raw_known = raw::bool_at(
            &view(
                c.p,
                d.keystore,
                cd("isKnownRoot(uint256)", &[prev.to_bytes_be()]),
                Some(c.head),
            )
            .await?,
            0,
        )?;
        rep.eq(
            "last superseded root: logs valid_until = raw previousRoots(root); valid just before, not at it; at head = raw isKnownRoot",
            (
                U256::from(until),
                keystore_root_valid(prev, c.keystore, c.logs, until - 1),
                keystore_root_valid(prev, c.keystore, c.logs, until),
                keystore_root_valid(prev, c.keystore, c.logs, c.head_ts),
            ),
            (raw_until, true, false, raw_known),
        );
    }
    Ok(())
}
