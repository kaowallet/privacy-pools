//! Scenario 4 (capability and deployment gates) and scenario 3 (ASP publication by the harness
//! postman, the root-verified set, statuses, spendable notes, balances).

use alloy::primitives::{keccak256, Address as AlloyAddress, U256};
use alloy::providers::Provider;
use alloy::sol_types::SolCall;
use anyhow::{anyhow, Result};
use privacy_pools::from_alloy_address;
use privacy_pools::v2::abi::IPrivacyPoolRelay;
use privacy_pools::v2::flow::account::{
    code_has_selector, EIP1967_IMPLEMENTATION_SLOT, SET_AUTH_POLICY_WITH_SIG_SELECTOR,
};
use privacy_pools::v2::flow::asp::AssociationSet;
use privacy_pools::v2::flow::gates;
use privacy_pools::v2::flow::notes;
use privacy_pools::v2::flow::relayer::{check_relay_contract, SEPOLIA_RELAY_CODE_HASHES};
use privacy_pools::v2::flow::{FlowError, NoteStatus};
use privacy_pools::v2::{Circuit, Deployment, NATIVE_ASSET};

use super::{check, count, sync, Flow};
use crate::checks::{
    self, KEYSTORE_ROOT_LIVENESS, MAX_KEYSTORE_TREE_SIZE, MAX_STATE_TREE_SIZE, ROOT_HISTORY_SIZE,
};
use crate::lifecycle::Ctx;

/// Scenario 4's static half: what Kao checks once per session before offering any flow.
pub async fn gates(ctx: &Ctx, f: &Flow) -> Result<()> {
    let p = &f.chain.provider;
    let syncer = &ctx.syncer;
    let map = checks::verifier_map(&ctx.chain, ctx.deployed.pool_vault).await?;
    let mut accepted = 0;
    for c in Circuit::all() {
        check!(
            syncer.verifier_accepts_bundled_keys(p, c).await?,
            "{}: verifier_accepts_bundled_keys is false on the ceremony deployment",
            c.name()
        );
        syncer
            .check_verifier(p, c)
            .await
            .map_err(|e| anyhow!("{}: check_verifier: {e}", c.name()))?;
        let (address, selector) = syncer
            .verifier(p, c)
            .await?
            .ok_or_else(|| anyhow!("{}: no verifier", c.name()))?;
        let entry = map
            .iter()
            .find(|v| v.circuit == c)
            .ok_or_else(|| anyhow!("{}: not in the harness's verifier map", c.name()))?;
        check!(
            address == entry.address
                && selector == gates::verifier_selector(c)?
                && selector == checks::verify_proof_selector(c.num_public()),
            "{}: Syncer::verifier disagrees with the harness's map",
            c.name()
        );
        accepted += 1;
    }
    check!(accepted == 27, "{accepted} circuits checked");
    // vkey_in_code is circuit-specific: the deposit verifier does not carry the ragequit key.
    let (deposit_verifier, _) = syncer
        .verifier(p, Circuit::Deposit)
        .await?
        .ok_or_else(|| anyhow!("no deposit verifier"))?;
    let code = ctx.chain.code(deposit_verifier).await?;
    check!(
        gates::vkey_in_code(&code, Circuit::Deposit)?
            && !gates::vkey_in_code(&code, Circuit::Ragequit)?,
        "vkey_in_code is not circuit-specific"
    );
    check!(!syncer.paused(p).await?, "the pool is paused");
    let params = syncer.params(p).await?;
    check!(
        params.root_history_size == ROOT_HISTORY_SIZE
            && params.max_state_tree_size == MAX_STATE_TREE_SIZE
            && params.keystore_root_liveness == KEYSTORE_ROOT_LIVENESS
            && params.max_keystore_tree_size == MAX_KEYSTORE_TREE_SIZE
            && params.keystore_capacity() == MAX_KEYSTORE_TREE_SIZE,
        "Syncer::params {params:?}"
    );
    check!(
        syncer.keystore_supports_relayed_registration(p).await?
            && syncer.keystore_eip712_domain_ok(p).await?,
        "the local v1.0.2 keystore lacks setAuthPolicyWithSig or its EIP-712 domain"
    );
    check!(
        syncer.refresh_deployment(p).await?.is_none(),
        "refresh_deployment reports a moved contract"
    );
    // The relay the harness relayer uses: POOL / ENTRYPOINT / code hash, pinned.
    let deployment = ctx.deployed.deployment();
    let relay = syncer.relay_contract_info(p, ctx.deployed.relay).await?;
    check!(
        relay.pool == ctx.deployed.pool_vault
            && relay.entrypoint == ctx.deployed.entrypoint
            && relay.code_hash == keccak256(ctx.chain.code(ctx.deployed.relay).await?),
        "relay_contract_info"
    );
    check_relay_contract(&relay, &deployment, &[relay.code_hash])?;
    count();
    check!(
        check_relay_contract(&relay, &deployment, &SEPOLIA_RELAY_CODE_HASHES).is_err(),
        "an unpinned relay code hash was accepted"
    );
    let elsewhere = Deployment {
        pool_vault: AlloyAddress::repeat_byte(0x11),
        ..deployment
    };
    check!(
        check_relay_contract(&relay, &elsewhere, &[relay.code_hash]).is_err(),
        "a relay serving another pool was accepted"
    );
    println!("  ✓ verifier_accepts_bundled_keys / check_verifier true for 27/27 circuits (addresses and selectors = the harness's map); not paused; params {}/{}/{}/{}; relayed registration + EIP-712 domain supported; relay pinned", params.root_history_size, params.max_state_tree_size, params.keystore_root_liveness, params.max_keystore_tree_size);
    gate_internals(ctx, f, &params).await
}

/// The gates' building blocks against the deployed code, cross-checked with the harness's own
/// readings: `ceremony_vkey` is the crate's pinned vkey file, `vkey_constants` the same numbers
/// the harness's independent parser (`crate::vk`) extracts, `vkey_constants_in_code` = (all,
/// all) in each circuit's verifier; `code_has_selector` finds a dispatcher entry and not the
/// same 4 bytes used as call data (the relay calls `setAuthPolicyWithSig` in
/// `registerAndRelay`, the keystore implementation dispatches it); `state_capacity` /
/// `state_tree_has_room` against the live state tree size.
async fn gate_internals(ctx: &Ctx, f: &Flow, params: &gates::DeploymentParams) -> Result<()> {
    let p = &f.chain.provider;
    let syncer = &ctx.syncer;
    let mut constants = 0;
    for c in Circuit::all() {
        let file = crate::vk::crate_vkey(c)?;
        check!(
            gates::ceremony_vkey(c)? == file.as_slice(),
            "{}: ceremony_vkey is not the crate's pinned vkey file",
            c.name()
        );
        let mut ours: Vec<U256> = crate::vk::vkey_constants(&file)?
            .into_iter()
            .map(|k| k.value)
            .collect();
        let mut theirs: Vec<U256> = gates::vkey_constants(c)?
            .iter()
            .map(|w| U256::from_be_bytes(*w))
            .collect();
        ours.sort();
        theirs.sort();
        check!(
            ours == theirs,
            "{}: gates::vkey_constants differs from the harness's parse",
            c.name()
        );
        let (address, _) = syncer
            .verifier(p, c)
            .await?
            .ok_or_else(|| anyhow!("{}: no verifier", c.name()))?;
        let code = ctx.chain.code(address).await?;
        check!(
            gates::vkey_constants_in_code(&code, c)? == (theirs.len(), theirs.len()),
            "{}: vkey_constants_in_code of its verifier",
            c.name()
        );
        constants += theirs.len();
    }
    check!(
        constants == 1054,
        "{constants} vkey constants (the post-deploy check counts 1054)"
    );
    let relay_code = ctx.chain.code(ctx.deployed.relay).await?;
    let impl_slot = p
        .get_storage_at(
            ctx.deployed.keystore,
            U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
        )
        .await?;
    let keystore_impl = AlloyAddress::from_word(impl_slot.into());
    let keystore_code = ctx.chain.code(keystore_impl).await?;
    let sel = SET_AUTH_POLICY_WITH_SIG_SELECTOR;
    check!(
        code_has_selector(&relay_code, IPrivacyPoolRelay::relayCall::SELECTOR)
            && code_has_selector(&keystore_code, sel)
            && relay_code.windows(4).any(|w| w == sel)
            && !code_has_selector(&relay_code, sel)
            && !code_has_selector(&keystore_code, IPrivacyPoolRelay::relayCall::SELECTOR),
        "code_has_selector: dispatcher entries vs selectors used as call data"
    );
    let size = sync(ctx).await?.state.size() as u64;
    let cap = params.state_capacity();
    check!(
        cap == MAX_STATE_TREE_SIZE.min(1 << privacy_pools::v2::STATE_MAX_DEPTH)
            && params.state_tree_has_room(size, 2 + 1)
            && params.state_tree_has_room(cap - 6, 6)
            && !params.state_tree_has_room(cap - 5, 6)
            && !params.state_tree_has_room(u64::MAX, 1),
        "state_capacity {cap} / state_tree_has_room at size {size}"
    );
    println!("  ✓ gate internals: ceremony_vkey = the pinned files, vkey_constants = the harness's parse ({constants} constants), vkey_constants_in_code (all, all) for 27/27 deployed verifiers; code_has_selector tells the keystore's setAuthPolicyWithSig entry from the relay's call data; state_capacity {cap}, state_tree_has_room at size {size}");
    Ok(())
}

/// Scenario 3: the harness ASP opens Kao's `LabelRegistered` ciphertexts, approves N1, E1 and E2
/// (not E3) and publishes; the wallet builds the set from the served leaves and refreshes.
pub async fn asp_statuses(ctx: &mut Ctx, f: &mut Flow) -> Result<()> {
    let token = from_alloy_address(ctx.deployed.mock_erc20);
    // The ASP links every ciphertext to its deposit.
    for dep in &f.deposits {
        let reg = ctx.asp.open_registration(&dep.ciphertext)?;
        check!(
            reg.label == dep.prepared.note.label
                && reg.commitment == dep.prepared.commitment()?
                && reg.token == dep.prepared.note.token
                && reg.value == dep.prepared.note.value,
            "{}: the ASP ciphertext does not describe the deposit",
            dep.name
        );
    }
    // Against the current (older) set, none of Kao's labels is in: all Pending, nothing spendable.
    let old = f.fetch_set(ctx).await?;
    let s = sync(ctx).await?;
    f.kao.scan(&s, Some(&old), Some(s.head))?;
    for dep in &f.deposits {
        check!(
            f.kao.status(dep.prepared.commitment()?)? == NoteStatus::Pending,
            "{} is not Pending before approval",
            dep.name
        );
    }
    f.kao.expect_spendable(&old, NATIVE_ASSET, &[])?;

    let [n1, e1, e2, e3] = [0, 1, 2, 3].map(|i| f.deposits[i].prepared.note);
    for note in [n1, e1, e2] {
        ctx.asp.approve(note.label)?;
    }
    let root = f.publish(ctx).await?;
    check!(
        AssociationSet::verify(old.leaves().to_vec(), root).is_err()
            && !AssociationSet::build(ctx.asp.leaves()?)?.matches(old.root()),
        "a stale association set verified against the new root"
    );
    let set = f.fetch_set(ctx).await?;
    check!(set.root() == root, "fetched set root");
    let mut served = ctx.asp.leaves()?;
    served.swap(0, 1);
    check!(
        AssociationSet::verify(served, root).is_err(),
        "a re-ordered set verified (order is part of the root)"
    );
    f.kao.scan(&s, Some(&set), Some(s.head))?;
    let c = |n: privacy_pools::v2::Note| n.commitment();
    for (name, note, want) in [
        ("N1", n1, NoteStatus::Active),
        ("E1", e1, NoteStatus::Active),
        ("E2", e2, NoteStatus::Active),
        ("E3", e3, NoteStatus::Pending),
    ] {
        let got = f.kao.status(c(note)?)?;
        check!(got == want, "{name}: status {got:?}, expected {want:?}");
    }
    check!(
        matches!(set.require_label(e3.label), Err(FlowError::LabelNotApproved { label }) if label == e3.label)
            && set.contains_label(n1.label)?
            && !set.contains_label(e3.label)?,
        "label membership"
    );
    f.kao.expect_spendable(&set, NATIVE_ASSET, &[c(n1)?])?;
    f.kao.expect_spendable(&set, token, &[c(e1)?, c(e2)?])?;
    let b = f.kao.balances();
    let eth = b.get(&NATIVE_ASSET).copied().unwrap_or_default();
    let musd = b.get(&token).copied().unwrap_or_default();
    check!(
        eth.spendable == n1.value
            && eth.pending == 0
            && musd.spendable == e1.value + e2.value
            && musd.pending == e3.value
            && musd.rejected == 0
            && musd.exiting == 0
            && musd.locked == 0,
        "balances {eth:?} / {musd:?}"
    );
    // The ASP fetch failing (set None) keeps the last ASP-driven statuses.
    let mut stale = f.kao.records.clone();
    notes::refresh_statuses(&mut stale, None, Some(s.head));
    check!(
        stale
            .iter()
            .zip(&f.kao.records)
            .all(|(a, b)| a.status == b.status),
        "refresh_statuses(None) changed a status"
    );
    println!(
        "  ✓ ASP root {} published (N1, E1, E2); AssociationSet from the served leaves == latestASPRoot (stale / re-ordered sets refused); N1, E1, E2 Active, E3 Pending; spendable + balances (ETH {} / mUSD {} + {} pending)",
        root.to_decimal(),
        eth.spendable,
        musd.spendable,
        musd.pending
    );
    Ok(())
}
