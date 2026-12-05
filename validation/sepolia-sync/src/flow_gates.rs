//! Section 9 — Flow gates (live): pause, deployment parameters, the 27 verifiers and
//! the ceremony-key gate, keystore capabilities, the relay allowlist, the
//! deployment refresh and the proof-root gate — each crate answer next to an
//! independent raw read.
//!
//! Sepolia answers "no" to the pause, ceremony-key and relayed-registration
//! gates, which a crate hard-wired to "no" would also pass. Each of them gets
//! a positive control on live state through the local overlay
//! (`overlay.rs`): the pause flag, each verifier's code (:= its ceremony
//! verifier) and the Keystore implementation's code substituted, the same
//! crate call must now say "yes", and the wrong account / circuit "no".
//! (The anvil lifecycle covers the same gates on a real v1.0.2 deployment.)

use alloy::primitives::{keccak256, Address as A, FixedBytes, B256, U256};
use alloy::providers::Provider;
use alloy::sol_types::SolValue;
use anyhow::anyhow;
use privacy_pools::v2::flow::gates::{vkey_constants_in_code, vkey_in_code};
use privacy_pools::v2::flow::relayer::{
    check_relay_contract, RelayContractInfo, SEPOLIA_RELAYS, SEPOLIA_RELAY_CODE_HASHES,
};
use privacy_pools::v2::flow::FlowError;
use privacy_pools::v2::{Circuit, Event};
use privacy_pools::Field;
use serde_json::Value;

use crate::expect;
use crate::live::{artifact, ceremony_code, fe, fixture, problems, Ctx};
use crate::raw::{self, a_at, bool_at, cd, u_at, view, w_u, Call, Out};
use crate::report::Report;

/// This harness's own count of public signals per circuit.
fn n_public(c: Circuit) -> usize {
    match c {
        Circuit::Deposit => 4,
        Circuit::Ragequit => 7,
        Circuit::Transact { inputs, outputs } => inputs as usize + outputs as usize + 6,
    }
}

/// Constants as minimal big-endian byte strings.
type Constants = Vec<Vec<u8>>;

/// The ceremony vkey's constants as minimal big-endian byte strings, parsed
/// from `artifacts/v2/<name>.vkey.json` by this harness: (gamma's 4, all).
fn vkey_constants(name: &str) -> anyhow::Result<(Constants, Constants)> {
    let vk: Value = serde_json::from_slice(&artifact(&format!("{name}.vkey.json"))?)?;
    let min_be = |v: &Value| -> anyhow::Result<Vec<u8>> {
        let s = v
            .as_str()
            .ok_or_else(|| anyhow!("{name}: non-string constant"))?;
        let b: [u8; 32] = U256::from_str_radix(s, 10)?.to_be_bytes();
        let first = b.iter().position(|&x| x != 0).unwrap_or(31);
        Ok(b[first..].to_vec())
    };
    let mut all = Vec::new();
    let alpha = &vk["vk_alpha_1"];
    all.push(min_be(&alpha[0])?);
    all.push(min_be(&alpha[1])?);
    let mut gamma = Vec::new();
    for key in ["vk_beta_2", "vk_gamma_2", "vk_delta_2"] {
        for (i, j) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
            let c = min_be(&vk[key][i][j])?;
            if key == "vk_gamma_2" {
                gamma.push(c.clone());
            }
            all.push(c);
        }
    }
    for p in vk["IC"].as_array().ok_or_else(|| anyhow!("{name}: IC"))? {
        all.push(min_be(&p[0])?);
        all.push(min_be(&p[1])?);
    }
    Ok((gamma, all))
}

fn occurs(code: &[u8], needle: &[u8]) -> bool {
    code.windows(needle.len()).any(|w| w == needle)
}

/// Synthetic runtime code for the overlay: returns `ret` for any call
/// (`CODECOPY` + `RETURN`), followed by never-executed dispatcher-shaped
/// entries `DUP1 PUSH4 selector EQ` for `selectors`.
fn fake_impl(selectors: &[[u8; 4]], ret: &[u8]) -> Vec<u8> {
    let mut entries = Vec::new();
    for s in selectors {
        entries.extend_from_slice(&[0x80, 0x63]);
        entries.extend_from_slice(s);
        entries.push(0x14);
    }
    let head = 15;
    let off = head + entries.len() + 1;
    let (l, o) = (ret.len() as u16, off as u16);
    let mut code = vec![0x61];
    code.extend_from_slice(&l.to_be_bytes()); // PUSH2 len
    code.push(0x61);
    code.extend_from_slice(&o.to_be_bytes()); // PUSH2 offset
    code.extend_from_slice(&[0x60, 0x00, 0x39]); // PUSH1 0, CODECOPY
    code.push(0x61);
    code.extend_from_slice(&l.to_be_bytes()); // PUSH2 len
    code.extend_from_slice(&[0x60, 0x00, 0xf3]); // PUSH1 0, RETURN
    debug_assert_eq!(code.len(), head);
    code.extend(entries);
    code.push(0x00); // STOP
    code.extend_from_slice(ret);
    code
}

/// `abi.encode` of an EIP-5267 `eip712Domain()` answer.
fn domain(name: &str, chain_id: u64, verifying: A) -> Vec<u8> {
    (
        FixedBytes::<1>([0x0f]),
        name.to_string(),
        "1".to_string(),
        U256::from(chain_id),
        verifying,
        B256::ZERO,
        Vec::<U256>::new(),
    )
        .abi_encode_params()
}

pub async fn run<P: Provider>(rep: &mut Report, c: &Ctx<'_, P>) -> anyhow::Result<()> {
    let d = c.d;
    let s = c.syncer;

    // --- pause ---------------------------------------------------------------
    let raw_paused = bool_at(
        &view(c.p, d.pool_vault, cd("paused()", &[]), None).await?,
        0,
    )?;
    rep.eq(
        "Syncer::paused() = raw PoolVault.paused()",
        s.paused(c.p).await.map_err(|e| e.to_string()),
        Ok(raw_paused),
    );
    rep.eq("pool is not paused (as at stage 3)", raw_paused, false);
    // Positive control: the OZ Pausable flag set (overlay → eth_call state
    // override), the crate must read `true`, as the raw read does.
    let flag = raw::pausable_slot();
    let raw_under = raw::call(
        c.p,
        &Call::to(d.pool_vault, cd("paused()", &[]))
            .overrides(raw::paused_override(d.pool_vault, None)),
        None,
    )
    .await?;
    let raw_under = matches!(&raw_under, Out::Ok(r) if bool_at(r, 0).unwrap_or(false));
    let scope = c
        .overlay
        .set(vec![], vec![(d.pool_vault, flag, B256::with_last_byte(1))]);
    let crate_under = s.paused(c.p).await.map_err(|e| e.to_string());
    let hits = scope.hits();
    drop(scope);
    rep.eq(
        format!("overlay positive control: Pausable flag (slot {flag}) set → Syncer::paused() = true = raw paused() under the same override"),
        (crate_under, raw_under, hits.calls),
        (Ok(true), true, 1),
    );

    // --- params --------------------------------------------------------------
    let u64_of = |d: &[u8]| -> anyhow::Result<u64> { Ok(u_at(d, 0)?.try_into()?) };
    let raw_params = (
        u64_of(&view(c.p, d.pool_vault, cd("rootHistorySize()", &[]), None).await?)?,
        u64_of(&view(c.p, d.pool_vault, cd("maxStateTreeSize()", &[]), None).await?)?,
        u64_of(&view(c.p, d.keystore, cd("keystoreRootLiveness()", &[]), None).await?)?,
        u64_of(&view(c.p, d.keystore, cd("maxKeystoreTreeSize()", &[]), None).await?)?,
    );
    match s.params(c.p).await {
        Ok(p) => {
            let got = (
                p.root_history_size as u64,
                p.max_state_tree_size,
                p.keystore_root_liveness,
                p.max_keystore_tree_size,
            );
            rep.eq(
                "params() = raw (rootHistorySize, maxStateTreeSize, keystoreRootLiveness, maxKeystoreTreeSize)",
                got,
                raw_params,
            );
            rep.eq(
                "params() = stage-3 expectations",
                got,
                (
                    expect::ROOT_HISTORY as u64,
                    expect::MAX_STATE_TREE_SIZE,
                    expect::KEYSTORE_LIVENESS,
                    expect::MAX_KEYSTORE_TREE_SIZE,
                ),
            );
            rep.eq(
                "keystore_capacity() = min(maxKeystoreTreeSize, 2^18); state_capacity() = min(maxStateTreeSize, 2^22)",
                (p.keystore_capacity(), p.state_capacity()),
                (raw_params.3.min(1 << 18), raw_params.1.min(1 << 22)),
            );
            let size = c.state.size() as u64;
            let cap = p.state_capacity();
            rep.eq(
                format!("state_tree_has_room: live size {size} + 10 fits, capacity + 1 does not"),
                (
                    p.state_tree_has_room(size, 10),
                    p.state_tree_has_room(cap, 1),
                    p.state_tree_has_room(cap - 1, 1),
                ),
                (size + 10 <= cap, false, true),
            );
        }
        Err(e) => {
            rep.check("params()", false, e.to_string());
        }
    }

    // --- the 27 verifiers ------------------------------------------------------
    let mut bad_addr = Vec::new();
    let mut bad_sel = Vec::new();
    let mut bad_scan = Vec::new();
    let mut bad_count = Vec::new();
    let mut bad_accepts = Vec::new();
    let mut bad_gate = Vec::new();
    let mut bad_dispatch = Vec::new();
    let mut summary = Vec::new();
    let mut live_verifiers: Vec<(Circuit, A)> = Vec::new();
    for circuit in Circuit::all() {
        let name = circuit.name();
        let want_sel = raw::sel(&format!(
            "verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[{}])",
            n_public(circuit)
        ));
        let (raw_addr, raw_sel) = match circuit {
            Circuit::Deposit => (
                a_at(
                    &view(c.p, d.pool_vault, cd("depositVerifier()", &[]), None).await?,
                    0,
                )?,
                want_sel,
            ),
            Circuit::Ragequit => (
                a_at(
                    &view(c.p, d.pool_vault, cd("ragequitVerifier()", &[]), None).await?,
                    0,
                )?,
                want_sel,
            ),
            Circuit::Transact { inputs, outputs } => {
                let key = keccak256([w_u(U256::from(inputs)), w_u(U256::from(outputs))].concat());
                let r = view(c.p, d.pool_vault, cd("verifiers(bytes32)", &[key.0]), None).await?;
                let w = raw::word(&r, 1)?;
                (a_at(&r, 0)?, [w[0], w[1], w[2], w[3]])
            }
        };
        let rec = expect::VERIFIERS
            .iter()
            .find(|v| v.0 == name)
            .ok_or_else(|| anyhow!("no recorded verifier for {name}"))?;
        let rec_addr: A = rec.1.parse()?;
        let rec_sel = rec.2.map(raw::unhex).transpose()?;
        match s.verifier(c.p, circuit).await {
            Ok(Some((a, sel))) if a == raw_addr && a == rec_addr && sel == raw_sel => {}
            other => bad_addr.push(format!(
                "{name}: crate {other:?}, raw ({raw_addr}, {}), recorded {rec_addr}",
                raw::hex0x(&raw_sel)
            )),
        }
        if raw_sel != want_sel || rec_sel.is_some_and(|r| r != want_sel) {
            bad_sel.push(format!(
                "{name}: registered {} vs keccak(verifyProof(..[{}])) {}",
                raw::hex0x(&raw_sel),
                n_public(circuit),
                raw::hex0x(&want_sel)
            ));
        }
        let code = raw::code(c.p, raw_addr, None).await?;
        let (gamma, all) = vkey_constants(&name)?;
        let present: Vec<&Vec<u8>> = all.iter().filter(|k| occurs(&code, k)).collect();
        let only_gamma = present.len() == gamma.len() && gamma.iter().all(|g| occurs(&code, g));
        if !only_gamma || all.len() != 14 + 2 * (n_public(circuit) + 1) {
            bad_scan.push(format!(
                "{name}: {} of {} ceremony constants in the live code",
                present.len(),
                all.len()
            ));
        }
        match vkey_constants_in_code(&code, circuit) {
            Ok(got) if got == (present.len(), all.len()) => {}
            other => bad_count.push(format!(
                "{name}: crate {other:?}, independent ({}, {})",
                present.len(),
                all.len()
            )),
        }
        let dispatched = raw::dispatches(&code, want_sel);
        let crate_dispatch = privacy_pools::v2::flow::account::code_has_selector(&code, want_sel);
        if !dispatched || !crate_dispatch {
            bad_dispatch.push(format!(
                "{name}: dispatcher entry for {}: independent {dispatched}, crate {crate_dispatch}",
                raw::hex0x(&want_sel)
            ));
        }
        match s.verifier_accepts_bundled_keys(c.p, circuit).await {
            Ok(false) => {}
            other => bad_accepts.push(format!("{name}: {other:?}")),
        }
        match s.check_verifier(c.p, circuit).await {
            Err(FlowError::VerifierKeyMismatch(x)) if x == circuit => {}
            other => bad_gate.push(format!("{name}: {:?}", other.map_err(|e| fe(&e)))),
        }
        summary.push(format!("{}/{}", present.len(), all.len()));
        live_verifiers.push((circuit, raw_addr));
    }
    problems(
        rep,
        "verifier(c) = raw depositVerifier() / ragequitVerifier() / verifiers(keccak(N, M)) = recorded, all 27",
        &bad_addr,
        "27 addresses and selectors agree".into(),
    );
    problems(
        rep,
        "registered selector = keccak(verifyProof(…, uint256[nPublic])) (independent nPublic), all 27",
        &bad_sel,
        String::new(),
    );
    problems(
        rep,
        "independent vkey scan: only gamma's 4 ceremony constants occur in each live verifier",
        &bad_scan,
        format!("present/total per circuit: {}", summary.join(" ")),
    );
    problems(
        rep,
        "vkey_constants_in_code(live code) = independent scan, all 27",
        &bad_count,
        String::new(),
    );
    problems(
        rep,
        "each live verifier dispatches its selector (own PUSH4/EQ scan = code_has_selector)",
        &bad_dispatch,
        "so the gate fails on the keys, not the interface".into(),
    );
    problems(
        rep,
        "verifier_accepts_bundled_keys(c) == false, all 27",
        &bad_accepts,
        String::new(),
    );
    problems(
        rep,
        "check_verifier(c) == Err(VerifierKeyMismatch(c)), all 27",
        &bad_gate,
        String::new(),
    );

    // Positive control (offline): ceremony verifiers rendered from the same
    // vkeys pass both the crate gate and the independent scan.
    let ceremony: Value = serde_json::from_slice(&fixture("gates/ceremony_verifiers.json")?)?;
    let mut bad = Vec::new();
    for circuit in Circuit::all() {
        let name = circuit.name();
        let code = raw::unhex(
            ceremony["runtime_code"][&name]
                .as_str()
                .ok_or_else(|| anyhow!("no ceremony code for {name}"))?,
        )?;
        let (_, all) = vkey_constants(&name)?;
        let scan = all.iter().all(|k| occurs(&code, k));
        let gate = vkey_in_code(&code, circuit).unwrap_or(false);
        if !scan || !gate {
            bad.push(format!("{name}: scan {scan}, vkey_in_code {gate}"));
        }
    }
    let dep = raw::unhex(ceremony["runtime_code"]["deposit"].as_str().unwrap_or("0x"))?;
    if vkey_in_code(&dep, Circuit::Ragequit).unwrap_or(true) {
        bad.push("ceremony deposit code passes as ragequit".into());
    }
    problems(
        rep,
        "positive control (offline): ceremony verifiers pass vkey_in_code and the scan; cross-circuit fails",
        &bad,
        "27 ceremony verifiers recognised".into(),
    );
    // Positive control on live state: the crate's own gate, end to end
    // (verifier() → eth_getCode of that address → scan), with each live
    // verifier's code := its ceremony verifier. The wrong circuit's ceremony
    // code must still fail, and so must the ceremony code at another account.
    let mut bad = Vec::new();
    let mut code_hits = 0;
    for &(circuit, addr) in &live_verifiers {
        let name = circuit.name();
        let scope = c.overlay.set(vec![(addr, ceremony_code(&name)?)], vec![]);
        let accepts = s.verifier_accepts_bundled_keys(c.p, circuit).await;
        let gate = s.check_verifier(c.p, circuit).await;
        code_hits += scope.hits().code;
        drop(scope);
        if !matches!(accepts, Ok(true)) || gate.is_err() {
            bad.push(format!(
                "{name}: accepts {:?}, check_verifier {:?}",
                accepts.map_err(|e| e.to_string()),
                gate.map_err(|e| fe(&e))
            ));
        }
    }
    let (dep_addr, rq_addr) = (live_verifiers[0].1, live_verifiers[1].1);
    let pairs = [
        (
            "deposit verifier carrying the ragequit ceremony code",
            Circuit::Deposit,
            dep_addr,
            "ragequit",
        ),
        (
            "ragequit verifier carrying the deposit ceremony code",
            Circuit::Ragequit,
            rq_addr,
            "deposit",
        ),
        (
            "transact_1x1 verifier carrying the transact_1x2 ceremony code",
            Circuit::Transact {
                inputs: 1,
                outputs: 1,
            },
            live_verifiers[2].1,
            "transact_1x2",
        ),
        (
            "ceremony deposit code at the ragequit verifier, not the deposit one",
            Circuit::Deposit,
            rq_addr,
            "deposit",
        ),
    ];
    for (what, circuit, addr, code_of) in pairs {
        let scope = c.overlay.set(vec![(addr, ceremony_code(code_of)?)], vec![]);
        let accepts = s.verifier_accepts_bundled_keys(c.p, circuit).await;
        drop(scope);
        if !matches!(accepts, Ok(false)) {
            bad.push(format!("{what}: {:?}", accepts.map_err(|e| e.to_string())));
        }
    }
    problems(
        rep,
        "overlay positive control: each live verifier's code := its ceremony verifier → verifier_accepts_bundled_keys true, check_verifier Ok, all 27; wrong circuit's code / code at another verifier → false",
        &bad,
        format!("{code_hits} eth_getCode answered from the overlay (the crate read the verifier it resolved)"),
    );

    // --- keystore capabilities --------------------------------------------------
    let slot = B256::from(
        U256::from_be_bytes(keccak256("eip1967.proxy.implementation").0) - U256::from(1),
    );
    let word = raw::storage(c.p, d.keystore, slot, None).await?;
    let implementation = A::from_slice(&word[12..]);
    let target = if implementation.is_zero() {
        d.keystore
    } else {
        implementation
    };
    let impl_code = raw::code(c.p, target, None).await?;
    let with_sig = raw::dispatches(
        &impl_code,
        raw::sel("setAuthPolicyWithSig(address,uint256,uint256,uint256,bytes)"),
    );
    let set = raw::dispatches(&impl_code, raw::sel("setAuthPolicy(uint256,uint256)"));
    rep.info(format!("Keystore implementation {implementation}"));
    rep.eq(
        "keystore_supports_relayed_registration() = independent scan of the EIP-1967 implementation = false",
        (
            s.keystore_supports_relayed_registration(c.p)
                .await
                .map_err(|e| e.to_string()),
            with_sig,
        ),
        (Ok(false), false),
    );
    rep.eq(
        "scanner positive control: the implementation dispatches setAuthPolicy",
        set,
        true,
    );
    let has_domain = raw::dispatches(&impl_code, raw::sel("eip712Domain()"));
    let want_domain = if has_domain {
        let r = view(c.p, d.keystore, cd("eip712Domain()", &[]), None).await?;
        let fields = raw::word(&r, 0)?[0];
        let name = String::from_utf8(raw::dyn_bytes(&r, 1)?)?;
        let version = String::from_utf8(raw::dyn_bytes(&r, 2)?)?;
        rep.info(format!(
            "eip712Domain(): fields {fields:#04x}, name {name:?}, version {version:?}"
        ));
        fields == 0x0f
            && name == "PrivacyPoolsKeystore"
            && version == "1"
            && u_at(&r, 3)? == U256::from(d.chain_id)
            && a_at(&r, 4)? == d.keystore
    } else {
        false
    };
    rep.eq(
        format!(
            "keystore_eip712_domain_ok() = independent read (eip712Domain dispatched: {has_domain})"
        ),
        s.keystore_eip712_domain_ok(c.p)
            .await
            .map_err(|e| e.to_string()),
        Ok(want_domain),
    );
    // Positive controls on live state: the implementation's code := a
    // synthetic contract that dispatches the selectors given and answers
    // every call (through the live proxy's delegatecall) with an
    // eip712Domain() tuple. The crate must read the EIP-1967 implementation,
    // not the proxy.
    let with_sig_sel = raw::sel("setAuthPolicyWithSig(address,uint256,uint256,uint256,bytes)");
    let domain_sel = raw::sel("eip712Domain()");
    let good = domain("PrivacyPoolsKeystore", d.chain_id, d.keystore);
    if implementation.is_zero() {
        rep.check(
            "Keystore has an EIP-1967 implementation (overlay positive controls)",
            false,
            "slot empty",
        );
    } else {
        // (what, overlaid account, its code, want (relayed registration, domain ok))
        type Case<'a> = (&'a str, A, Vec<u8>, (bool, bool));
        let cases: [Case; 6] = [
            (
                "implementation: both selectors, the expected domain",
                implementation,
                fake_impl(&[with_sig_sel, domain_sel], &good),
                (true, true),
            ),
            (
                "implementation: eip712Domain only",
                implementation,
                fake_impl(&[domain_sel], &good),
                (false, true),
            ),
            (
                "implementation: setAuthPolicyWithSig only",
                implementation,
                fake_impl(&[with_sig_sel], &good),
                (true, false),
            ),
            (
                "implementation: domain names another contract",
                implementation,
                fake_impl(
                    &[with_sig_sel, domain_sel],
                    &domain("PrivacyPoolsKeystore", d.chain_id, d.pool_vault),
                ),
                (true, false),
            ),
            (
                "implementation: domain of another chain / name",
                implementation,
                fake_impl(
                    &[with_sig_sel, domain_sel],
                    &domain("Keystore", 1, d.keystore),
                ),
                (true, false),
            ),
            (
                "the same code on the proxy, implementation untouched",
                d.keystore,
                fake_impl(&[with_sig_sel, domain_sel], &good),
                (false, false),
            ),
        ];
        let mut bad = Vec::new();
        let mut raw_ok = false;
        for (what, at, code, want) in cases {
            let scan = (
                raw::dispatches(&code, with_sig_sel),
                raw::dispatches(&code, domain_sel),
            );
            let scope = c.overlay.set(vec![(at, code)], vec![]);
            let got = (
                s.keystore_supports_relayed_registration(c.p)
                    .await
                    .map_err(|e| e.to_string()),
                s.keystore_eip712_domain_ok(c.p)
                    .await
                    .map_err(|e| e.to_string()),
            );
            if at == implementation && scan == (true, true) && !raw_ok {
                // Independent: the domain read through the live proxy under
                // the same override, decoded by hand.
                let r = view(c.p, d.keystore, cd("eip712Domain()", &[]), None).await?;
                raw_ok = raw::word(&r, 0)?[0] == 0x0f
                    && raw::dyn_bytes(&r, 1)? == b"PrivacyPoolsKeystore"
                    && raw::dyn_bytes(&r, 2)? == b"1"
                    && u_at(&r, 3)? == U256::from(d.chain_id)
                    && a_at(&r, 4)? == d.keystore;
            }
            drop(scope);
            if got != (Ok(want.0), Ok(want.1)) {
                bad.push(format!("{what}: got {got:?}, want {want:?}"));
            }
            if at == implementation && (scan.0 != want.0) {
                bad.push(format!(
                    "{what}: own scan says setAuthPolicyWithSig {}",
                    scan.0
                ));
            }
        }
        if !raw_ok {
            bad.push("raw eip712Domain() through the proxy under the override is not the expected domain".into());
        }
        problems(
            rep,
            "overlay positive control: Keystore implementation code := synthetic dispatcher → keystore_supports_relayed_registration / keystore_eip712_domain_ok true; each part missing or wrong → false; on the proxy instead → both false",
            &bad,
            "raw eip712Domain() through the live proxy under the override = the expected domain".into(),
        );
    }

    // --- relays -------------------------------------------------------------------
    let relays: [A; 2] = [expect::RELAY_FULL.parse()?, expect::RELAY_ONLY.parse()?];
    rep.eq(
        "SEPOLIA_RELAYS = the two relays seen as Transacted.caller",
        SEPOLIA_RELAYS,
        relays,
    );
    let batch_sel = <raw::sol::relayBatchCall as alloy::sol_types::SolCall>::SELECTOR;
    let mut infos = Vec::new();
    for (i, relay) in relays.into_iter().enumerate() {
        let code = raw::code(c.p, relay, None).await?;
        let raw_pool = a_at(&view(c.p, relay, cd("POOL()", &[]), None).await?, 0)?;
        let raw_ep = a_at(&view(c.p, relay, cd("ENTRYPOINT()", &[]), None).await?, 0)?;
        let hash = keccak256(&code);
        match s.relay_contract_info(c.p, relay).await {
            Ok(info) => {
                rep.eq(
                    format!("relay_contract_info({relay}) = raw (POOL, ENTRYPOINT, keccak(code)) = deployment + pinned hash"),
                    (info.pool, info.entrypoint, info.code_hash),
                    (raw_pool, raw_ep, hash),
                );
                rep.eq(
                    format!("  {relay}: raw values are the deployment's and SEPOLIA_RELAY_CODE_HASHES[{i}]"),
                    (raw_pool, raw_ep, hash),
                    (d.pool_vault, d.entrypoint, SEPOLIA_RELAY_CODE_HASHES[i]),
                );
                rep.eq(
                    format!("  check_relay_contract({relay}, SEPOLIA, pinned hashes) is Ok"),
                    check_relay_contract(&info, &d, &SEPOLIA_RELAY_CODE_HASHES).map_err(|e| fe(&e)),
                    Ok(()),
                );
                infos.push(info);
            }
            Err(e) => {
                rep.check(
                    format!("relay_contract_info({relay})"),
                    false,
                    e.to_string(),
                );
            }
        }
        let max_batch = raw::call(c.p, &raw::Call::to(relay, cd("MAX_BATCH()", &[])), None).await?;
        let max_batch = match max_batch {
            raw::Out::Ok(r) => Some(u_at(&r, 0)?),
            raw::Out::Reverted(_) => None,
        };
        let full = i == 0;
        rep.eq(
            format!(
                "  {relay}: MAX_BATCH() and relayBatch dispatched ({})",
                if full {
                    "v1.0.2: 10, yes"
                } else {
                    "relay-only: reverts, no"
                }
            ),
            (max_batch, raw::dispatches(&code, batch_sel)),
            (full.then(|| U256::from(expect::MAX_BATCH)), full),
        );
    }
    // Negative controls: non-relay addresses are refused.
    let eoa: A = expect::RELAYER_EOA.parse()?;
    let r = s.relay_contract_info(c.p, eoa).await;
    rep.check(
        "non-relay: relay_contract_info(relayer EOA, no code) is an error",
        r.is_err(),
        r.err().map(|e| e.to_string()).unwrap_or_default(),
    );
    let r = s.relay_contract_info(c.p, d.pool_vault).await;
    rep.check(
        "non-relay: relay_contract_info(PoolVault, no POOL()) is an error",
        r.is_err(),
        r.err().map(|e| e.to_string()).unwrap_or_default(),
    );
    let ks_code = raw::code(c.p, d.keystore, None).await?;
    let impostor = RelayContractInfo {
        address: d.keystore,
        pool: d.pool_vault,
        entrypoint: d.entrypoint,
        code_hash: keccak256(&ks_code),
    };
    let r = check_relay_contract(&impostor, &d, &SEPOLIA_RELAY_CODE_HASHES);
    rep.check(
        "non-relay: the Keystore's live code hash claiming the deployment is refused (not pinned)",
        matches!(r, Err(FlowError::Invalid(_))),
        r.err().map(|e| e.to_string()).unwrap_or_default(),
    );
    if let Some(info) = infos.first() {
        let empty = RelayContractInfo {
            code_hash: keccak256([]),
            ..*info
        };
        let checks = [
            (
                "no pinned hashes",
                check_relay_contract(info, &d, &[]).is_err(),
            ),
            (
                "another pool",
                check_relay_contract(
                    info,
                    &privacy_pools::v2::Deployment {
                        pool_vault: d.keystore,
                        ..d
                    },
                    &SEPOLIA_RELAY_CODE_HASHES,
                )
                .is_err(),
            ),
            (
                "another entrypoint",
                check_relay_contract(
                    info,
                    &privacy_pools::v2::Deployment {
                        entrypoint: d.keystore,
                        ..d
                    },
                    &SEPOLIA_RELAY_CODE_HASHES,
                )
                .is_err(),
            ),
            (
                "empty code",
                check_relay_contract(&empty, &d, &SEPOLIA_RELAY_CODE_HASHES).is_err(),
            ),
        ];
        let bad: Vec<String> = checks
            .iter()
            .filter(|(_, refused)| !refused)
            .map(|(w, _)| format!("{w} accepted"))
            .collect();
        problems(
            rep,
            "check_relay_contract(live relay) refuses: no pinned hashes, another pool / entrypoint, empty code",
            &bad,
            String::new(),
        );
    }

    // --- refresh_deployment -------------------------------------------------------
    let pv = a_at(
        &view(c.p, d.entrypoint, cd("poolVault()", &[]), None).await?,
        0,
    )?;
    let ks = a_at(&view(c.p, pv, cd("keystore()", &[]), None).await?, 0)?;
    let asp = a_at(&view(c.p, pv, cd("aspRegistry()", &[]), None).await?, 0)?;
    rep.eq(
        "refresh_deployment() = None, and raw poolVault() → keystore() / aspRegistry() = SEPOLIA",
        (
            s.refresh_deployment(c.p).await.map_err(|e| e.to_string()),
            (pv, ks, asp),
        ),
        (Ok(None), (d.pool_vault, d.keystore, d.asp_registry)),
    );

    // --- proof-root gate -------------------------------------------------------------
    let li_roots: Vec<Field> = c
        .logs
        .events()
        .iter()
        .filter_map(|e| match &e.event {
            Event::LeavesInserted { root, .. } => Some(*root),
            _ => None,
        })
        .collect();
    let asp_roots: Vec<Field> = c
        .logs
        .events()
        .iter()
        .filter_map(|e| match &e.event {
            Event::AspRootUpdated { root, .. } => Some(*root),
            _ => None,
        })
        .collect();
    let mut outcome = None;
    for _attempt in 0..2 {
        let (Some(st), ks_root, Some(asp_root)) = (
            s.current_state_root(c.p, None).await?,
            s.current_keystore_root(c.p, None).await?,
            s.latest_asp_root(c.p, None).await?,
        ) else {
            return Err(anyhow!("empty state tree or ASP registry at latest"));
        };
        // Independent: the raw isKnownRoot / latestASPRoot reads agree.
        let raw_known = bool_at(
            &view(
                c.p,
                d.pool_vault,
                cd("isKnownRoot(uint256)", &[st.to_bytes_be()]),
                None,
            )
            .await?,
            0,
        )?;
        let raw_ks_known = bool_at(
            &view(
                c.p,
                d.keystore,
                cd("isKnownRoot(uint256)", &[ks_root.to_bytes_be()]),
                None,
            )
            .await?,
            0,
        )?;
        let r = s.check_proof_roots(c.p, st, ks_root, asp_root).await;
        let retry = matches!(r, Err(FlowError::AspRootStale | FlowError::StateRootStale));
        outcome = Some((
            r.map_err(|e| fe(&e)),
            raw_known && raw_ks_known,
            st,
            ks_root,
            asp_root,
        ));
        if !retry {
            break;
        }
    }
    let (r, raw_ok, st, ks_root, asp_root) = outcome.expect("one attempt");
    rep.eq(
        "check_proof_roots(current state, current keystore, latest ASP) is Ok (raw isKnownRoot ×2 true)",
        (r, raw_ok),
        (Ok(()), true),
    );
    let stale_state = li_roots
        .iter()
        .rev()
        .nth(expect::ROOT_HISTORY + 8)
        .copied()
        .unwrap_or(Field::from(7u64));
    let other_asp = asp_roots
        .iter()
        .rev()
        .find(|r| **r != asp_root)
        .copied()
        .unwrap_or(Field::from(7u64));
    let cases: [(&str, Field, Field, Field, &str); 4] = [
        (
            "zero state root",
            Field::ZERO,
            ks_root,
            asp_root,
            "StateRootStale",
        ),
        (
            "a state root 24 inserts old (ring of 16)",
            stale_state,
            ks_root,
            asp_root,
            "StateRootStale",
        ),
        (
            "an unknown keystore root",
            st,
            Field::from(12_345u64),
            asp_root,
            "KeystoreRootStale",
        ),
        (
            "an earlier ASP root",
            st,
            ks_root,
            other_asp,
            "AspRootStale",
        ),
    ];
    let mut bad = Vec::new();
    for (what, a, b, cc, want) in cases {
        let got = s.check_proof_roots(c.p, a, b, cc).await;
        let name = match &got {
            Err(FlowError::StateRootStale) => "StateRootStale",
            Err(FlowError::KeystoreRootStale) => "KeystoreRootStale",
            Err(FlowError::AspRootStale) => "AspRootStale",
            _ => "other",
        };
        if name != want {
            bad.push(format!(
                "{what}: {:?}, want {want}",
                got.map_err(|e| fe(&e))
            ));
        }
    }
    let raw_stale_known = bool_at(
        &view(
            c.p,
            d.pool_vault,
            cd("isKnownRoot(uint256)", &[stale_state.to_bytes_be()]),
            None,
        )
        .await?,
        0,
    )?;
    if raw_stale_known {
        bad.push("raw isKnownRoot(stale root) is true".into());
    }
    problems(
        rep,
        "check_proof_roots refuses: zero / out-of-ring state root, unknown keystore root, superseded ASP root",
        &bad,
        String::new(),
    );
    rep.eq(
        "check_keystore_root(current) Ok, (0) KeystoreRootStale",
        (
            s.check_keystore_root(c.p, ks_root).await.is_ok(),
            matches!(
                s.check_keystore_root(c.p, Field::ZERO).await,
                Err(FlowError::KeystoreRootStale)
            ),
        ),
        (true, true),
    );
    Ok(())
}
