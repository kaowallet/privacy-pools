//! vk-in-code: is every constant of a circuit's ceremony verification key embedded in a
//! verifier's runtime code?
//!
//! The snarkjs Groth16 Solidity template declares each vkey coordinate as a `uint256 constant`
//! (`alphax`, `betax1`, …, `deltay2`, `IC0x`, …) and uses it in inline assembly, so solc emits
//! each one as a PUSH immediate (`PUSH32`, or a shorter `PUSHn` without leading zero bytes).
//! A verifier embeds a vkey iff all its coordinates are PUSH immediates of the code.
//!
//! [`push_immediates`] walks the code as EVM bytecode from offset 0, so bytes inside another
//! PUSH's data are never mistaken for an opcode (a raw substring search can match a constant's
//! encoding across instruction boundaries). The raw view ([`ConstantCheck::raw`]) is kept for
//! diagnostics: a constant missing even as a raw substring is absent from the code entirely.
//!
//! This is necessary, not sufficient: it says the key is in the code, not that the code is the
//! snarkjs verifier. The harness adds the sufficient half on-chain: crate proofs are accepted
//! (and tampered ones rejected) by the deployed verifiers ([`crate::tier0`]).

use std::collections::HashSet;
use std::path::PathBuf;

use alloy::primitives::{uint, U256};
use anyhow::{anyhow, bail, ensure, Context, Result};
use privacy_pools::v2::{ArtifactKind, ArtifactSource, Circuit};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The BN254 base-field modulus `q` (curve-point coordinates are below it).
pub const BN254_BASE_MODULUS: U256 =
    uint!(0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47_U256);

/// The BN254 scalar-field modulus `r` (public signals are below it).
pub const BN254_SCALAR_MODULUS: U256 =
    uint!(0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001_U256);

/// One coordinate of a Groth16 verification key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VkConstant {
    /// snarkjs JSON path, e.g. `vk_delta_2[1][0]` or `IC[3][1]`.
    pub name: String,
    pub value: U256,
}

/// Every coordinate a snarkjs Groth16 verifier embeds, from a snarkjs `verification_key.json`:
/// `vk_alpha_1` (2), `vk_beta_2`, `vk_gamma_2`, `vk_delta_2` (4 each) and `IC` (2 per point,
/// `nPublic + 1` points). Strict: protocol `groth16`, curve `bn128`, affine markers (`"1"`,
/// `["1","0"]`), canonical decimal coordinates below `q`, and `IC.len() == nPublic + 1`.
pub fn vkey_constants(vkey_json: &[u8]) -> Result<Vec<VkConstant>> {
    let v: Value = serde_json::from_slice(vkey_json).context("vkey is not JSON")?;
    ensure!(v["protocol"] == "groth16", "vkey protocol is not groth16");
    ensure!(v["curve"] == "bn128", "vkey curve is not bn128");
    let n_public = v["nPublic"]
        .as_u64()
        .ok_or_else(|| anyhow!("vkey nPublic is not an integer"))?;

    let mut out = Vec::new();
    let g1 = |out: &mut Vec<VkConstant>, p: &Value, name: &str| -> Result<()> {
        let p = p
            .as_array()
            .filter(|p| p.len() == 3)
            .ok_or_else(|| anyhow!("{name} is not a 3-element G1 point"))?;
        ensure!(p[2] == "1", "{name} is not affine (z != 1)");
        for (i, c) in p[..2].iter().enumerate() {
            out.push(coordinate(c, &format!("{name}[{i}]"))?);
        }
        Ok(())
    };
    let g2 = |out: &mut Vec<VkConstant>, p: &Value, name: &str| -> Result<()> {
        let p = p
            .as_array()
            .filter(|p| p.len() == 3)
            .ok_or_else(|| anyhow!("{name} is not a 3-element G2 point"))?;
        ensure!(
            p[2] == serde_json::json!(["1", "0"]),
            "{name} is not affine (z != [1, 0])"
        );
        for (i, pair) in p[..2].iter().enumerate() {
            let pair = pair
                .as_array()
                .filter(|q| q.len() == 2)
                .ok_or_else(|| anyhow!("{name}[{i}] is not an Fp2 pair"))?;
            for (j, c) in pair.iter().enumerate() {
                out.push(coordinate(c, &format!("{name}[{i}][{j}]"))?);
            }
        }
        Ok(())
    };
    g1(&mut out, &v["vk_alpha_1"], "vk_alpha_1")?;
    for name in ["vk_beta_2", "vk_gamma_2", "vk_delta_2"] {
        g2(&mut out, &v[name], name)?;
    }
    let ic = v["IC"]
        .as_array()
        .ok_or_else(|| anyhow!("vkey IC is not an array"))?;
    ensure!(
        ic.len() as u64 == n_public + 1,
        "vkey has {} IC points for nPublic {n_public}",
        ic.len()
    );
    for (k, p) in ic.iter().enumerate() {
        g1(&mut out, p, &format!("IC[{k}]"))?;
    }
    Ok(out)
}

/// A canonical decimal coordinate (no sign, no leading zeros) below `q`.
fn coordinate(c: &Value, name: &str) -> Result<VkConstant> {
    let s = c
        .as_str()
        .ok_or_else(|| anyhow!("{name} is not a decimal string"))?;
    ensure!(
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0')),
        "{name} is not a canonical decimal: {s:?}"
    );
    let value =
        U256::from_str_radix(s, 10).with_context(|| format!("{name} overflows 256 bits"))?;
    ensure!(
        value < BN254_BASE_MODULUS,
        "{name} is not below the base-field modulus"
    );
    Ok(VkConstant {
        name: name.to_string(),
        value,
    })
}

/// Every value a `PUSH0`..`PUSH32` pushes when `code` is executed from offset 0 (bytes inside a
/// PUSH's data are skipped, not decoded as opcodes). A PUSH truncated by the end of the code
/// (trailing metadata) contributes nothing.
pub fn push_immediates(code: &[u8]) -> HashSet<U256> {
    let mut out = HashSet::new();
    let mut i = 0usize;
    while i < code.len() {
        let op = code[i];
        match op {
            0x5f => {
                out.insert(U256::ZERO);
                i += 1;
            }
            0x60..=0x7f => {
                let n = (op - 0x5f) as usize;
                if let Some(data) = code.get(i + 1..i + 1 + n) {
                    out.insert(U256::from_be_slice(data));
                }
                i += 1 + n;
            }
            _ => i += 1,
        }
    }
    out
}

/// Where one vkey constant was found in a verifier's code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConstantCheck {
    pub name: String,
    /// It is a PUSH immediate of the code (what "embedded" means).
    pub push: bool,
    /// Its minimal big-endian bytes occur anywhere in the code.
    pub raw: bool,
}

/// The per-constant result of checking `code` against `constants`.
pub fn check_constants(code: &[u8], constants: &[VkConstant]) -> Vec<ConstantCheck> {
    let pushed = push_immediates(code);
    constants
        .iter()
        .map(|c| {
            let be = c.value.to_be_bytes::<32>();
            let start = be.iter().position(|&b| b != 0).unwrap_or(31);
            let minimal = &be[start..];
            ConstantCheck {
                name: c.name.clone(),
                push: pushed.contains(&c.value),
                raw: code.windows(minimal.len()).any(|w| w == minimal),
            }
        })
        .collect()
}

/// Whether every constant of `vkey_json` is a PUSH immediate of `code`.
pub fn vkey_json_in_code(code: &[u8], vkey_json: &[u8]) -> Result<bool> {
    let constants = vkey_constants(vkey_json)?;
    Ok(check_constants(code, &constants).iter().all(|c| c.push))
}

/// Whether every constant of the crate's ceremony vkey for `circuit` ([`crate_vkey`]) is a PUSH
/// immediate of `code` (a verifier's runtime code, `eth_getCode`).
pub fn vkey_in_code(code: &[u8], circuit: Circuit) -> Result<bool> {
    vkey_json_in_code(code, &crate_vkey(circuit)?)
}

/// `crates/privacy-pools/artifacts/v2`, the crate's artifact directory.
pub fn crate_artifacts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../crates/privacy-pools/artifacts/v2")
}

/// The crate's verification key for `circuit`: the file `partial-bundled-v2` embeds, checked
/// against the crate's own pin (`ArtifactSource`: manifest sha256 and size), so these are the
/// exact bytes the crate verifies with.
pub fn crate_vkey(circuit: Circuit) -> Result<Vec<u8>> {
    let source = ArtifactSource::all_for(circuit)?
        .into_iter()
        .find(|s| s.kind == ArtifactKind::Vkey)
        .ok_or_else(|| anyhow!("no vkey source for {}", circuit.name()))?;
    let path = crate_artifacts_dir().join(&source.file);
    let bytes = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
    let digest = hex::encode(Sha256::digest(&bytes));
    if bytes.len() as u64 != source.bytes || digest != source.sha256 {
        bail!(
            "{}: {} bytes sha256 {digest}, pinned {} bytes sha256 {}",
            source.file,
            bytes.len(),
            source.bytes,
            source.sha256
        );
    }
    Ok(bytes)
}

/// The circuits whose crate vkey is fully embedded in `code` (a sound verifier code matches
/// exactly one: alpha, beta and gamma are shared by all 27, delta and IC are not).
pub fn matching_circuits(code: &[u8]) -> Result<Vec<Circuit>> {
    let mut out = Vec::new();
    for circuit in Circuit::all() {
        if vkey_in_code(code, circuit)? {
            out.push(circuit);
        }
    }
    Ok(out)
}

/// Parse a hex runtime-code file (`0x…`, surrounding whitespace allowed), as written by
/// `cast code` or the harness's `dump-code`.
pub fn parse_code_hex(text: &str) -> Result<Vec<u8>> {
    let t = text.trim();
    let t = t.strip_prefix("0x").unwrap_or(t);
    hex::decode(t).context("code is not hex")
}
