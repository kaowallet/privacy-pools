//! Tier 0: crate proofs against bare Groth16 verifiers (`verifyProof` by `eth_call`), no pool.
//!
//! For each bundled circuit (deposit, ragequit, transact_1x1) one proof of synthetic but valid
//! inputs (local trees, no chain state) must be accepted, and these must be rejected — the
//! snarkjs template returns `false` rather than reverting:
//!
//! - a public signal changed by one (soundness of the key);
//! - each public signal plus `r`, one at a time (the template's `checkField`). Without that check
//!   `s + r` verifies exactly like `s` (the `IC` multiplication reduces mod `r`), and PoolVault
//!   keys `spentNullifiers` / `commitments` by the raw `uint256` with no canonicality check of its
//!   own, so a verifier lacking it would accept `nullifier + r` as a fresh nullifier (a double
//!   spend, or a second ragequit payout). `signal = r` is no such control: without `checkField`
//!   it verifies as `0` and is rejected anyway;
//! - `pB` in snarkjs JSON order, i.e. without the `c1`/`c0` swap the pairing precompile needs
//!   (critique V7: only the swapped calldata the crate emits is accepted);
//! - `pA` off the curve (the pairing precompile fails).
//!
//! Run standalone by `verify-onchain.sh` (verifiers `forge create`d from the rendered sources,
//! no monorepo clone) and inside Tier 1 against the PoolVault's own verifiers.

use alloy::primitives::{Address, Bytes, U256};
use anyhow::{bail, ensure, Context, Result};
use privacy_pools::v2::{
    deposit_context, note, payout_routing_data, transact_context, Circuit, DepositInputs, Note,
    NoteData, RagequitInputs, SpendNote, TransactInputs, TransactParams, NATIVE_ASSET,
};
use privacy_pools::{Field, Groth16Proof, LeanImt};

use crate::actors::Actor;
use crate::chain::{CallOutcome, Chain};
use crate::checks::verify_proof_selector;
use crate::proving::{Provers, TRANSACT_1X1};
use crate::vk::BN254_SCALAR_MODULUS;

/// `(pA, pB, pC, pubSignals)` as the verifier takes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierArgs {
    pub a: [U256; 2],
    pub b: [[U256; 2]; 2],
    pub c: [U256; 2],
    pub signals: Vec<U256>,
}

fn dec(s: &str) -> Result<U256> {
    U256::from_str_radix(s, 10).with_context(|| format!("not a decimal: {s}"))
}

impl VerifierArgs {
    /// The crate's Solidity calldata form (`to_solidity_calldata`: `pB` limbs swapped).
    pub fn from_proof(proof: &Groth16Proof) -> Result<Self> {
        let cd = proof.to_solidity_calldata();
        Ok(Self {
            a: [dec(&cd.a[0])?, dec(&cd.a[1])?],
            b: [
                [dec(&cd.b[0][0])?, dec(&cd.b[0][1])?],
                [dec(&cd.b[1][0])?, dec(&cd.b[1][1])?],
            ],
            c: [dec(&cd.c[0])?, dec(&cd.c[1])?],
            signals: cd
                .public_signals
                .iter()
                .map(|s| dec(s))
                .collect::<Result<_>>()?,
        })
    }

    /// `verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[n])` calldata (all static).
    pub fn calldata(&self) -> Bytes {
        let mut out = verify_proof_selector(self.signals.len()).to_vec();
        let words = self
            .a
            .iter()
            .chain(self.b.iter().flatten())
            .chain(self.c.iter())
            .chain(self.signals.iter());
        for w in words {
            out.extend_from_slice(&w.to_be_bytes::<32>());
        }
        out.into()
    }

    /// The same proof with public signal `i` replaced by `signal + r` (a non-canonical encoding
    /// of the same field element; it fits a `uint256`, since `signal < r < 2^254`).
    pub fn with_signal_plus_r(&self, i: usize) -> Result<Self> {
        let mut t = self.clone();
        let s = t
            .signals
            .get_mut(i)
            .with_context(|| format!("no public signal {i}"))?;
        ensure!(
            *s < BN254_SCALAR_MODULUS,
            "public signal {i} is not canonical"
        );
        *s += BN254_SCALAR_MODULUS;
        Ok(t)
    }

    /// The same proof with `pB` limbs in snarkjs JSON order (no swap).
    pub fn unswapped_b(&self) -> Self {
        let mut t = self.clone();
        t.b = [[self.b[0][1], self.b[0][0]], [self.b[1][1], self.b[1][0]]];
        t
    }
}

/// `eth_call` a bare verifier; `Some(bool)` for a returned bool, `None` if it reverted.
pub async fn call_verifier(chain: &Chain, verifier: Address, args: &VerifierArgs) -> Result<bool> {
    match chain
        .call(Address::ZERO, verifier, args.calldata(), U256::ZERO)
        .await?
    {
        CallOutcome::Returned(ret) => {
            ensure!(ret.len() == 32, "verifyProof returned {} bytes", ret.len());
            let v = U256::from_be_slice(&ret);
            ensure!(v <= U256::from(1), "verifyProof returned a non-bool word");
            Ok(v == U256::from(1))
        }
        CallOutcome::Reverted(r) => bail!("verifyProof reverted: {r}"),
    }
}

/// A valid proof of each bundled circuit, from synthetic inputs owned by `owner`.
pub fn synthetic_proofs(provers: &Provers, owner: &Actor) -> Result<Vec<(Circuit, Groth16Proof)>> {
    let keys = owner.v2_keys()?;
    let me = owner.addr();
    let value = 1_000_000_000_000_000_000u128;
    let note = Note::deposit(
        me,
        NATIVE_ASSET,
        value,
        Field::from(11u64),
        Field::from(22u64),
    )?;
    let ts = 1_700_000_000u64;
    let deposit = DepositInputs::new(&note, Field::from(22u64), deposit_context(&NoteData::EMPTY))?;

    let filler = Field::from(7u64);
    let keystore = LeanImt::from_leaves(&[filler, keys.keystore_leaf(me)?])?;
    let ragequit = RagequitInputs::from_trees(
        &note,
        keys.nullifying_key(),
        keys.revocable_key(),
        &keystore,
    )?;

    let state = LeanImt::from_leaves(&[filler, filler, note.commitment_leaf(ts)?])?;
    let asp = LeanImt::from_leaves(&[note::asp_leaf(Field::from(5u64))?, note.asp_leaf()?])?;
    let amount_out = value / 4;
    let change = Note {
        secret: Field::from(33u64),
        value: value - amount_out,
        ..note
    };
    let params = TransactParams {
        processor: me,
        data: payout_routing_data(me, me, 0, 0),
    };
    let transact = TransactInputs::from_trees(
        &[SpendNote {
            note,
            timestamp: ts,
        }],
        vec![change.as_output()?],
        amount_out,
        transact_context(&params, &[NoteData::EMPTY]),
        keys.nullifying_key(),
        keys.revocable_key(),
        &state,
        &keystore,
        &asp,
    )?;
    Ok(vec![
        (Circuit::Deposit, provers.prove(&deposit)?),
        (Circuit::Ragequit, provers.prove(&ragequit)?),
        (TRANSACT_1X1, provers.prove(&transact)?),
    ])
}

/// Check one verifier with one valid proof of its circuit (see the module docs).
pub async fn check_verifier(
    chain: &Chain,
    circuit: Circuit,
    verifier: Address,
    proof: &Groth16Proof,
) -> Result<()> {
    let name = circuit.name();
    let good = VerifierArgs::from_proof(proof)?;
    ensure!(
        good.signals.len() == circuit.num_public(),
        "{name}: proof has {} signals",
        good.signals.len()
    );
    ensure!(
        call_verifier(chain, verifier, &good).await?,
        "{name}: valid proof rejected"
    );

    let mut bumped = good.clone();
    let last = bumped.signals.len() - 1;
    bumped.signals[last] = (bumped.signals[last] + U256::from(1)) % BN254_SCALAR_MODULUS;
    let mut off_curve = good.clone();
    off_curve.a = [U256::from(1), U256::from(3)];
    let mut tampered = vec![
        ("signal + 1".to_string(), bumped),
        (
            "pB unswapped (snarkjs JSON order)".to_string(),
            good.unswapped_b(),
        ),
        ("pA off-curve".to_string(), off_curve),
    ];
    for i in 0..good.signals.len() {
        tampered.push((
            format!("signal {i} + r (the verifier lacks checkField: s + r verifies as s)"),
            good.with_signal_plus_r(i)?,
        ));
    }
    for (what, args) in &tampered {
        ensure!(
            !call_verifier(chain, verifier, args).await?,
            "{name}: {what} accepted"
        );
    }
    println!(
        "  ✓ {name} verifier {verifier}: crate proof accepted; tampered signal, each of the {} signals + r (checkField), unswapped pB, off-curve pA rejected",
        good.signals.len()
    );
    Ok(())
}

/// Tier 0 over `verifiers` (`(circuit, address)` of deposit, ragequit and transact_1x1).
pub async fn run(
    chain: &Chain,
    provers: &Provers,
    owner: &Actor,
    verifiers: &[(Circuit, Address)],
) -> Result<()> {
    let proofs = synthetic_proofs(provers, owner)?;
    for (circuit, proof) in &proofs {
        let Some((_, addr)) = verifiers.iter().find(|(c, _)| c == circuit) else {
            bail!("no verifier address for {}", circuit.name());
        };
        check_verifier(chain, *circuit, *addr, proof).await?;
    }
    Ok(())
}
