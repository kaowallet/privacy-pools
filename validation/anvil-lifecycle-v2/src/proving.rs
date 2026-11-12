//! Provers for the three circuits whose zkeys `partial-bundled-v2` embeds (deposit, ragequit,
//! transact_1x1), loaded once ([`Provers`], the pre-flow lifecycle and Tier 0), and the
//! flow-API scenarios' [`FlowProver`]: a `CircuitStore` over `.work/circuits`, which `setup.sh`
//! fills once with the non-bundled shapes they need ([`PREFETCHED`], [`fetch_circuits`]). Every
//! proof is checked before it goes on-chain: the public signals must equal the typed inputs'
//! `public_signals()` and the proof must verify against the crate's vkey (the same vkey the
//! deployed verifiers were rendered from).

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use anyhow::{anyhow, bail, ensure, Result};
use privacy_pools::v2::{CircuitInputs, CircuitStore};
use privacy_pools::{Field, Groth16Proof, Prover, Verifier};

use privacy_pools::v2::Circuit;

/// The transact shape of the pre-flow lifecycle and Tier 0 (its zkey is bundled).
pub const TRANSACT_1X1: Circuit = Circuit::Transact {
    inputs: 1,
    outputs: 1,
};

/// Loaded provers and verifiers of the bundled circuits.
pub struct Provers {
    entries: Vec<(Circuit, Prover, Verifier)>,
}

impl Provers {
    /// Load deposit, ragequit and transact_1x1 from the embedded artifacts. The store's
    /// directory is never written (nothing is downloaded): a non-bundled shape is an error.
    pub fn load() -> Result<Self> {
        let store = CircuitStore::new(std::env::temp_dir().join("anvil-lifecycle-v2-unused"));
        let mut entries = Vec::new();
        for circuit in [Circuit::Deposit, Circuit::Ragequit, TRANSACT_1X1] {
            ensure!(circuit.is_bundled(), "{} is not bundled", circuit.name());
            ensure!(
                store.missing([circuit])?.is_empty(),
                "{} artifacts are not embedded (feature partial-bundled-v2)",
                circuit.name()
            );
            entries.push((circuit, store.prover(circuit)?, store.verifier(circuit)?));
        }
        Ok(Self { entries })
    }

    /// Prove `inputs` (validated by `to_input_json`), then require the proof's public signals to
    /// equal `inputs.public_signals()` and the proof to verify off-chain.
    pub fn prove(&self, inputs: &impl CircuitInputs) -> Result<Groth16Proof> {
        let circuit = inputs.circuit();
        let Some((_, prover, verifier)) = self.entries.iter().find(|(c, ..)| *c == circuit) else {
            bail!("{} is not one of the bundled circuits", circuit.name());
        };
        let json = inputs.to_input_json()?;
        let start = Instant::now();
        let proof = prover.prove(&json)?;
        let expected = inputs.public_signals()?;
        let got: Vec<Field> = proof
            .public_signals
            .iter()
            .copied()
            .map(Field::from)
            .collect();
        ensure!(
            got == expected,
            "{}: proof signals differ from the inputs' public_signals()",
            circuit.name()
        );
        ensure!(
            verifier.verify(&proof)?,
            "{}: proof does not verify off-chain",
            circuit.name()
        );
        println!(
            "  · proved {} in {:.2}s (verified off-chain)",
            circuit.name(),
            start.elapsed().as_secs_f64()
        );
        Ok(proof)
    }
}

// --- flow-API proving: a CircuitStore, as the wallet uses it ----------------------------------

/// The shapes the flow-API scenarios prove beyond the bundled three: the private transfer is a
/// `transact_1x2` (one input, change + recipient), a consolidation (critique W-b: a same-label
/// merge, `amount = 0`) a `transact_2x1`. `setup.sh` installs them once
/// (`anvil-lifecycle-v2 fetch-circuits`); after that the harness is offline.
pub const PREFETCHED: [Circuit; 2] = [
    Circuit::Transact {
        inputs: 1,
        outputs: 2,
    },
    Circuit::Transact {
        inputs: 2,
        outputs: 1,
    },
];

/// The flow scenarios' `CircuitStore` directory: `$CIRCUIT_STORE`, else `.work/circuits` next
/// to Cargo.toml (gitignored; `FRESH=1 ./setup.sh` wipes it with the rest of `.work`).
pub fn circuit_store_dir() -> PathBuf {
    std::env::var_os("CIRCUIT_STORE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".work/circuits"))
}

/// Install every [`PREFETCHED`] zkey the store at `dir` lacks, from the pinned monorepo commit on
/// GitHub (`CircuitStore::download`: each file is checked against the crate catalog's sha256
/// before it is kept), then load each prover once (which re-hashes the file). A no-op without
/// network access when everything is cached.
pub fn fetch_circuits(dir: &Path) -> Result<()> {
    let store = CircuitStore::new(dir);
    let missing = store.missing(PREFETCHED)?;
    if missing.is_empty() {
        println!(
            "[fetch-circuits] {} cached in {}",
            names(&PREFETCHED),
            dir.display()
        );
    } else {
        let total: u64 = missing.iter().map(|s| s.bytes).sum();
        for s in &missing {
            println!(
                "[fetch-circuits] {} ({} bytes, sha256 {}) <- {}",
                s.file,
                s.bytes,
                s.sha256,
                s.url.as_deref().unwrap_or("(not hosted)")
            );
        }
        let mut reported = 0u64;
        store.download(PREFETCHED, |p| {
            // A line per ~25% of the batch.
            if p.done * 4 / total.max(1) > reported {
                reported = p.done * 4 / total.max(1);
                println!("[fetch-circuits] {}/{} bytes", p.done, p.total);
            }
            ControlFlow::Continue(())
        })?;
    }
    for c in PREFETCHED {
        ensure!(store.is_available(c)?, "{} still missing", c.name());
        store.prover(c)?; // re-checks the sha256 of the installed zkey
    }
    println!(
        "[fetch-circuits] {} ready (sha256-pinned)",
        names(&PREFETCHED)
    );
    Ok(())
}

fn names(circuits: &[Circuit]) -> String {
    circuits
        .iter()
        .map(|c| c.name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Proving for the flow-API scenarios, the way Kao proves: a `CircuitStore` over
/// [`circuit_store_dir`] (bundled zkeys plus the pre-fetched ones), `gates::require_zkey` before
/// every proof (a missing shape is `FlowError::ZkeyMissing`, never a download), and each proof
/// checked like [`Provers::prove`] (signals == the inputs' `public_signals()`, verifies under the
/// crate's ceremony vkey). Provers are loaded once per circuit.
pub struct FlowProver {
    store: CircuitStore,
    loaded: Mutex<HashMap<Circuit, (Prover, Verifier)>>,
}

impl FlowProver {
    /// The store over [`circuit_store_dir`]; errors if a [`PREFETCHED`] shape is missing (run
    /// `setup.sh`, which fetches it).
    pub fn open() -> Result<Self> {
        let store = CircuitStore::new(circuit_store_dir());
        let missing = store.missing(PREFETCHED)?;
        ensure!(
            missing.is_empty(),
            "{} not installed in {} (run ./setup.sh, which fetches it once)",
            missing
                .iter()
                .map(|s| s.file.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            store.dir().display()
        );
        Ok(Self {
            store,
            loaded: Mutex::new(HashMap::new()),
        })
    }

    /// The underlying store.
    pub fn store(&self) -> &CircuitStore {
        &self.store
    }

    /// Prove `inputs` through the store (after `gates::require_zkey`), then check the proof as
    /// [`Provers::prove`] does.
    pub fn prove(&self, inputs: &impl CircuitInputs) -> Result<Groth16Proof> {
        let circuit = inputs.circuit();
        privacy_pools::v2::flow::gates::require_zkey(&self.store, circuit)
            .map_err(|e| anyhow!("{}: {e}", circuit.name()))?;
        let mut loaded = self
            .loaded
            .lock()
            .map_err(|_| anyhow!("prover cache poisoned"))?;
        let (prover, verifier) = match loaded.entry(circuit) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => {
                e.insert((self.store.prover(circuit)?, self.store.verifier(circuit)?))
            }
        };
        let json = inputs.to_input_json()?;
        let start = Instant::now();
        let proof = prover.prove(&json)?;
        let got: Vec<Field> = proof
            .public_signals
            .iter()
            .copied()
            .map(Field::from)
            .collect();
        ensure!(
            got == inputs.public_signals()?,
            "{}: proof signals differ from the inputs' public_signals()",
            circuit.name()
        );
        ensure!(
            verifier.verify(&proof)?,
            "{}: proof does not verify off-chain",
            circuit.name()
        );
        println!(
            "  · proved {} via CircuitStore in {:.2}s (verified off-chain)",
            circuit.name(),
            start.elapsed().as_secs_f64()
        );
        Ok(proof)
    }
}
