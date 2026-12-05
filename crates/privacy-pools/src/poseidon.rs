//! circomlib-compatible Poseidon hashing over BN254.
//!
//! Thin wrapper over [`light_poseidon`], which matches iden3 circomlib's
//! Poseidon (the parameterization circom/snarkjs use). Width is `inputs + 1`.

use std::cell::RefCell;

use ark_bn254::Fr;
use light_poseidon::{Poseidon, PoseidonHasher};

use crate::error::{Error, Result};
use crate::field::Field;

/// Most inputs light-poseidon's circom parameters cover.
const MAX_INPUTS: usize = 12;

thread_local! {
    /// One hasher per input count, built on first use on each thread.
    /// Building one parses that width's round constants and MDS matrix, which
    /// costs far more than a hash; rebuilding it for every hash made tree
    /// rebuilds (one hash per node) several times slower than they need be.
    ///
    /// Reuse is sound: `hash` starts from an empty state, clears it again
    /// before returning, and rejects a wrong input count before touching it.
    static HASHERS: RefCell<[Option<Poseidon<Fr>>; MAX_INPUTS]> =
        const { RefCell::new([const { None }; MAX_INPUTS]) };
}

/// Poseidon hash of 1–N field elements (circomlib `Poseidon(N)`).
///
/// Errors if `inputs` is empty or has more than 12 elements (light-poseidon's
/// limit; circomlibjs goes to 16, but no Privacy Pools hash uses more than 4).
pub fn poseidon(inputs: &[Field]) -> Result<Field> {
    if inputs.is_empty() {
        return Err(Error::Input("poseidon requires at least one input".into()));
    }
    let n = inputs.len();
    let init = |e| Error::Input(format!("poseidon init ({n} inputs): {e}"));
    let frs: Vec<Fr> = inputs.iter().map(|f| f.into_fr()).collect();
    let hash = |hasher: &mut Poseidon<Fr>| {
        hasher
            .hash(&frs)
            .map_err(|e| Error::Input(format!("poseidon hash: {e}")))
    };
    let out = HASHERS.with(|cell| match cell.borrow_mut().get_mut(n - 1) {
        Some(Some(hasher)) => hash(hasher),
        Some(slot) => hash(slot.insert(Poseidon::<Fr>::new_circom(n).map_err(init)?)),
        // More inputs than the cache holds: light-poseidon decides (it
        // refuses them today).
        None => hash(&mut Poseidon::<Fr>::new_circom(n).map_err(init)?),
    })?;
    Ok(Field::new(out))
}

/// Poseidon of two elements — the LeanIMT node hash.
pub fn poseidon2(left: Field, right: Field) -> Result<Field> {
    poseidon(&[left, right])
}
