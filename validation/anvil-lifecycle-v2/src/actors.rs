//! The harness's actors: anvil's public dev accounts (throwaway keys only — v2 keys derived from
//! a SecretDerivation signature are the same on every chain, so a real key used here would be
//! linkable to its mainnet activity).

use alloy::primitives::{Address, B256};
use alloy::signers::local::PrivateKeySigner;
use alloy::signers::SignerSync;
use anyhow::{ensure, Context, Result};
use privacy_pools::from_alloy_address;
use privacy_pools::v2::{secret_derivation_digest, Keys};

/// anvil's default dev keys (mnemonic `test test … junk`), accounts 0–9 (each funded with
/// 10 000 ETH). 0–5 are the pre-flow lifecycle's actors, 6 is left unregistered for the
/// review_a7_07 self-test, 7–9 are the flow-API scenarios' (`lifecycle::flow_api`).
pub const ANVIL_KEYS: [&str; 10] = [
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
    "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
    "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
    "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
    "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356",
    "0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97",
    "0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6",
];

/// One EOA.
#[derive(Clone, Debug)]
pub struct Actor {
    pub name: &'static str,
    pub signer: PrivateKeySigner,
}

impl Actor {
    /// anvil dev account `index` (0–9).
    pub fn anvil(name: &'static str, index: usize) -> Result<Self> {
        let key = ANVIL_KEYS
            .get(index)
            .with_context(|| format!("no anvil dev key {index}"))?;
        Ok(Self {
            name,
            signer: key.parse().context("anvil dev key")?,
        })
    }

    /// The EOA (alloy form).
    pub fn address(&self) -> Address {
        self.signer.address()
    }

    /// The EOA (crate form).
    pub fn addr(&self) -> privacy_pools::Address {
        from_alloy_address(self.address())
    }

    /// Two independent signatures of the account's SecretDerivation digest (65 bytes `r ‖ s ‖
    /// v` each), as a wallet asks the signer twice before registering (Kao rule R-a; the flow
    /// API checks them with `account::check_signature_reproducible`).
    pub fn secret_derivation_signatures(&self) -> Result<([u8; 65], [u8; 65])> {
        let digest = B256::from(secret_derivation_digest(self.addr()));
        Ok((
            self.signer.sign_hash_sync(&digest)?.as_bytes(),
            self.signer.sign_hash_sync(&digest)?.as_bytes(),
        ))
    }

    /// Derive this account's v2 keys at revocable-key index 0, the way a wallet must: sign the
    /// SecretDerivation digest, then sign it again and require byte-identical signatures (Kao
    /// rule R-a — a non-deterministic signer would derive keys it can never re-derive, and
    /// registering them would brick the account). Keys depend only on `r` and the signer.
    pub fn v2_keys(&self) -> Result<Keys> {
        let digest = B256::from(secret_derivation_digest(self.addr()));
        let first = self.signer.sign_hash_sync(&digest)?.as_bytes();
        let second = self.signer.sign_hash_sync(&digest)?.as_bytes();
        ensure!(
            first == second,
            "{}: signer is not deterministic",
            self.name
        );
        let recovered = alloy::primitives::Signature::from_raw(&first)?
            .recover_address_from_prehash(&digest)?;
        ensure!(
            recovered == self.address(),
            "{}: signature recovers to {recovered}",
            self.name
        );
        Ok(Keys::from_signature(&first, self.addr(), 0)?)
    }
}
