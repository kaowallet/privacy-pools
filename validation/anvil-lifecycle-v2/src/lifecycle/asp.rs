//! A mock ASP (the harness is the postman): it opens each deposit's `LabelRegistered`
//! ciphertext with its X25519 key, recomputes the label and commitment from the plaintext — the
//! link a real ASP vets — approves labels, and publishes the LeanIMT root of `P(label)` leaves
//! (insertion order) with `updateASPRoot(root, "mock")`, as upstream's mock ASP does.

use alloy::primitives::{Bytes, U256};
use alloy::sol_types::SolCall;
use anyhow::{anyhow, ensure, Context, Result};
use privacy_pools::v2::{note, open, Keys};
use privacy_pools::{field_to_u256, Address, Field, LeanImt};
use serde_json::Value;

use crate::checks::IHarnessAdmin;
use crate::vk::BN254_SCALAR_MODULUS;

/// What a deposit's ASP ciphertext discloses to the ASP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    pub label: Field,
    pub commitment: Field,
    pub token: Address,
    pub value: u128,
}

/// The harness's ASP: an X25519 key pair (the viewing key of a throwaway account's v2 keys)
/// and the approved labels, in approval order.
pub struct MockAsp {
    keys: Keys,
    approved: Vec<Field>,
}

/// The CID upstream's mock ASP publishes (`"mock"`).
pub const MOCK_CID: &[u8] = b"mock";

fn is_lower_hex(h: &str) -> bool {
    h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A field element as the SDK writes it (`bigintToHex`, 64-hex padded): `0x` + exactly 64
/// lowercase hex digits, below the BN254 scalar modulus.
pub fn canonical_field_hex(key: &str, text: &str) -> Result<Field> {
    let h = text
        .strip_prefix("0x")
        .filter(|h| h.len() == 64 && is_lower_hex(h))
        .ok_or_else(|| anyhow!("{key} {text:?} is not 0x + 64 lowercase hex digits"))?;
    let bytes: [u8; 32] = hex::decode(h)
        .with_context(|| key.to_string())?
        .try_into()
        .map_err(|_| anyhow!("{key} is not 32 bytes"))?;
    ensure!(
        U256::from_be_bytes(bytes) < BN254_SCALAR_MODULUS,
        "{key} is not below the field modulus"
    );
    Ok(Field::from_bytes_be(&bytes))
}

/// A deposit value as the SDK writes it: minimal lowercase hex (`0x0`, or no leading zero),
/// no sign, at most 128 bits.
pub fn canonical_value_hex(text: &str) -> Result<u128> {
    let h = text
        .strip_prefix("0x")
        .filter(|h| {
            *h == "0" || (!h.is_empty() && h.len() <= 32 && !h.starts_with('0') && is_lower_hex(h))
        })
        .ok_or_else(|| anyhow!("value {text:?} is not minimal lowercase 0x-hex below 2^128"))?;
    u128::from_str_radix(h, 16).context("value")
}

impl MockAsp {
    /// An ASP whose key pair is `keys`' X25519 viewing key, with nothing approved.
    pub fn new(keys: Keys) -> Self {
        Self {
            keys,
            approved: Vec::new(),
        }
    }

    /// The key depositors seal the ASP ciphertext to.
    pub fn public_key(&self) -> [u8; 32] {
        self.keys.viewing_public_key()
    }

    /// Open a `LabelRegistered` ciphertext: the SDK's JSON `{noteAddressHash, tokenId, value,
    /// depositSecret, metadata}`, from which the label (`P(precommitment, depositSecret)`) and
    /// commitment follow. Strict, so that any drift of the crate's spelling from the SDK's
    /// (asp.md §3.8) fails the harness: exactly those five string keys; `noteAddressHash` and
    /// `depositSecret` as `0x` + 64 lowercase hex digits below the field modulus (no reduction);
    /// `value` as minimal lowercase hex (`0x0` or `0x[1-9a-f][0-9a-f]*`, no sign, < 2^128); an
    /// EIP-55 checksummed `tokenId`; `metadata` exactly `"0x0"`.
    pub fn open_registration(&self, ciphertext: &[u8]) -> Result<Registration> {
        let plain = open(ciphertext, &self.keys.viewing_private_key())
            .ok_or_else(|| anyhow!("ASP ciphertext does not open with the ASP key"))?;
        ensure!(
            ciphertext.len() == 32 + 24 + plain.len() + 16,
            "ASP ciphertext is not ephemeralPub ‖ nonce ‖ ct ‖ tag"
        );
        let v: Value = serde_json::from_slice(&plain).context("ASP plaintext is not JSON")?;
        let obj = v
            .as_object()
            .ok_or_else(|| anyhow!("ASP plaintext is not an object"))?;
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        ensure!(
            keys == [
                "depositSecret",
                "metadata",
                "noteAddressHash",
                "tokenId",
                "value"
            ],
            "ASP plaintext keys {keys:?}"
        );
        let s = |k: &str| -> Result<&str> {
            obj[k]
                .as_str()
                .ok_or_else(|| anyhow!("ASP plaintext {k} is not a string"))
        };
        let hex_field = |k: &str| -> Result<Field> { canonical_field_hex(k, s(k)?) };
        let token_text = s("tokenId")?;
        let token = Address::from_hex(token_text)?;
        ensure!(
            token.to_checksum() == token_text,
            "tokenId is not EIP-55 checksummed"
        );
        let value = canonical_value_hex(s("value")?)?;
        ensure!(s("metadata")? == "0x0", "metadata is not 0x0");
        let nah = hex_field("noteAddressHash")?;
        let deposit_secret = hex_field("depositSecret")?;
        let pre = note::precommitment(nah, token, value)?;
        let label = note::deposit_label(pre, deposit_secret)?;
        Ok(Registration {
            label,
            commitment: note::commitment(pre, label)?,
            token,
            value,
        })
    }

    /// Approve `label` (appended; approving twice is an error).
    pub fn approve(&mut self, label: Field) -> Result<()> {
        ensure!(!self.approved.contains(&label), "label approved twice");
        self.approved.push(label);
        Ok(())
    }

    /// Withdraw the approval of `label` (the next published set omits it); an error if it was
    /// not approved.
    pub fn revoke(&mut self, label: Field) -> Result<()> {
        let at = self
            .approved
            .iter()
            .position(|l| *l == label)
            .ok_or_else(|| anyhow!("label was not approved"))?;
        self.approved.remove(at);
        Ok(())
    }

    /// The association set's leaves `P(label)`, in approval order.
    pub fn leaves(&self) -> Result<Vec<Field>> {
        Ok(self
            .approved
            .iter()
            .map(|&l| note::asp_leaf(l))
            .collect::<privacy_pools::Result<_>>()?)
    }

    /// The association set's LeanIMT.
    pub fn tree(&self) -> Result<LeanImt> {
        Ok(LeanImt::from_leaves(&self.leaves()?)?)
    }

    /// `ASPRegistry.updateASPRoot(root, "mock")` calldata for the current set.
    pub fn publish_calldata(&self) -> Result<(Field, Bytes)> {
        let root = self
            .tree()?
            .root()
            .ok_or_else(|| anyhow!("empty association set has no root (the registry rejects 0)"))?;
        let data = IHarnessAdmin::updateASPRootCall {
            _aspRoot: field_to_u256(root),
            _ipfsCID: Bytes::from_static(MOCK_CID),
        }
        .abi_encode();
        Ok((root, data.into()))
    }
}
