//! The v2 proof `context`: what a deposit or transact proof is bound to.
//!
//! Mirrors `PoolVault.sol` (monorepo v1.0.2):
//! ```solidity
//! deposit:  context == uint256(keccak256(abi.encode(noteData)))                 % p;
//! transact: context == uint256(keccak256(abi.encode(transactParams, noteData))) % p;
//! ```
//! with `NoteData { bytes32 hint; bytes data; }` and
//! `TransactParams { address processor; bytes data; }`. The SDK hands the
//! unreduced keccak to snarkjs, which reduces it; we reduce here because the
//! witness generator rejects inputs ≥ 2^254.
//!
//! The `NoteData` and `TransactParams` passed here must be exactly the ones sent
//! on-chain (same count, order and bytes), or the proof is rejected.

use crate::context::{address_word, encode_bytes, keccak256, padded_len, word, Address};
use crate::error::{Error, Result};
use crate::field::Field;

/// An encrypted note announcement emitted with a deposit or transact output.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NoteData {
    /// Discovery hint (random, or a recipient-chosen tag).
    pub hint: [u8; 32],
    /// `ephemeralPub(32) ‖ nonce(24) ‖ XChaCha20-Poly1305 ciphertext ‖ tag(16)`.
    pub data: Vec<u8>,
}

impl NoteData {
    /// `{hint: 0x00…, data: 0x}` — the SDK's `EMPTY_NOTE_DATA`, used by a
    /// deposit with no recipient viewing key.
    pub const EMPTY: NoteData = NoteData {
        hint: [0; 32],
        data: Vec::new(),
    };
}

/// Who may submit a transact proof and how a withdrawal is paid out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactParams {
    /// The only address allowed to submit the proof.
    pub processor: Address,
    /// Processor-specific data, e.g. [`payout_routing_data`] for the relay.
    pub data: Vec<u8>,
}

/// `keccak256(abi.encode(noteData)) % p` — a deposit's context.
pub fn deposit_context(note_data: &NoteData) -> Field {
    let mut buf = word(0x20).to_vec(); // offset of the (dynamic) tuple
    encode_note_data(&mut buf, note_data);
    Field::from_bytes_be(&keccak256(&buf))
}

/// `keccak256(abi.encode(transactParams, noteData)) % p` — a transact's context.
///
/// `note_data` holds one entry per announced output, in output order.
pub fn transact_context(params: &TransactParams, note_data: &[NoteData]) -> Field {
    // head: offsets of the two dynamic parameters
    let params_len = 3 * 32 + padded_len(params.data.len());
    let mut buf = word(0x40).to_vec();
    buf.extend_from_slice(&word((0x40 + params_len) as u64));
    // TransactParams tuple
    buf.extend_from_slice(&address_word(params.processor));
    buf.extend_from_slice(&word(0x40)); // offset of `data`, relative to the tuple
    encode_bytes(&mut buf, &params.data);
    // NoteData[]: length, element offsets (relative to after the length), elements
    buf.extend_from_slice(&word(note_data.len() as u64));
    let mut offset = 32 * note_data.len();
    for nd in note_data {
        buf.extend_from_slice(&word(offset as u64));
        offset += 3 * 32 + padded_len(nd.data.len());
    }
    for nd in note_data {
        encode_note_data(&mut buf, nd);
    }
    Field::from_bytes_be(&keccak256(&buf))
}

/// `abi.encode((address recipient, address feeRecipient, uint256 feeAmount,
/// uint256 nativeGas))` — the `TransactParams.data` the relay decodes to pay a
/// withdrawal (`EvmPayoutRoutingCodec`).
pub fn payout_routing_data(
    recipient: Address,
    fee_recipient: Address,
    fee_amount: u128,
    native_gas: u128,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 * 32);
    buf.extend_from_slice(&address_word(recipient));
    buf.extend_from_slice(&address_word(fee_recipient));
    buf.extend_from_slice(&u128_word(fee_amount));
    buf.extend_from_slice(&u128_word(native_gas));
    buf
}

/// The relay's payout instructions, decoded from `TransactParams.data`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayoutRouting {
    /// Receives `amountOut − feeAmount`.
    pub recipient: Address,
    /// Receives `feeAmount`.
    pub fee_recipient: Address,
    pub fee_amount: u128,
    /// Wei the relay forwards to `recipient` (`msg.value` of the relay call).
    pub native_gas: u128,
}

impl PayoutRouting {
    /// The ABI encoding ([`payout_routing_data`]).
    pub fn encode(&self) -> Vec<u8> {
        payout_routing_data(
            self.recipient,
            self.fee_recipient,
            self.fee_amount,
            self.native_gas,
        )
    }

    /// Decode exactly one canonical encoding: 128 bytes, address words
    /// zero-padded, amounts below 2^128 (an `amountOut` is below 2^128, so a
    /// larger fee could never be paid). Stricter than the SDK's viem decode,
    /// which tolerates dirty padding.
    pub fn decode_strict(data: &[u8]) -> Result<Self> {
        if data.len() != 128 {
            return Err(Error::Input(format!(
                "payout routing must be 128 bytes, got {}",
                data.len()
            )));
        }
        let w = |i: usize| -> &[u8] { &data[32 * i..32 * (i + 1)] };
        let address = |word: &[u8], what: &str| -> Result<Address> {
            if word[..12] != [0u8; 12] {
                return Err(Error::Input(format!(
                    "payout routing {what} is not an address"
                )));
            }
            Ok(Address(word[12..].try_into().expect("20")))
        };
        let amount = |word: &[u8], what: &str| -> Result<u128> {
            if word[..16] != [0u8; 16] {
                return Err(Error::Input(format!("payout routing {what} exceeds 2^128")));
            }
            Ok(u128::from_be_bytes(word[16..].try_into().expect("16")))
        };
        Ok(PayoutRouting {
            recipient: address(w(0), "recipient")?,
            fee_recipient: address(w(1), "fee recipient")?,
            fee_amount: amount(w(2), "fee amount")?,
            native_gas: amount(w(3), "native gas")?,
        })
    }
}

/// `hint | 0x40 | len | data (right-padded)` — one `NoteData` tuple.
fn encode_note_data(buf: &mut Vec<u8>, nd: &NoteData) {
    buf.extend_from_slice(&nd.hint);
    buf.extend_from_slice(&word(0x40));
    encode_bytes(buf, &nd.data);
}

fn u128_word(x: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&x.to_be_bytes());
    w
}
