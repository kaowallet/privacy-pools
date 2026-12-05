//! keccak-based derivations: `scope`, `label`, `context`.
//!
//! Mirrors the privacy-pools-core contracts (v1.2.1):
//! ```solidity
//! SCOPE   = uint256(keccak256(abi.encodePacked(address(this), block.chainid, asset))) % p;
//! label   = uint256(keccak256(abi.encodePacked(SCOPE, nonce)))                        % p;
//! context = uint256(keccak256(abi.encode(Withdrawal{processooor, data}, SCOPE)))      % p;
//! ```
//! `% p` reduction is handled by [`Field::from_bytes_be`].

use sha3::{Digest, Keccak256};

use crate::error::{Error, Result};
use crate::field::Field;

/// A 20-byte Ethereum address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

impl Address {
    /// `0x0000…0000`.
    pub const ZERO: Address = Address([0; 20]);

    pub fn from_bytes(b: [u8; 20]) -> Self {
        Address(b)
    }

    /// Parse `0x…`-prefixed (or bare) 20-byte hex.
    pub fn from_hex(s: &str) -> Result<Self> {
        let h = s.strip_prefix("0x").unwrap_or(s);
        let bytes =
            hex::decode(h).map_err(|e| Error::Input(format!("invalid address hex: {e}")))?;
        let arr: [u8; 20] = bytes.try_into().map_err(|v: Vec<u8>| {
            Error::Input(format!("address must be 20 bytes, got {}", v.len()))
        })?;
        Ok(Address(arr))
    }

    /// The EIP-55 mixed-case `0x…` form (what wallets and viem print).
    pub fn to_checksum(self) -> String {
        let lower = hex::encode(self.0);
        let hash = keccak256(lower.as_bytes());
        let mixed: String = lower
            .chars()
            .enumerate()
            .map(|(i, c)| {
                let nibble = (hash[i / 2] >> (4 * (1 - i % 2))) & 0xf;
                if nibble >= 8 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect();
        format!("0x{mixed}")
    }

    /// `uint256(uint160(address))` as a field element — how addresses and
    /// token ids enter Privacy Pools v2 circuits.
    pub fn to_field(self) -> Field {
        Field::from_bytes_be(&self.0)
    }
}

pub(crate) fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    h.finalize().into()
}

/// An address left-padded to an ABI word.
pub(crate) fn address_word(a: Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&a.0);
    w
}

/// `len | data (right-padded to 32)` — an ABI `bytes` tail.
pub(crate) fn encode_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&word(data.len() as u64));
    buf.extend_from_slice(data);
    buf.resize(buf.len() + padded_len(data.len()) - data.len(), 0);
}

/// `n` rounded up to a whole number of ABI words.
pub(crate) fn padded_len(n: usize) -> usize {
    n.div_ceil(32) * 32
}

/// Big-endian 32-byte (uint256) encoding of a u64.
pub(crate) fn word(x: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&x.to_be_bytes());
    b
}

/// `keccak256(abi.encodePacked(pool, chainId, asset)) % p` — a pool's scope.
pub fn scope(pool: Address, chain_id: u64, asset: Address) -> Field {
    let mut buf = Vec::with_capacity(72);
    buf.extend_from_slice(&pool.0); // address: 20 bytes (packed, not padded)
    buf.extend_from_slice(&word(chain_id)); // uint256: 32 bytes
    buf.extend_from_slice(&asset.0); // address: 20 bytes
    Field::from_bytes_be(&keccak256(&buf))
}

/// `keccak256(abi.encodePacked(scope, nonce)) % p` — a deposit's label.
///
/// In the contract `nonce` is pre-incremented (the first deposit uses nonce 1).
pub fn label(scope: Field, nonce: u64) -> Field {
    let mut buf = [0u8; 64];
    buf[0..32].copy_from_slice(&scope.to_bytes_be()); // uint256
    buf[32..64].copy_from_slice(&word(nonce)); // uint256
    Field::from_bytes_be(&keccak256(&buf))
}

/// A withdrawal request, as ABI-encoded into the `context`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    /// The address authorized to process the withdrawal.
    pub processooor: Address,
    /// Opaque processooor-specific data (e.g. relayer/fee parameters).
    pub data: Vec<u8>,
}

impl Withdrawal {
    pub fn new(processooor: Address, data: Vec<u8>) -> Self {
        Self { processooor, data }
    }

    /// `keccak256(abi.encode(self, scope)) % p` — the withdrawal context.
    pub fn context(&self, scope: Field) -> Field {
        context(self.processooor, &self.data, scope)
    }
}

/// `keccak256(abi.encode(Withdrawal{processooor, data}, scope)) % p`.
///
/// `abi.encode` (not packed) of a `(tuple(address, bytes), uint256)`. Because
/// the tuple contains a dynamic `bytes`, it is itself dynamic:
/// ```text
/// 0x00  offset to withdrawal tuple = 0x40
/// 0x20  scope
/// 0x40  processooor (left-padded address)        ┐ tuple
/// 0x60  offset to data = 0x40 (relative to 0x40) │
/// 0x80  data length                              │
/// 0xa0  data bytes (right-padded to 32)          ┘
/// ```
pub fn context(processooor: Address, data: &[u8], scope: Field) -> Field {
    let mut buf = Vec::new();
    // outer head: offset to the (dynamic) withdrawal tuple, then scope
    buf.extend_from_slice(&word(0x40));
    buf.extend_from_slice(&scope.to_bytes_be());
    // withdrawal tuple
    buf.extend_from_slice(&address_word(processooor));
    buf.extend_from_slice(&word(0x40)); // offset to data, relative to tuple start
    encode_bytes(&mut buf, data);
    Field::from_bytes_be(&keccak256(&buf))
}
