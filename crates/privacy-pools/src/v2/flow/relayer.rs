//! Relayer wire types (details, quotes, relay bodies), onboarding checks, quote
//! validation and the receipt check for relayed spends.
//!
//! A relayed spend is `PoolVault.transact(proof, TransactParams{processor, data},
//! noteData)` submitted by someone else. The pool pays `amountOut` to `processor`
//! (`PoolVault.sol:143`, `:401-406`), and the proof binds `processor` and `data`
//! (its `context`), so what the wallet binds before proving decides where the
//! money goes:
//!
//! - **withdraw**: `processor` = the `PrivacyPoolRelay` contract, `data` = the
//!   relayer-signed `PayoutRouting{recipient, feeRecipient, feeAmount, nativeGas}`;
//!   the relay pays `amountOut − feeAmount` to `recipient`
//!   (`PrivacyPoolRelay.sol:229-303`);
//! - **transfer**: `processor` = the relayer's signer EOA, which receives
//!   `amountOut = fee` directly, with **no** on-chain fee cap (critique X15).
//!
//! The flow, per relayer (all HTTP is the wallet's, each on a user action):
//!
//! 1. Onboarding: `GET` [`details_url`], parse [`RelayerDetails`], then
//!    [`relayer_info`] (chain id, deployment contracts, relay allowlist), then
//!    [`Syncer::relay_contract_info`] + [`check_relay_contract`] (the relay's
//!    `POOL()` / `ENTRYPOINT()` and a pinned code hash).
//! 2. Quote, right before proving: `POST` [`withdraw_quote_request`] to
//!    [`RelayerInfo::withdraw_quote_url`] (or [`transfer_quote_request`] /
//!    [`RelayerInfo::transfer_quote_url`]; always `commit: true`), parse
//!    [`WithdrawQuote`] / [`TransferQuote`], then [`validate_withdraw_quote`] /
//!    [`validate_transfer_quote`], which return the [`TransactParams`] to prove
//!    against.
//! 3. Relay: after proving, [`withdrawal_body`] / [`transfer_body`] from the
//!    proof and the `TransactInputs` it was proven from (they refuse a proof
//!    whose public signals are not exactly those inputs', recheck its binding
//!    against the relayer's own processor and the quote's expiry, and take
//!    `N`, `M` from the inputs), `POST` it to
//!    [`RelayerInfo::withdrawal_relay_url`] /
//!    [`RelayerInfo::transfer_relay_url`], and read the answer with
//!    [`RelayResponse::from_http`] (a refusal is a [`RelayRejection`]: the
//!    error the relayer's simulation named, mapped through the same table as an
//!    on-chain revert — a stale root becomes [`FlowError::AspRootStale`] and
//!    friends, critique X13 — and whether it [may have
//!    landed](RelayRejection::may_have_landed)).
//! 4. Receipt: the transact's own check (`transact::verify_spend` over
//!    `Syncer::decode_logs` of the receipt), plus [`verify_relayed`] over the
//!    same receipt's raw logs for a withdrawal's `Relayed` log.
//!
//! **Matching the SDK** (`@0xbow/privacy-pools-v2-sdk@1.0.2`, `RelayerInteractor`,
//! `PoolSessionWithdraw.buildGuardedWithdrawTransact`, `PoolSessionTransfer.relayTransfer`):
//! request URLs and bodies are byte-identical to what the SDK posts
//! (`JSON.stringify` key order, minimal `0x` hex proof numbers, the fee commitment
//! re-emitted in the SDK's schema order with unknown keys dropped and `extraGas`
//! defaulted to `false`), and the bound `TransactParams` equal the SDK's. Pinned by
//! `tests/fixtures/v2/flow/relayer/sdk_relayer_wire.json`.
//!
//! **Stricter than the SDK** (deliberate; each rejects something the SDK accepts):
//!
//! - the relayer URL must be `https://` (`http://` only to a loopback host),
//!   the rule the ASP URL follows (over plain HTTP the network path reads the
//!   committed quote request and the proof, and can rewrite `relayerAddress`);
//! - the withdraw processor must be an allowlisted relay with pinned code
//!   ([`relayer_info`], [`check_relay_contract`]; the SDK binds any
//!   `processorAddress` it is configured with — vector V1);
//! - the details' `poolVault` / `entrypoint` must be the deployment's and `type`
//!   must be `evm`;
//! - every copy of an amount or the recipient in a quote must agree (V2, V3, V5),
//!   `amountReceived == amount`, and a top-level `processor`, when sent, must be
//!   the pinned one;
//! - a withdrawal's gas top-up is bounded by `gasPrice × MAX_EXTRA_GAS_UNITS` (V4);
//! - fees are capped by the user (`user_max_fee`, mandatory — X15) and, for
//!   withdrawals, by `maxRelayFee`;
//! - a relayed transfer's fee must be non-zero (the relayer refuses
//!   `amountOut == 0`, V13) and its routing must be the relayer's
//!   `(r, r, 0, 0)` (V12);
//! - integers must be decimal or `0x`-hex digit strings (leading zeros
//!   allowed; the SDK's `BigInt` reads `""` as 0 and trims whitespace),
//!   expirations integral, hex even-length, and the routing `data` exactly the
//!   canonical 128 bytes;
//! - the commitment must outlive `now + margin_ms` (the SDK: `now`), so a proof
//!   can finish before it expires;
//! - a zero recipient is refused (the Sepolia v9 relay `0x762665…` lacks the
//!   `ZeroRecipient` guard);
//! - before posting, the relay body is checked the way the relayer checks it
//!   (context recomputed with the relayer's processor and the commitment's
//!   `data`, `amountOut`, asset, expiry) and against the wallet's plan (every
//!   public signal, the `N x M` shape), so a mis-bound or foreign proof is never
//!   shown to the relayer (the SDK posts whatever it proved, with the counts it
//!   was given);
//! - quote requests always commit (the SDK's withdraw / transfer flows do too;
//!   Kao has no display-quote path);
//! - a relayer's refusal is classified into a typed remedy ([`relay_rejection`];
//!   the SDK throws `RelayerRejected(message)`), and relayer text shown to the
//!   user is stripped of control and Unicode format characters and capped.
//!
//! Batch withdrawals (`relayBatch`) are in [`batch`](super::batch), on top of
//! this module, and register-and-withdrawal (`registerAndRelay`) in
//! [`registration`](super::registration), and stealth withdrawals
//! (`relayAndAnnounce`) in [`stealth`](super::stealth).

use std::fmt;

use alloy::primitives::{address, b256, keccak256, Address as AlloyAddress, B256, U256};
use alloy::providers::Provider;
use alloy::rpc::types::Log;
use alloy::sol_types::SolEvent;
use ark_ff::{BigInteger, PrimeField};
use num_bigint::BigUint;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::gates::Revert;
use super::types::{FlowError, FlowResult};
use crate::context::Address;
use crate::field::Field;
use crate::onchain::{from_alloy_address, to_alloy_address};
use crate::proof::Groth16Proof;
use crate::v2::abi::IPrivacyPoolRelay;
use crate::v2::events::{LogMeta, LogPosition};
use crate::v2::MAX_TRANSACT_NOTES;
use crate::v2::{
    transact_context, CircuitInputs, Deployment, NoteData, PayoutRouting, Syncer, TransactInputs,
    TransactParams,
};

// --- pinned Sepolia relays -----------------------------------------------------

/// The `PrivacyPoolRelay` contracts bound to the Sepolia v9 deployment
/// ([`Deployment::SEPOLIA`]): `0x7430cc…` (v1.0.2, all entry points, the one the
/// live relayer uses) and `0x762665…` (`relay()` only, no `ZeroRecipient` guard).
/// An allowlist for [`relayer_info`] on Sepolia.
pub const SEPOLIA_RELAYS: [AlloyAddress; 2] = [
    address!("7430cc030d7eb8C83E76cD983996982C8C054204"),
    address!("762665Dc7aAeeA25DC1759AEBef1F61730497f6e"),
];

/// `keccak256(eth_getCode(relay))` of [`SEPOLIA_RELAYS`], in the same order
/// (Sepolia block 12,113,610). The runtime code embeds the relay's immutable
/// `POOL` / `ENTRYPOINT`, so a hash pins one relay of one deployment; neither
/// relay is a proxy. An allowlist for [`check_relay_contract`] on Sepolia.
pub const SEPOLIA_RELAY_CODE_HASHES: [B256; 2] = [
    b256!("96f34d8e312c3e60b2fdb6c4d7e6ed7bf811de6712ff1bb3c5600cf683f0966a"),
    b256!("24e6cef3e27ea671fbb1a1812a8d1da02a96efece137d475fa801df99e9badce"),
];

/// The largest gas top-up a withdrawal quote may carry, in units of the quote's
/// own `gasPrice`: `nativeGas <= gasPrice × MAX_EXTRA_GAS_UNITS`. The v1.0.2
/// relayer quotes `nativeGas = 600 000 × gasPrice` (`RELAY_GAS_BUDGET.extraGasFund`);
/// 1 000 000 leaves headroom for a re-configured relayer. The top-up is the
/// relayer's money (it must attach exactly `nativeGas` as `msg.value`), so the
/// bound is a sanity check against a relayer that would make the relay revert or
/// tag the transaction with an unusual value, not a fund-safety limit (vector V4;
/// the SDK has no bound).
pub const MAX_EXTRA_GAS_UNITS: u64 = 1_000_000;

/// The chain-type slug in relayer routes (`/v1/.../evm/{chainId}`) and in
/// `/v1/details` `type`. Only EVM relayers are supported.
pub const CHAIN_TYPE: &str = "evm";

// --- wire scalars ------------------------------------------------------------------

/// An unsigned integer as the relayer sends it: a JSON **string** holding a
/// decimal or `0x`-hex number below 2^256 (the relayer's `zNonNegativeBigInt`
/// spellings; its responses use decimal). Kept verbatim so a fee commitment is
/// passed back to the relayer exactly as received, as the SDK does.
///
/// Stricter than the SDK, whose schemas take any string and read it with
/// `BigInt` (so `""` is 0 and `" 7"` is 7): only `\d+` or `0x[0-9a-fA-F]+` are
/// accepted. A JSON number is refused, as in the SDK.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct WireUint {
    raw: String,
    value: U256,
}

impl WireUint {
    /// Parse a decimal or `0x`-hex integer string.
    pub fn parse(s: &str) -> Result<Self, String> {
        let value = if let Some(hex) = s.strip_prefix("0x") {
            if hex.is_empty() || hex.len() > 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("{s:?} is not a 0x-hex integer below 2^256"));
            }
            U256::from_str_radix(hex, 16)
        } else {
            if s.is_empty() || s.len() > 78 || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("{s:?} is not a decimal integer below 2^256"));
            }
            U256::from_str_radix(s, 10)
        }
        .map_err(|_| format!("{s:?} does not fit 256 bits"))?;
        Ok(WireUint {
            raw: s.to_owned(),
            value,
        })
    }

    /// The value.
    pub fn value(&self) -> U256 {
        self.value
    }

    /// The value if it fits `u128` (every token amount a transact can move does).
    pub fn to_u128(&self) -> Option<u128> {
        u128::try_from(self.value).ok()
    }

    /// The string as received.
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl From<u128> for WireUint {
    /// The relayer's own spelling (decimal).
    fn from(v: u128) -> Self {
        WireUint {
            raw: v.to_string(),
            value: U256::from(v),
        }
    }
}

impl fmt::Debug for WireUint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.raw)
    }
}

impl Serialize for WireUint {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for WireUint {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        WireUint::parse(&s).map_err(D::Error::custom)
    }
}

/// An address as the relayer sends it: `0x` + 40 hex digits, any case (no
/// EIP-55 check, like the SDK's `AddressSchema`). Kept verbatim.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct WireAddress {
    raw: String,
    value: AlloyAddress,
}

impl WireAddress {
    /// Parse `0x` + 40 hex digits.
    pub fn parse(s: &str) -> Result<Self, String> {
        let hex = s
            .strip_prefix("0x")
            .filter(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| format!("{s:?} is not a 0x-prefixed 20-byte address"))?;
        let mut bytes = [0u8; 20];
        hex::decode_to_slice(hex, &mut bytes).map_err(|e| format!("{s:?}: {e}"))?;
        Ok(WireAddress {
            raw: s.to_owned(),
            value: AlloyAddress::from(bytes),
        })
    }

    /// The EIP-55 spelling of `a` (what viem's `getAddress` prints).
    pub fn checksummed(a: Address) -> Self {
        WireAddress {
            raw: a.to_checksum(),
            value: to_alloy_address(a),
        }
    }

    /// The address (alloy type).
    pub fn value(&self) -> AlloyAddress {
        self.value
    }

    /// The address (this crate's type).
    pub fn address(&self) -> Address {
        from_alloy_address(self.value)
    }

    /// The string as received.
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl fmt::Debug for WireAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.raw)
    }
}

impl Serialize for WireAddress {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for WireAddress {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        WireAddress::parse(&s).map_err(D::Error::custom)
    }
}

/// Bytes as the relayer sends them: `0x` + an even number of hex digits
/// (possibly none). Kept verbatim. Stricter than the SDK, which also takes an
/// odd digit count.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct WireBytes {
    raw: String,
    bytes: Vec<u8>,
}

impl WireBytes {
    /// Parse `0x` + even-length hex.
    pub fn parse(s: &str) -> Result<Self, String> {
        let hex = s
            .strip_prefix("0x")
            .ok_or_else(|| format!("{s:?} is not 0x-prefixed hex"))?;
        let bytes = hex::decode(hex).map_err(|e| format!("{s:?} is not even-length hex: {e}"))?;
        Ok(WireBytes {
            raw: s.to_owned(),
            bytes,
        })
    }

    /// The decoded bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The string as received.
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl fmt::Debug for WireBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.raw)
    }
}

impl Serialize for WireBytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for WireBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        WireBytes::parse(&s).map_err(D::Error::custom)
    }
}

/// A display-only value the SDK takes as either a string or a number
/// (`/v1/details` `fixedFeeAmount`, `feeBPS`). Never used for a check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DisplayValue {
    Text(String),
    Number(serde_json::Number),
}

/// An optional field that, when present, must not be `null` (zod `.optional()`
/// accepts a missing key, never `null`). Use with `#[serde(default)]`.
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

// --- /v1/details ------------------------------------------------------------------

/// `GET /v1/details/evm/{chainId}`: what the relayer says it relays through.
/// Required fields as in the SDK's `relayerChainDetailsSchema`; unknown fields
/// are ignored, `maxSwapValueWei` is not read. Untrusted: [`relayer_info`]
/// checks it against the deployment and the allowlist.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayerDetails {
    /// The chain id (must be the deployment's).
    pub id: u64,
    pub name: String,
    /// The chain type (must be `evm`).
    #[serde(rename = "type")]
    pub chain_type: String,
    pub contracts: RelayerContracts,
    pub swaps_supported: bool,
    #[serde(default, deserialize_with = "present")]
    pub destination_calls_supported: Option<bool>,
    /// Display only (tickers and fees are relayer-chosen and untrusted).
    pub assets: Vec<RelayerAsset>,
    /// The relayer's signer: the processor of relayed **transfers**, which
    /// receives their whole `amountOut` (the fee). Required by [`relayer_info`].
    #[serde(default, deserialize_with = "present")]
    pub relayer_address: Option<WireAddress>,
    /// Alternate withdraw processors (yield routers); not used here.
    #[serde(default, deserialize_with = "present")]
    pub processors: Option<Vec<WireAddress>>,
    /// Yield wrappers; parsed (as the SDK does) but not used here.
    #[serde(default, rename = "yield", deserialize_with = "present")]
    pub yield_wrappers: Option<Vec<RelayerYieldWrapper>>,
}

/// `/v1/details` `contracts`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayerContracts {
    pub entrypoint: WireAddress,
    pub pool_vault: WireAddress,
    /// The `PrivacyPoolRelay`: the processor of relayed **withdrawals**.
    pub relay: WireAddress,
    #[serde(default, deserialize_with = "present")]
    pub relay_swaps: Option<WireAddress>,
}

/// `/v1/details` `assets[]` (display only).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayerAsset {
    pub address: WireAddress,
    pub ticker: String,
    #[serde(default, deserialize_with = "present")]
    pub fixed_fee_amount: Option<DisplayValue>,
    #[serde(default, rename = "feeBPS", deserialize_with = "present")]
    pub fee_bps: Option<DisplayValue>,
}

/// `/v1/details` `yield[]` (validated like the SDK; not used here).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayerYieldWrapper {
    pub pp_token: WireAddress,
    pub underlying: WireAddress,
    pub router: WireAddress,
    pub zap: WireAddress,
    pub pp_decimals: u32,
    pub underlying_decimals: u32,
    pub underlying_symbol: String,
}

impl RelayerDetails {
    /// Parse a `/v1/details` response body.
    pub fn parse(body: &[u8]) -> FlowResult<Self> {
        serde_json::from_slice(body)
            .map_err(|e| FlowError::Invalid(format!("relayer details response: {e}")))
    }
}

// --- relayer identity ----------------------------------------------------------------

/// A relayer the wallet has onboarded with [`relayer_info`] (and should have
/// checked with [`check_relay_contract`]). Persist it: quotes are validated
/// against these pinned addresses, never against what a quote says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayerInfo {
    /// Base URL, `https://host[:port][/path]` (or `http://` to a loopback
    /// host), without a trailing `/`.
    pub url: String,
    pub chain_id: u64,
    /// The relayer's signer EOA: `processor` of relayed transfers (receives the
    /// whole fee directly, uncapped on-chain).
    pub signer: AlloyAddress,
    /// The `PrivacyPoolRelay`: `processor` of relayed withdrawals (receives
    /// `amountOut` and pays it out per the routing).
    pub relay: AlloyAddress,
}

/// `{base}/v1/details/evm/{chainId}` — the onboarding request (`GET`).
/// `base_url` must be `https://host[:port][/path]`, or `http://` to a
/// loopback host (`localhost`, `127.0.0.1`, `[::1]`), in printable ASCII,
/// without credentials, query, fragment or backslash — the rule the ASP URL
/// follows (Kao; the SDK takes any `http(s)` URL); trailing `/`s are dropped.
pub fn details_url(base_url: &str, chain_id: u64) -> FlowResult<String> {
    Ok(format!(
        "{}/v1/details/{CHAIN_TYPE}/{chain_id}",
        normalize_base_url(base_url)?
    ))
}

impl RelayerInfo {
    fn route(&self, kind: &str, op: &str) -> String {
        format!(
            "{}/v1/{kind}/{CHAIN_TYPE}/{}/{op}",
            self.url.trim_end_matches('/'),
            self.chain_id
        )
    }

    /// `POST {url}/v1/quote/evm/{chainId}/receive` — the withdrawal quote the SDK
    /// uses (fee on top: the recipient receives exactly `amount`).
    pub fn withdraw_quote_url(&self) -> String {
        self.route("quote", "receive")
    }

    /// `POST {url}/v1/quote/evm/{chainId}/transfer`.
    pub fn transfer_quote_url(&self) -> String {
        self.route("quote", "transfer")
    }

    /// `POST {url}/v1/relay/evm/{chainId}/withdrawal` (body: [`withdrawal_body`]).
    pub fn withdrawal_relay_url(&self) -> String {
        self.route("relay", "withdrawal")
    }

    /// `POST {url}/v1/relay/evm/{chainId}/transfer` (body: [`transfer_body`]).
    pub fn transfer_relay_url(&self) -> String {
        self.route("relay", "transfer")
    }

    /// `POST {url}/v1/relay/evm/{chainId}/register-and-withdrawal` (body:
    /// [`register_and_withdrawal_body`](super::registration::register_and_withdrawal_body)).
    pub fn register_and_withdrawal_relay_url(&self) -> String {
        self.route("relay", "register-and-withdrawal")
    }

    /// `POST {url}/v1/relay/evm/{chainId}/relay-and-announce` (body:
    /// [`relay_and_announce_body`](super::stealth::relay_and_announce_body)).
    pub fn relay_and_announce_relay_url(&self) -> String {
        self.route("relay", "relay-and-announce")
    }

    /// `POST {url}/v1/quote/evm/{chainId}/batch` (body:
    /// [`batch_quote_request`](super::batch::batch_quote_request)).
    pub fn batch_quote_url(&self) -> String {
        self.route("quote", "batch")
    }

    /// `POST {url}/v1/relay/evm/{chainId}/batch` (body:
    /// [`batch_body`](super::batch::batch_body)).
    pub fn batch_relay_url(&self) -> String {
        self.route("relay", "batch")
    }
}

/// The relayer base URL: the service-URL rule shared with the ASP
/// (`asp::check_service_url`: `https://`, or `http://` only to a loopback
/// host), then every trailing `/` dropped.
fn normalize_base_url(url: &str) -> FlowResult<String> {
    super::asp::check_service_url(url, "relayer url")?;
    Ok(url.trim_end_matches('/').to_owned())
}

/// Onboard a relayer from its `/v1/details` (critique §3.5, withdraw-relay.md §4.2):
///
/// - `url` follows the service-URL rule of [`details_url`] (`https://`, or
///   `http://` only to a loopback host; Kao);
/// - `id` is the deployment's chain id and `type` is `evm` (the SDK checks the id);
/// - `contracts.poolVault` / `contracts.entrypoint` are the deployment's (Kao);
/// - `contracts.relay` is non-zero and in `allowed_relays` (Kao: the withdraw
///   processor receives all of `amountOut`; the SDK binds whatever it is
///   configured with, vector V1);
/// - `relayerAddress` is present (as the SDK's `relayerInfoFromDetails` requires),
///   non-zero and not the relay itself (Kao: the signer is the transfer
///   processor, paid the fee directly; the relay contract cannot send a
///   transfer).
///
/// Then read the relay on-chain ([`Syncer::relay_contract_info`]) and check it
/// with [`check_relay_contract`] before the first quote. `url` is the base URL the
/// details were fetched from.
pub fn relayer_info(
    url: &str,
    details: &RelayerDetails,
    deployment: &Deployment,
    allowed_relays: &[AlloyAddress],
) -> FlowResult<RelayerInfo> {
    let url = normalize_base_url(url)?;
    let bad = |m: String| FlowError::Invalid(format!("relayer {url}: {m}"));
    if details.id != deployment.chain_id {
        return Err(bad(format!(
            "answered for chain {}, the deployment is on {}",
            details.id, deployment.chain_id
        )));
    }
    if details.chain_type != CHAIN_TYPE {
        return Err(bad(format!(
            "chain type {:?} is not {CHAIN_TYPE:?}",
            details.chain_type
        )));
    }
    let c = &details.contracts;
    if c.pool_vault.value() != deployment.pool_vault {
        return Err(bad(format!(
            "poolVault {} is not the deployment's {}",
            c.pool_vault.value(),
            deployment.pool_vault
        )));
    }
    if c.entrypoint.value() != deployment.entrypoint {
        return Err(bad(format!(
            "entrypoint {} is not the deployment's {}",
            c.entrypoint.value(),
            deployment.entrypoint
        )));
    }
    let relay = c.relay.value();
    if relay == AlloyAddress::ZERO || !allowed_relays.contains(&relay) {
        return Err(bad(format!("relay {relay} is not an allowlisted relay")));
    }
    let signer = details
        .relayer_address
        .as_ref()
        .ok_or_else(|| bad("publishes no relayerAddress".into()))?
        .value();
    if signer == AlloyAddress::ZERO || signer == relay {
        return Err(bad(format!("relayerAddress {signer} is not a signer")));
    }
    Ok(RelayerInfo {
        url,
        chain_id: details.id,
        signer,
        relay,
    })
}

// --- relay contract -----------------------------------------------------------------

/// What the relay contract says about itself on-chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayContractInfo {
    pub address: AlloyAddress,
    /// `POOL()`.
    pub pool: AlloyAddress,
    /// `ENTRYPOINT()`.
    pub entrypoint: AlloyAddress,
    /// `keccak256` of the runtime code.
    pub code_hash: B256,
}

impl Syncer {
    /// Read `relay.POOL()`, `relay.ENTRYPOINT()` and `eth_getCode(relay)` (latest
    /// block) for [`check_relay_contract`]. Use the verifying provider: these
    /// reads name no user, only the relay.
    pub async fn relay_contract_info<P: Provider>(
        &self,
        provider: &P,
        relay: AlloyAddress,
    ) -> crate::Result<RelayContractInfo> {
        let chain = |what: &str, e: &dyn fmt::Display| {
            crate::Error::Chain(format!("relay {relay} {what}: {e}"))
        };
        let contract = IPrivacyPoolRelay::new(relay, provider);
        let pool = contract
            .POOL()
            .call()
            .await
            .map_err(|e| chain("POOL()", &e))?;
        let entrypoint = contract
            .ENTRYPOINT()
            .call()
            .await
            .map_err(|e| chain("ENTRYPOINT()", &e))?;
        let code = provider
            .get_code_at(relay)
            .await
            .map_err(|e| chain("eth_getCode", &e))?;
        Ok(RelayContractInfo {
            address: relay,
            pool,
            entrypoint,
            code_hash: keccak256(&code),
        })
    }
}

/// Check a relay before trusting it with withdrawals: it serves `deployment`
/// (`POOL()` / `ENTRYPOINT()`) and its code hash is pinned in
/// `allowed_code_hashes` (e.g. [`SEPOLIA_RELAY_CODE_HASHES`]). A Kao addition
/// (withdraw-relay.md §4.2 step 3); the SDK checks nothing.
pub fn check_relay_contract(
    info: &RelayContractInfo,
    deployment: &Deployment,
    allowed_code_hashes: &[B256],
) -> FlowResult<()> {
    let bad = |m: String| FlowError::Invalid(format!("relay {}: {m}", info.address));
    if info.code_hash == keccak256([]) {
        return Err(bad("has no code".into()));
    }
    if info.pool != deployment.pool_vault {
        return Err(bad(format!(
            "POOL() is {}, not the deployment's {}",
            info.pool, deployment.pool_vault
        )));
    }
    if info.entrypoint != deployment.entrypoint {
        return Err(bad(format!(
            "ENTRYPOINT() is {}, not the deployment's {}",
            info.entrypoint, deployment.entrypoint
        )));
    }
    if !allowed_code_hashes.contains(&info.code_hash) {
        return Err(bad(format!("code hash {} is not pinned", info.code_hash)));
    }
    Ok(())
}

/// The cap `Entrypoint.assets(token).maxRelayFee` puts on a relayed
/// withdrawal's fee, for [`validate_withdraw_quote`]: `None` when it caps
/// nothing (0 means "no cap" on-chain; anything ≥ 2^128 exceeds every possible
/// fee — Sepolia v9 uses 2^256 − 1).
pub fn relay_fee_cap(max_relay_fee: U256) -> Option<u128> {
    u128::try_from(max_relay_fee).ok().filter(|&c| c != 0)
}

// --- quotes ------------------------------------------------------------------------

/// A transfer fee commitment (the SDK's `feeCommitmentSchema`), and the fields
/// every fee commitment starts with. Serialises in the SDK's order with the
/// strings as received, which is how [`transfer_body`] passes it back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeeCommitment {
    /// `TransactParams.data` to bind (for a transfer the relayer's
    /// `PayoutRouting(feeReceiver, feeReceiver, 0, 0)`, opaque to the pool).
    pub data: WireBytes,
    pub asset: WireAddress,
    /// Unix **milliseconds**; the relayer refuses to relay after it.
    pub expiration: u64,
    pub fee_amount: WireUint,
    /// The relayer's EIP-712 signature (not verified here; the relayer checks
    /// its own signature, and the proof binds `data` either way).
    pub signed_relayer_commitment: WireBytes,
}

/// A withdrawal fee commitment (the SDK's `withdrawalFeeCommitmentSchema`):
/// [`FeeCommitment`] plus the recipient and amounts. Serialises in the SDK's
/// order, `extraGas` included (the relayer does not send it; the SDK's schema
/// defaults it to `false` and echoes that, whatever the user requested).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawFeeCommitment {
    /// The relayer-signed `PayoutRouting` to bind as `TransactParams.data`.
    pub data: WireBytes,
    pub asset: WireAddress,
    /// Unix **milliseconds**.
    pub expiration: u64,
    pub fee_amount: WireUint,
    pub signed_relayer_commitment: WireBytes,
    pub recipient: WireAddress,
    pub amount_sent: WireUint,
    pub amount_received: WireUint,
    #[serde(default)]
    pub extra_gas: bool,
}

/// `POST /v1/quote/evm/{id}/receive` response with `commit: true` (the SDK's
/// `withdrawalRelayerQuoteSchema`). Untrusted until [`validate_withdraw_quote`].
/// Serialises exactly as the SDK keeps it (no `processor`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawQuote {
    pub tx_cost: WireUint,
    pub gas_price: WireUint,
    pub fee_amount: WireUint,
    pub amount_sent: WireUint,
    pub amount_received: WireUint,
    pub fee_commitment: WithdrawFeeCommitment,
    /// The processor the relayer says it will use. The SDK drops it; Kao requires
    /// it, when sent, to be the pinned relay.
    #[serde(default, deserialize_with = "present", skip_serializing)]
    pub processor: Option<WireAddress>,
}

/// `POST /v1/quote/evm/{id}/transfer` response with `commit: true` (the SDK's
/// `transferRelayerQuoteSchema`). Untrusted until [`validate_transfer_quote`].
/// Serialises exactly as the SDK keeps it (no `processor`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferQuote {
    pub tx_cost: WireUint,
    pub gas_price: WireUint,
    pub fee_amount: WireUint,
    pub fee_commitment: FeeCommitment,
    /// The processor the relayer says it will use (its signer). The SDK drops
    /// it; Kao requires it, when sent, to be the pinned signer.
    #[serde(default, deserialize_with = "present", skip_serializing)]
    pub processor: Option<WireAddress>,
}

impl WithdrawQuote {
    /// Parse a committed withdrawal quote response body (a missing or malformed
    /// `feeCommitment` is refused, as in the SDK).
    pub fn parse(body: &[u8]) -> FlowResult<Self> {
        serde_json::from_slice(body)
            .map_err(|e| FlowError::QuoteRejected(format!("malformed withdrawal quote: {e}")))
    }

    /// The fee. Meaningful once [`validate_withdraw_quote`] accepted the quote.
    pub fn fee(&self) -> FlowResult<u128> {
        amount(&self.fee_amount, "feeAmount")
    }

    /// `amountOut` to prove (`amount + fee`). Meaningful once
    /// [`validate_withdraw_quote`] accepted the quote.
    pub fn amount_out(&self) -> FlowResult<u128> {
        amount(&self.amount_sent, "amountSent")
    }
}

impl TransferQuote {
    /// Parse a committed transfer quote response body.
    pub fn parse(body: &[u8]) -> FlowResult<Self> {
        serde_json::from_slice(body)
            .map_err(|e| FlowError::QuoteRejected(format!("malformed transfer quote: {e}")))
    }
}

impl WithdrawFeeCommitment {
    /// The payout routing `data` encodes (strict decode), e.g. to show the user
    /// the fee recipient and gas top-up next to the quote.
    pub fn routing(&self) -> FlowResult<PayoutRouting> {
        routing(&self.data)
    }
}

impl FeeCommitment {
    /// The routing `data` encodes (strict decode); for a transfer it is
    /// informational only (the pool ignores it).
    pub fn routing(&self) -> FlowResult<PayoutRouting> {
        routing(&self.data)
    }
}

/// What the user asked to withdraw through a relayer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WithdrawIntent {
    pub token: Address,
    /// What the recipient receives (the fee is on top, `/receive`).
    pub amount: u128,
    pub recipient: Address,
    /// Ask for a native-gas top-up for the recipient (priced into the fee).
    pub extra_gas: bool,
    /// The most the user agreed to pay (mandatory; the SDK has no cap).
    pub user_max_fee: u128,
}

/// The `POST /v1/quote/evm/{id}/receive` body: `{asset, commit, recipient,
/// extraGas, amount}` (byte-identical to the SDK's for checksummed addresses).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawQuoteRequest {
    pub asset: WireAddress,
    /// Always `true` from [`withdraw_quote_request`] (see there).
    pub commit: bool,
    pub recipient: WireAddress,
    pub extra_gas: bool,
    /// Decimal.
    pub amount: WireUint,
}

/// The `POST /v1/quote/evm/{id}/transfer` body: `{asset, commit}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TransferQuoteRequest {
    pub asset: WireAddress,
    /// Always `true` from [`transfer_quote_request`].
    pub commit: bool,
}

/// The committed quote request for `intent` (`commit: true`): the only quote the
/// SDK's withdraw flow asks for, and the only answer [`WithdrawQuote::parse`]
/// reads (it needs the signed `feeCommitment` to bind).
///
/// It sends the asset, the amount, the recipient and the gas-top-up flag to the
/// relayer, which signs a fee commitment and starts its expiry clock (~60 s):
/// send it only right before proving. There is deliberately no display
/// (`commit: false`) variant: it would reveal the same fields (the SDK's request
/// schema requires `recipient`) and its answer has no commitment to bind.
/// Addresses are EIP-55 (what the SDK sample apps pass); the SDK sends the
/// caller's spelling.
pub fn withdraw_quote_request(intent: &WithdrawIntent) -> WithdrawQuoteRequest {
    WithdrawQuoteRequest {
        asset: WireAddress::checksummed(intent.token),
        commit: true,
        recipient: WireAddress::checksummed(intent.recipient),
        extra_gas: intent.extra_gas,
        amount: WireUint::from(intent.amount),
    }
}

/// The committed transfer quote request (`commit: true`, as the SDK's
/// `relayTransfer` sends; the fee does not depend on the amount). It reveals
/// only the asset, and starts the commitment's expiry clock: send it right
/// before proving.
pub fn transfer_quote_request(token: Address) -> TransferQuoteRequest {
    TransferQuoteRequest {
        asset: WireAddress::checksummed(token),
        commit: true,
    }
}

impl WithdrawQuoteRequest {
    /// The JSON text the SDK would post.
    pub fn to_json(&self) -> String {
        to_json(self)
    }
}

impl TransferQuoteRequest {
    /// The JSON text the SDK would post.
    pub fn to_json(&self) -> String {
        to_json(self)
    }
}

pub(super) fn reject(m: impl Into<String>) -> FlowError {
    FlowError::QuoteRejected(m.into())
}

pub(super) fn amount(x: &WireUint, what: &str) -> FlowResult<u128> {
    x.to_u128()
        .ok_or_else(|| reject(format!("{what} {} does not fit 128 bits", x.as_str())))
}

/// `expiration > now_ms + margin_ms` (the SDK: `expiration > now`).
pub(super) fn check_live(expiration: u64, now_ms: u64, margin_ms: u64) -> FlowResult<()> {
    let deadline = now_ms.saturating_add(margin_ms);
    if expiration <= deadline {
        return Err(reject(format!(
            "fee commitment expires at {expiration} ms, needed beyond {deadline} ms \
             (now {now_ms} + margin {margin_ms})"
        )));
    }
    Ok(())
}

fn check_processor(
    named: &Option<WireAddress>,
    pinned: AlloyAddress,
    what: &str,
) -> FlowResult<()> {
    match named {
        Some(p) if p.value() != pinned => Err(reject(format!(
            "quote names processor {}, the pinned {what} is {pinned}",
            p.value()
        ))),
        _ => Ok(()),
    }
}

fn routing(data: &WireBytes) -> FlowResult<PayoutRouting> {
    PayoutRouting::decode_strict(data.bytes())
        .map_err(|e| reject(format!("fee commitment data: {e}")))
}

/// Validate a committed withdrawal quote before proving and return the
/// `TransactParams` to bind: `{processor: info.relay, data: feeCommitment.data}`.
/// Prove with `amountOut = amount + fee` ([`WithdrawQuote::amount_out`]).
///
/// The SDK's guard (`buildGuardedWithdrawTransact`), each refused here too:
/// expired (`expiration <= now`); `feeCommitment.asset != token`; routing
/// recipient or fee differing from the intent / `quote.feeAmount`; `nativeGas`
/// non-zero without `extra_gas` or zero with it; `quote.amountSent != amount +
/// quote.feeAmount`. Kao additions (withdraw-relay.md §4.4 step 4, critique X15,
/// V5): `amount > 0`; non-zero recipient, not the relay itself;
/// `expiration > now_ms + margin_ms`; `quote.processor` (if sent) is
/// `info.relay`; the `feeCommitment` copies of `feeAmount`, `amountSent`,
/// `amountReceived` and `recipient` agree with the quote and the intent;
/// `amountReceived == amount`; `data` is exactly the canonical 128-byte
/// encoding; `nativeGas <= gasPrice × MAX_EXTRA_GAS_UNITS`; `fee <=
/// intent.user_max_fee`; `fee <= max_relay_fee` (see [`relay_fee_cap`]; `None` or
/// `Some(0)` skips it — the relay contract enforces it on-chain anyway).
/// `feeRecipient` is not checked (it can't take more than the fee); show it.
///
/// `info` must come from [`relayer_info`]: its `relay` is the allowlisted
/// processor.
pub fn validate_withdraw_quote(
    q: &WithdrawQuote,
    intent: &WithdrawIntent,
    info: &RelayerInfo,
    max_relay_fee: Option<u128>,
    now_ms: u64,
    margin_ms: u64,
) -> FlowResult<TransactParams> {
    if intent.amount == 0 {
        return Err(FlowError::Invalid("withdrawal amount is 0".into()));
    }
    if intent.recipient == Address::ZERO {
        return Err(FlowError::Invalid(
            "withdrawal recipient is the zero address".into(),
        ));
    }
    if to_alloy_address(intent.recipient) == info.relay {
        return Err(FlowError::Invalid(
            "withdrawal recipient is the relay contract".into(),
        ));
    }
    let fc = &q.fee_commitment;
    check_live(fc.expiration, now_ms, margin_ms)?;
    if fc.asset.address() != intent.token {
        return Err(reject(format!(
            "feeCommitment.asset {} is not the withdrawn token {}",
            fc.asset.as_str(),
            intent.token.to_checksum()
        )));
    }
    check_processor(&q.processor, info.relay, "relay")?;

    // Every copy must agree (the SDK compares only the top-level ones).
    let fee = amount(&q.fee_amount, "feeAmount")?;
    let sent = amount(&q.amount_sent, "amountSent")?;
    let received = amount(&q.amount_received, "amountReceived")?;
    for (what, copy, top) in [
        ("feeAmount", &fc.fee_amount, &q.fee_amount),
        ("amountSent", &fc.amount_sent, &q.amount_sent),
        ("amountReceived", &fc.amount_received, &q.amount_received),
    ] {
        if copy.value() != top.value() {
            return Err(reject(format!(
                "feeCommitment.{what} {} differs from the quote's {}",
                copy.as_str(),
                top.as_str()
            )));
        }
    }
    if fc.recipient.address() != intent.recipient {
        return Err(reject(format!(
            "feeCommitment.recipient {} is not the recipient {}",
            fc.recipient.as_str(),
            intent.recipient.to_checksum()
        )));
    }
    let expected = intent
        .amount
        .checked_add(fee)
        .ok_or_else(|| reject("amount + fee overflows 128 bits"))?;
    if sent != expected {
        return Err(reject(format!(
            "amountSent {sent} is not amount {} + fee {fee}",
            intent.amount
        )));
    }
    if received != intent.amount {
        return Err(reject(format!(
            "amountReceived {received} is not the amount {}",
            intent.amount
        )));
    }

    let r = routing(&fc.data)?;
    if r.recipient != intent.recipient {
        return Err(reject(format!(
            "routing recipient {} is not the recipient {}",
            r.recipient.to_checksum(),
            intent.recipient.to_checksum()
        )));
    }
    if r.fee_amount != fee {
        return Err(reject(format!(
            "routing fee {} is not the quoted fee {fee}",
            r.fee_amount
        )));
    }
    if intent.extra_gas {
        if r.native_gas == 0 {
            return Err(reject(
                "extra gas requested but the routing carries no native gas",
            ));
        }
        let bound = q
            .gas_price
            .value()
            .saturating_mul(U256::from(MAX_EXTRA_GAS_UNITS));
        if U256::from(r.native_gas) > bound {
            return Err(reject(format!(
                "native gas {} exceeds gasPrice {} × {MAX_EXTRA_GAS_UNITS}",
                r.native_gas,
                q.gas_price.as_str()
            )));
        }
    } else if r.native_gas != 0 {
        return Err(reject(format!(
            "routing carries native gas {} but none was requested",
            r.native_gas
        )));
    }

    if fee > intent.user_max_fee {
        return Err(reject(format!(
            "fee {fee} exceeds the user's maximum {}",
            intent.user_max_fee
        )));
    }
    if let Some(cap) = max_relay_fee.filter(|&c| c != 0) {
        if fee > cap {
            return Err(reject(format!("fee {fee} exceeds maxRelayFee {cap}")));
        }
    }
    Ok(TransactParams {
        processor: from_alloy_address(info.relay),
        data: fc.data.bytes().to_vec(),
    })
}

/// Validate a committed transfer quote before proving and return the
/// `TransactParams` to bind — `{processor: info.signer, data:
/// feeCommitment.data}` — and the fee, which is the transfer's `amountOut`
/// (paid to the signer, with no on-chain cap).
///
/// The SDK's checks (`relayTransfer`), refused here too: expired;
/// `feeCommitment.asset != token`. Kao additions (critique X15, V12, V13):
/// `expiration > now_ms + margin_ms`; `quote.processor` (if sent) is
/// `info.signer`; `quote.feeAmount == feeCommitment.feeAmount`; `0 < fee <=
/// user_max_fee` (mandatory: nothing else bounds it; a zero fee makes
/// `amountOut` 0, which the relayer refuses after the proof is made); `data` is
/// the relayer's canonical `PayoutRouting(r, r, 0, 0)` with `r != 0` (the pool
/// ignores it, but anything else is not what a v1.0.2 relayer signs).
pub fn validate_transfer_quote(
    q: &TransferQuote,
    token: Address,
    info: &RelayerInfo,
    user_max_fee: u128,
    now_ms: u64,
    margin_ms: u64,
) -> FlowResult<(TransactParams, u128)> {
    let fc = &q.fee_commitment;
    check_live(fc.expiration, now_ms, margin_ms)?;
    if fc.asset.address() != token {
        return Err(reject(format!(
            "feeCommitment.asset {} is not the transferred token {}",
            fc.asset.as_str(),
            token.to_checksum()
        )));
    }
    check_processor(&q.processor, info.signer, "signer")?;
    if fc.fee_amount.value() != q.fee_amount.value() {
        return Err(reject(format!(
            "feeCommitment.feeAmount {} differs from the quote's {}",
            fc.fee_amount.as_str(),
            q.fee_amount.as_str()
        )));
    }
    let fee = amount(&fc.fee_amount, "feeAmount")?;
    if fee == 0 {
        return Err(reject(
            "zero transfer fee: amountOut would be 0, which the relayer refuses",
        ));
    }
    if fee > user_max_fee {
        return Err(reject(format!(
            "fee {fee} exceeds the user's maximum {user_max_fee}"
        )));
    }
    let r = routing(&fc.data)?;
    if r.recipient == Address::ZERO
        || r.fee_recipient != r.recipient
        || r.fee_amount != 0
        || r.native_gas != 0
    {
        return Err(reject(format!(
            "transfer data is not the relayer's (r, r, 0, 0) routing: ({}, {}, {}, {})",
            r.recipient.to_checksum(),
            r.fee_recipient.to_checksum(),
            r.fee_amount,
            r.native_gas
        )));
    }
    Ok((
        TransactParams {
            processor: from_alloy_address(info.signer),
            data: fc.data.bytes().to_vec(),
        },
        fee,
    ))
}

// --- relay bodies ----------------------------------------------------------------------

/// A proof in the relayer's (snarkjs) JSON shape with every number as minimal
/// lowercase `0x` hex, as the SDK's `ProofService` produces it: `pi_a` / `pi_c`
/// end in `"0x1"`, `pi_b` is `[[x.c0, x.c1], [y.c0, y.c1], ["0x1", "0x0"]]`
/// (no G2 swap — the relayer swaps), then `protocol`, `curve`, `publicSignals`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProofJson {
    pub pi_a: [String; 3],
    pub pi_b: [[String; 2]; 3],
    pub pi_c: [String; 3],
    pub protocol: String,
    pub curve: String,
    #[serde(rename = "publicSignals")]
    pub public_signals: Vec<String>,
}

impl ProofJson {
    /// The relayer form of `proof`.
    pub fn from_proof(proof: &Groth16Proof) -> Self {
        let p = &proof.proof;
        let one = || "0x1".to_owned();
        ProofJson {
            pi_a: [hex_num(&p.a.x), hex_num(&p.a.y), one()],
            pi_b: [
                [hex_num(&p.b.x.c0), hex_num(&p.b.x.c1)],
                [hex_num(&p.b.y.c0), hex_num(&p.b.y.c1)],
                [one(), "0x0".to_owned()],
            ],
            pi_c: [hex_num(&p.c.x), hex_num(&p.c.y), one()],
            protocol: "groth16".to_owned(),
            curve: "bn128".to_owned(),
            public_signals: proof.public_signals.iter().map(hex_num).collect(),
        }
    }
}

/// `0x` + minimal lowercase hex (`0x0` for zero), like JS `BigInt.toString(16)`.
fn hex_num<F: PrimeField>(f: &F) -> String {
    format!(
        "0x{}",
        BigUint::from_bytes_be(&f.into_bigint().to_bytes_be()).to_str_radix(16)
    )
}

/// One `NoteData` as `{hint, data}` lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NoteDataJson {
    pub hint: String,
    pub data: String,
}

impl From<&NoteData> for NoteDataJson {
    fn from(nd: &NoteData) -> Self {
        NoteDataJson {
            hint: format!("0x{}", hex::encode(nd.hint)),
            data: format!("0x{}", hex::encode(&nd.data)),
        }
    }
}

/// `POST /v1/relay/evm/{id}/withdrawal` body, field order as the SDK posts it.
/// Send [`WithdrawalBody::to_json`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawalBody {
    pub proof: ProofJson,
    pub note_data: Vec<NoteDataJson>,
    pub signed_fee_commitment: WithdrawFeeCommitment,
    pub input_nullifier_number: u8,
    pub output_commitment_number: u8,
}

/// `POST /v1/relay/evm/{id}/transfer` body, field order as the SDK posts it.
/// Send [`TransferBody::to_json`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferBody {
    pub proof: ProofJson,
    pub note_data: Vec<NoteDataJson>,
    pub signed_fee_commitment: FeeCommitment,
    pub input_nullifier_number: u8,
    pub output_commitment_number: u8,
}

pub(super) fn to_json<T: Serialize>(x: &T) -> String {
    // Plain structs of strings, numbers and bools: serialisation cannot fail.
    serde_json::to_string(x).expect("serialising a relayer body cannot fail")
}

impl WithdrawalBody {
    /// The exact JSON text (`JSON.stringify` order) to post.
    pub fn to_json(&self) -> String {
        to_json(self)
    }

    /// As a `serde_json::Value` (key order is lost: post [`Self::to_json`] for
    /// byte-compatibility).
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("serialising a relayer body cannot fail")
    }
}

impl TransferBody {
    /// The exact JSON text (`JSON.stringify` order) to post.
    pub fn to_json(&self) -> String {
        to_json(self)
    }

    /// As a `serde_json::Value` (key order is lost: post [`Self::to_json`] for
    /// byte-compatibility).
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("serialising a relayer body cannot fail")
    }
}

/// What the relayer binds and checks at relay time, from its own configuration
/// and the fee commitment (never from the caller's `TransactParams`).
pub(super) struct RelayBinding<'a> {
    /// The processor the relayer submits with: its relay contract for
    /// `/withdrawal`, its signer for `/transfer` (`evm.relay.service.ts:105`,
    /// `:226`).
    pub(super) processor: AlloyAddress,
    /// The other one of the relayer's two processors (for the error message
    /// when a proof binds the wrong one).
    pub(super) other_processor: AlloyAddress,
    /// `"relay"` or `"signer"`.
    pub(super) role: &'static str,
    pub(super) other_role: &'static str,
    /// The `TransactParams.data` bound: the fee commitment's `data`, or one
    /// routing of a batch commitment.
    pub(super) data: &'a [u8],
    pub(super) amount_out: u128,
    pub(super) token: Address,
}

/// The name of public signal `i` of a `transact_{n}x{m}` proof.
fn signal_name(i: usize, n: usize, m: usize) -> String {
    const TAIL: [&str; 6] = [
        "stateRoot",
        "keystoreRoot",
        "associationSetRoot",
        "amountOut",
        "tokenIdOut",
        "context",
    ];
    if i < n {
        format!("nullifier {i}")
    } else if i < n + m {
        format!("output commitment {}", i - n)
    } else {
        TAIL.get(i - n - m).copied().unwrap_or("signal").to_owned()
    }
}

/// The relayer's relay-time checks and the plan's, run before posting so a
/// mis-bound or foreign proof is a typed refusal instead of a relayer 400
/// that shows it the proof (and, on a re-proved retry, links the attempts by
/// their nullifiers). Returns `(N, M)` — the plan's, never the caller's — and
/// the note data in wire form.
///
/// 1. The shape is `proved`'s: `N` inputs and `M` outputs, both `1..=5`.
///    The signal count `N + M + 6` alone cannot pin it (it is symmetric: a
///    `transact_2x1` proof also has `1 + 2 + 6` signals).
/// 2. Like the relayer: `N + M + 6` signals, `1..=M` non-empty note data, the
///    proof's `amountOut` / `tokenIdOut` the commitment's, and its context
///    recomputed with the relayer's processor and the commitment's `data`.
/// 3. The plan's: every public signal equals `proved.public_signals()` —
///    nullifiers, output commitments, the three roots, `amountOut`,
///    `tokenIdOut` and `context`, in circuit order.
pub(super) fn check_relay_binding(
    proof: &Groth16Proof,
    proved: &TransactInputs,
    note_data: &[NoteData],
    b: &RelayBinding<'_>,
) -> FlowResult<(u8, u8, Vec<NoteDataJson>)> {
    let bad = |msg: String| FlowError::Invalid(format!("relay body: {msg}"));
    let (n, m) = (proved.inputs.len(), proved.outputs.len());
    let range = 1..=usize::from(MAX_TRANSACT_NOTES);
    if !range.contains(&n) || !range.contains(&m) {
        return Err(FlowError::Dimensions {
            inputs: n,
            outputs: m,
        });
    }
    let signals: Vec<Field> = proof
        .public_signals
        .iter()
        .map(|&s| Field::from(s))
        .collect();
    if signals.len() != n + m + 6 {
        return Err(bad(format!(
            "the planned transact_{n}x{m} proof has {} public signals, this one has {}",
            n + m + 6,
            signals.len()
        )));
    }
    if note_data.is_empty() || note_data.len() > m {
        return Err(bad(format!(
            "{} note data entries for {m} outputs",
            note_data.len()
        )));
    }
    if note_data.iter().any(|nd| nd.data.is_empty()) {
        return Err(bad("a note data entry is empty".into()));
    }
    let base = n + m;
    if signals[base + 3] != Field::from(b.amount_out) {
        return Err(bad(format!(
            "proof amountOut {} is not {}",
            signals[base + 3].to_decimal(),
            b.amount_out
        )));
    }
    if signals[base + 4] != b.token.to_field() {
        return Err(bad(format!(
            "proof tokenIdOut {} is not {}",
            signals[base + 4].to_decimal(),
            b.token.to_checksum()
        )));
    }
    let bound_to = |processor: AlloyAddress| {
        let params = TransactParams {
            processor: from_alloy_address(processor),
            data: b.data.to_vec(),
        };
        signals[base + 5] == transact_context(&params, note_data)
    };
    if !bound_to(b.processor) {
        let why = if bound_to(b.other_processor) {
            format!(
                "the proof is bound to the relayer's {} {}, not its {} {}",
                b.other_role, b.other_processor, b.role, b.processor
            )
        } else {
            format!(
                "the proof's context is not keccak(abi.encode({{processor: {} {}, data: \
                 feeCommitment.data}}, noteData)) of this body (proved for another \
                 processor, quote or note data)",
                b.role, b.processor
            )
        };
        return Err(bad(why));
    }
    let expected = proved.public_signals()?;
    if let Some(i) = (0..expected.len()).find(|&i| signals[i] != expected[i]) {
        return Err(bad(format!(
            "the proof's {} is not the planned transact_{n}x{m}'s (a proof of other \
             inputs, or of another shape)",
            signal_name(i, n, m)
        )));
    }
    Ok((
        n as u8,
        m as u8,
        note_data.iter().map(NoteDataJson::from).collect(),
    ))
}

/// The relayed-withdrawal body, byte-compatible with the SDK's
/// `RelayerInteractor.relayWithdrawal`: hex proof numbers, the fee commitment
/// echoed in schema order with the strings as received and `extraGas` as parsed
/// (`false` unless the relayer sent it — the SDK echoes the quote's value, not the
/// user's flag; the relayer ignores the field), and
/// `inputNullifierNumber` / `outputCommitmentNumber` = `proved`'s `N` / `M`.
///
/// `proved` is the [`TransactInputs`] the proof was made from
/// (`transact::transact_inputs`). The proof's public signals must be exactly
/// `proved.public_signals()` — every nullifier, output commitment and root,
/// `amountOut`, `tokenIdOut` and `context` — so a proof of another plan, or
/// of the same plan under a swapped shape (`N + M + 6` is symmetric), is
/// refused instead of being shown to the relayer (Kao; the SDK posts the
/// counts it is given). Recomputes the expected public signals (a few Poseidon hashes per note).
///
/// Before building it also checks what the SDK and the relayer check at
/// relay time: the commitment is still live (`expiration > now_ms`, as the
/// SDK rechecks before posting), `N, M ∈ 1..=5` ([`FlowError::Dimensions`]),
/// `N + M + 6` public signals, 1..=`M` non-empty note data, and the proof's
/// `amountOut == amountSent`, `tokenIdOut == asset` and `context ==
/// transact_context({processor: info.relay, data: feeCommitment.data},
/// note_data)`.
///
/// The context is recomputed the way the relayer does it — with **its** relay
/// contract as processor (`evm.relay.service.ts:105`), never with what the
/// caller proved against — so a proof bound to another processor, another
/// quote's `data` or other note data is refused here instead of being shown to
/// the relayer. The processor decides who receives `amountOut`
/// (`PoolVault.sol:143`, `:401-406`). `info` is the relayer the quote came from
/// (from [`relayer_info`]); the binding it checks is exactly the
/// `TransactParams` [`validate_withdraw_quote`] returned for that quote.
pub fn withdrawal_body(
    info: &RelayerInfo,
    proof: &Groth16Proof,
    note_data: &[NoteData],
    fee_commitment: &WithdrawFeeCommitment,
    proved: &TransactInputs,
    now_ms: u64,
) -> FlowResult<WithdrawalBody> {
    check_live(fee_commitment.expiration, now_ms, 0)?;
    let amount_out = amount(&fee_commitment.amount_sent, "amountSent")?;
    if amount_out == 0 {
        return Err(FlowError::Invalid("relay body: amountOut is 0".into()));
    }
    let (n, m, note_data_json) = check_relay_binding(
        proof,
        proved,
        note_data,
        &RelayBinding {
            processor: info.relay,
            other_processor: info.signer,
            role: "relay",
            other_role: "signer",
            data: fee_commitment.data.bytes(),
            amount_out,
            token: fee_commitment.asset.address(),
        },
    )?;
    Ok(WithdrawalBody {
        proof: ProofJson::from_proof(proof),
        note_data: note_data_json,
        signed_fee_commitment: fee_commitment.clone(),
        input_nullifier_number: n,
        output_commitment_number: m,
    })
}

/// The relayed-transfer body, byte-compatible with the SDK's
/// `RelayerInteractor.relayTransfer`. Checks as [`withdrawal_body`] (the
/// proof's public signals exactly `proved`'s, `N`, `M` from `proved`), with
/// `amountOut == feeAmount != 0` (the relayer's transfer rule) and the context
/// recomputed with the relayer's **signer** as processor
/// (`evm.relay.service.ts:226`): the binding [`validate_transfer_quote`]
/// returned for that quote.
pub fn transfer_body(
    info: &RelayerInfo,
    proof: &Groth16Proof,
    note_data: &[NoteData],
    fee_commitment: &FeeCommitment,
    proved: &TransactInputs,
    now_ms: u64,
) -> FlowResult<TransferBody> {
    check_live(fee_commitment.expiration, now_ms, 0)?;
    let fee = amount(&fee_commitment.fee_amount, "feeAmount")?;
    if fee == 0 {
        return Err(FlowError::Invalid("relay body: transfer fee is 0".into()));
    }
    let (n, m, note_data_json) = check_relay_binding(
        proof,
        proved,
        note_data,
        &RelayBinding {
            processor: info.signer,
            other_processor: info.relay,
            role: "signer",
            other_role: "relay",
            data: fee_commitment.data.bytes(),
            amount_out: fee,
            token: fee_commitment.asset.address(),
        },
    )?;
    Ok(TransferBody {
        proof: ProofJson::from_proof(proof),
        note_data: note_data_json,
        signed_fee_commitment: fee_commitment.clone(),
        input_nullifier_number: n,
        output_commitment_number: m,
    })
}

/// The relayer's answer to a relay `POST`: `{txHash, error?}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayResponse {
    /// The transaction the relayer broadcast.
    pub tx_hash: B256,
    /// A relayer-side warning, for logs / UI: control and Unicode format
    /// characters replaced, at most 300 characters (as every relayer text the
    /// flows show). A `txHash` means the transaction was sent: reconcile by
    /// nullifiers (journal) before ever retrying, or the retry links to the
    /// first attempt.
    pub error: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayResponseWire {
    tx_hash: WireBytes,
    #[serde(default, deserialize_with = "present")]
    error: Option<String>,
}

impl RelayResponse {
    /// Read the relayer's answer to a relay `POST` from its HTTP status and
    /// body: a 2xx is [`Self::parse`]d (a malformed one, or an error envelope
    /// in a 2xx, comes back as a rejection carrying that status), anything
    /// else is classified by [`relay_rejection`]. The one entry point a
    /// wallet needs: the [`RelayRejection`] carries the typed remedy, the
    /// contract error the relayer named and
    /// [`may_have_landed`](RelayRejection::may_have_landed); `?` turns it into
    /// its [`FlowError`].
    pub fn from_http(status: u16, body: &[u8]) -> Result<Self, RelayRejection> {
        if !(200..300).contains(&status) {
            return Err(relay_rejection(status, body));
        }
        Self::parse(body).map_err(|error| match error_envelope_status(body) {
            Some(code) => relay_rejection(code, body),
            None => RelayRejection {
                status,
                revert: None,
                message: display_message(&String::from_utf8_lossy(body)),
                error,
            },
        })
    }

    /// Parse a 2xx relay response body (`txHash` must be 32 bytes; the SDK reads
    /// it unchecked; `error` is sanitised like every relayer text). A body that
    /// is instead the relayer's error envelope (`{statusCode: 4xx/5xx, message,
    /// …}`, no `txHash`) is classified by [`relay_rejection`], so a caller that
    /// lost the HTTP status still gets the typed remedy (for the decoded
    /// revert as well, call [`relay_rejection`] or [`Self::from_http`]).
    pub fn parse(body: &[u8]) -> FlowResult<Self> {
        let w: RelayResponseWire = match serde_json::from_slice(body) {
            Ok(w) => w,
            Err(e) => {
                return Err(match error_envelope_status(body) {
                    Some(status) => relay_rejection(status, body).error,
                    None => FlowError::Invalid(format!("relay response: {e}")),
                })
            }
        };
        let tx_hash = B256::try_from(w.tx_hash.bytes()).map_err(|_| {
            FlowError::Invalid(format!(
                "relay response txHash {} is not 32 bytes",
                display_message(w.tx_hash.as_str())
            ))
        })?;
        Ok(RelayResponse {
            tx_hash,
            error: w.error.as_deref().map(display_message),
        })
    }
}

// --- relay rejections ------------------------------------------------------------------

/// The longest relayer message kept in an error (characters).
const MAX_RELAYER_MESSAGE: usize = 300;

/// A relayer's refusal of a relay `POST`, classified by [`relay_rejection`]
/// (also what [`RelayResponse::from_http`] returns for one). Converts into
/// its [`error`](Self::error) with `?` / `From`.
#[derive(Debug)]
pub struct RelayRejection {
    /// The HTTP status (or the error envelope's `statusCode`).
    pub status: u16,
    /// The argument-free contract error the relayer's message names
    /// ([`Revert::from_message`]), if any: the relayer's word, never chain
    /// evidence — use it to pick a remedy (e.g.
    /// [`Revert::flow_error_for`] with the proven circuit, which also maps
    /// `InvalidTransactProof` to `VerifierKeyMismatch`). Boxed to keep the
    /// rejection small (`revert.as_deref()` reads it).
    pub revert: Option<Box<Revert>>,
    /// The relayer's message for logs / UI: control and Unicode format
    /// characters replaced, at most 300 characters.
    pub message: String,
    /// The remedy (see [`relay_rejection`]).
    pub error: FlowError,
}

impl RelayRejection {
    /// Whether the named error is what a resend of an operation that already
    /// landed reverts with ([`Revert::may_have_landed`]:
    /// `NullifierAlreadySpent`, `CommitmentAlreadyUsed`, …). After an unknown
    /// outcome this usually means the first attempt landed (critique X14):
    /// reconcile the journal (`journal::reconcile` after a verified rescan)
    /// before anything else, and never re-prove the same notes.
    pub fn may_have_landed(&self) -> bool {
        self.revert.as_deref().is_some_and(Revert::may_have_landed)
    }
}

impl fmt::Display for RelayRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for RelayRejection {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.error)
    }
}

impl From<RelayRejection> for FlowError {
    fn from(r: RelayRejection) -> Self {
        r.error
    }
}

/// Classify a relayer's refusal of a relay `POST` (a non-2xx answer) into the
/// remedy it calls for (critique X13, asp.md verification C16 correction 2 /
/// missed 6).
///
/// The relayer simulates and gas-estimates every relay before sending it, so a
/// proof that would revert — most often because the ASP root moved while it was
/// being made — comes back as HTTP 400 rather than as an on-chain revert. The
/// body is Nest's `{message, error, statusCode}` with `message` =
/// `"{action} failed: The contract function \"{fn}\" reverted ({ErrorName})[:
/// label]."` (`failWrite`, `evm.chain.service.ts:625`, actions `"Relay"` `:941`
/// and `"PoolVault transact"` `:824`; the fixed template of `errors/redact.ts`
/// `viemTemplate`; the name decoded against `contract_errors.ts`).
///
/// The named error is read with [`Revert::from_message`] and mapped through
/// the **same table** as an on-chain revert or a gas-estimation failure,
/// [`Revert::flow_error`]: `PoolVault_InvalidASPRoot` /
/// `ASPRegistry_EmptyAssociationSet` → [`FlowError::AspRootStale`],
/// `PoolVault_UnknownStateRoot` → [`FlowError::StateRootStale`],
/// `PoolVault_UnknownKeystoreRoot` → [`FlowError::KeystoreRootStale`],
/// `EnforcedPause` → [`FlowError::Paused`], the relay's fee errors
/// (`FeeExceedsMax`, `FeeExceedsWithdrawal`, `NativeGasMismatch`) →
/// [`FlowError::QuoteRejected`], and the rest of that table. Only the
/// relayer-specific cases are added here:
///
/// - a named error that [may have landed](Revert::may_have_landed)
///   (`PoolVault_NullifierAlreadySpent` / `PoolVault_CommitmentAlreadyUsed`) →
///   `Invalid` saying an input is already spent: reconcile (rescan, journal)
///   before anything else — after an unknown outcome this usually means the
///   first attempt landed (critique X14); never re-prove the same notes;
/// - `"Fee commitment has expired"` / `"… fee commitment couldn't be verified"`
///   (`evm.chain.service.ts:272`, `:395`; `evm.relay.service.ts:637`, `:680`) →
///   [`FlowError::QuoteRejected`]: get a new quote;
/// - anything else (a context or amount mismatch, an in-flight nullifier, a
///   validation error, a named error with no remedy such as
///   `PoolVault_InvalidTransactProof` — see [`RelayRejection::revert`] — a 503
///   from an unfunded relayer, a proxy's HTML page) → `Invalid` with the
///   status and the relayer's message.
///
/// Relayer text that reaches an error or [`RelayRejection::message`] has its
/// control characters (`Cc`) and Unicode format characters (`Cf`: bidi
/// embeddings, overrides and isolates, zero-width characters, the BOM, …)
/// and line / paragraph separators replaced by spaces, so it cannot reorder
/// or hide what the wallet shows next to it, and is cut at 300 characters.
///
/// **Trust**: the body is the relayer's word. Before acting on a `*Stale`
/// remedy, confirm it against the chain (the root checks before proving). A
/// stale root needs a new proof (the roots are public inputs), and a re-proved
/// retry spends the **same nullifiers**: the relayer, which saw the first proof
/// when it simulated it, can link the two attempts (and any relayer the retry
/// is sent to can link it to the first on-chain once either lands). Prefer
/// waiting for the user over an automatic retry.
pub fn relay_rejection(status: u16, body: &[u8]) -> RelayRejection {
    let raw = relayer_message(body);
    let revert = Revert::from_message(&raw);
    let message = display_message(&raw);
    let lower = raw.to_ascii_lowercase();
    let error = if let Some(typed) = revert.as_ref().and_then(Revert::flow_error) {
        typed
    } else if revert.as_ref().is_some_and(Revert::may_have_landed) {
        FlowError::Invalid(format!(
            "relayer refused the relay (HTTP {status}): an input note is already spent \
             or the transaction already landed; reconcile before retrying, do not \
             re-prove: {message}"
        ))
    } else if lower.contains("fee commitment has expired")
        || lower.contains("fee commitment couldn't be verified")
    {
        FlowError::QuoteRejected(format!(
            "relayer refused the fee commitment (HTTP {status}): {message}"
        ))
    } else {
        FlowError::Invalid(format!(
            "relayer refused the relay (HTTP {status}): {message}"
        ))
    };
    RelayRejection {
        status,
        revert: revert.map(Box::new),
        message,
        error,
    }
}

/// The `statusCode` of a relayer error envelope: a JSON object with no `txHash`
/// and an integer `statusCode` in 400..=599.
fn error_envelope_status(body: &[u8]) -> Option<u16> {
    let serde_json::Value::Object(o) = serde_json::from_slice(body).ok()? else {
        return None;
    };
    if o.contains_key("txHash") {
        return None;
    }
    let code = u16::try_from(o.get("statusCode")?.as_u64()?).ok()?;
    (400..=599).contains(&code).then_some(code)
}

/// The human part of a relayer error body: Nest's `message` (a string, a list
/// of strings, or a zod validation object `{path: reason}`), else the body as
/// text. Untruncated (classification must see all of it).
fn relayer_message(body: &[u8]) -> String {
    use serde_json::Value;
    fn text(v: &Value) -> String {
        match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        }
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(o)) => match o.get("message") {
            Some(Value::Array(items)) => items.iter().map(text).collect::<Vec<_>>().join("; "),
            Some(Value::Object(fields)) => fields
                .iter()
                .map(|(k, v)| format!("{k}: {}", text(v)))
                .collect::<Vec<_>>()
                .join("; "),
            Some(m) => text(m),
            None => Value::Object(o).to_string(),
        },
        _ => String::from_utf8_lossy(body).into_owned(),
    }
}

/// `message` with control characters, Unicode format characters and line /
/// paragraph separators ([`is_hidden_control`]) replaced by spaces, at most
/// [`MAX_RELAYER_MESSAGE`] characters (an ellipsis marks a cut).
fn display_message(message: &str) -> String {
    let mut out: String = message
        .chars()
        .take(MAX_RELAYER_MESSAGE)
        .map(|c| if is_hidden_control(c) { ' ' } else { c })
        .collect();
    if message.chars().nth(MAX_RELAYER_MESSAGE).is_some() {
        out.push('…');
    }
    out
}

/// A character that controls or hides text instead of showing a glyph:
/// `Cc` (`char::is_control`), every `Cf` format character of Unicode 16
/// (soft hyphen, the Arabic / Syriac number and end-of-ayah marks, the
/// Mongolian vowel separator, zero-width space / non-joiner / joiner, the
/// LRM / RLM marks, the bidi embeddings, overrides and isolates, word joiner
/// and invisible operators, the BOM, the interlinear annotation controls,
/// and the Kaithi, Egyptian, shorthand, musical and tag format characters),
/// and the line / paragraph separators (`Zl`, `Zp`).
fn is_hidden_control(c: char) -> bool {
    c.is_control()
        || matches!(
            u32::from(c),
            0x00AD
                | 0x0600..=0x0605
                | 0x061C
                | 0x06DD
                | 0x070F
                | 0x0890..=0x0891
                | 0x08E2
                | 0x180E
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x2064
                | 0x2066..=0x206F
                | 0xFEFF
                | 0xFFF9..=0xFFFB
                | 0x110BD
                | 0x110CD
                | 0x13430..=0x1343F
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
                | 0xE0001
                | 0xE0020..=0xE007F
        )
}

// --- receipt -----------------------------------------------------------------------

/// `PrivacyPoolRelay.Relayed(asset, recipient, recipientAmount, feeRecipient,
/// fee, gasFunding)`, decoded from a receipt log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayEvent {
    /// The relay that emitted it.
    pub relay: AlloyAddress,
    pub asset: Address,
    pub recipient: Address,
    pub recipient_amount: U256,
    pub fee_recipient: Address,
    pub fee: U256,
    /// `msg.value` forwarded to the recipient.
    pub gas_funding: U256,
    /// Where the log is (when the receipt gives block number and log index).
    pub meta: Option<LogMeta>,
}

/// Decode `log` as a `Relayed` event emitted by `relay`; `None` for any other
/// log (other emitters, other events — including `RelayedBatch`, which
/// [`batch::decode_relay_batch_log`](super::batch::decode_relay_batch_log) reads).
pub fn decode_relay_log(log: &Log, relay: AlloyAddress) -> FlowResult<Option<RelayEvent>> {
    if log.address() != relay
        || log.topics().first() != Some(&IPrivacyPoolRelay::Relayed::SIGNATURE_HASH)
    {
        return Ok(None);
    }
    let e = log
        .log_decode::<IPrivacyPoolRelay::Relayed>()
        .map_err(|e| FlowError::Crate(crate::Error::Chain(format!("Relayed log decode: {e}"))))?
        .inner
        .data;
    let meta = match (log.block_number, log.log_index) {
        (Some(block), Some(log_index)) => Some(LogMeta {
            position: LogPosition { block, log_index },
            tx_hash: log.transaction_hash.map(|h| h.0).unwrap_or_default(),
            block_timestamp: log.block_timestamp,
        }),
        _ => None,
    };
    Ok(Some(RelayEvent {
        relay,
        asset: from_alloy_address(e._asset),
        recipient: from_alloy_address(e._recipient),
        recipient_amount: e._recipientAmount,
        fee_recipient: from_alloy_address(e._feeRecipient),
        fee: e._fee,
        gas_funding: e._gasFunding,
        meta,
    }))
}

/// Check a relayed withdrawal's receipt logs for its payout (withdraw-relay.md
/// §4.4 step 8, a Kao addition): exactly one `Relayed` from the relay
/// (`params.processor`) with `asset == token`, the routing's recipient,
/// `recipientAmount == amount`, `fee` and `gasFunding` equal to the routing's,
/// and `feeRecipient` equal to the routing's when that is non-zero (zero means
/// the submitter). `params` is what was proven (from [`validate_withdraw_quote`]).
///
/// Run it with the transact's own receipt check on the same receipt —
/// `transact::verify_spend` over `Syncer::decode_logs(receipt logs)` (every
/// nullifier, exactly the planned commitments); this one shows the money
/// reached the recipient. It takes the receipt's raw logs because the
/// `Relayed` log is the relay's, which `Syncer::decode_logs` (the
/// deployment's contracts only) does not decode. Removed logs are ignored.
///
/// The error convention is `verify_spend`'s: a receipt that is not the
/// expected payout (no or several `Relayed` logs from the relay, any field
/// differing) is [`FlowError::Invalid`] — mark nothing and let the next
/// verified scan decide; a `Relayed` log that does not decode is a
/// [`FlowError::Crate`] chain error.
pub fn verify_relayed(
    logs: &[Log],
    params: &TransactParams,
    token: Address,
    amount: u128,
) -> FlowResult<RelayEvent> {
    let relay = to_alloy_address(params.processor);
    let r = PayoutRouting::decode_strict(&params.data)
        .map_err(|e| FlowError::Invalid(format!("params.data is not a payout routing: {e}")))?;
    let mut found = Vec::new();
    for log in logs.iter().filter(|l| !l.removed) {
        if let Some(e) = decode_relay_log(log, relay)? {
            found.push(e);
        }
    }
    let e = match found.as_slice() {
        [e] => *e,
        _ => {
            return Err(FlowError::Invalid(format!(
                "the receipt has {} Relayed logs from {relay}, expected one",
                found.len()
            )))
        }
    };
    let mismatch = |what: &str, got: String, want: String| {
        FlowError::Invalid(format!(
            "the receipt's Relayed {what} is {got}, expected {want}"
        ))
    };
    if e.asset != token {
        return Err(mismatch(
            "asset",
            e.asset.to_checksum(),
            token.to_checksum(),
        ));
    }
    if e.recipient != r.recipient {
        return Err(mismatch(
            "recipient",
            e.recipient.to_checksum(),
            r.recipient.to_checksum(),
        ));
    }
    if e.recipient_amount != U256::from(amount) {
        return Err(mismatch(
            "recipientAmount",
            e.recipient_amount.to_string(),
            amount.to_string(),
        ));
    }
    if e.fee != U256::from(r.fee_amount) {
        return Err(mismatch("fee", e.fee.to_string(), r.fee_amount.to_string()));
    }
    if e.gas_funding != U256::from(r.native_gas) {
        return Err(mismatch(
            "gasFunding",
            e.gas_funding.to_string(),
            r.native_gas.to_string(),
        ));
    }
    if r.fee_recipient != Address::ZERO && e.fee_recipient != r.fee_recipient {
        return Err(mismatch(
            "feeRecipient",
            e.fee_recipient.to_checksum(),
            r.fee_recipient.to_checksum(),
        ));
    }
    Ok(e)
}
