//! The harness as a v1.0.2 relayer (`packages/relayer/relayer/src`), byte for byte where the
//! wallet can see it, so the wallet half of the flow API is tested against what a real relayer
//! sends and accepts. No HTTP: each "endpoint" is a function from the request body to the
//! response body (and, for a relay, the transaction it broadcast).
//!
//! - `GET /v1/details/evm/{id}`: [`HarnessRelayer::details_body`] (`EvmDetailsService.chainDetails`);
//! - `POST /v1/quote/evm/{id}/receive` (`EvmQuoteService.quote(…, exact = true)`): the fee on
//!   top, `amountSent = amount + fee`, `amountReceived = amount`, `data =
//!   encodeWithdrawalFeeSplit(recipient, feeReceiver, fee, 0)`, a `RelayWithdrawalCommitment`
//!   EIP-712 signature by the relayer's signer under the domain `("Privacy Pools Relayer", "1",
//!   chainId, relay)` (`evm.chain.service.ts:85-117, 247-264`); bigints as decimal strings
//!   (`bigint-json.ts`), `expiration` a number of ms; key order as the relayer builds the object;
//! - `POST /v1/quote/evm/{id}/transfer` (`quoteTransfer`): `data =
//!   encodeTransferFeeSplit(feeReceiver)` = `(r, r, 0, 0)`, a `RelayTransferCommitment`
//!   signature (`amountReceived = feeAmount`), `processor` = the signer;
//! - `POST /v1/relay/evm/{id}/withdrawal` / `…/transfer` (`EvmRelayService.withdrawal` /
//!   `transfer`): the commitment signature must recover to the signer and be unexpired, the
//!   proof's `amountOut` must be the commitment's (`> 0`), `tokenIdOut` its asset, and its
//!   context `keccak256(abi.encode(TransactParams{processor, data}, noteData)) mod p` with the
//!   relayer's **own** processor (the relay contract for a withdrawal, its signer for a
//!   transfer) — recomputed here with alloy's ABI encoder, independently of the crate. The
//!   proof JSON is turned into calldata the way the SDK does it (hex strings, `pB` limbs
//!   swapped), the call is simulated (`eth_call` from the signer; a revert is answered with
//!   Nest's 400 envelope naming the custom error, as `failWrite` does), then broadcast from the
//!   signer. A success answers `{"txHash": …}`.

use std::time::{SystemTime, UNIX_EPOCH};

use alloy::primitives::{keccak256, Address as AlloyAddress, Bytes, Signature, B256, U256};
use alloy::rpc::types::TransactionReceipt;
use alloy::signers::SignerSync;
use alloy::sol;
use alloy::sol_types::{eip712_domain, sol_data, Eip712Domain, SolCall, SolStruct, SolType};
use anyhow::{anyhow, bail, ensure, Context, Result};
use privacy_pools::to_alloy_address;
use privacy_pools::v2::abi::{
    IPoolVault, IPrivacyPoolRelay, NoteData as AbiNoteData, PayoutRouting,
    TransactParams as AbiTransactParams, TransactProof,
};
use privacy_pools::v2::NATIVE_ASSET;
use serde_json::Value;

use crate::actors::Actor;
use crate::chain::{CallOutcome, Chain};
use crate::deployed::Deployed;
use crate::vk::BN254_SCALAR_MODULUS;

sol! {
    /// `RelayerCommitmentTypes.RelayWithdrawalCommitment` (evm.chain.service.ts:94-100).
    struct RelayWithdrawalCommitment {
        bytes data;
        address asset;
        uint256 expiration;
        uint256 amountSent;
        uint256 amountReceived;
    }
    /// `RelayerCommitmentTypes.RelayTransferCommitment` (evm.chain.service.ts:101-106).
    struct RelayTransferCommitment {
        bytes data;
        address asset;
        uint256 expiration;
        uint256 amountReceived;
    }
}

/// Quote lifetime (`quoteExpirationMs`, the relayer default of 60 s).
pub const QUOTE_EXPIRATION_MS: u64 = 60_000;

/// Wall-clock milliseconds (what both the relayer and the wallet compare expirations with).
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// What a relay endpoint answered.
pub struct RelayReply {
    pub status: u16,
    pub body: Vec<u8>,
    /// The broadcast transaction's receipt (only on a 200).
    pub receipt: Option<TransactionReceipt>,
}

/// The relayer: its signer EOA (the transfer processor, fee receiver and sender of every relay
/// transaction) and its `PrivacyPoolRelay` (the withdrawal processor).
pub struct HarnessRelayer {
    pub signer: Actor,
    pub relay: AlloyAddress,
    pub chain_id: u64,
    pub url: String,
}

fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn str_of<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("relayer: {key} is not a string"))
}

fn u256_of(v: &Value, key: &str) -> Result<U256> {
    let s = str_of(v, key)?;
    s.parse::<U256>()
        .map_err(|e| anyhow!("relayer: {key} {s:?}: {e}"))
}

fn bytes_of(v: &Value, key: &str) -> Result<Vec<u8>> {
    let s = str_of(v, key)?;
    hex::decode(s.strip_prefix("0x").context("relayer: hex without 0x")?)
        .with_context(|| format!("relayer: {key} is not hex"))
}

fn addr_of(v: &Value, key: &str) -> Result<AlloyAddress> {
    str_of(v, key)?
        .parse()
        .with_context(|| format!("relayer: {key} is not an address"))
}

fn num(v: &Value) -> Result<U256> {
    v.as_str()
        .context("relayer: proof number is not a string")?
        .parse::<U256>()
        .map_err(|e| anyhow!("relayer: proof number: {e}"))
}

/// Nest's error envelope for a 400, as `failWrite` words a simulation revert.
fn rejection(action: &str, function: &str, error: &str) -> Vec<u8> {
    serde_json::json!({
        "message": format!(
            "{action} failed: The contract function \"{function}\" reverted ({error})."
        ),
        "error": "Bad Request",
        "statusCode": 400
    })
    .to_string()
    .into_bytes()
}

impl HarnessRelayer {
    fn domain(&self) -> Eip712Domain {
        eip712_domain! {
            name: "Privacy Pools Relayer",
            version: "1",
            chain_id: self.chain_id,
            verifying_contract: self.relay,
        }
    }

    /// The fee receiver (`feeReceiverAddress`): the signer.
    pub fn fee_receiver(&self) -> AlloyAddress {
        self.signer.address()
    }

    /// `GET /v1/details/evm/{chainId}` (no relaySwaps, no yield wrappers).
    pub fn details_body(&self, d: &Deployed, flat_fee: u128) -> Vec<u8> {
        format!(
            concat!(
                r#"{{"id":{id},"name":"anvil","type":"evm","contracts":{{"entrypoint":"{ep}","#,
                r#""poolVault":"{pool}","relay":"{relay}"}},"swapsSupported":false,"#,
                r#""destinationCallsSupported":false,"assets":[{{"address":"{eth}","ticker":"ETH","#,
                r#""fixedFeeAmount":"{flat}"}},{{"address":"{musd}","ticker":"mUSD","feeBPS":"0"}}],"#,
                r#""relayerAddress":"{signer}","processors":[],"yield":[],"maxSwapValueWei":"0"}}"#
            ),
            id = self.chain_id,
            ep = d.entrypoint,
            pool = d.pool_vault,
            relay = self.relay,
            eth = to_alloy_address(NATIVE_ASSET),
            flat = flat_fee,
            musd = d.mock_erc20,
            signer = self.signer.address(),
        )
        .into_bytes()
    }

    /// `POST /v1/quote/evm/{id}/receive` with `commit: true`, pricing the withdrawal at `fee`
    /// (capped by `max_relay_fee` when non-zero, as `calculateFlatFee` does), with a gas top-up
    /// of `native_gas` wei when the request asks for `extraGas` (the fee receiver is then the
    /// signer, which fronts it: `resolveFeeReceiver`).
    pub fn quote_receive(
        &self,
        request: &str,
        fee: u128,
        native_gas: u128,
        max_relay_fee: U256,
        now_ms: u64,
    ) -> Result<Vec<u8>> {
        let req: Value = serde_json::from_str(request).context("relayer: quote request")?;
        let obj = req
            .as_object()
            .context("relayer: quote request is not an object")?;
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        ensure!(
            keys == ["amount", "asset", "commit", "extraGas", "recipient"],
            "relayer: withdrawal quote request keys {keys:?}"
        );
        ensure!(
            req["commit"] == Value::Bool(true),
            "relayer: commit is not true"
        );
        let extra_gas = req["extraGas"]
            .as_bool()
            .context("relayer: extraGas is not a bool")?;
        ensure!(
            extra_gas == (native_gas > 0),
            "relayer: extraGas {extra_gas} but a top-up of {native_gas} wei"
        );
        let asset = str_of(&req, "asset")?;
        let recipient = str_of(&req, "recipient")?;
        let recipient_addr: AlloyAddress = recipient.parse()?;
        let amount = u256_of(&req, "amount")?;
        let mut fee = U256::from(fee);
        if !max_relay_fee.is_zero() && fee > max_relay_fee {
            fee = max_relay_fee;
        }
        let amount_sent = amount + fee; // exact: the recipient receives `amount`
        let amount_received = amount_sent - fee;
        // encodeAbiParameters([PayoutRouting tuple], [...]) (fee_abi.ts), with alloy.
        let data = <PayoutRouting as SolType>::abi_encode(&PayoutRouting {
            recipient: recipient_addr,
            feeRecipient: self.fee_receiver(),
            feeAmount: fee,
            nativeGas: U256::from(native_gas),
        });
        let expiration = now_ms + QUOTE_EXPIRATION_MS;
        let commitment = RelayWithdrawalCommitment {
            data: data.clone().into(),
            asset: asset.parse()?,
            expiration: U256::from(expiration),
            amountSent: amount_sent,
            amountReceived: amount_received,
        };
        let sig = self
            .signer
            .signer
            .sign_hash_sync(&commitment.eip712_signing_hash(&self.domain()))?
            .as_bytes();
        Ok(format!(
            concat!(
                r#"{{"feeAmount":"{fee}","gasPrice":"1000000000","txCost":"650000","#,
                r#""processor":"{relay}","amountSent":"{sent}","amountReceived":"{recv}",{extra}"#,
                r#""feeCommitment":{{"feeAmount":"{fee}","asset":"{asset}","recipient":"{recipient}","#,
                r#""amountSent":"{sent}","amountReceived":"{recv}","data":"{data}","#,
                r#""expiration":{exp},"signedRelayerCommitment":"{sig}"}}}}"#
            ),
            fee = fee,
            relay = self.relay,
            sent = amount_sent,
            recv = amount_received,
            // `...extraGasDetail` (calculateTransactionCost) when extraGas.
            extra = if extra_gas {
                r#""extraGasTxCost":"21000","extraGasFundAmount":"500000000000000","#
            } else {
                ""
            },
            asset = asset,
            recipient = recipient,
            data = hex0x(&data),
            exp = expiration,
            sig = hex0x(&sig),
        )
        .into_bytes())
    }

    /// `POST /v1/quote/evm/{id}/transfer` with `commit: true`, at a flat `fee`.
    pub fn quote_transfer(&self, request: &str, fee: u128, now_ms: u64) -> Result<Vec<u8>> {
        let req: Value = serde_json::from_str(request).context("relayer: quote request")?;
        let obj = req
            .as_object()
            .context("relayer: quote request is not an object")?;
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        ensure!(
            keys == ["asset", "commit"],
            "relayer: transfer quote request keys {keys:?}"
        );
        ensure!(
            req["commit"] == Value::Bool(true),
            "relayer: commit is not true"
        );
        let asset = str_of(&req, "asset")?;
        let fr = self.fee_receiver();
        let data = <PayoutRouting as SolType>::abi_encode(&PayoutRouting {
            recipient: fr,
            feeRecipient: fr,
            feeAmount: U256::ZERO,
            nativeGas: U256::ZERO,
        });
        let expiration = now_ms + QUOTE_EXPIRATION_MS;
        let commitment = RelayTransferCommitment {
            data: data.clone().into(),
            asset: asset.parse()?,
            expiration: U256::from(expiration),
            amountReceived: U256::from(fee),
        };
        let sig = self
            .signer
            .signer
            .sign_hash_sync(&commitment.eip712_signing_hash(&self.domain()))?
            .as_bytes();
        Ok(format!(
            concat!(
                r#"{{"feeAmount":"{fee}","gasPrice":"1000000000","txCost":"700000","#,
                r#""processor":"{signer}","feeCommitment":{{"feeAmount":"{fee}","asset":"{asset}","#,
                r#""data":"{data}","expiration":{exp},"signedRelayerCommitment":"{sig}"}}}}"#
            ),
            fee = fee,
            signer = self.signer.address(),
            asset = asset,
            data = hex0x(&data),
            exp = expiration,
            sig = hex0x(&sig),
        )
        .into_bytes())
    }

    /// `POST /v1/relay/evm/{id}/withdrawal`.
    pub async fn relay_withdrawal(
        &self,
        chain: &Chain,
        body: &str,
        now_ms: u64,
    ) -> Result<RelayReply> {
        let req: Value = serde_json::from_str(body).context("relayer: relay body")?;
        let fc = &req["signedFeeCommitment"];
        let commitment = RelayWithdrawalCommitment {
            data: bytes_of(fc, "data")?.into(),
            asset: addr_of(fc, "asset")?,
            expiration: U256::from(fc["expiration"].as_u64().context("relayer: expiration")?),
            amountSent: u256_of(fc, "amountSent")?,
            amountReceived: u256_of(fc, "amountReceived")?,
        };
        self.check_signature(
            commitment.eip712_signing_hash(&self.domain()),
            &bytes_of(fc, "signedRelayerCommitment")?,
        )?;
        ensure!(
            commitment.expiration > U256::from(now_ms),
            "relayer: Fee commitment has expired"
        );
        let routing = PayoutRouting::abi_decode(&commitment.data)
            .map_err(|e| anyhow!("relayer: fee split: {e}"))?;
        ensure!(
            routing.feeAmount == u256_of(fc, "feeAmount")?,
            "relayer: routing fee differs from the commitment"
        );
        let (proof, n, m, note_data) = parse_relay_body(&req)?;
        let signals = flat_signals(&proof);
        ensure!(
            signals[n + m + 3] == commitment.amountSent && !commitment.amountSent.is_zero(),
            "relayer: amountOut is not the commitment's amountSent (or is 0)"
        );
        ensure!(
            signals[n + m + 4] == U256::from_be_slice(commitment.asset.as_slice()),
            "relayer: tokenIdOut is not the commitment's asset"
        );
        let params = AbiTransactParams {
            processor: self.relay,
            data: commitment.data.clone(),
        };
        ensure!(
            signals[n + m + 5] == context(&params, &note_data),
            "relayer: proof context is not bound to the relay and this commitment"
        );
        let calldata: Bytes = IPrivacyPoolRelay::relayCall {
            _proof: proof,
            _transactParams: params,
            _noteData: note_data,
        }
        .abi_encode()
        .into();
        self.submit(
            chain,
            "Relay",
            "relay",
            self.relay,
            calldata,
            routing.nativeGas,
        )
        .await
    }

    /// `POST /v1/relay/evm/{id}/transfer`: `PoolVault.transact` from the signer (the processor).
    pub async fn relay_transfer(
        &self,
        chain: &Chain,
        pool_vault: AlloyAddress,
        body: &str,
        now_ms: u64,
    ) -> Result<RelayReply> {
        let req: Value = serde_json::from_str(body).context("relayer: relay body")?;
        let fc = &req["signedFeeCommitment"];
        let fee = u256_of(fc, "feeAmount")?;
        let commitment = RelayTransferCommitment {
            data: bytes_of(fc, "data")?.into(),
            asset: addr_of(fc, "asset")?,
            expiration: U256::from(fc["expiration"].as_u64().context("relayer: expiration")?),
            amountReceived: fee,
        };
        self.check_signature(
            commitment.eip712_signing_hash(&self.domain()),
            &bytes_of(fc, "signedRelayerCommitment")?,
        )?;
        ensure!(
            commitment.expiration > U256::from(now_ms),
            "relayer: Fee commitment has expired"
        );
        let (proof, n, m, note_data) = parse_relay_body(&req)?;
        let signals = flat_signals(&proof);
        ensure!(
            signals[n + m + 3] == fee && !fee.is_zero(),
            "relayer: transfer amountOut must equal feeAmount != 0"
        );
        ensure!(
            signals[n + m + 4] == U256::from_be_slice(commitment.asset.as_slice()),
            "relayer: tokenIdOut is not the commitment's asset"
        );
        let params = AbiTransactParams {
            processor: self.signer.address(),
            data: commitment.data.clone(),
        };
        ensure!(
            signals[n + m + 5] == context(&params, &note_data),
            "relayer: proof context is not bound to the signer and this commitment"
        );
        let calldata: Bytes = IPoolVault::transactCall {
            _proof: proof,
            _transactParams: params,
            _noteData: note_data,
        }
        .abi_encode()
        .into();
        self.submit(
            chain,
            "PoolVault transact",
            "transact",
            pool_vault,
            calldata,
            U256::ZERO,
        )
        .await
    }

    fn check_signature(&self, hash: B256, sig: &[u8]) -> Result<()> {
        let recovered = Signature::from_raw(sig)?.recover_address_from_prehash(&hash)?;
        ensure!(
            recovered == self.signer.address(),
            "relayer: fee commitment couldn't be verified"
        );
        Ok(())
    }

    /// Simulate from the signer, answer 400 on a revert, else broadcast and answer the hash.
    async fn submit(
        &self,
        chain: &Chain,
        action: &str,
        function: &str,
        to: AlloyAddress,
        calldata: Bytes,
        value: U256,
    ) -> Result<RelayReply> {
        match chain
            .call(self.signer.address(), to, calldata.clone(), value)
            .await?
        {
            CallOutcome::Reverted(r) => {
                let name = r
                    .name()
                    .map(str::to_string)
                    .unwrap_or_else(|| r.to_string());
                return Ok(RelayReply {
                    status: 400,
                    body: rejection(action, function, &name),
                    receipt: None,
                });
            }
            CallOutcome::Returned(_) => {}
        }
        let receipt = chain
            .send(action, &self.signer, to, calldata, value)
            .await?;
        let body = format!(r#"{{"txHash":"{}"}}"#, receipt.transaction_hash).into_bytes();
        Ok(RelayReply {
            status: 200,
            body,
            receipt: Some(receipt),
        })
    }
}

/// The relay body's proof as the contract's `TransactProof` (snarkjs JSON: hex numbers; `pB`
/// limbs swapped for the pairing precompile, as the SDK's calldata builder does), its shape and
/// its note data.
fn parse_relay_body(req: &Value) -> Result<(TransactProof, usize, usize, Vec<AbiNoteData>)> {
    let n = req["inputNullifierNumber"]
        .as_u64()
        .context("relayer: inputNullifierNumber")? as usize;
    let m = req["outputCommitmentNumber"]
        .as_u64()
        .context("relayer: outputCommitmentNumber")? as usize;
    ensure!(
        (1..=5).contains(&n) && (1..=5).contains(&m),
        "relayer: no transact_{n}x{m}"
    );
    let p = &req["proof"];
    ensure!(
        p["protocol"] == "groth16" && p["curve"] == "bn128",
        "relayer: not a groth16/bn128 proof"
    );
    let a = &p["pi_a"];
    let b = &p["pi_b"];
    let c = &p["pi_c"];
    let flat: Vec<U256> = p["publicSignals"]
        .as_array()
        .context("relayer: publicSignals")?
        .iter()
        .map(num)
        .collect::<Result<_>>()?;
    ensure!(
        flat.len() == n + m + 6,
        "relayer: {} public signals for transact_{n}x{m}",
        flat.len()
    );
    let mut groups = vec![flat[..n].to_vec(), flat[n..n + m].to_vec()];
    groups.extend(flat[n + m..].iter().map(|&s| vec![s]));
    let proof = TransactProof {
        pA: [num(&a[0])?, num(&a[1])?],
        pB: [
            [num(&b[0][1])?, num(&b[0][0])?],
            [num(&b[1][1])?, num(&b[1][0])?],
        ],
        pC: [num(&c[0])?, num(&c[1])?],
        pubSignals: groups,
    };
    let note_data = req["noteData"]
        .as_array()
        .context("relayer: noteData")?
        .iter()
        .map(|nd| {
            let hint: [u8; 32] = bytes_of(nd, "hint")?
                .try_into()
                .map_err(|_| anyhow!("relayer: hint is not 32 bytes"))?;
            Ok(AbiNoteData {
                hint: hint.into(),
                data: bytes_of(nd, "data")?.into(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    if note_data.is_empty() || note_data.len() > m {
        bail!("relayer: {} note data for {m} outputs", note_data.len());
    }
    Ok((proof, n, m, note_data))
}

fn flat_signals(p: &TransactProof) -> Vec<U256> {
    p.pubSignals.iter().flatten().copied().collect()
}

/// `uint256(keccak256(abi.encode(_transactParams, _noteData))) % SNARK_SCALAR_FIELD`
/// (`PoolVault.sol:145-148`), with alloy's encoder.
fn context(params: &AbiTransactParams, note_data: &[AbiNoteData]) -> U256 {
    type Encoded = (AbiTransactParams, sol_data::Array<AbiNoteData>);
    let encoded = <Encoded as SolType>::abi_encode_params(&(params.clone(), note_data.to_vec()));
    U256::from_be_bytes(keccak256(encoded).0) % BN254_SCALAR_MODULUS
}
