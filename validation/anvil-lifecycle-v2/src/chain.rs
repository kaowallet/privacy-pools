//! The anvil connection: one HTTP provider holding every actor's key (the `from` of a request
//! picks the signer), sends that must succeed, and `eth_call` probes that must revert with a
//! named error.

use alloy::network::{EthereumWallet, TransactionBuilder};
use alloy::primitives::{Address, Bytes, B256, U256};
use alloy::providers::{DynProvider, Provider, ProviderBuilder};
use alloy::rpc::types::{Log, TransactionReceipt, TransactionRequest};
use anyhow::{anyhow, bail, Context, Result};

use crate::actors::Actor;
use crate::reverts::{self, Revert};

/// Gas limit for harness transactions (skips `eth_estimateGas`, so a tx that would revert is
/// still mined and its failed receipt reported, rather than failing in estimation).
pub const TX_GAS: u64 = 15_000_000;

/// The provider plus the signers it can send from.
#[derive(Clone)]
pub struct Chain {
    pub provider: DynProvider,
}

/// The outcome of an `eth_call`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallOutcome {
    Returned(Bytes),
    Reverted(Revert),
}

impl Chain {
    /// Connect to `rpc_url` with `actors` as local signers.
    pub fn connect(rpc_url: &str, actors: &[&Actor]) -> Result<Self> {
        let (first, rest) = actors
            .split_first()
            .ok_or_else(|| anyhow!("need at least one signer"))?;
        let mut wallet = EthereumWallet::from(first.signer.clone());
        for a in rest {
            wallet.register_signer(a.signer.clone());
        }
        let provider = ProviderBuilder::new()
            .wallet(wallet)
            .connect_http(rpc_url.parse().context("RPC_URL")?)
            .erased();
        Ok(Self { provider })
    }

    fn request(from: Address, to: Address, data: Bytes, value: U256) -> TransactionRequest {
        TransactionRequest::default()
            .with_from(from)
            .with_to(to)
            .with_input(data)
            .with_value(value)
    }

    /// Send a transaction and require a successful receipt.
    pub async fn send(
        &self,
        what: &str,
        from: &Actor,
        to: Address,
        data: impl Into<Bytes>,
        value: U256,
    ) -> Result<TransactionReceipt> {
        let tx = Self::request(from.address(), to, data.into(), value).with_gas_limit(TX_GAS);
        let receipt = self
            .provider
            .send_transaction(tx)
            .await
            .with_context(|| format!("{what}: send"))?
            .get_receipt()
            .await
            .with_context(|| format!("{what}: receipt"))?;
        if !receipt.status() {
            bail!("{what}: transaction {} reverted", receipt.transaction_hash);
        }
        Ok(receipt)
    }

    /// Send a transaction (gas limit [`TX_GAS`], so a reverting one is mined) and return its
    /// receipt whatever its status: a wallet resending a transaction that may already have
    /// landed.
    pub async fn send_unchecked(
        &self,
        what: &str,
        from: &Actor,
        to: Address,
        data: impl Into<Bytes>,
        value: U256,
    ) -> Result<TransactionReceipt> {
        let tx = Self::request(from.address(), to, data.into(), value).with_gas_limit(TX_GAS);
        self.provider
            .send_transaction(tx)
            .await
            .with_context(|| format!("{what}: send"))?
            .get_receipt()
            .await
            .with_context(|| format!("{what}: receipt"))
    }

    /// `eth_call` at `block` (latest when `None`): `Ok(None)` if it returns, `Ok(Some(data))`
    /// with the raw revert data if it reverts (for decoding with the crate's
    /// `gates::decode_revert` and the harness table side by side).
    pub async fn revert_data(
        &self,
        from: Address,
        to: Address,
        data: impl Into<Bytes>,
        value: U256,
        block: Option<u64>,
    ) -> Result<Option<Bytes>> {
        let tx = Self::request(from, to, data.into(), value).with_gas_limit(TX_GAS);
        let call = self.provider.call(tx);
        let call = match block {
            Some(b) => call.block(b.into()),
            None => call,
        };
        match call.await {
            Ok(_) => Ok(None),
            Err(e) => {
                let Some(payload) = e.as_error_resp() else {
                    bail!("eth_call failed: {e}");
                };
                match payload.as_revert_data() {
                    Some(data) => Ok(Some(data)),
                    None if payload.message.contains("revert") => Ok(Some(Bytes::new())),
                    None => bail!("eth_call failed: {e}"),
                }
            }
        }
    }

    /// `eth_call` at the latest block.
    pub async fn call(
        &self,
        from: Address,
        to: Address,
        data: impl Into<Bytes>,
        value: U256,
    ) -> Result<CallOutcome> {
        let tx = Self::request(from, to, data.into(), value).with_gas_limit(TX_GAS);
        match self.provider.call(tx).await {
            Ok(ret) => Ok(CallOutcome::Returned(ret)),
            Err(e) => {
                let Some(payload) = e.as_error_resp() else {
                    bail!("eth_call failed: {e}");
                };
                if let Some(data) = payload.as_revert_data() {
                    return Ok(CallOutcome::Reverted(reverts::decode(&data)));
                }
                if payload.message.contains("revert") {
                    return Ok(CallOutcome::Reverted(Revert::Empty));
                }
                bail!("eth_call failed: {e}")
            }
        }
    }

    /// Require `eth_call` to revert with the custom error `expected` (a name from
    /// [`reverts::ERRORS`]).
    pub async fn expect_revert(
        &self,
        what: &str,
        from: Address,
        to: Address,
        data: impl Into<Bytes>,
        value: U256,
        expected: &str,
    ) -> Result<()> {
        match self.call(from, to, data, value).await? {
            CallOutcome::Reverted(r) if r.name() == Some(expected) => {
                println!("  ✓ {what}: reverts {r}");
                Ok(())
            }
            CallOutcome::Reverted(r) => bail!("{what}: expected {expected}, reverted with {r}"),
            CallOutcome::Returned(_) => {
                bail!("{what}: expected {expected}, but the call succeeded")
            }
        }
    }

    /// Require `eth_call` to succeed.
    pub async fn expect_success(
        &self,
        what: &str,
        from: Address,
        to: Address,
        data: impl Into<Bytes>,
        value: U256,
    ) -> Result<Bytes> {
        match self.call(from, to, data, value).await? {
            CallOutcome::Returned(ret) => Ok(ret),
            CallOutcome::Reverted(r) => bail!("{what}: expected success, reverted with {r}"),
        }
    }

    /// ETH balance at the latest block.
    pub async fn balance(&self, a: Address) -> Result<U256> {
        Ok(self.provider.get_balance(a).await?)
    }

    /// Runtime code at the latest block (`eth_getCode`).
    pub async fn code(&self, a: Address) -> Result<Bytes> {
        Ok(self.provider.get_code_at(a).await?)
    }

    /// The latest block number.
    pub async fn head(&self) -> Result<u64> {
        Ok(self.provider.get_block_number().await?)
    }

    /// `eth_chainId`.
    pub async fn chain_id(&self) -> Result<u64> {
        Ok(self.provider.get_chain_id().await?)
    }

    /// The timestamp of `block`.
    pub async fn block_timestamp(&self, block: u64) -> Result<u64> {
        Ok(self
            .provider
            .get_block_by_number(block.into())
            .await?
            .ok_or_else(|| anyhow!("block {block} not found"))?
            .header
            .timestamp)
    }

    /// Advance anvil's clock by `secs` and mine a block at the new time.
    pub async fn increase_time(&self, secs: u64) -> Result<()> {
        let _: serde_json::Value = self
            .provider
            .raw_request("evm_increaseTime".into(), (secs,))
            .await?;
        let _: serde_json::Value = self
            .provider
            .raw_request("evm_mine".into(), serde_json::json!([]))
            .await?;
        Ok(())
    }
}

/// Gas paid by a receipt (`gasUsed · effectiveGasPrice`).
pub fn gas_cost(receipt: &TransactionReceipt) -> U256 {
    U256::from(receipt.gas_used) * U256::from(receipt.effective_gas_price)
}

/// A receipt's logs.
pub fn logs(receipt: &TransactionReceipt) -> &[Log] {
    receipt.inner.logs()
}

/// `(emitter, topic0)` of every log, in order: a transaction's on-chain footprint.
pub fn footprint(receipt: &TransactionReceipt) -> Vec<(Address, B256)> {
    logs(receipt)
        .iter()
        .map(|l| (l.address(), l.topics().first().copied().unwrap_or_default()))
        .collect()
}
