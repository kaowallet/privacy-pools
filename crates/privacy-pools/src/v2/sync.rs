//! v2 chain sync over an alloy [`Provider`] (`onchain`).
//!
//! [`Syncer::scan`] reads the deployment's logs (one `eth_getLogs` filter for
//! all its contracts, chunked, a failing chunk bisected) and decodes them into
//! [`ChainLogs`]. Logs are untrusted; a sync that tolerates any log source is:
//!
//! 1. `head` from the **verifying** (helios) provider — not the log source,
//!    which could hold the wallet at an old block;
//! 2. `scan(log_source, from, head)`;
//! 3. `state_tree()` / `apply_state` and `keystore_tree()` (every event root
//!    checked), then [`Syncer::verify_trees`] at `head` over the verifying
//!    provider (the final roots are the contracts' current roots);
//! 4. `state_activity(&tree)`, then `discover` — notes and spends are taken
//!    only from operations whose leaves are in the verified tree.
//!
//! Withheld logs make step 3 fail; invented or altered ones make 3 or 4 fail.
//! What logs say outside the trees (`ChainLogs::viewing_key`, `auth_digest`)
//! stays unverified: read those on-chain here instead. `head` is not final —
//! after a reorg, `ChainLogs::truncate_from` the fork block and re-scan.
//!
//! Root validity on-chain, for building proofs: the state root must be among
//! the pool's last `rootHistorySize` (16) roots, the keystore root current or
//! superseded less than `keystoreRootLiveness` (1200 s) ago, and the ASP root
//! exactly `latestASPRoot()`.

use std::collections::HashMap;

use alloy::eips::{BlockId, BlockNumberOrTag};
use alloy::primitives::{Address, B256, U256};
use alloy::providers::Provider;
use alloy::rpc::types::{Filter, Log};
use alloy::sol_types::{SolError, SolEvent};

use super::abi::{AssetConfig, IASPRegistry, IEntrypoint, IKeystore, IPoolVault};
use super::events::{ChainEvent, ChainLogs, Event, LogMeta, LogPosition};
use super::trees::{KeystoreTree, StateTree};
use crate::error::{Error, Result};
use crate::field::Field;
use crate::onchain::{field_to_u256, from_alloy_address, u256_to_field};

/// A v2 deployment's contracts and the block to start scanning from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deployment {
    pub pool_vault: Address,
    pub entrypoint: Address,
    pub keystore: Address,
    pub asp_registry: Address,
    /// First block with any of the deployment's code (scan start).
    pub deploy_block: u64,
    /// The chain the contracts live on (EIP-712 domains, relayer routes).
    pub chain_id: u64,
}

impl Deployment {
    /// Sepolia, deployment v9 (the SDK's `DEPLOYMENTS[11155111]`).
    pub const SEPOLIA: Deployment = Deployment {
        pool_vault: alloy::primitives::address!("09b94d3127019298757A6ceeB7911922085f7C01"),
        entrypoint: alloy::primitives::address!("EB3e3961008952348445513e418ad6F43C23ca9a"),
        keystore: alloy::primitives::address!("6d264aCb9C3A7A3105c29470AfE2F5F1EC203C73"),
        asp_registry: alloy::primitives::address!("35D29EFDCf067599ab4A53cf40229477f0b1cA9c"),
        deploy_block: 10_932_354,
        chain_id: 11_155_111,
    };

    /// Read the keystore and ASP registry the pool actually uses (the source
    /// of truth — the Entrypoint has no `aspRegistry()`).
    pub async fn from_pool_vault<P: Provider>(
        provider: &P,
        pool_vault: Address,
        entrypoint: Address,
        deploy_block: u64,
    ) -> Result<Self> {
        let pool = IPoolVault::new(pool_vault, provider);
        Ok(Self {
            pool_vault,
            entrypoint,
            keystore: pool.keystore().call().await.map_err(chain("keystore"))?,
            asp_registry: pool
                .aspRegistry()
                .call()
                .await
                .map_err(chain("aspRegistry"))?,
            deploy_block,
            chain_id: provider
                .get_chain_id()
                .await
                .map_err(chain("eth_chainId"))?,
        })
    }
}

/// Scans and verifies one [`Deployment`].
#[derive(Clone, Debug)]
pub struct Syncer {
    pub deployment: Deployment,
    /// Blocks per `eth_getLogs` request (default 10 000, what most public RPCs
    /// accept). A failing request is split in half and retried, down to one
    /// block; rate limits are best retried below that, in the provider (alloy's
    /// `RetryBackoffLayer`).
    pub chunk_size: u64,
}

impl Syncer {
    pub fn new(deployment: Deployment) -> Self {
        Self {
            deployment,
            chunk_size: 10_000,
        }
    }

    /// Fetch and decode every v2 event of the deployment in `[from, to]` —
    /// scan again from `to + 1` to continue. Take `to` from the provider you
    /// verify with, and verify at it.
    ///
    /// State-tree events the source returns without `blockTimestamp` get it
    /// from that block's header (one `eth_getBlockByNumber` per such block):
    /// [`ChainLogs::state_activity`] needs it, and checks it against the
    /// leaves, so the header may come from the same untrusted source.
    pub async fn scan<P: Provider>(&self, provider: &P, from: u64, to: u64) -> Result<ChainLogs> {
        let d = &self.deployment;
        let topics: Vec<B256> = vec![
            IPoolVault::LeavesInserted::SIGNATURE_HASH,
            IPoolVault::Note::SIGNATURE_HASH,
            IPoolVault::Deposited::SIGNATURE_HASH,
            IPoolVault::Transacted::SIGNATURE_HASH,
            IPoolVault::Ragequit::SIGNATURE_HASH,
            IKeystore::LeafInserted::SIGNATURE_HASH,
            IKeystore::LeafUpdated::SIGNATURE_HASH,
            IKeystore::AuthPolicySet::SIGNATURE_HASH,
            IKeystore::AuthPolicyUpdated::SIGNATURE_HASH,
            IKeystore::ViewingKeySet::SIGNATURE_HASH,
            IKeystore::RootSuperseded::SIGNATURE_HASH,
            IASPRegistry::ASPRootUpdated::SIGNATURE_HASH,
        ];
        let base = Filter::new()
            .address(vec![d.pool_vault, d.keystore, d.asp_registry])
            .event_signature(topics);

        let step = self.chunk_size.max(1);
        let mut logs = ChainLogs::new();
        let mut timestamps: HashMap<u64, u64> = HashMap::new();
        // Chunks are made one at a time (no up-front list sized by the range);
        // `split` holds the halves of failed chunks, smallest range on top.
        let mut next = (from <= to).then_some(from);
        let mut split: Vec<(u64, u64)> = Vec::new();
        loop {
            let (s, e) = match split.pop() {
                Some(range) => range,
                None => {
                    let Some(s) = next else { break };
                    let e = s.saturating_add(step - 1).min(to);
                    next = e.checked_add(1).filter(|&n| n <= to);
                    (s, e)
                }
            };
            let filter = base.clone().from_block(s).to_block(e);
            match provider.get_logs(&filter).await {
                Ok(raw) => {
                    let mut decoded = self.decode_logs(&raw)?;
                    fill_timestamps(provider, &mut decoded, &mut timestamps).await?;
                    logs.extend(decoded);
                }
                // Range / result-size caps: split and retry the halves.
                Err(_) if s < e => {
                    let mid = s + (e - s) / 2;
                    split.push((mid + 1, e));
                    split.push((s, mid));
                }
                Err(err) => return Err(Error::Chain(format!("eth_getLogs {s}-{e}: {err}"))),
            }
        }
        Ok(logs)
    }

    /// Decode a batch of logs — `eth_getLogs` results, or a transaction
    /// receipt's logs (`receipt.inner.logs()`), e.g. for
    /// `flow::transact::verify_spend` — in order, keeping the deployment's
    /// tracked events ([`decode`](Self::decode)) and skipping `removed` logs
    /// (reorged out) and every other log. Fails on the first tracked log that
    /// does not decode, or one without a block number / log index.
    pub fn decode_logs(&self, logs: &[Log]) -> Result<Vec<ChainEvent>> {
        let mut events = Vec::with_capacity(logs.len());
        for log in logs.iter().filter(|l| !l.removed) {
            events.extend(self.decode(log)?);
        }
        Ok(events)
    }

    /// Decode one log of the deployment (`None` for events we don't track).
    /// A `removed` log is decoded like any other: skip those, or use
    /// [`decode_logs`](Self::decode_logs).
    pub fn decode(&self, log: &Log) -> Result<Option<ChainEvent>> {
        let d = &self.deployment;
        let (Some(topic), address) = (log.topics().first(), log.address()) else {
            return Ok(None);
        };
        let bad = |e: alloy::sol_types::Error| Error::Chain(format!("log decode: {e}"));
        let event = if address == d.pool_vault {
            match *topic {
                IPoolVault::LeavesInserted::SIGNATURE_HASH => {
                    let e = log
                        .log_decode::<IPoolVault::LeavesInserted>()
                        .map_err(bad)?
                        .inner
                        .data;
                    Event::LeavesInserted {
                        leaves: e._newLeaves.into_iter().map(u256_to_field).collect(),
                        root: u256_to_field(e._root),
                        start_index: to_u64(e._startIndex, "startIndex")?,
                    }
                }
                IPoolVault::Note::SIGNATURE_HASH => {
                    let e = log
                        .log_decode::<IPoolVault::Note>()
                        .map_err(bad)?
                        .inner
                        .data;
                    Event::Note {
                        hint: e.hint.0,
                        data: e.data.to_vec(),
                    }
                }
                IPoolVault::Deposited::SIGNATURE_HASH => {
                    let e = log
                        .log_decode::<IPoolVault::Deposited>()
                        .map_err(bad)?
                        .inner
                        .data;
                    Event::Deposited {
                        commitment: u256_to_field(e.outputCommitment),
                        asset: from_alloy_address(e.asset),
                        value: to_u128(e.depositedValue, "depositedValue")?,
                    }
                }
                IPoolVault::Transacted::SIGNATURE_HASH => {
                    let e = log
                        .log_decode::<IPoolVault::Transacted>()
                        .map_err(bad)?
                        .inner
                        .data;
                    Event::Transacted {
                        commitments: e.outputCommitments.into_iter().map(u256_to_field).collect(),
                        nullifiers: e.nullifierHashes.into_iter().map(u256_to_field).collect(),
                        asset: from_alloy_address(e.asset),
                        withdrawn: to_u128(e.withdrawnValue, "withdrawnValue")?,
                        caller: from_alloy_address(e.caller),
                    }
                }
                IPoolVault::Ragequit::SIGNATURE_HASH => {
                    let e = log
                        .log_decode::<IPoolVault::Ragequit>()
                        .map_err(bad)?
                        .inner
                        .data;
                    Event::Ragequit {
                        ragequitter: from_alloy_address(e.ragequitter),
                        asset: from_alloy_address(e.asset),
                        value: to_u128(e.value, "value")?,
                        commitment: u256_to_field(e.commitment),
                        nullifier: u256_to_field(e.nullifierHash),
                        label: u256_to_field(e.label),
                    }
                }
                _ => return Ok(None),
            }
        } else if address == d.keystore {
            match *topic {
                IKeystore::LeafInserted::SIGNATURE_HASH => {
                    let e = log
                        .log_decode::<IKeystore::LeafInserted>()
                        .map_err(bad)?
                        .inner
                        .data;
                    Event::KeystoreLeafInserted {
                        leaf: u256_to_field(e._newLeaf),
                        root: u256_to_field(e._root),
                        index: to_u64(e._leafIndex, "leafIndex")?,
                    }
                }
                IKeystore::LeafUpdated::SIGNATURE_HASH => {
                    let e = log
                        .log_decode::<IKeystore::LeafUpdated>()
                        .map_err(bad)?
                        .inner
                        .data;
                    Event::KeystoreLeafUpdated {
                        leaf: u256_to_field(e._newLeaf),
                        root: u256_to_field(e._root),
                        index: to_u64(e._leafIndex, "leafIndex")?,
                    }
                }
                IKeystore::AuthPolicySet::SIGNATURE_HASH => {
                    let e = log
                        .log_decode::<IKeystore::AuthPolicySet>()
                        .map_err(bad)?
                        .inner
                        .data;
                    Event::AuthPolicy {
                        account: from_alloy_address(e._account),
                        auth_digest: u256_to_field(e._authDigest),
                        nullifying_key_hash: Some(u256_to_field(e._nullifyingKeyHash)),
                    }
                }
                IKeystore::AuthPolicyUpdated::SIGNATURE_HASH => {
                    let e = log
                        .log_decode::<IKeystore::AuthPolicyUpdated>()
                        .map_err(bad)?
                        .inner
                        .data;
                    Event::AuthPolicy {
                        account: from_alloy_address(e._account),
                        auth_digest: u256_to_field(e._authDigest),
                        nullifying_key_hash: None,
                    }
                }
                IKeystore::RootSuperseded::SIGNATURE_HASH => {
                    let e = log
                        .log_decode::<IKeystore::RootSuperseded>()
                        .map_err(bad)?
                        .inner
                        .data;
                    Event::KeystoreRootSuperseded {
                        old_root: u256_to_field(e._oldRoot),
                        new_root: u256_to_field(e._newRoot),
                        valid_until: to_u64(e._oldRootValidUntil, "oldRootValidUntil")?,
                    }
                }
                IKeystore::ViewingKeySet::SIGNATURE_HASH => {
                    let e = log
                        .log_decode::<IKeystore::ViewingKeySet>()
                        .map_err(bad)?
                        .inner
                        .data;
                    Event::ViewingKeySet {
                        account: from_alloy_address(e._account),
                        viewing_key: e._newViewingKey.0,
                    }
                }
                _ => return Ok(None),
            }
        } else if address == d.asp_registry
            && *topic == IASPRegistry::ASPRootUpdated::SIGNATURE_HASH
        {
            let e = log
                .log_decode::<IASPRegistry::ASPRootUpdated>()
                .map_err(bad)?
                .inner
                .data;
            Event::AspRootUpdated {
                root: u256_to_field(e._root),
                ipfs_cid: e._ipfsCID.to_vec(),
            }
        } else {
            return Ok(None);
        };
        let (Some(block), Some(log_index)) = (log.block_number, log.log_index) else {
            return Err(Error::Chain(
                "log without block number / log index (pending?)".into(),
            ));
        };
        Ok(Some(ChainEvent {
            meta: LogMeta {
                position: LogPosition { block, log_index },
                tx_hash: log.transaction_hash.map(|h| h.0).unwrap_or_default(),
                block_timestamp: log.block_timestamp,
            },
            event,
        }))
    }

    // --- trust anchors ---------------------------------------------------------

    /// Check rebuilt trees against the chain at `block` (the scan's `to`): the
    /// state root must be the pool's current root and the keystore root the
    /// keystore's current root. An empty tree must match an empty contract.
    ///
    /// This proves the trees complete up to `block`, not that `block` is
    /// recent: pass the verifying provider and a `block` taken from it.
    pub async fn verify_trees<P: Provider>(
        &self,
        provider: &P,
        state: &StateTree,
        keystore: &KeystoreTree,
        block: u64,
    ) -> Result<()> {
        let at = Some(block);
        let onchain = self.current_state_root(provider, at).await?;
        if onchain != state.root() {
            return Err(Error::Chain(format!(
                "rebuilt state root {} is not the pool's current root {} at block {block}",
                show(state.root()),
                show(onchain)
            )));
        }
        let onchain = self.current_keystore_root(provider, at).await?;
        // `currentRoot()` is 0 while the keystore is empty.
        if onchain != keystore.root().unwrap_or(Field::ZERO) {
            return Err(Error::Chain(format!(
                "rebuilt keystore root {} is not the keystore's current root {} at block {block}",
                show(keystore.root()),
                onchain.to_decimal()
            )));
        }
        Ok(())
    }

    /// `PoolVault.roots(currentRootIndex())` at `block` (`None` before the
    /// first insert).
    pub async fn current_state_root<P: Provider>(
        &self,
        provider: &P,
        block: Option<u64>,
    ) -> Result<Option<Field>> {
        let pool = IPoolVault::new(self.deployment.pool_vault, provider);
        let index = pool
            .currentRootIndex()
            .block(at(block))
            .call()
            .await
            .map_err(chain("currentRootIndex"))?;
        let root = pool
            .roots(U256::from(index))
            .block(at(block))
            .call()
            .await
            .map_err(chain("roots"))?;
        Ok((!root.is_zero()).then(|| u256_to_field(root)))
    }

    /// `PoolVault.isKnownRoot(root)` — usable as a transact `stateRoot` now.
    pub async fn is_known_state_root<P: Provider>(
        &self,
        provider: &P,
        root: Field,
        block: Option<u64>,
    ) -> Result<bool> {
        IPoolVault::new(self.deployment.pool_vault, provider)
            .isKnownRoot(field_to_u256(root))
            .block(at(block))
            .call()
            .await
            .map_err(chain("PoolVault.isKnownRoot"))
    }

    /// `Keystore.currentRoot()`.
    pub async fn current_keystore_root<P: Provider>(
        &self,
        provider: &P,
        block: Option<u64>,
    ) -> Result<Field> {
        let root = IKeystore::new(self.deployment.keystore, provider)
            .currentRoot()
            .block(at(block))
            .call()
            .await
            .map_err(chain("Keystore.currentRoot"))?;
        Ok(u256_to_field(root))
    }

    /// `Keystore.isKnownRoot(root)` — current, or superseded within the
    /// liveness window.
    pub async fn is_known_keystore_root<P: Provider>(
        &self,
        provider: &P,
        root: Field,
        block: Option<u64>,
    ) -> Result<bool> {
        IKeystore::new(self.deployment.keystore, provider)
            .isKnownRoot(field_to_u256(root))
            .block(at(block))
            .call()
            .await
            .map_err(chain("Keystore.isKnownRoot"))
    }

    /// `ASPRegistry.latestASPRoot()` — the only ASP root a transact accepts.
    /// `None` while the registry is empty (the call reverts with
    /// `ASPRegistry_EmptyAssociationSet()`, recognised in every form a node
    /// reports a revert in — revert `data`, Nethermind's `"Reverted 0x…"`,
    /// or only in the message as helios answers); any other revert is an
    /// error. The flows' root gate (`Syncer::check_proof_roots`) reads the
    /// root through this too.
    pub async fn latest_asp_root<P: Provider>(
        &self,
        provider: &P,
        block: Option<u64>,
    ) -> Result<Option<Field>> {
        let registry = IASPRegistry::new(self.deployment.asp_registry, provider);
        match registry.latestASPRoot().block(at(block)).call().await {
            Ok(root) => Ok(Some(u256_to_field(root))),
            Err(e)
                if reverted_with(&e, IASPRegistry::ASPRegistry_EmptyAssociationSet::SELECTOR) =>
            {
                Ok(None)
            }
            Err(e) => Err(Error::Chain(format!("latestASPRoot: {e}"))),
        }
    }

    /// The latest association set as the registry publishes it,
    /// `(latestASPRoot(), latestIPFSCID())`, both read at **one** block:
    /// `block`, or the provider's head (`eth_blockNumber`) when `None`. Two
    /// separate "latest" reads can straddle an `updateASPRoot`, pairing root
    /// N with the CID of root N + 1; pinned, the CID's file is the leaf set of
    /// that root (check it with `flow::asp::parse_registry_cid`,
    /// `verify_ipfs_leaves`, then `AssociationSet::verify` against the root).
    /// `None` while the registry is empty (both calls revert
    /// `ASPRegistry_EmptyAssociationSet()`). Use the verifying provider.
    pub async fn latest_association_set<P: Provider>(
        &self,
        provider: &P,
        block: Option<u64>,
    ) -> Result<Option<(Field, Vec<u8>)>> {
        let block = match block {
            Some(b) => b,
            None => provider
                .get_block_number()
                .await
                .map_err(chain("eth_blockNumber"))?,
        };
        let Some(root) = self.latest_asp_root(provider, Some(block)).await? else {
            return Ok(None);
        };
        let cid = IASPRegistry::new(self.deployment.asp_registry, provider)
            .latestIPFSCID()
            .block(at(Some(block)))
            .call()
            .await
            .map_err(chain("latestIPFSCID"))?;
        Ok(Some((root, cid.to_vec())))
    }

    // --- reads -------------------------------------------------------------------

    /// `PoolVault.commitments(c)`: the commitment's insertion timestamp (its
    /// state leaf is `P(TAG, c, timestamp)`), `None` if never inserted.
    pub async fn commitment_timestamp<P: Provider>(
        &self,
        provider: &P,
        commitment: Field,
    ) -> Result<Option<u64>> {
        let ts = IPoolVault::new(self.deployment.pool_vault, provider)
            .commitments(field_to_u256(commitment))
            .call()
            .await
            .map_err(chain("commitments"))?;
        Ok((!ts.is_zero()).then(|| ts.saturating_to::<u64>()))
    }

    /// `PoolVault.spentNullifiers(n)`: when the nullifier was spent, if ever.
    pub async fn nullifier_spent_at<P: Provider>(
        &self,
        provider: &P,
        nullifier: Field,
    ) -> Result<Option<u64>> {
        let ts = IPoolVault::new(self.deployment.pool_vault, provider)
            .spentNullifiers(field_to_u256(nullifier))
            .call()
            .await
            .map_err(chain("spentNullifiers"))?;
        Ok((!ts.is_zero()).then(|| ts.saturating_to::<u64>()))
    }

    /// `Keystore.nullifyingKeys(account)`: the registered nullifying-key hash,
    /// `None` if the account is not registered.
    pub async fn nullifying_key_hash<P: Provider>(
        &self,
        provider: &P,
        account: Address,
    ) -> Result<Option<Field>> {
        let h = IKeystore::new(self.deployment.keystore, provider)
            .nullifyingKeys(account)
            .call()
            .await
            .map_err(chain("nullifyingKeys"))?;
        Ok((!h.is_zero()).then(|| u256_to_field(h)))
    }

    /// `Keystore.viewingKeys(account)`: the X25519 viewing public key to
    /// encrypt notes to, `None` if unset.
    pub async fn viewing_key<P: Provider>(
        &self,
        provider: &P,
        account: Address,
    ) -> Result<Option<[u8; 32]>> {
        let k = IKeystore::new(self.deployment.keystore, provider)
            .viewingKeys(account)
            .call()
            .await
            .map_err(chain("viewingKeys"))?;
        Ok((k != B256::ZERO).then_some(k.0))
    }

    /// `Entrypoint.assets(asset)`: whether deposits are enabled, the minimum,
    /// the vetting fee (bps, charged on top) and the relay fee cap. For a
    /// deposit, read it again right before signing (the Entrypoint checks
    /// `msg.value` / the allowance exactly; see
    /// `flow::deposit::PreparedDeposit::refresh_cost`).
    pub async fn asset_config<P: Provider>(
        &self,
        provider: &P,
        asset: Address,
    ) -> Result<AssetConfig> {
        IEntrypoint::new(self.deployment.entrypoint, provider)
            .assets(asset)
            .call()
            .await
            .map_err(chain("Entrypoint.assets"))
    }
}

/// Give state-tree events without a `blockTimestamp` their block's header
/// timestamp.
async fn fill_timestamps<P: Provider>(
    provider: &P,
    events: &mut [ChainEvent],
    cache: &mut HashMap<u64, u64>,
) -> Result<()> {
    for e in events.iter_mut() {
        let state_event = matches!(
            e.event,
            Event::LeavesInserted { .. }
                | Event::Deposited { .. }
                | Event::Transacted { .. }
                | Event::Ragequit { .. }
        );
        if !state_event || e.meta.block_timestamp.is_some() {
            continue;
        }
        let block = e.meta.position.block;
        let ts = match cache.get(&block) {
            Some(&ts) => ts,
            None => {
                let header = provider
                    .get_block_by_number(BlockNumberOrTag::Number(block))
                    .await
                    .map_err(chain("eth_getBlockByNumber"))?
                    .ok_or_else(|| Error::Chain(format!("block {block} not found")))?
                    .header;
                cache.insert(block, header.timestamp);
                header.timestamp
            }
        };
        e.meta.block_timestamp = Some(ts);
    }
    Ok(())
}

fn show(root: Option<Field>) -> String {
    root.map(|r| r.to_decimal())
        .unwrap_or_else(|| "(empty)".into())
}

/// Whether a call failed with exactly the argument-free custom error
/// `selector`, in every form a node reports a revert — the forms
/// `flow::gates::revert_from_rpc_error` reads, so the two never disagree:
///
/// - `data` reads `"Reverted 0x…"` (Nethermind / OpenEthereum);
/// - the message mentions "revert" (any case) and `data` holds the revert
///   data: a hex string (`0x` optional), or the first one inside an object
///   (geth, reth, anvil, most gateways);
/// - the message mentions "revert" and there is no `data`: the payload after
///   `"reverted:"` in the message (helios: `{code: 1, message: "execution
///   reverted: b89692d7"}`), as hex (`0x` optional) or, for a selector that
///   is valid UTF-8, as its own bytes (see
///   `flow::gates::revert_from_rpc_message`).
///
/// Strict like `flow::gates::decode_revert`: the revert data must be the four
/// selector bytes and nothing else.
fn reverted_with(error: &alloy::contract::Error, selector: [u8; 4]) -> bool {
    use serde_json::Value;
    fn hex_bytes(s: &str) -> Option<Vec<u8>> {
        hex::decode(s.strip_prefix("0x").unwrap_or(s)).ok()
    }
    fn spelunk(value: &Value) -> Option<Vec<u8>> {
        match value {
            Value::String(s) => hex_bytes(s),
            Value::Object(o) => o.values().find_map(spelunk),
            _ => None,
        }
    }
    let alloy::contract::Error::TransportError(e) = error else {
        return false;
    };
    let Some(payload) = e.as_error_resp() else {
        return false;
    };
    let data: Option<Value> = payload
        .data
        .as_ref()
        .and_then(|raw| serde_json::from_str(raw.get()).ok());
    if let Some(rest) = data
        .as_ref()
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("Reverted "))
    {
        return hex_bytes(rest).is_some_and(|d| d == selector);
    }
    // ASCII lowercasing keeps byte offsets, and the markers are ASCII.
    let lower = payload.message.to_ascii_lowercase();
    if !lower.contains("revert") {
        return false;
    }
    match &data {
        None | Some(Value::Null) => {
            const MARKER: &str = "reverted:";
            let Some(at) = lower.find(MARKER) else {
                return false;
            };
            let rest = &payload.message[at + MARKER.len()..];
            let payload = rest.strip_prefix(' ').unwrap_or(rest);
            hex_bytes(payload).is_some_and(|d| d == selector) || payload.as_bytes() == selector
        }
        Some(value) => spelunk(value).is_some_and(|d| d == selector),
    }
}

fn at(block: Option<u64>) -> BlockId {
    block.map(BlockId::number).unwrap_or_else(BlockId::latest)
}

fn chain<E: std::fmt::Display>(what: &'static str) -> impl Fn(E) -> Error {
    move |e| Error::Chain(format!("{what}: {e}"))
}

fn to_u64(x: U256, what: &str) -> Result<u64> {
    u64::try_from(x).map_err(|_| Error::Chain(format!("{what} {x} overflows u64")))
}

fn to_u128(x: U256, what: &str) -> Result<u128> {
    u128::try_from(x).map_err(|_| Error::Chain(format!("{what} {x} overflows u128")))
}
