//! The `v2::flow` scenarios of critique §4.3, end to end through the crate's **public flow API**
//! (plans, `TxRequest`s, typed `FlowError`s), on the stack the pre-flow lifecycle leaves behind.
//!
//! The wallet side ([`wallet::Wallet`]) only does what Kao does: derive keys (R-a), keep note
//! records from verified scans, journal every operation before broadcasting it, preflight its
//! own transactions with `Syncer::preflight`, prove with a `CircuitStore`
//! ([`FlowProver`](crate::proving::FlowProver)), and act on the flow API's verdicts. The harness
//! plays everyone else: the ASP postman ([`MockAsp`](super::asp::MockAsp), serving its leaves as
//! the ASP's HTTP body), the relayer ([`relayer::HarnessRelayer`]), the pool's admin (pause,
//! asset fee). Every scenario checks the crate's outputs against the chain: receipts (exact log
//! footprint and fields), balances, roots and the contracts' own storage.
//!
//! Actors (anvil dev accounts): 7 `kao` (the wallet under test), 8 `dave` (transfer recipient,
//! his own keys), 9 `payee` (relayed-withdrawal recipient, never sends), 2 the relayer's signer
//! (also the fee receiver), 0 the deployer (postman, pauser, entrypoint manager), plus
//! `processor`, a fresh throwaway key (not an anvil dev account) funded only to submit Kao's
//! self-merge (critique W-c). Account 6 stays unregistered for the review_a7_07 self-test.
//!
//! Every expected revert ([`Flow::expect_revert`]) is decoded six ways that must agree: the
//! crate's `Syncer::preflight`, `gates::decode_revert` of the raw data, the harness's own selector
//! table, `gates::revert_from_rpc_error` of the node's `eth_estimateGas` error,
//! `gates::revert_from_contract_error` of an alloy contract call, and
//! `gates::revert_from_rpc_message` of the revert rendered the way helios renders it. Every
//! association set is fetched through `AspService::leaves_url` and, once the flow scenarios have
//! published one with a real CIDv1 ([`Flow::publish`]), also through the IPFS path
//! (`latestIPFSCID` → `parse_registry_cid` → `verify_ipfs_leaves`).
//!
//! | # | scenario | flow API | on-chain footprint asserted |
//! |---|---|---|---|
//! | 4 | gates | `Syncer::{verifier_accepts_bundled_keys (×27), check_verifier, paused, params, keystore_supports_relayed_registration, keystore_eip712_domain_ok, refresh_deployment, relay_contract_info}`, `check_relay_contract`; `ceremony_vkey`, `vkey_constants`, `vkey_constants_in_code`, `code_has_selector`, `DeploymentParams::{state_capacity, state_tree_has_room}` | every verifier embeds its ceremony vkey (1054 constants = the harness's own parse); the keystore implementation dispatches `setAuthPolicyWithSig`, the relay only calls it; deployment parameters |
//! | 1 | registration | `check_signature_reproducible`, `keystore_status` + `confirm_keystore_status` = `Unregistered`, `viewing_key_status` = `Unset`, `check_registration_capacity`, `plan_registration` | `setAuthPolicy` then `setViewingKey` in the next block, then `Registered{0}` + `Matches`; `ForeignKeys` for another family on the same address |
//! | 2, 10 | deposits | `validate_deposit`, `DepositEntropy`, `prepare_deposit`, `refresh_cost`, `approvals` / `plan_approvals` (`[]`, `[x]`, `[0,x]`), `Syncer::erc20_allowance`, `PreparedDeposit::tx`, `match_deposit`, journal `Deposit` | exact log sequence, `|data| = 164+k`, ASP ciphertext `330+digits`, fee on top, allowance consumed; resend → `CommitmentAlreadyUsed` → `reconcile` = `Landed` |
//! | 3 | ASP + statuses | `parse_leaves`, `AssociationSet::verify`, `merge_discovered`, `apply_activity`, `refresh_statuses`, `spendable`, `balances` | root == `latestASPRoot`; statuses `Active` / `Pending` |
//! | 5, 10 | direct withdraw | `select_inputs`, `plan_transact` (1x1), `transact_note_data`, `direct_params`, `transact_inputs`, `check_proof_roots`, `transact_tx`, `verify_spend`, journal `Transact` + `locked` | one 196-byte `Note`, routing `(eoa, eoa, 0, 0)`, leaves, ETH paid; resend → reconcile `Landed`; stale ASP root → `AspRootStale` |
//! | 6 | relayed withdraw | `relayer_info`, `withdraw_quote_request`, `WithdrawQuote::parse`, `validate_withdraw_quote`, `withdrawal_body`, `RelayResponse::from_http`, `relay_rejection`, `verify_relayed` | `processor = relay`, `Relayed(recipient, amount, fee)`, recipient and relayer balances |
//! | 6b | relayed token withdraw + `extraGas` | as 6, `WithdrawIntent{extra_gas: true}` (native-gas bound), on the 30 mUSD note received from Dave | `Transfer(pool → relay)`, `Transfer(relay → payee)`, `Transfer(relay → relayer)`, `Relayed(gasFunding = nativeGas)`; payee +20 mUSD and +0.0005 ETH |
//! | 7 | relayed transfer (1x2) | `validate_transfer_quote`, `RecipientSlots::Address`, `Delivery::Discoverable`, `transfer_body`, recipient `discover` | `transact_1x2`, `processor` = relayer EOA, `amountOut = fee` paid in mUSD to it |
//! | 7b | self-submitted transfer | Dave spends his received note: `RecipientSlots::Address{kao}`, `direct_params(dave)`, `transact_tx` | `transact_1x2`, `amountOut = 0`, `Transacted.asset = 0x0`, no token moves; Kao discovers the note |
//! | 8 | rotation, then spend | `rotation_tx`, journal `Rotation` → `Rotated`, `keystore_status` = `Registered{1}`, `keystore_root_valid` | `RootSuperseded`, `LeafUpdated`, `AuthPolicyUpdated`; old keys refused (`NotRegistered`), spend with the rotated keys lands |
//! | 9 | ragequit while paused | `Syncer::paused`, `Revert::flow_error` = `Paused`, `ragequit_eligibility`, `prepare_ragequit`, `PreparedRagequit::{tx, match_receipt}`, journal `Ragequit`, `ExitPending` → `Exited` | ragequit lands while transact / deposit revert `EnforcedPause`; mUSD returned |
//! | — | reorg recovery | `Syncer::verify_trees` (refuses the orphaned trees), `ChainLogs::{extend, truncate_from}`, `notes::{rewind, readmit, is_anchored}`, `reconcile` = `NotSeen`, `check_proof_roots`, rebroadcast | a landed withdraw's block replaced (`evm_snapshot` / `evm_revert` / `evm_mine`); the same tx lands again, the change readmitted with its new timestamp |
//! | — | ASP revocation | `refresh_statuses` with a set lacking a label, `balances().rejected`, `spendable`, `ragequit_eligibility`, `transact_inputs` → `LabelNotApproved` | statuses `Rejected` → `Active` against two published roots |
//! | 8b | rotation race, resend, viewing key off / on | `rotation_tx`, `update_auth_policy_tx` (rebuild), journal `Rotation` (`NotSeen` → `Rotated`), `Revert::{flow_error, may_have_landed}`, `disable_viewing_key_tx`, `viewing_key_status`, `plan_registration` (`Registered` + `Unset`), `prepare_deposit_for` / `Delivery::Discoverable` refusals | Dave's rotation built before Kao's (his LeanIMT sibling) lands reverts `WrongSiblingNodes`; the rebuilt one lands (`LeafUpdated` at his index); resent → `LeafDoesNotExist`; `ViewingKeySet(dave, k, 0)` then `(dave, 0, k)` |
//! | 2b | deposit for another account | `AspService::{new, with_public_key, pinned_public_key}`, `validate_deposit` (fee rounding), `prepare_deposit_for`, `plan_approvals` (`[0,x]`), `match_deposit`, recipient `discover`, `ragequit_eligibility`, `prepare_ragequit`, `PreparedRagequit::match_receipt`, `match_ragequit` | 12.345679 mUSD at 100 bps: the token pull = value + floor fee, `Entrypoint.Deposited(depositor kao, fee 123456)`; only Dave finds it; Kao's ragequit reverts `InvalidOwnerAddress`; Dave's lands, his EOA +value |
//! | 11 | consolidation (W-b, W-c) | merge = `plan_transact(notes, 0, fee, Transfer, None)`, `require_zkey(2x1)`, `validate_transfer_quote`, `transfer_body(…, 2, 1)`, `Revert::flow_error_for`; self transfer (`RecipientSlots::Address{self}`, `Delivery::Discoverable`), then a self-submitted merge by a fresh EOA (`direct_params(processor)`) | relayed: `transact_2x1`, `processor` = relayer EOA, `amountOut = fee` to it; a forged proof → `InvalidTransactProof` → `VerifierKeyMismatch(2x1)`; self: `Transacted(asset 0x0, withdrawn 0, caller = the fresh EOA)`, no ETH moves |
//!
//! Not covered here (no `v2::flow` API yet, or out of stage-4 scope): batch `relayBatch`,
//! `registerAndRelay`, payment requests ([`BACKLOG`]).

pub mod account;
mod asp_gates;
mod consolidation;
pub mod deposit;
mod exit;
pub mod relayer;
mod reorg;
pub mod spend;
pub mod wallet;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use alloy::network::TransactionBuilder;
use alloy::primitives::{keccak256, Bytes, U256};
use alloy::providers::Provider;
use alloy::rpc::types::{TransactionReceipt, TransactionRequest};
use alloy::signers::local::PrivateKeySigner;
use alloy::sol_types::{SolCall, SolEvent};
use anyhow::{anyhow, bail, Result};
use privacy_pools::v2::abi::IASPRegistry;
use privacy_pools::v2::flow::asp::{self as flow_asp, AspService, AssociationSet};
use privacy_pools::v2::flow::deposit::PreparedDeposit;
use privacy_pools::v2::flow::gates::{self, Revert};
use privacy_pools::v2::flow::TxRequest;
use privacy_pools::v2::{ChainEvent, SealEntropy};
use privacy_pools::{field_to_u256, Field};
use sha2::{Digest, Sha256};

use super::{Ctx, Synced};
use crate::actors::Actor;
use crate::chain::{self, footprint, Chain};
use crate::checks::IHarnessAdmin;
use crate::proving::FlowProver;
use relayer::HarnessRelayer;
use wallet::Wallet;

static CHECKS: AtomicUsize = AtomicUsize::new(0);

/// Count one passed assertion.
pub(crate) fn count() {
    CHECKS.fetch_add(1, Ordering::Relaxed);
}

/// Assertions passed so far by the flow scenarios.
pub fn checks() -> usize {
    CHECKS.load(Ordering::Relaxed)
}

/// `ensure!` that counts the assertion.
macro_rules! check {
    ($cond:expr, $($arg:tt)+) => {{
        if !($cond) {
            ::anyhow::bail!($($arg)+);
        }
        $crate::lifecycle::flow_api::count();
    }};
}
pub(crate) use check;

/// Critique §4.3 rows this harness does not run, and why.
pub const BACKLOG: &[(&str, &str)] = &[
    ("Batch (relayBatch)", "out of stage-4 scope (no flow API)"),
    (
        "registerAndRelay",
        "out of stage-4 scope (no flow API; abi binding only)",
    ),
    (
        "Payment-request round trip",
        "no flow API yet (critique W-e)",
    ),
];

/// The mock ASP's base URL (`AspService` builds the leaves URL from it; the harness answers only
/// that exact URL). Loopback `http` is the only plain-http base `AspService` accepts.
pub const ASP_BASE_URL: &str = "http://127.0.0.1:3000/";

/// The mock IPFS gateway the wallet fetches `{gateway}/{cid}` from.
pub const IPFS_GATEWAY: &str = "http://127.0.0.1:8080/ipfs/";

/// ETH has 18 decimals.
pub const ETH: u128 = 1_000_000_000_000_000_000;
/// mUSD has 6 decimals.
pub const MUSD: u128 = 1_000_000;

/// Fresh OS randomness (the wallet's RNG).
pub fn entropy<const N: usize>() -> [u8; N] {
    super::ops::entropy()
}

/// Fresh sealing randomness.
pub fn seal_entropy() -> SealEntropy {
    super::ops::seal_entropy()
}

/// One of Kao's deposits, as prepared and sent.
pub struct FlowDeposit {
    pub name: &'static str,
    pub prepared: PreparedDeposit,
    /// The `LabelRegistered` ciphertext from its receipt (what the ASP reads).
    pub ciphertext: Bytes,
    pub block: u64,
}

/// Everything the flow scenarios share.
pub struct Flow {
    /// `ctx.chain` (shared provider) holding every actor's key, the flow actors' included.
    pub chain: Chain,
    pub prover: FlowProver,
    pub kao: Wallet,
    pub dave: Wallet,
    pub payee: Actor,
    /// A fresh EOA (not an anvil dev account, funded when first used) that submits Kao's
    /// self-consolidation: critique W-c, the processor need not be the note owner.
    pub processor: Actor,
    pub relayer: HarnessRelayer,
    /// Kao's deposits, in order: N1 (ETH), E1, E2, E3 (mUSD).
    pub deposits: Vec<FlowDeposit>,
    /// The mock IPFS gateway: every association set the harness published, by CID text (the
    /// file is `{"leaves": [...]}`, the same bytes the ASP serves over HTTP).
    pub gateway: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl Flow {
    /// Derive the flow actors' keys and replace `ctx.chain` with one provider holding every
    /// signer: the deployer and the relayer send through both the pre-flow helpers and the flow
    /// scenarios, and alloy's nonce filler caches per provider, so two providers holding one key
    /// would race each other's nonces.
    fn new(ctx: &mut Ctx) -> Result<Self> {
        let kao = Wallet::derive(Actor::anvil("kao", 7)?)?;
        let dave = Wallet::derive(Actor::anvil("dave", 8)?)?;
        let payee = Actor::anvil("payee", 9)?;
        let processor = Actor {
            name: "processor",
            signer: PrivateKeySigner::from_bytes(&keccak256(
                "anvil-lifecycle-v2: W-c processor (throwaway)",
            ))?,
        };
        ctx.chain = Chain::connect(
            &ctx.rpc_url,
            &[
                &ctx.deployer,
                &ctx.alice,
                &ctx.relayer,
                &ctx.recipient,
                &ctx.bob,
                &kao.actor,
                &dave.actor,
                &payee,
                &processor,
            ],
        )?;
        Ok(Self {
            chain: ctx.chain.clone(),
            prover: FlowProver::open()?,
            relayer: HarnessRelayer {
                signer: ctx.relayer.clone(),
                relay: ctx.deployed.relay,
                chain_id: ctx.deployed.chain_id,
                url: "http://localhost:8546".into(),
            },
            kao,
            dave,
            payee,
            processor,
            deposits: Vec::new(),
            gateway: Mutex::new(BTreeMap::new()),
        })
    }

    /// The wallet's send path: `Syncer::preflight` from the sender must not revert (the only way
    /// to catch a doomed self-sent transaction before it publishes its calldata), then sign and
    /// send. Requires a successful receipt.
    pub async fn send_tx(
        &self,
        ctx: &Ctx,
        what: &str,
        from: &Actor,
        tx: &TxRequest,
    ) -> Result<TransactionReceipt> {
        if let Some(r) = ctx
            .syncer
            .preflight(&self.chain.provider, from.address(), tx)
            .await?
        {
            bail!("{what}: preflight reverts {r}");
        }
        count();
        self.chain
            .send(what, from, tx.to, tx.data.clone(), tx.value)
            .await
    }

    /// Require `tx` from `from` to revert with the custom error `name`, decoded six ways that
    /// must agree: the crate's `Syncer::preflight` (from the RPC error), the crate's
    /// `gates::decode_revert` of the raw revert data, the harness's own selector table,
    /// `gates::revert_from_rpc_error` of the node's `eth_estimateGas` error (what a send's gas
    /// filler hits), `gates::revert_from_contract_error` of an alloy contract call, and
    /// `gates::revert_from_rpc_message` of the same revert rendered as helios renders it (no
    /// `data`; `"execution reverted: <payload>"`, the payload the error's bytes as text when they
    /// are UTF-8, else bare hex).
    pub async fn expect_revert(
        &self,
        ctx: &Ctx,
        what: &str,
        from: &Actor,
        tx: &TxRequest,
        name: &str,
    ) -> Result<Revert> {
        let via_preflight = ctx
            .syncer
            .preflight(&self.chain.provider, from.address(), tx)
            .await?
            .ok_or_else(|| anyhow!("{what}: expected {name}, but the preflight passed"))?;
        let raw = self
            .chain
            .revert_data(from.address(), tx.to, tx.data.clone(), tx.value, None)
            .await?
            .ok_or_else(|| anyhow!("{what}: expected {name}, but eth_call returned"))?;
        let decoded = gates::decode_revert(&raw);
        check!(
            decoded == via_preflight,
            "{what}: decode_revert {decoded:?} != preflight {via_preflight:?}"
        );
        check!(
            via_preflight.name() == Some(name),
            "{what}: expected {name}, reverted {via_preflight}"
        );
        check!(
            crate::reverts::decode(&raw).name() == Some(name),
            "{what}: the harness's table decodes {} differently",
            hex::encode(&raw)
        );
        let request = TransactionRequest::default()
            .with_from(from.address())
            .with_to(tx.to)
            .with_input(tx.data.clone())
            .with_value(tx.value);
        let via_estimate = match self.chain.provider.estimate_gas(request).await {
            Ok(gas) => bail!("{what}: eth_estimateGas returned {gas}"),
            Err(e) => gates::revert_from_rpc_error(&e),
        };
        check!(
            via_estimate.as_ref() == Some(&via_preflight),
            "{what}: revert_from_rpc_error(eth_estimateGas) {via_estimate:?} != {via_preflight:?}"
        );
        let call = alloy::contract::CallBuilder::new_raw(&self.chain.provider, tx.data.clone())
            .from(from.address())
            .to(tx.to)
            .value(tx.value);
        let via_contract = match call.call().await {
            Ok(_) => bail!("{what}: the contract call returned"),
            Err(e) => gates::revert_from_contract_error(&e),
        };
        check!(
            via_contract.as_ref() == Some(&via_preflight),
            "{what}: revert_from_contract_error {via_contract:?} != {via_preflight:?}"
        );
        let payload = match std::str::from_utf8(&raw) {
            Ok(text) => text.to_string(),
            Err(_) => hex::encode(&raw),
        };
        let via_message = gates::revert_from_rpc_message(&format!("execution reverted: {payload}"));
        check!(
            via_message == via_preflight,
            "{what}: revert_from_rpc_message (helios form) {via_message:?} != {via_preflight:?}"
        );
        println!("  ✓ {what}: reverts {name}");
        Ok(via_preflight)
    }

    /// A receipt's logs decoded with the crate's `Syncer::decode` (foreign emitters dropped).
    pub fn events(ctx: &Ctx, receipt: &TransactionReceipt) -> Result<Vec<ChainEvent>> {
        chain::logs(receipt)
            .iter()
            .filter_map(|l| ctx.syncer.decode(l).transpose())
            .collect::<privacy_pools::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// Fetch the association set the way Kao does: the wallet builds the request URL with
    /// `AspService::leaves_url` (the harness ASP answers only the URL it computes itself for this
    /// deployment), the ASP serves `{"leaves": [...]}` (decimal strings, the live format), the
    /// wallet parses it strictly (`asp::parse_leaves`) and accepts it only if its LeanIMT root
    /// equals `latestASPRoot()` read on-chain (`AssociationSet::verify`). Once the harness has
    /// published a set with a real CID ([`Flow::publish`]), the same leaves must also come out
    /// of the IPFS path: `latestIPFSCID()` → `asp::parse_registry_cid` → the gateway file →
    /// `asp::verify_ipfs_leaves` (a tampered file is refused); before that, the pre-flow
    /// lifecycle's placeholder CID must be refused by `parse_registry_cid`.
    ///
    /// A root match alone proves inclusion, not that the list is whole
    /// (`AssociationSet::is_complete`). The returned set is complete: bound to the on-chain CID
    /// (`AssociationSet::verify_ipfs`) once the harness has published one, and before that
    /// declared so (`assume_complete`) — the harness is its own ASP.
    pub async fn fetch_set(&self, ctx: &Ctx) -> Result<AssociationSet> {
        let d = &ctx.deployed;
        let service = AspService::new(ASP_BASE_URL, &d.deployment())?;
        let url = service.leaves_url();
        check!(
            url == format!(
                "{}/association-set/leaves?chainId={}&entrypoint={}",
                ASP_BASE_URL.trim_end_matches('/'),
                d.chain_id,
                d.entrypoint.to_checksum(None)
            ),
            "AspService::leaves_url {url}"
        );
        let body = leaves_body(&ctx.asp.leaves()?);
        let parsed = flow_asp::parse_leaves(body.as_bytes())?;
        check!(
            parsed == ctx.asp.leaves()?,
            "parse_leaves changed the served leaves"
        );
        let root = ctx
            .syncer
            .latest_asp_root(&self.chain.provider, None)
            .await?
            .ok_or_else(|| anyhow!("no ASP root published"))?;
        // The IPFS path, from the registry's CID.
        let cid_bytes = IASPRegistry::new(d.asp_registry, &self.chain.provider)
            .latestIPFSCID()
            .call()
            .await?;
        let published = self
            .gateway
            .lock()
            .map_err(|_| anyhow!("gateway poisoned"))?
            .clone();
        let mut from_cid = None;
        if published.is_empty() {
            check!(
                cid_bytes.as_ref() == crate::lifecycle::asp::MOCK_CID
                    && flow_asp::parse_registry_cid(&cid_bytes).is_err(),
                "the placeholder CID {:?} was not refused",
                String::from_utf8_lossy(&cid_bytes)
            );
        } else {
            let cid = flow_asp::parse_registry_cid(&cid_bytes)?;
            check!(
                cid.codec == flow_asp::CODEC_RAW
                    && cid.digest == <[u8; 32]>::from(Sha256::digest(body.as_bytes())),
                "parse_registry_cid {cid:?}"
            );
            let file = published
                .get(&cid.gateway_url(IPFS_GATEWAY))
                .ok_or_else(|| anyhow!("the gateway has no {}", cid.as_str()))?;
            let from_ipfs = flow_asp::verify_ipfs_leaves(file, &cid)?;
            check!(
                from_ipfs == parsed,
                "IPFS leaves differ from the HTTP leaves"
            );
            let mut tampered = file.clone();
            if let Some(b) = tampered.iter_mut().rev().find(|b| b.is_ascii_digit()) {
                *b = if *b == b'9' { b'8' } else { *b + 1 };
            }
            check!(
                flow_asp::verify_ipfs_leaves(&tampered, &cid).is_err()
                    && AssociationSet::verify_ipfs(&tampered, &cid, root).is_err(),
                "verify_ipfs_leaves accepted a file that is not the CID's"
            );
            from_cid = Some(AssociationSet::verify_ipfs(file, &cid, root)?);
        }
        let set = AssociationSet::verify(parsed, root)?;
        check!(
            set.root() == root && set.tree().root() == Some(root),
            "AssociationSet root is not latestASPRoot"
        );
        // The root alone is one leaf that rebuilds the root: it verifies, and says nothing
        // about any label.
        let collapsed = AssociationSet::verify(vec![root], root)?;
        check!(
            !set.is_complete()
                && !collapsed.is_complete()
                && collapsed.label_approval(root)? == None,
            "a root-matched list counts as the whole set"
        );
        let set = match from_cid {
            Some(bound) => {
                check!(
                    bound.is_complete() && bound.leaves() == set.leaves(),
                    "the CID-bound set differs from the HTTP set"
                );
                bound
            }
            None => set.assume_complete(),
        };
        Ok(set)
    }

    /// Publish the mock ASP's current set (the harness is the postman) with a real CID: the
    /// CIDv1 (raw codec, sha2-256, base32) of the leaves file, encoded here independently of the
    /// crate, and put the file on the mock gateway. Checks the `ASPRootUpdated(root, cid)` log
    /// and `latestASPRoot()`; returns the root.
    pub async fn publish(&self, ctx: &Ctx) -> Result<Field> {
        let d = &ctx.deployed;
        let leaves = ctx.asp.leaves()?;
        let root = ctx
            .asp
            .tree()?
            .root()
            .ok_or_else(|| anyhow!("empty association set"))?;
        let body = leaves_body(&leaves);
        let cid = cid_v1_raw(body.as_bytes());
        let data = IHarnessAdmin::updateASPRootCall {
            _aspRoot: field_to_u256(root),
            _ipfsCID: Bytes::from(cid.clone().into_bytes()),
        }
        .abi_encode();
        let r = self
            .chain
            .send(
                "updateASPRoot",
                &ctx.deployer,
                d.asp_registry,
                data,
                U256::ZERO,
            )
            .await?;
        check!(
            footprint(&r) == vec![(d.asp_registry, IASPRegistry::ASPRootUpdated::SIGNATURE_HASH)],
            "updateASPRoot footprint"
        );
        let log = IASPRegistry::ASPRootUpdated::decode_log(&chain::logs(&r)[0].inner)?;
        check!(
            log._root == field_to_u256(root) && log._ipfsCID.as_ref() == cid.as_bytes(),
            "ASPRootUpdated(root, cid) fields"
        );
        check!(
            ctx.syncer
                .latest_asp_root(&self.chain.provider, None)
                .await?
                == Some(root),
            "latestASPRoot is not the published root"
        );
        self.gateway
            .lock()
            .map_err(|_| anyhow!("gateway poisoned"))?
            .insert(
                format!("{}/{cid}", IPFS_GATEWAY.trim_end_matches('/')),
                body.into_bytes(),
            );
        Ok(root)
    }
}

/// The ASP's leaves file, `{"leaves": ["<decimal>", ...]}` (the live HTTP format; also the IPFS
/// file).
pub fn leaves_body(leaves: &[Field]) -> String {
    let leaves: Vec<String> = leaves
        .iter()
        .map(|l| format!("\"{}\"", l.to_decimal()))
        .collect();
    format!("{{\"leaves\":[{}]}}", leaves.join(","))
}

/// The CIDv1 text of `file` as an IPFS node adds it with `--cid-version 1 --raw-leaves` (one
/// block): `b` + RFC 4648 base32 (lowercase, unpadded) of `0x01 0x55 0x12 0x20 ‖ sha256(file)`.
pub fn cid_v1_raw(file: &[u8]) -> String {
    let mut bytes = vec![0x01, 0x55, 0x12, 0x20];
    bytes.extend_from_slice(&Sha256::digest(file));
    let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::from("b");
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(alphabet[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(alphabet[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// A verified sync (trees rebuilt from logs, every event root checked, anchored at the head).
pub async fn sync(ctx: &Ctx) -> Result<Synced> {
    let s = ctx.sync().await?;
    count();
    Ok(s)
}

/// `Field` of a wei / token-unit amount.
pub fn u256(v: u128) -> U256 {
    U256::from(v)
}

/// Run every flow scenario, in order (each builds on the previous ones' state).
pub async fn run(ctx: &mut Ctx) -> Result<()> {
    let start = checks();
    let mut f = Flow::new(ctx)?;
    println!("  ▷ gates: capability and deployment checks");
    asp_gates::gates(ctx, &f).await?;
    println!("  ▷ 1. registration (account::plan_registration)");
    account::registration(ctx, &mut f).await?;
    println!("  ▷ 2. deposits: ETH, mUSD at 100 bps with [x] / [0,x] / [] approvals (+ journal)");
    deposit::deposits(ctx, &mut f).await?;
    println!("  ▷ 3. ASP publication, statuses, spendable, balances");
    asp_gates::asp_statuses(ctx, &mut f).await?;
    println!("  ▷ 5. direct withdraw (transact_1x1, (eoa, eoa, 0, 0)) + journal resend");
    spend::direct_withdraw(ctx, &mut f).await?;
    println!("  ▷ 6. relayed withdraw (harness relayer, PrivacyPoolRelay)");
    spend::relayed_withdraw(ctx, &mut f).await?;
    println!("  ▷ 7. relayed private transfer to Dave (transact_1x2)");
    spend::relayed_transfer(ctx, &mut f).await?;
    println!("  ▷ 7b. self-submitted transfer Dave → Kao (transact_1x2, amountOut = 0)");
    spend::direct_transfer(ctx, &mut f).await?;
    println!("  ▷ 8. rotation, then a spend with the rotated keys");
    account::rotation_then_spend(ctx, &mut f).await?;
    println!("  ▷ 9. ragequit while paused");
    exit::ragequit_while_paused(ctx, &mut f).await?;
    println!("  ▷ 6b. relayed mUSD withdraw of the note received from Dave, with extraGas");
    spend::relayed_token_withdraw(ctx, &mut f).await?;
    println!("  ▷ reorg recovery (truncate_from, rewind, readmit, journal NotSeen → rebroadcast)");
    reorg::reorg_recovery(ctx, &mut f).await?;
    println!("  ▷ ASP revocation: Rejected, then Active again");
    exit::asp_revocation(ctx, &mut f).await?;
    println!("  ▷ 8b. rotation race (WrongSiblingNodes → update_auth_policy_tx), rotation resend, viewing key off/on");
    account::rotation_race_and_viewing_key(ctx, &mut f).await?;
    println!(
        "  ▷ 2b. deposit for another account (prepare_deposit_for), the recipient ragequits it"
    );
    exit::deposit_for_then_recipient_ragequit(ctx, &mut f).await?;
    println!("  ▷ 11. consolidation (W-b, transact_2x1): relayed merge, self transfer + merge by a fresh processor (W-c)");
    consolidation::consolidation(ctx, &mut f).await?;
    println!("  ▷ final: wallets vs chain");
    exit::final_consistency(ctx, &mut f).await?;
    println!(
        "  ✓ {} flow-API assertions passed; not covered: {}",
        checks() - start,
        BACKLOG
            .iter()
            .map(|(what, _)| *what)
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}
