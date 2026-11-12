//! Tier 1: the v2 wallet lifecycle on the local stack, built only from the v2 building blocks
//! below `v2::flow` (`v2::{Keys, Note, seal, asp_ciphertext, *_context, *Inputs, abi, Syncer,
//! ChainLogs, discover}`), with hand-built inputs. The `v2::flow` scenarios run afterwards, on
//! the state this leaves, in [`flow_api`].
//!
//! Actors (anvil dev accounts): 0 deployer = every role, postman, pauser; 1 Alice (owner);
//! 2 relayer EOA; 3 withdrawal recipient; 4 Bob (registered mid-run by the relayer); 5 the mock
//! ASP's key.
//!
//! | step | asserts on-chain | negative controls (`eth_call`, expected custom error) |
//! |---|---|---|
//! | fresh | empty registry / trees; Tier 0 against the PoolVault's own verifiers | — |
//! | register | `setAuthPolicy` then `setViewingKey` in the next block; keystore reads == keys | re-register → `Keystore_AuthPolicyAlreadySet` |
//! | deposit ETH ×3, mUSD ×1 | log sequence and fields; note data 164+k bytes; ASP ciphertext 330+digits bytes; fee on top | wrong ETH, bumped `value` signal, swapped note data, resend, ERC-20 w/o approval, ERC-20 with ETH |
//! | sync + discover | `verify_trees` at head; all 4 notes found at their leaf timestamps | Bob finds nothing |
//! | ASP | ciphertexts open to the deposits' labels; root published == `latestASPRoot` | transact before any root → `ASPRegistry_EmptyAssociationSet`; non-postman, zero root, root ≥ p, empty CID |
//! | direct withdraw (1x1) | routing `(eoa, eoa, 0, 0)`, one 196-byte `Note`, leaves, balance | wrong processor, swapped note data, resend → `CommitmentAlreadyUsed`; resend with nullifier + r and commitment + r → `InvalidTransactProof` |
//! | relayed withdraw (1x1) | `processor = relay`, `Relayed`, recipient/fee balances | stale ASP root (a *different* root) → `InvalidASPRoot`; nativeGas, fee > amount, relay proof sent to the pool; zero recipient refused by the crate |
//! | pause | ragequit (mUSD) succeeds while paused | deposit / transact → `EnforcedPause`; non-owner; resend → `NullifierAlreadySpent`; resend with nullifier + r → `InvalidRagequitProof`; ragequit of a transact-spent note |
//! | relayed registration | Bob registered by the relayer (`setAuthPolicyWithSig`, crate EIP-712 digest): footprint, policy read back | expired deadline → `SignatureExpired`; other signer, unsigned deadline → `InvalidSignature`; replay → `AuthPolicyAlreadySet` |
//! | keystore liveness | old root valid for 1200 s after Bob registers | after `evm_increaseTime 1201` → `UnknownKeystoreRoot`; re-prove → ragequit lands |
//! | state-root history | root known after 15 inserts | after the 16th → `UnknownStateRoot`; re-prove → spend of a *change* note lands |
//! | internal transfer (1x1) | `amountOut = 0`: `Transacted.asset = 0x0`, no ETH moves | the relay refuses it (`ZeroWithdrawal`) |
//! | final | full rescan; every spend/insert matches `spentNullifiers` / `commitments`; pool balance == Σ unspent notes | — |

pub mod asp;
pub mod flow_api;
pub mod ops;

use alloy::primitives::{Bytes, B256, U256};
use alloy::rpc::types::TransactionReceipt;
use alloy::signers::SignerSync;
use alloy::sol_types::{SolCall, SolEvent};
use anyhow::{anyhow, ensure, Context, Result};
use privacy_pools::v2::abi::{self, IASPRegistry, IKeystore};
use privacy_pools::v2::{
    association_set, discover, payout_routing_data, ChainLogs, CircuitInputs, InsertKind, Keys,
    KeystoreTree, Note, NoteData, SetAuthPolicy, SpendNote, StateActivity, StateTree, Syncer,
    TransactParams, NATIVE_ASSET,
};
use privacy_pools::{field_to_u256, from_alloy_address, to_alloy_address, Address, Field};

use crate::actors::Actor;
use crate::chain::{footprint, gas_cost, Chain};
use crate::checks::{IHarnessAdmin, IMockERC20};
use crate::deployed::Deployed;
use crate::proving::{Provers, TRANSACT_1X1};
use crate::tier0;
use asp::MockAsp;
use ops::{DepositPlan, TransactPlan};

const ETH: u128 = 1_000_000_000_000_000_000;
/// mUSD has 6 decimals.
const MUSD: u128 = 1_000_000;

/// Everything a scenario needs.
pub struct Ctx {
    /// The node's URL (the flow scenarios connect their own signers to it).
    pub rpc_url: String,
    pub chain: Chain,
    pub deployed: Deployed,
    pub syncer: Syncer,
    pub provers: Provers,
    pub deployer: Actor,
    pub alice: Actor,
    pub relayer: Actor,
    pub recipient: Actor,
    pub bob: Actor,
    pub alice_keys: Keys,
    pub bob_keys: Keys,
    pub asp: MockAsp,
    /// `None` on the local stack (every [`Ctx::sync`] rescans from the deploy block). The
    /// Sepolia-fork mode ([`crate::fork`]) sets it: its scan starts ~1.2M blocks back, so after
    /// the first full scan each sync only scans the new blocks and continues the state tree.
    pub sync_cache: Option<std::sync::Mutex<SyncCache>>,
}

/// What [`Ctx::sync`] keeps between syncs when [`Ctx::sync_cache`] is set: the logs and state
/// tree as of the last verified sync, and the next block to scan.
#[derive(Clone, Debug)]
pub struct SyncCache {
    pub logs: ChainLogs,
    pub state: StateTree,
    pub next_block: u64,
}

/// A verified sync: logs from the deploy block to `head`, both trees rebuilt (every event root
/// checked) and anchored with `Syncer::verify_trees` at `head`, and the state activity.
pub struct Synced {
    pub head: u64,
    pub logs: ChainLogs,
    pub state: StateTree,
    pub keystore: KeystoreTree,
    pub activity: StateActivity,
}

impl Synced {
    /// `note` as a transact input: its insertion timestamp from the verified activity.
    pub fn spend_note(&self, note: &Note) -> Result<SpendNote> {
        let c = note.commitment()?;
        let ins = self
            .activity
            .commitments
            .get(&c)
            .ok_or_else(|| anyhow!("note commitment is not in the verified state tree"))?;
        Ok(SpendNote {
            note: *note,
            timestamp: ins.timestamp,
        })
    }
}

impl Ctx {
    /// The six actors, in account order.
    pub fn actors() -> Result<[Actor; 6]> {
        Ok([
            Actor::anvil("deployer", 0)?,
            Actor::anvil("alice", 1)?,
            Actor::anvil("relayer", 2)?,
            Actor::anvil("recipient", 3)?,
            Actor::anvil("bob", 4)?,
            Actor::anvil("asp", 5)?,
        ])
    }

    /// Connect to `rpc_url` and derive every actor's v2 keys (requires the deployer of
    /// `deployed` to be anvil account 0).
    pub fn new(rpc_url: &str, deployed: Deployed, provers: Provers) -> Result<Self> {
        let [deployer, alice, relayer, recipient, bob, asp_operator] = Self::actors()?;
        ensure!(
            deployer.address() == deployed.postman,
            "deployed.json postman is not anvil account 0"
        );
        let chain = Chain::connect(rpc_url, &[&deployer, &alice, &relayer, &recipient, &bob])?;
        Ok(Self {
            rpc_url: rpc_url.to_string(),
            chain,
            syncer: Syncer::new(deployed.deployment()),
            deployed,
            provers,
            alice_keys: alice.v2_keys()?,
            bob_keys: bob.v2_keys()?,
            asp: MockAsp::new(asp_operator.v2_keys()?),
            deployer,
            alice,
            relayer,
            recipient,
            bob,
            sync_cache: None,
        })
    }

    /// Scan from the deploy block to the head, rebuild and anchor the trees.
    pub async fn sync(&self) -> Result<Synced> {
        if let Some(cache) = &self.sync_cache {
            return self.sync_incremental(cache).await;
        }
        let p = &self.chain.provider;
        let head = self.chain.head().await?;
        let logs = self
            .syncer
            .scan(p, self.deployed.deploy_block, head)
            .await?;
        let state = logs.state_tree()?;
        let keystore = logs.keystore_tree()?;
        self.syncer
            .verify_trees(p, &state, &keystore, head)
            .await
            .context("verify_trees")?;
        let activity = logs.state_activity(&state)?;
        Ok(Synced {
            head,
            logs,
            state,
            keystore,
            activity,
        })
    }

    /// [`Ctx::sync`] with a cache (the fork mode): scan `next_block..=head` only, extend the
    /// cached logs, continue the cached state tree (`ChainLogs::apply_state`: held leaves must
    /// match), rebuild the keystore tree, anchor both at `head` with `Syncer::verify_trees`, and
    /// derive the state activity over **all** logs. The cache is replaced only after the anchor
    /// succeeded. The lock is never held across an `.await`.
    async fn sync_incremental(&self, cache: &std::sync::Mutex<SyncCache>) -> Result<Synced> {
        let p = &self.chain.provider;
        let head = self.chain.head().await?;
        let SyncCache {
            mut logs,
            mut state,
            next_block,
        } = cache
            .lock()
            .map_err(|_| anyhow!("sync cache poisoned"))?
            .clone();
        ensure!(
            next_block <= head + 1,
            "the chain head {head} is behind the cached sync (next block {next_block}): a reorg / evm_revert under a cached sync"
        );
        if next_block <= head {
            let new = self.syncer.scan(p, next_block, head).await?;
            logs.extend(new.events().iter().cloned());
        }
        logs.apply_state(&mut state)?;
        let keystore = logs.keystore_tree()?;
        self.syncer
            .verify_trees(p, &state, &keystore, head)
            .await
            .context("verify_trees")?;
        let activity = logs.state_activity(&state)?;
        *cache.lock().map_err(|_| anyhow!("sync cache poisoned"))? = SyncCache {
            logs: logs.clone(),
            state: state.clone(),
            next_block: head + 1,
        };
        Ok(Synced {
            head,
            logs,
            state,
            keystore,
            activity,
        })
    }

    /// `block.timestamp` of the receipt's block.
    pub async fn receipt_timestamp(&self, r: &TransactionReceipt) -> Result<u64> {
        let block = r
            .block_number
            .ok_or_else(|| anyhow!("receipt without a block number"))?;
        self.chain.block_timestamp(block).await
    }

    fn native(&self) -> alloy::primitives::Address {
        to_alloy_address(NATIVE_ASSET)
    }
}

/// Run the whole lifecycle on a freshly deployed stack.
pub async fn run(ctx: &mut Ctx) -> Result<()> {
    println!("▶ fresh stack");
    fresh(ctx).await?;
    println!("▶ registration");
    register(ctx).await?;
    println!("▶ deposits");
    let deposits = deposits(ctx).await?;
    println!("▶ sync + discovery");
    discover_deposits(ctx, &deposits).await?;
    println!("▶ ASP approval + direct withdraw (transact_1x1)");
    let w1 = asp_and_direct_withdraw(ctx, &deposits).await?;
    println!("▶ stale ASP root + relayed withdraw (transact_1x1)");
    let w2 = relayed_withdraw(ctx, &deposits).await?;
    println!("▶ pause: ragequit while paused");
    ragequit_while_paused(ctx, &deposits, &w1).await?;
    println!("▶ keystore root liveness");
    keystore_root_liveness(ctx, &deposits).await?;
    println!("▶ state-root history");
    let (w3, tiny) = state_root_history(ctx, &w1).await?;
    println!("▶ internal transfer to self (transact_1x1, amountOut = 0)");
    let w4 = self_transfer(ctx, &w2).await?;
    println!("▶ final sync");
    final_sync(ctx, &deposits, [&w1, &w2, &w3, &w4], &tiny).await?;
    println!("▶ flow-API scenarios");
    flow_api::run(ctx).await?;
    Ok(())
}

// --- steps ---------------------------------------------------------------------------------------

async fn fresh(ctx: &Ctx) -> Result<()> {
    let p = &ctx.chain.provider;
    ensure!(
        ctx.syncer.latest_asp_root(p, None).await?.is_none(),
        "the ASP registry is not empty (run on a fresh deploy)"
    );
    let s = ctx.sync().await?;
    ensure!(
        s.state.size() == 0 && s.keystore.size() == 0,
        "the trees are not empty (run on a fresh deploy)"
    );
    ensure!(
        ctx.syncer.current_state_root(p, None).await?.is_none(),
        "state root"
    );
    ensure!(
        ctx.syncer.current_keystore_root(p, None).await? == Field::ZERO,
        "keystore root"
    );
    println!(
        "  ✓ empty state/keystore trees verified at block {}, no ASP root",
        s.head
    );
    let verifiers = crate::checks::verifier_map(&ctx.chain, ctx.deployed.pool_vault).await?;
    let bundled: Vec<_> = verifiers
        .iter()
        .filter(|v| v.circuit.is_bundled())
        .map(|v| (v.circuit, v.address))
        .collect();
    tier0::run(&ctx.chain, &ctx.provers, &ctx.alice, &bundled).await
}

async fn register(ctx: &Ctx) -> Result<()> {
    let (d, p) = (&ctx.deployed, &ctx.chain.provider);
    let keys = &ctx.alice_keys;
    let set = abi::set_auth_policy_calldata(keys.auth_digest()?, keys.nullifying_key_hash()?);
    let r1 = ctx
        .chain
        .send(
            "setAuthPolicy",
            &ctx.alice,
            d.keystore,
            set.clone(),
            U256::ZERO,
        )
        .await?;
    ensure!(
        footprint(&r1)
            == vec![
                (d.keystore, IKeystore::RootSuperseded::SIGNATURE_HASH),
                (d.keystore, IKeystore::LeafInserted::SIGNATURE_HASH),
                (d.keystore, IKeystore::AuthPolicySet::SIGNATURE_HASH),
            ],
        "setAuthPolicy footprint {:?}",
        footprint(&r1)
    );
    let r2 = ctx
        .chain
        .send(
            "setViewingKey",
            &ctx.alice,
            d.keystore,
            abi::set_viewing_key_calldata(&keys.viewing_public_key()),
            U256::ZERO,
        )
        .await?;
    ensure!(
        footprint(&r2) == vec![(d.keystore, IKeystore::ViewingKeySet::SIGNATURE_HASH)],
        "setViewingKey footprint"
    );
    ensure!(
        r2.block_number == r1.block_number.map(|b| b + 1),
        "setViewingKey is not in the block after setAuthPolicy"
    );
    ctx.chain
        .expect_revert(
            "register again",
            ctx.alice.address(),
            d.keystore,
            set,
            U256::ZERO,
            "Keystore_AuthPolicyAlreadySet",
        )
        .await?;
    let s = ctx.sync().await?;
    let leaf = keys.keystore_leaf(ctx.alice.addr())?;
    ensure!(
        s.keystore.position(leaf) == Some(0),
        "Alice's leaf is not keystore leaf 0"
    );
    let alice = ctx.alice.address();
    ensure!(
        ctx.syncer.nullifying_key_hash(p, alice).await? == Some(keys.nullifying_key_hash()?),
        "Keystore.nullifyingKeys(alice)"
    );
    ensure!(
        ctx.syncer.viewing_key(p, alice).await? == Some(keys.viewing_public_key()),
        "Keystore.viewingKeys(alice)"
    );
    ensure!(
        s.logs.nullifying_key_hash(ctx.alice.addr()) == Some(keys.nullifying_key_hash()?)
            && s.logs.auth_digest(ctx.alice.addr()) == Some(keys.auth_digest()?)
            && s.logs.viewing_key(ctx.alice.addr()) == Some(keys.viewing_public_key()),
        "log hints disagree with the keys"
    );
    println!(
        "  ✓ Alice registered (leaf 0, blocks {:?}/{:?}); keystore + viewing key read back",
        r1.block_number, r2.block_number
    );
    Ok(())
}

/// The four deposits: D1 1 ETH, D2 0.5 ETH, D3 250 mUSD (100 bps), D4 0.2 ETH.
pub struct Deposits {
    pub d1: DepositPlan,
    pub d2: DepositPlan,
    pub d3: DepositPlan,
    pub d4: DepositPlan,
    /// The LabelRegistered ciphertexts, in deposit order.
    pub registrations: Vec<Bytes>,
    /// `block.timestamp` of each deposit, in order.
    pub timestamps: Vec<u64>,
}

/// Send a deposit, check its receipt; returns `(receipt, block.timestamp)`.
async fn send_deposit(
    ctx: &Ctx,
    what: &str,
    plan: &DepositPlan,
    from: &Actor,
) -> Result<(TransactionReceipt, u64)> {
    let size = ctx.sync().await?.state.size() as u64;
    let r = ctx
        .chain
        .send(
            what,
            from,
            ctx.deployed.entrypoint,
            plan.calldata.clone(),
            plan.msg_value(),
        )
        .await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    ops::check_deposit_receipt(ctx, plan, &r, from.address(), size, ts)?;
    ensure!(
        ctx.syncer
            .commitment_timestamp(&ctx.chain.provider, plan.commitment()?)
            .await?
            == Some(ts),
        "PoolVault.commitments(c) is not the block timestamp"
    );
    Ok((r, ts))
}

fn label_registered(r: &TransactionReceipt) -> Result<Bytes> {
    let log = crate::chain::logs(r)
        .last()
        .ok_or_else(|| anyhow!("deposit without logs"))?;
    Ok(IASPRegistry::LabelRegistered::decode_log_data(log.data())?._ciphertext)
}

async fn deposits(ctx: &Ctx) -> Result<Deposits> {
    let (d, p) = (&ctx.deployed, &ctx.chain.provider);
    let (alice, keys) = (&ctx.alice, &ctx.alice_keys);
    let native_cfg = ctx.syncer.asset_config(p, ctx.native()).await?;
    ensure!(native_cfg.enabled, "ETH deposits are disabled");
    let pool_before = ctx.chain.balance(d.pool_vault).await?;

    // D1 with its negative controls.
    let d1 = ops::plan_deposit(
        ctx,
        alice.addr(),
        keys,
        NATIVE_ASSET,
        ETH,
        native_cfg.vettingFeeBPS,
    )?;
    let ep = d.entrypoint;
    let me = alice.address();
    ctx.chain
        .expect_revert(
            "ETH deposit with msg.value − 1",
            me,
            ep,
            d1.calldata.clone(),
            d1.cost - U256::from(1),
            "Entrypoint_InvalidETHAmount",
        )
        .await?;
    let (bumped, bumped_value) = ops::deposit_with_bumped_value(&d1)?;
    ctx.chain
        .expect_revert(
            "deposit proof with value signal + 1",
            me,
            ep,
            bumped,
            bumped_value,
            "PoolVault_InvalidDepositProof",
        )
        .await?;
    ctx.chain
        .expect_revert(
            "deposit with other note data",
            me,
            ep,
            ops::deposit_with_other_note_data(&d1)?,
            d1.cost,
            "PoolVault_ProofContextMismatch",
        )
        .await?;
    let (r1, t1) = send_deposit(ctx, "deposit D1 (1 ETH)", &d1, alice).await?;
    ctx.chain
        .expect_revert(
            "resend D1",
            me,
            ep,
            d1.calldata.clone(),
            d1.cost,
            "PoolVault_CommitmentAlreadyUsed",
        )
        .await?;
    println!(
        "  ✓ D1 1 ETH: |noteData| {} B, ASP ct {} B",
        d1.note_data.data.len(),
        d1.asp_ciphertext.len()
    );

    let d2 = ops::plan_deposit(
        ctx,
        alice.addr(),
        keys,
        NATIVE_ASSET,
        ETH / 2,
        native_cfg.vettingFeeBPS,
    )?;
    let (r2, t2) = send_deposit(ctx, "deposit D2 (0.5 ETH)", &d2, alice).await?;
    println!("  ✓ D2 0.5 ETH");

    // D3: ERC-20 with a 100 bps vetting fee on top.
    let token = d.mock_erc20;
    let erc = IMockERC20::new(token, p);
    let token_cfg = ctx.syncer.asset_config(p, token).await?;
    ctx.chain
        .send(
            "mint mUSD",
            &ctx.deployer,
            token,
            IMockERC20::mintCall {
                to: me,
                amount: U256::from(1_000 * MUSD),
            }
            .abi_encode(),
            U256::ZERO,
        )
        .await?;
    let d3 = ops::plan_deposit(
        ctx,
        alice.addr(),
        keys,
        from_alloy_address(token),
        250 * MUSD,
        token_cfg.vettingFeeBPS,
    )?;
    ensure!(
        d3.cost == U256::from(252_500_000u64) && d3.fee == U256::from(2_500_000u64),
        "100 bps on 250 mUSD is not 2.5 mUSD on top"
    );
    ctx.chain
        .expect_revert(
            "ERC-20 deposit without approval",
            me,
            ep,
            d3.calldata.clone(),
            U256::ZERO,
            "TransferFromFailed",
        )
        .await?;
    ctx.chain
        .expect_revert(
            "ERC-20 deposit with ETH attached",
            me,
            ep,
            d3.calldata.clone(),
            U256::from(1),
            "Entrypoint_UnexpectedETHAmount",
        )
        .await?;
    let (a0, e0, v0) = (
        erc.balanceOf(me).call().await?,
        erc.balanceOf(ep).call().await?,
        erc.balanceOf(d.pool_vault).call().await?,
    );
    ctx.chain
        .send(
            "approve Entrypoint",
            alice,
            token,
            IMockERC20::approveCall {
                spender: ep,
                amount: d3.cost,
            }
            .abi_encode(),
            U256::ZERO,
        )
        .await?;
    let (r3, t3) = send_deposit(ctx, "deposit D3 (250 mUSD)", &d3, alice).await?;
    ensure!(
        erc.balanceOf(me).call().await? == a0 - d3.cost
            && erc.balanceOf(ep).call().await? == e0 + d3.fee
            && erc.balanceOf(d.pool_vault).call().await? == v0 + U256::from(d3.note.value),
        "mUSD balances after the deposit"
    );
    ensure!(
        erc.allowance(me, ep).call().await?.is_zero(),
        "allowance left over"
    );
    println!(
        "  ✓ D3 250 mUSD: cost 252.5 (fee 2.5 kept by the Entrypoint), exact approval consumed"
    );

    let d4 = ops::plan_deposit(
        ctx,
        alice.addr(),
        keys,
        NATIVE_ASSET,
        ETH / 5,
        native_cfg.vettingFeeBPS,
    )?;
    let (r4, t4) = send_deposit(ctx, "deposit D4 (0.2 ETH)", &d4, alice).await?;
    ensure!(
        ctx.chain.balance(d.pool_vault).await? == pool_before + U256::from(ETH + ETH / 2 + ETH / 5),
        "PoolVault ETH balance after the deposits"
    );
    println!("  ✓ D4 0.2 ETH; PoolVault holds exactly the deposited ETH");
    Ok(Deposits {
        registrations: vec![
            label_registered(&r1)?,
            label_registered(&r2)?,
            label_registered(&r3)?,
            label_registered(&r4)?,
        ],
        timestamps: vec![t1, t2, t3, t4],
        d1,
        d2,
        d3,
        d4,
    })
}

async fn discover_deposits(ctx: &Ctx, dep: &Deposits) -> Result<()> {
    let s = ctx.sync().await?;
    let found = discover(&ctx.alice_keys, ctx.alice.addr(), &s.logs, &s.activity)?;
    ensure!(
        found.len() == 4,
        "discovered {} notes, expected 4",
        found.len()
    );
    for (plan, ts) in [&dep.d1, &dep.d2, &dep.d3, &dep.d4]
        .into_iter()
        .zip(&dep.timestamps)
    {
        let c = plan.commitment()?;
        let n = found
            .iter()
            .find(|n| n.commitment == c)
            .ok_or_else(|| anyhow!("deposit not discovered"))?;
        ensure!(
            n.note == plan.note
                && n.inserted.kind == InsertKind::Deposit
                && n.inserted.timestamp == *ts
                && n.spent.is_none(),
            "discovered note differs from the deposit"
        );
        let leaf = plan.note.commitment_leaf(*ts)?;
        ensure!(
            s.state.position(leaf) == Some(n.inserted.leaf_index as usize),
            "leaf index"
        );
    }
    ensure!(
        discover(&ctx.bob_keys, ctx.bob.addr(), &s.logs, &s.activity)?.is_empty(),
        "Bob discovered Alice's notes"
    );
    println!("  ✓ 4/4 deposits discovered (values, labels, leaf timestamps); Bob finds none");
    Ok(())
}

/// Publish the mock ASP's current set; returns the root.
async fn publish_asp(ctx: &Ctx) -> Result<Field> {
    let d = &ctx.deployed;
    let (root, data) = ctx.asp.publish_calldata()?;
    let r = ctx
        .chain
        .send(
            "updateASPRoot",
            &ctx.deployer,
            d.asp_registry,
            data,
            U256::ZERO,
        )
        .await?;
    ensure!(
        footprint(&r) == vec![(d.asp_registry, IASPRegistry::ASPRootUpdated::SIGNATURE_HASH)],
        "updateASPRoot footprint"
    );
    let latest = ctx
        .syncer
        .latest_asp_root(&ctx.chain.provider, None)
        .await?;
    ensure!(
        latest == Some(root),
        "latestASPRoot is not the published root"
    );
    association_set(&ctx.asp.leaves()?, root)?;
    Ok(root)
}

fn direct_params(owner: &Actor) -> TransactParams {
    // Critique X3: a self-submitted withdraw routes (eoa, eoa, 0, 0).
    TransactParams {
        processor: owner.addr(),
        data: payout_routing_data(owner.addr(), owner.addr(), 0, 0),
    }
}

fn with_other_note_data(plan: &TransactPlan) -> Result<Bytes> {
    let other = NoteData {
        hint: ops::entropy(),
        data: plan.note_data.data.clone(),
    };
    Ok(abi::transact_calldata(
        &plan.proof,
        1,
        1,
        &plan.params,
        &[other],
    )?)
}

async fn asp_and_direct_withdraw(ctx: &mut Ctx, dep: &Deposits) -> Result<TransactPlan> {
    let d = ctx.deployed;
    // The ASP opens every registration and links it to the deposit.
    for (ct, plan) in dep
        .registrations
        .iter()
        .zip([&dep.d1, &dep.d2, &dep.d3, &dep.d4])
    {
        let reg = ctx.asp.open_registration(ct)?;
        ensure!(
            reg.label == plan.note.label
                && reg.commitment == plan.commitment()?
                && reg.token == plan.note.token
                && reg.value == plan.note.value,
            "ASP ciphertext does not describe its deposit"
        );
    }
    println!("  ✓ mock ASP opened 4/4 LabelRegistered ciphertexts to (label, commitment)");
    ctx.asp.approve(dep.d1.note.label)?;
    ctx.asp.approve(dep.d2.note.label)?;

    let s = ctx.sync().await?;
    let plan = ops::plan_withdraw(
        ctx,
        &ctx.alice_keys,
        s.spend_note(&dep.d1.note)?,
        ETH * 2 / 5,
        direct_params(&ctx.alice),
        &s,
        &ctx.asp.tree()?,
    )?;
    ensure!(
        plan.inputs.public_signals()?.len() == TRANSACT_1X1.num_public(),
        "1x1 shape"
    );
    let me = ctx.alice.address();
    let pool = d.pool_vault;
    let calldata = plan.transact_calldata()?;
    ctx.chain
        .expect_revert(
            "transact before any ASP root",
            me,
            pool,
            calldata.clone(),
            U256::ZERO,
            "ASPRegistry_EmptyAssociationSet",
        )
        .await?;

    // Registry guards, then the real publication.
    let reg = d.asp_registry;
    let upd = |root: U256, cid: &'static [u8]| -> Bytes {
        IHarnessAdmin::updateASPRootCall {
            _aspRoot: root,
            _ipfsCID: Bytes::from_static(cid),
        }
        .abi_encode()
        .into()
    };
    let postman = ctx.deployer.address();
    let r1 = field_to_u256(ctx.asp.tree()?.root().ok_or_else(|| anyhow!("empty set"))?);
    ctx.chain
        .expect_revert(
            "updateASPRoot by a non-postman",
            me,
            reg,
            upd(r1, b"mock"),
            U256::ZERO,
            "Permissioned_NotAuthorized",
        )
        .await?;
    ctx.chain
        .expect_revert(
            "updateASPRoot(0)",
            postman,
            reg,
            upd(U256::ZERO, b"mock"),
            U256::ZERO,
            "ASPRegistry_EmptyASPRoot",
        )
        .await?;
    ctx.chain
        .expect_revert(
            "updateASPRoot(p)",
            postman,
            reg,
            upd(crate::vk::BN254_SCALAR_MODULUS, b"mock"),
            U256::ZERO,
            "ASPRegistry_RootOutOfField",
        )
        .await?;
    ctx.chain
        .expect_revert(
            "updateASPRoot with an empty CID",
            postman,
            reg,
            upd(r1, b""),
            U256::ZERO,
            "ASPRegistry_EmptyIPFSCID",
        )
        .await?;
    let root = publish_asp(ctx).await?;
    println!(
        "  ✓ ASP root {} published (D1, D2 approved); latestASPRoot + association_set agree",
        root.to_decimal()
    );

    let bob = ctx.bob.address();
    ctx.chain
        .expect_revert(
            "transact sent by a non-processor",
            bob,
            pool,
            calldata.clone(),
            U256::ZERO,
            "PoolVault_InvalidProcessor",
        )
        .await?;
    ctx.chain
        .expect_revert(
            "transact with other note data",
            me,
            pool,
            with_other_note_data(&plan)?,
            U256::ZERO,
            "PoolVault_ProofContextMismatch",
        )
        .await?;
    let before = ctx.chain.balance(me).await?;
    let r = ctx
        .chain
        .send(
            "direct withdraw",
            &ctx.alice,
            pool,
            calldata.clone(),
            U256::ZERO,
        )
        .await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    ops::check_transact_receipt(ctx, &ctx.alice_keys, &plan, &r, me, None, ts)?;
    ensure!(
        ctx.chain.balance(me).await? == before + U256::from(plan.amount_out) - gas_cost(&r),
        "Alice was not paid amountOut"
    );
    // The same proof with its nullifier and commitment as `value + r`: fresh `spentNullifiers` /
    // `commitments` keys (PoolVault keys both by the raw uint256), so only the verifier's
    // `checkField` stops this double spend.
    let replay = ops::transact_with_spends_plus_r(&calldata)?;
    ctx.chain
        .expect_revert(
            "resend the withdraw",
            me,
            pool,
            calldata,
            U256::ZERO,
            "PoolVault_CommitmentAlreadyUsed",
        )
        .await?;
    ctx.chain
        .expect_revert(
            "resend the withdraw with nullifier + r and commitment + r",
            me,
            pool,
            replay,
            U256::ZERO,
            "PoolVault_InvalidTransactProof",
        )
        .await?;
    println!("  ✓ direct withdraw 0.4 ETH (transact_1x1, one 196-byte Note, routing (eoa, eoa, 0, 0)); change 0.6 ETH");
    Ok(plan)
}

async fn relayed_withdraw(ctx: &mut Ctx, dep: &Deposits) -> Result<TransactPlan> {
    let d = ctx.deployed;
    let (relayer, recipient) = (ctx.relayer.address(), ctx.recipient.address());
    let fee = ETH / 100;
    let amount = ETH * 3 / 10;
    let params = TransactParams {
        processor: from_alloy_address(d.relay),
        data: payout_routing_data(ctx.recipient.addr(), ctx.relayer.addr(), fee, 0),
    };
    let s = ctx.sync().await?;
    let input = s.spend_note(&dep.d2.note)?;
    let stale = ops::plan_withdraw(
        ctx,
        &ctx.alice_keys,
        input,
        amount,
        params.clone(),
        &s,
        &ctx.asp.tree()?,
    )?;
    // A *different* root lands between proving and sending (re-publishing the same set would
    // give the same root and not revert).
    ctx.asp.approve(Field::from(424_242u64))?;
    let root2 = publish_asp(ctx).await?;
    ensure!(
        root2 != stale.inputs.asp_root,
        "the second ASP root equals the first"
    );
    ctx.chain
        .expect_revert(
            "relay with a stale ASP root",
            relayer,
            d.relay,
            stale.relay_calldata()?,
            U256::ZERO,
            "PoolVault_InvalidASPRoot",
        )
        .await?;

    let plan = ops::plan_withdraw(
        ctx,
        &ctx.alice_keys,
        input,
        amount,
        params,
        &s,
        &ctx.asp.tree()?,
    )?;
    let calldata = plan.relay_calldata()?;
    ctx.chain
        .expect_revert(
            "relay with msg.value != nativeGas",
            relayer,
            d.relay,
            calldata.clone(),
            U256::from(1),
            "PrivacyPoolRelay_NativeGasMismatch",
        )
        .await?;
    ctx.chain
        .expect_revert(
            "relay proof sent to the pool directly",
            relayer,
            d.pool_vault,
            plan.transact_calldata()?,
            U256::ZERO,
            "PoolVault_InvalidProcessor",
        )
        .await?;
    let greedy = TransactParams {
        data: payout_routing_data(ctx.recipient.addr(), ctx.relayer.addr(), amount + 1, 0),
        ..plan.params.clone()
    };
    let greedy_calldata = abi::relay_calldata(
        &plan.proof,
        1,
        1,
        &greedy,
        std::slice::from_ref(&plan.note_data),
    )?;
    ctx.chain
        .expect_revert(
            "relay fee > amountOut",
            relayer,
            d.relay,
            greedy_calldata,
            U256::ZERO,
            "PrivacyPoolRelay_FeeExceedsWithdrawal",
        )
        .await?;
    let zero = TransactParams {
        data: payout_routing_data(Address::ZERO, ctx.relayer.addr(), fee, 0),
        ..plan.params.clone()
    };
    ensure!(
        abi::relay_calldata(
            &plan.proof,
            1,
            1,
            &zero,
            std::slice::from_ref(&plan.note_data)
        )
        .is_err(),
        "the crate built relay calldata to the zero recipient"
    );
    println!("  ✓ crate refuses a zero relay recipient");

    let (rcp0, rel0) = (
        ctx.chain.balance(recipient).await?,
        ctx.chain.balance(relayer).await?,
    );
    let r = ctx
        .chain
        .send("relay", &ctx.relayer, d.relay, calldata, U256::ZERO)
        .await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    ops::check_transact_receipt(
        ctx,
        &ctx.alice_keys,
        &plan,
        &r,
        d.relay,
        Some((recipient, relayer, fee)),
        ts,
    )?;
    ensure!(
        ctx.chain.balance(recipient).await? == rcp0 + U256::from(amount - fee),
        "recipient was not paid amountOut − fee"
    );
    ensure!(
        ctx.chain.balance(relayer).await? == rel0 + U256::from(fee) - gas_cost(&r),
        "relayer was not paid the fee"
    );
    println!("  ✓ relayed withdraw 0.3 ETH via PrivacyPoolRelay: recipient +0.29, relayer fee 0.01; change 0.2 ETH");
    Ok(plan)
}

async fn ragequit_while_paused(ctx: &Ctx, dep: &Deposits, w1: &TransactPlan) -> Result<()> {
    let d = &ctx.deployed;
    let p = &ctx.chain.provider;
    let (me, bob) = (ctx.alice.address(), ctx.bob.address());
    let pause: Bytes = IHarnessAdmin::pauseCall {}.abi_encode().into();
    ctx.chain
        .send("pause", &ctx.deployer, d.pool_vault, pause, U256::ZERO)
        .await?;
    ensure!(
        abi::IPoolVault::new(d.pool_vault, p)
            .paused()
            .call()
            .await?,
        "PoolVault is not paused"
    );
    let fresh = ops::plan_deposit(
        ctx,
        ctx.alice.addr(),
        &ctx.alice_keys,
        NATIVE_ASSET,
        ETH / 10,
        U256::ZERO,
    )?;
    ctx.chain
        .expect_revert(
            "deposit while paused",
            me,
            d.entrypoint,
            fresh.calldata.clone(),
            fresh.cost,
            "EnforcedPause",
        )
        .await?;
    ctx.chain
        .expect_revert(
            "transact while paused",
            me,
            d.pool_vault,
            w1.transact_calldata()?,
            U256::ZERO,
            "EnforcedPause",
        )
        .await?;

    let s = ctx.sync().await?;
    let rq = ops::plan_ragequit(ctx, &ctx.alice_keys, &dep.d3.note, s.keystore.tree())?;
    ctx.chain
        .expect_revert(
            "ragequit by a non-owner",
            bob,
            d.pool_vault,
            rq.calldata.clone(),
            U256::ZERO,
            "PoolVault_InvalidOwnerAddress",
        )
        .await?;
    let erc = IMockERC20::new(d.mock_erc20, p);
    let before = erc.balanceOf(me).call().await?;
    let r = ctx
        .chain
        .send(
            "ragequit D3 while paused",
            &ctx.alice,
            d.pool_vault,
            rq.calldata.clone(),
            U256::ZERO,
        )
        .await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    ops::check_ragequit_receipt(ctx, &rq, &r, me, ts)?;
    ensure!(
        erc.balanceOf(me).call().await? == before + U256::from(dep.d3.note.value),
        "ragequit did not return the mUSD"
    );
    // Signal 0 is the nullifier hash: `nullifier + r` is a fresh `spentNullifiers` key, so only
    // the verifier's `checkField` stops a second payout.
    let replay = ops::ragequit_with_signal_plus_r(&rq.calldata, 0)?;
    ctx.chain
        .expect_revert(
            "ragequit D3 again",
            me,
            d.pool_vault,
            rq.calldata,
            U256::ZERO,
            "PoolVault_NullifierAlreadySpent",
        )
        .await?;
    ctx.chain
        .expect_revert(
            "ragequit D3 again with nullifier + r",
            me,
            d.pool_vault,
            replay,
            U256::ZERO,
            "PoolVault_InvalidRagequitProof",
        )
        .await?;
    let unpause: Bytes = IHarnessAdmin::unpauseCall {}.abi_encode().into();
    ctx.chain
        .send("unpause", &ctx.deployer, d.pool_vault, unpause, U256::ZERO)
        .await?;
    println!("  ✓ ragequit of D3 (250 mUSD, never ASP-approved) succeeded while paused; unpaused");

    // A note spent by a transact cannot also be ragequit.
    let s = ctx.sync().await?;
    let rq1 = ops::plan_ragequit(ctx, &ctx.alice_keys, &dep.d1.note, s.keystore.tree())?;
    ctx.chain
        .expect_revert(
            "ragequit of a transact-spent note",
            me,
            d.pool_vault,
            rq1.calldata,
            U256::ZERO,
            "PoolVault_NullifierAlreadySpent",
        )
        .await?;
    Ok(())
}

async fn keystore_root_liveness(ctx: &Ctx, dep: &Deposits) -> Result<()> {
    let d = &ctx.deployed;
    let p = &ctx.chain.provider;
    let me = ctx.alice.address();
    let s = ctx.sync().await?;
    let old = ops::plan_ragequit(ctx, &ctx.alice_keys, &dep.d4.note, s.keystore.tree())?;
    let old_root = old.inputs.keystore_root;

    // Bob registers through the relayer: the keystore root moves on, the old one stays valid for
    // the liveness window.
    let r = register_bob_relayed(ctx).await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    let s = ctx.sync().await?;
    let bob = ctx.bob.addr();
    ensure!(
        s.logs.auth_digest(bob) == Some(ctx.bob_keys.auth_digest()?)
            && s.logs.nullifying_key_hash(bob) == Some(ctx.bob_keys.nullifying_key_hash()?)
            && ctx.syncer.nullifying_key_hash(p, ctx.bob.address()).await?
                == Some(ctx.bob_keys.nullifying_key_hash()?),
        "the relayed AuthPolicySet is not Bob's policy"
    );
    let valid_until = s
        .logs
        .keystore_root_valid_until(old_root)
        .ok_or_else(|| anyhow!("no RootSuperseded for the old keystore root"))?;
    ensure!(
        valid_until == ts + crate::checks::KEYSTORE_ROOT_LIVENESS,
        "old root valid until {valid_until}, expected {}",
        ts + crate::checks::KEYSTORE_ROOT_LIVENESS
    );
    ensure!(
        ctx.syncer.is_known_keystore_root(p, old_root, None).await?,
        "old root not known"
    );
    ctx.chain
        .expect_success(
            "ragequit against the superseded root",
            me,
            d.pool_vault,
            old.calldata.clone(),
            U256::ZERO,
        )
        .await?;
    println!("  ✓ ragequit proven against the superseded keystore root still passes (eth_call) within the window");
    ctx.chain
        .increase_time(crate::checks::KEYSTORE_ROOT_LIVENESS + 1)
        .await?;
    ensure!(
        !ctx.syncer.is_known_keystore_root(p, old_root, None).await?,
        "old root still known after the liveness window"
    );
    ctx.chain
        .expect_revert(
            "ragequit after the liveness window",
            me,
            d.pool_vault,
            old.calldata,
            U256::ZERO,
            "PoolVault_UnknownKeystoreRoot",
        )
        .await?;

    let s = ctx.sync().await?;
    ensure!(s.keystore.size() == 2, "keystore tree size");
    let rq = ops::plan_ragequit(ctx, &ctx.alice_keys, &dep.d4.note, s.keystore.tree())?;
    ensure!(
        rq.inputs.keystore_root != old_root,
        "re-proof uses the old root"
    );
    let before = ctx.chain.balance(me).await?;
    let r = ctx
        .chain
        .send(
            "ragequit D4",
            &ctx.alice,
            d.pool_vault,
            rq.calldata.clone(),
            U256::ZERO,
        )
        .await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    ops::check_ragequit_receipt(ctx, &rq, &r, me, ts)?;
    ensure!(
        ctx.chain.balance(me).await? == before + U256::from(dep.d4.note.value) - gas_cost(&r),
        "ragequit did not return the ETH"
    );
    println!("  ✓ superseded keystore root accepted within 1200 s, rejected after; re-proven ragequit of D4 (0.2 ETH) landed");
    Ok(())
}

/// Register Bob with `setAuthPolicyWithSig` sent by the relayer (the account signs the crate's
/// EIP-712 `SetAuthPolicy` digest; the local v1.0.2 Keystore is the only one that has the call —
/// Sepolia v9's lacks it). Negative controls first: an expired deadline, another account's
/// signature, a signature over a different deadline; then the real one, its footprint, and a
/// replay. Returns the registration receipt.
async fn register_bob_relayed(ctx: &Ctx) -> Result<TransactionReceipt> {
    let d = &ctx.deployed;
    let keys = &ctx.bob_keys;
    let relayer = ctx.relayer.address();
    let now = ctx.chain.block_timestamp(ctx.chain.head().await?).await?;
    let policy = |deadline: u64| -> Result<SetAuthPolicy> {
        Ok(SetAuthPolicy {
            keystore: from_alloy_address(d.keystore),
            chain_id: d.chain_id,
            account: ctx.bob.addr(),
            auth_digest: keys.auth_digest()?,
            nullifying_key_hash: keys.nullifying_key_hash()?,
            deadline,
        })
    };
    let sign = |signer: &Actor, p: &SetAuthPolicy| -> Result<Vec<u8>> {
        Ok(signer
            .signer
            .sign_hash_sync(&B256::from(p.digest()))?
            .as_bytes()
            .to_vec())
    };
    let expired = policy(now - 1)?;
    ctx.chain
        .expect_revert(
            "relayed registration with an expired deadline",
            relayer,
            d.keystore,
            abi::set_auth_policy_with_sig_calldata(&expired, &sign(&ctx.bob, &expired)?),
            U256::ZERO,
            "Keystore_SignatureExpired",
        )
        .await?;
    let valid = policy(now + 3600)?;
    ctx.chain
        .expect_revert(
            "relayed registration signed by another account",
            relayer,
            d.keystore,
            abi::set_auth_policy_with_sig_calldata(&valid, &sign(&ctx.alice, &valid)?),
            U256::ZERO,
            "Keystore_InvalidSignature",
        )
        .await?;
    let sig = sign(&ctx.bob, &valid)?;
    ctx.chain
        .expect_revert(
            "relayed registration with a deadline the account did not sign",
            relayer,
            d.keystore,
            abi::set_auth_policy_with_sig_calldata(&policy(now + 3601)?, &sig),
            U256::ZERO,
            "Keystore_InvalidSignature",
        )
        .await?;
    let calldata = abi::set_auth_policy_with_sig_calldata(&valid, &sig);
    let r = ctx
        .chain
        .send(
            "Bob setAuthPolicyWithSig (sent by the relayer)",
            &ctx.relayer,
            d.keystore,
            calldata.clone(),
            U256::ZERO,
        )
        .await?;
    ensure!(
        footprint(&r)
            == vec![
                (d.keystore, IKeystore::RootSuperseded::SIGNATURE_HASH),
                (d.keystore, IKeystore::LeafInserted::SIGNATURE_HASH),
                (d.keystore, IKeystore::AuthPolicySet::SIGNATURE_HASH),
            ],
        "setAuthPolicyWithSig footprint {:?}",
        footprint(&r)
    );
    ctx.chain
        .expect_revert(
            "replay the relayed registration",
            relayer,
            d.keystore,
            calldata,
            U256::ZERO,
            "Keystore_AuthPolicyAlreadySet",
        )
        .await?;
    println!("  ✓ Bob registered by the relayer with setAuthPolicyWithSig (crate EIP-712 digest accepted)");
    Ok(r)
}

/// Returns the withdraw from D1's change note and the 16 tiny deposits.
async fn state_root_history(
    ctx: &Ctx,
    w1: &TransactPlan,
) -> Result<(TransactPlan, Vec<DepositPlan>)> {
    let d = &ctx.deployed;
    let p = &ctx.chain.provider;
    let me = ctx.alice.address();
    let s = ctx.sync().await?;
    let change = s.spend_note(&w1.change)?;
    let stale = ops::plan_withdraw(
        ctx,
        &ctx.alice_keys,
        change,
        ETH / 10,
        direct_params(&ctx.alice),
        &s,
        &ctx.asp.tree()?,
    )?;
    let root = stale.inputs.state_root;
    let mut tiny = Vec::new();
    for i in 1..=crate::checks::ROOT_HISTORY_SIZE as u128 {
        let plan = ops::plan_deposit(
            ctx,
            ctx.alice.addr(),
            &ctx.alice_keys,
            NATIVE_ASSET,
            i,
            U256::ZERO,
        )?;
        send_deposit(ctx, "tiny deposit", &plan, &ctx.alice).await?;
        tiny.push(plan);
        let known = ctx.syncer.is_known_state_root(p, root, None).await?;
        let expect_known = i < crate::checks::ROOT_HISTORY_SIZE as u128;
        ensure!(
            known == expect_known,
            "after {i} inserts the old root is known = {known}"
        );
    }
    ctx.chain
        .expect_revert(
            "transact against an evicted state root",
            me,
            d.pool_vault,
            stale.transact_calldata()?,
            U256::ZERO,
            "PoolVault_UnknownStateRoot",
        )
        .await?;
    let s = ctx.sync().await?;
    let plan = ops::plan_withdraw(
        ctx,
        &ctx.alice_keys,
        change,
        ETH / 10,
        direct_params(&ctx.alice),
        &s,
        &ctx.asp.tree()?,
    )?;
    let before = ctx.chain.balance(me).await?;
    let r = ctx
        .chain
        .send(
            "withdraw from a change note",
            &ctx.alice,
            d.pool_vault,
            plan.transact_calldata()?,
            U256::ZERO,
        )
        .await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    ops::check_transact_receipt(ctx, &ctx.alice_keys, &plan, &r, me, None, ts)?;
    ensure!(
        ctx.chain.balance(me).await? == before + U256::from(plan.amount_out) - gas_cost(&r),
        "Alice was not paid"
    );
    println!("  ✓ state root known after 15 inserts, evicted by the 16th (UnknownStateRoot); re-proven spend of D1's change note landed");
    Ok((plan, tiny))
}

/// Spend the relayed withdraw's change note into a new note of the same value: `amountOut = 0`,
/// `tokenIdOut = 0`, nothing leaves the pool (the relay refuses it: `ZeroWithdrawal`).
async fn self_transfer(ctx: &Ctx, w2: &TransactPlan) -> Result<TransactPlan> {
    let d = &ctx.deployed;
    let me = ctx.alice.address();
    let s = ctx.sync().await?;
    let input = s.spend_note(&w2.change)?;
    let plan = ops::plan_withdraw(
        ctx,
        &ctx.alice_keys,
        input,
        0,
        direct_params(&ctx.alice),
        &s,
        &ctx.asp.tree()?,
    )?;
    ensure!(
        plan.inputs.token_out == Address::ZERO && plan.change.value == input.note.value,
        "an internal transfer has tokenIdOut 0 and keeps the whole value"
    );
    let via_relay = TransactParams {
        processor: from_alloy_address(d.relay),
        data: payout_routing_data(ctx.recipient.addr(), ctx.relayer.addr(), 0, 0),
    };
    let relay_calldata = abi::relay_calldata(
        &plan.proof,
        1,
        1,
        &via_relay,
        std::slice::from_ref(&plan.note_data),
    )?;
    ctx.chain
        .expect_revert(
            "relay of an amountOut = 0 proof",
            ctx.relayer.address(),
            d.relay,
            relay_calldata,
            U256::ZERO,
            "PrivacyPoolRelay_ZeroWithdrawal",
        )
        .await?;
    let (pool0, me0) = (
        ctx.chain.balance(d.pool_vault).await?,
        ctx.chain.balance(me).await?,
    );
    let r = ctx
        .chain
        .send(
            "internal transfer",
            &ctx.alice,
            d.pool_vault,
            plan.transact_calldata()?,
            U256::ZERO,
        )
        .await?;
    let ts = ctx.receipt_timestamp(&r).await?;
    ops::check_transact_receipt(ctx, &ctx.alice_keys, &plan, &r, me, None, ts)?;
    ensure!(
        ctx.chain.balance(d.pool_vault).await? == pool0
            && ctx.chain.balance(me).await? == me0 - gas_cost(&r),
        "an internal transfer moved ETH"
    );
    println!("  ✓ 0.2 ETH re-noted in the pool: Transacted(asset 0x0, withdrawn 0), no ETH moved");
    Ok(plan)
}

async fn final_sync(
    ctx: &Ctx,
    dep: &Deposits,
    withdraws: [&TransactPlan; 4],
    tiny: &[DepositPlan],
) -> Result<()> {
    let d = &ctx.deployed;
    let p = &ctx.chain.provider;
    let s = ctx.sync().await?;
    let found = discover(&ctx.alice_keys, ctx.alice.addr(), &s.logs, &s.activity)?;
    let [w1, w2, w3, w4] = withdraws;
    let expect: Vec<(Note, Option<InsertKind>)> = [
        (dep.d1.note, Some(InsertKind::Transact)),
        (dep.d2.note, Some(InsertKind::Transact)),
        (dep.d3.note, Some(InsertKind::Ragequit)),
        (dep.d4.note, Some(InsertKind::Ragequit)),
        (w1.change, Some(InsertKind::Transact)),
        (w2.change, Some(InsertKind::Transact)),
        (w3.change, None),
        (w4.change, None),
    ]
    .into_iter()
    .chain(tiny.iter().map(|t| (t.note, None)))
    .collect();
    ensure!(
        found.len() == expect.len(),
        "discovered {} notes, expected {}",
        found.len(),
        expect.len()
    );
    let mut unspent_eth = U256::ZERO;
    for (note, spent) in &expect {
        let c = note.commitment()?;
        let n = found
            .iter()
            .find(|n| n.commitment == c)
            .ok_or_else(|| anyhow!("note {} not discovered", c.to_decimal()))?;
        ensure!(n.note == *note, "discovered note differs");
        ensure!(
            n.spent.map(|i| i.kind) == *spent,
            "spend status of {}",
            c.to_decimal()
        );
        ensure!(
            ctx.syncer.commitment_timestamp(p, c).await? == Some(n.inserted.timestamp),
            "commitments(c) disagrees with the verified leaf"
        );
        ensure!(
            ctx.syncer.nullifier_spent_at(p, n.nullifier).await? == n.spent.map(|i| i.timestamp),
            "spentNullifiers(n) disagrees with the verified leaf"
        );
        if spent.is_none() && note.token == NATIVE_ASSET {
            unspent_eth += U256::from(note.value);
        }
    }
    ensure!(
        ctx.chain.balance(d.pool_vault).await? == unspent_eth,
        "PoolVault ETH balance is not the sum of unspent notes"
    );
    let erc = IMockERC20::new(d.mock_erc20, p);
    ensure!(
        erc.balanceOf(d.pool_vault).call().await?.is_zero(),
        "PoolVault still holds mUSD"
    );
    ensure!(
        erc.balanceOf(d.entrypoint).call().await? == dep.d3.fee,
        "Entrypoint fee balance"
    );
    ensure!(
        discover(&ctx.bob_keys, ctx.bob.addr(), &s.logs, &s.activity)?.is_empty(),
        "Bob discovered notes"
    );
    ensure!(
        s.keystore
            .position(ctx.bob_keys.keystore_leaf(ctx.bob.addr())?)
            == Some(1),
        "Bob's keystore leaf"
    );
    println!(
        "  ✓ full rescan to block {}: {} notes, spends match spentNullifiers/commitments; PoolVault holds exactly the unspent ETH; no mUSD left",
        s.head,
        found.len()
    );
    Ok(())
}
