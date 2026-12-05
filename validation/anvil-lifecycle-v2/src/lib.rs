//! Privacy Pools v2 on a local anvil: the only place this crate's ceremony-key proofs can be
//! accepted on-chain today (the Sepolia v9 verifiers embed pre-ceremony dev keys).
//!
//! `setup.sh` + `deploy.sh` put the monorepo v1.0.2 stack on a plain anvil with the 27 verifiers
//! rendered from the crate's own vkeys; this crate then checks and drives it:
//!
//! - [`vk`] — is every constant of a circuit's ceremony vkey embedded in a verifier's runtime
//!   code? (PUSH immediates, opcode-aware; plus a raw-substring view for diagnostics). Offline,
//!   tested on fixtures: the local deploy's 27 codes and Sepolia v9's 27.
//! - [`checks`] — post-deploy: parameters, roles, wiring, router selectors, vk-in-code for all
//!   27 (each verifier embeds exactly its own circuit's key).
//! - [`tier0`] — bare `verifyProof` calls with crate proofs of the three bundled circuits:
//!   valid → true; tampered signal, each signal + `r` (`checkField`: PoolVault keys nullifiers
//!   by the raw `uint256`), un-swapped `pB` and off-curve `pA` → false.
//! - [`lifecycle`] — first the v2 building blocks below `v2::flow` end to end (the pre-flow
//!   lifecycle): registration, native and ERC-20 deposits, sync + discovery, ASP publication,
//!   direct and relayed `transact_1x1` withdrawals, ragequit (also while paused), relayed
//!   registration (`setAuthPolicyWithSig`), with the on-chain footprint and the negative
//!   controls of `local-chain.md` §4.2 (as corrected by its verification; `registerAndRelay`
//!   is out of stage-4 scope, see `flow_api::BACKLOG`), then the `v2::flow` scenarios of
//!   critique §4.3 through the crate's public flow API only ([`lifecycle::flow_api`]:
//!   registration, deposits, ASP statuses, gates, direct / relayed withdraw, relayed / self
//!   transfer, rotation (+ race, resend), ragequit while paused, journal, reorg, revocation,
//!   deposit-for, viewing key off / on, consolidation).
//! - [`fork`] — the same `v2::flow` scenarios on an anvil **fork of Sepolia v9** (the live
//!   contracts and state; only the 27 verifiers' code swapped for the ceremony verifiers above),
//!   Sepolia itself only read (`fork-lifecycle.sh`).
//! - [`reverts`] — the harness's own custom-error selector table, an independent check on the
//!   crate's `v2::flow::gates::decode_revert`.
//!
//! Only throwaway keys (anvil's public dev accounts) are used: the v2 keys derived from a
//! SecretDerivation signature are the same on every chain.

pub mod actors;
pub mod chain;
pub mod checks;
pub mod deployed;
pub mod fork;
pub mod lifecycle;
pub mod proving;
pub mod reverts;
pub mod tier0;
pub mod vk;
