//! `v2::Syncer` helpers added by the stage-4 cross-module review: decoding a
//! batch of logs (a receipt's), reading the published association set at one
//! block, and one reader of `latestASPRoot` for the sync and the flows' gates.
//!
//! Logs come from `fixtures/v2/flow/journal/sepolia_state_ops.json` (raw
//! Sepolia v9 `eth_getLogs`); the chain reads are answered by alloy's mock
//! transport or by a recording `eth_call` provider, so nothing here touches
//! the network.
#![cfg(feature = "onchain")]

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};

use privacy_pools::alloy::eips::BlockId;
use privacy_pools::alloy::primitives::{Address as AAddress, Bytes, TxKind, U256};
use privacy_pools::alloy::providers::network::Ethereum;
use privacy_pools::alloy::providers::{
    Caller, EthCall, EthCallManyParams, EthCallParams, Provider, ProviderCall, RootProvider,
};
use privacy_pools::alloy::rpc::client::RpcClient;
use privacy_pools::alloy::rpc::types::{Log, TransactionRequest};
use privacy_pools::alloy::sol_types::SolCall;
use privacy_pools::alloy::transports::mock::Asserter;
use privacy_pools::alloy::transports::{RpcError, TransportErrorKind, TransportResult};
use privacy_pools::v2::abi::IASPRegistry;
use privacy_pools::v2::{Deployment, Syncer};
use privacy_pools::Field;
use serde_json::{json, Value};

const STATE_OPS: &str = include_str!("fixtures/v2/flow/journal/sepolia_state_ops.json");

/// A minimal executor: the mock transports never wait on I/O.
fn block_on<F: Future>(future: F) -> F::Output {
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::park(),
        }
    }
}

fn sepolia() -> Syncer {
    Syncer::new(Deployment::SEPOLIA)
}

fn raw_logs() -> Vec<Log> {
    let fixture: Value = serde_json::from_str(STATE_OPS).unwrap();
    serde_json::from_value(fixture["logs"].clone()).unwrap()
}

// --- decode_logs ----------------------------------------------------------------------

/// Integration m2: every wallet (and four of the crate's own test files)
/// re-wrote the loop turning a receipt's logs into `ChainEvent`s for
/// `transact::verify_spend`. `Syncer::decode_logs` is that loop: in order,
/// the deployment's tracked events only, `removed` logs skipped.
#[test]
fn decode_logs_is_decode_over_the_live_logs_without_removed_ones() {
    let syncer = sepolia();
    let logs = raw_logs();
    let one_by_one: Vec<_> = logs
        .iter()
        .filter_map(|l| syncer.decode(l).unwrap())
        .collect();
    assert_eq!(one_by_one.len(), 10);
    assert_eq!(syncer.decode_logs(&logs).unwrap(), one_by_one);
    assert!(syncer.decode_logs(&[]).unwrap().is_empty());

    // A reorged-out log is skipped (`decode` alone would still decode it).
    let mut with_removed = logs.clone();
    with_removed[0].removed = true;
    assert!(syncer.decode(&with_removed[0]).unwrap().is_some());
    assert_eq!(
        syncer.decode_logs(&with_removed).unwrap(),
        one_by_one[1..].to_vec()
    );

    // Another contract's logs (a token transfer, a relay) are not ours.
    let mut foreign = logs[0].clone();
    foreign.inner.address = AAddress::repeat_byte(0x11);
    let mut mixed = vec![foreign];
    mixed.extend(logs.iter().cloned());
    assert_eq!(syncer.decode_logs(&mixed).unwrap(), one_by_one);

    // A tracked log that does not decode is an error, not a skip.
    let mut broken = logs.clone();
    let truncated = broken[0].inner.data.data.slice(..10);
    broken[0].inner.data = privacy_pools::alloy::primitives::LogData::new_unchecked(
        broken[0].inner.data.topics().to_vec(),
        truncated,
    );
    assert!(syncer.decode_logs(&broken).is_err());
}

// --- latestASPRoot in every revert form ----------------------------------------------------

/// Every form a node reports `ASPRegistry_EmptyAssociationSet()` (`b89692d7`)
/// in, and near misses that are not it.
fn empty_set_forms() -> Vec<(Value, bool)> {
    vec![
        // geth / anvil: revert data in `data`.
        (
            json!({"code": 3, "message": "execution reverted", "data": "0xb89692d7"}),
            true,
        ),
        // `data` without `0x`, and inside an object.
        (
            json!({"code": 3, "message": "execution reverted", "data": "b89692d7"}),
            true,
        ),
        (
            json!({"code": -32000, "message": "execution reverted", "data": {"data": "0xb89692d7"}}),
            true,
        ),
        // A gateway that capitalises the message.
        (
            json!({"code": 3, "message": "Execution Reverted", "data": "0xb89692d7"}),
            true,
        ),
        // Nethermind / OpenEthereum: `"Reverted 0x…"` in `data`.
        (
            json!({"code": -32015, "message": "VM execution error.", "data": "Reverted 0xb89692d7"}),
            true,
        ),
        // helios: only in the message.
        (
            json!({"code": 1, "message": "execution reverted: b89692d7"}),
            true,
        ),
        (
            json!({"code": 1, "message": "execution reverted: 0xb89692d7", "data": null}),
            true,
        ),
        // Not the empty-set error.
        (
            json!({"code": 1, "message": "execution reverted: 5f3a5d0e"}),
            false,
        ),
        (
            json!({"code": 3, "message": "execution reverted", "data": "0xb89692d700"}),
            false,
        ),
        (
            json!({"code": -32015, "message": "VM execution error.", "data": "Reverted 0xb89692d7ff"}),
            false,
        ),
        (
            json!({"code": 1, "message": "execution reverted: b89692d7 (and more)"}),
            false,
        ),
        // Not a revert at all, even with the bytes in `data`.
        (
            json!({"code": -32000, "message": "header not found", "data": "0xb89692d7"}),
            false,
        ),
        (json!({"code": 1, "message": "execution reverted"}), false),
    ]
}

/// integration N3: `Syncer::latest_asp_root` and the gates' private
/// `published_asp_root` detected the empty-set revert with separate code, and
/// disagreed: the sync missed Nethermind's `"Reverted 0x…"` and a capitalised
/// `"Execution Reverted"` message. Now `check_proof_roots` reads the root
/// through `latest_asp_root`, which recognises every form
/// `gates::revert_from_rpc_error` does, exactly.
#[test]
fn latest_asp_root_reads_the_empty_set_in_every_form() {
    let asserter = Asserter::new();
    let provider = RootProvider::new(RpcClient::mocked(asserter.clone()));
    let syncer = sepolia();
    for (error, empty) in empty_set_forms() {
        asserter.push_failure(serde_json::from_value(error.clone()).unwrap());
        let got = block_on(syncer.latest_asp_root(&provider, None));
        if empty {
            assert_eq!(got.unwrap(), None, "{error}");
        } else {
            assert!(got.is_err(), "{error}: {got:?}");
        }
    }
    asserter.push_success(&format!("0x{:064x}", 7));
    assert_eq!(
        block_on(syncer.latest_asp_root(&provider, None)).unwrap(),
        Some(Field::from(7u64))
    );
    assert!(asserter.read_q().is_empty());
}

#[cfg(feature = "keys-v2")]
#[test]
fn the_root_gate_and_the_sync_agree_on_every_form() {
    use privacy_pools::v2::flow::gates::{revert_from_rpc_error, Revert};
    use privacy_pools::v2::flow::FlowError;
    let syncer = sepolia();
    let word = |x: u64| Value::String(format!("0x{x:064x}"));
    for (error, empty) in empty_set_forms() {
        // The gates' decoder names it exactly when the sync reads "empty".
        let e: privacy_pools::alloy::transports::TransportError =
            RpcError::ErrorResp(serde_json::from_value(error.clone()).unwrap());
        assert_eq!(
            revert_from_rpc_error(&e) == Some(Revert::EmptyAssociationSet),
            empty,
            "{error}"
        );
        // check_proof_roots: state root known, keystore root known, then the
        // ASP root read: AspRootStale for an empty registry, an error for
        // any other failure.
        let asserter = Asserter::new();
        let provider = RootProvider::new(RpcClient::mocked(asserter.clone()));
        asserter.push_success(&word(1));
        asserter.push_success(&word(1));
        asserter.push_failure(serde_json::from_value(error.clone()).unwrap());
        let got = block_on(syncer.check_proof_roots(
            &provider,
            Field::from(1u64),
            Field::from(2u64),
            Field::from(3u64),
        ));
        if empty {
            assert!(
                matches!(got, Err(FlowError::AspRootStale)),
                "{error}: {got:?}"
            );
        } else {
            assert!(matches!(got, Err(FlowError::Crate(_))), "{error}: {got:?}");
        }
    }
}

// --- latest_association_set ------------------------------------------------------------------

/// One `eth_call` answer, by calldata selector.
type Answer = Arc<dyn Fn(&[u8]) -> TransportResult<Bytes> + Send + Sync>;
/// The `eth_call`s made: selector and block.
type Seen = Arc<Mutex<Vec<([u8; 4], Option<BlockId>)>>>;

#[derive(Clone)]
struct RecordingCaller {
    answer: Answer,
    seen: Seen,
}

impl Caller<Ethereum, Bytes> for RecordingCaller {
    fn call(
        &self,
        params: EthCallParams<Ethereum>,
    ) -> TransportResult<ProviderCall<EthCallParams<Ethereum>, Bytes>> {
        let tx = params.data();
        assert_eq!(
            tx.to,
            Some(TxKind::Call(Deployment::SEPOLIA.asp_registry)),
            "every read goes to the registry"
        );
        let data = tx.input.input().cloned().unwrap_or_default().to_vec();
        let selector: [u8; 4] = data[..4].try_into().unwrap();
        self.seen.lock().unwrap().push((selector, params.block()));
        Ok(ProviderCall::ready((self.answer)(&data)))
    }

    fn estimate_gas(
        &self,
        _: EthCallParams<Ethereum>,
    ) -> TransportResult<ProviderCall<EthCallParams<Ethereum>, Bytes>> {
        Err(TransportErrorKind::custom_str("unsupported"))
    }

    fn call_many(
        &self,
        _: EthCallManyParams<'_>,
    ) -> TransportResult<ProviderCall<EthCallManyParams<'static>, Bytes>> {
        Err(TransportErrorKind::custom_str("unsupported"))
    }
}

/// `eth_call`s answered by [`RecordingCaller`]; everything else (here
/// `eth_blockNumber`) from the returned FIFO mock.
struct RecordingProvider {
    root: RootProvider,
    caller: RecordingCaller,
}

impl Provider for RecordingProvider {
    fn root(&self) -> &RootProvider {
        &self.root
    }

    fn call(&self, tx: TransactionRequest) -> EthCall<Ethereum, Bytes> {
        EthCall::call(self.caller.clone(), tx)
    }
}

fn recording(answer: Answer) -> (RecordingProvider, Asserter, Seen) {
    let asserter = Asserter::new();
    let seen: Seen = Arc::default();
    let provider = RecordingProvider {
        root: RootProvider::new(RpcClient::mocked(asserter.clone())),
        caller: RecordingCaller {
            answer,
            seen: seen.clone(),
        },
    };
    (provider, asserter, seen)
}

/// The ABI encoding of a `bytes` return value.
fn abi_bytes(b: &[u8]) -> Bytes {
    let mut out = vec![0u8; 64];
    out[31] = 0x20;
    out[56..64].copy_from_slice(&(b.len() as u64).to_be_bytes());
    out.extend_from_slice(b);
    out.resize(64 + b.len().div_ceil(32) * 32, 0);
    Bytes::from(out)
}

const CID: &[u8] = b"bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

fn registry(root: u64) -> Answer {
    Arc::new(move |data: &[u8]| {
        if data.starts_with(&IASPRegistry::latestASPRootCall::SELECTOR) {
            Ok(Bytes::from(U256::from(root).to_be_bytes::<32>().to_vec()))
        } else if data.starts_with(&IASPRegistry::latestIPFSCIDCall::SELECTOR) {
            Ok(abi_bytes(CID))
        } else {
            Err(TransportErrorKind::custom_str("unexpected call"))
        }
    })
}

/// Lifecycle F2: no `Syncer` reader of the registry CID, and two "latest"
/// reads (`latest_asp_root(None)` and `latestIPFSCID()`) can straddle an
/// `updateASPRoot`, pairing a root with the next root's CID.
/// `latest_association_set` reads both at one block: the given one, or the
/// head it reads first.
#[test]
fn latest_association_set_reads_root_and_cid_at_one_block() {
    let syncer = sepolia();
    let (provider, asserter, seen) = recording(registry(7));
    asserter.push_success(&"0xb8d6e5");
    let (root, cid) = block_on(syncer.latest_association_set(&provider, None))
        .unwrap()
        .unwrap();
    assert_eq!(root, Field::from(7u64));
    assert_eq!(cid, CID);
    let pinned = Some(BlockId::number(0xb8_d6e5));
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            (IASPRegistry::latestASPRootCall::SELECTOR, pinned),
            (IASPRegistry::latestIPFSCIDCall::SELECTOR, pinned),
        ]
    );
    assert!(asserter.read_q().is_empty());

    // An explicit block: no head read, both calls at it.
    let (provider, asserter, seen) = recording(registry(9));
    let got = block_on(syncer.latest_association_set(&provider, Some(12_345))).unwrap();
    assert_eq!(got, Some((Field::from(9u64), CID.to_vec())));
    assert!(seen
        .lock()
        .unwrap()
        .iter()
        .all(|(_, b)| *b == Some(BlockId::number(12_345))));
    assert_eq!(seen.lock().unwrap().len(), 2);
    assert!(asserter.read_q().is_empty());
}

#[test]
fn latest_association_set_is_none_while_the_registry_is_empty() {
    let syncer = sepolia();
    let empty: Answer = Arc::new(|data: &[u8]| {
        assert!(
            data.starts_with(&IASPRegistry::latestASPRootCall::SELECTOR),
            "no CID read for an empty registry"
        );
        Err(RpcError::ErrorResp(
            serde_json::from_value(json!({"code": 1, "message": "execution reverted: b89692d7"}))
                .unwrap(),
        ))
    });
    let (provider, _asserter, seen) = recording(empty);
    assert_eq!(
        block_on(syncer.latest_association_set(&provider, Some(5))).unwrap(),
        None
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
    // Any other failure is an error.
    let failing: Answer = Arc::new(|_: &[u8]| Err(TransportErrorKind::custom_str("rate limited")));
    let (provider, _asserter, _) = recording(failing);
    assert!(block_on(syncer.latest_association_set(&provider, Some(5))).is_err());
    // So is a failing head read.
    let (provider, asserter, _) = recording(registry(7));
    asserter.push_failure_msg("upstream down");
    assert!(block_on(syncer.latest_association_set(&provider, None)).is_err());
}

// --- scan: throttling vs range caps -------------------------------------------------

fn scanner(chunk_size: u64) -> Syncer {
    let mut syncer = sepolia();
    syncer.chunk_size = chunk_size;
    syncer
}

/// A provider over alloy's mock transport, bare or behind alloy's
/// `RetryBackoffLayer` with no retries left (it gives up at once, without
/// sleeping, as it does after its last retry).
fn mocked(asserter: &Asserter, retry: Option<bool>) -> RootProvider {
    use privacy_pools::alloy::rpc::client::ClientBuilder;
    use privacy_pools::alloy::transports::layers::{RateLimitRetryPolicy, RetryBackoffLayer};
    use privacy_pools::alloy::transports::mock::MockTransport;
    use privacy_pools::v2::ThrottleRetryPolicy;
    let transport = MockTransport::new(asserter.clone());
    match retry {
        None => RootProvider::new(RpcClient::mocked(asserter.clone())),
        // alloy's default policy
        Some(false) => RootProvider::new(
            ClientBuilder::default()
                .layer(RetryBackoffLayer::new_with_policy(
                    0,
                    1,
                    100,
                    RateLimitRetryPolicy::default(),
                ))
                .transport(transport, true),
        ),
        // the crate's
        Some(true) => RootProvider::new(
            ClientBuilder::default()
                .layer(RetryBackoffLayer::new_with_policy(
                    0,
                    1,
                    100,
                    ThrottleRetryPolicy,
                ))
                .transport(transport, true),
        ),
    }
}

const PROVIDERS: [Option<bool>; 3] = [None, Some(false), Some(true)];

/// A rate limit or a used-up quota fails the scan on the request that met
/// it, also behind a retry layer that has given up. Splitting would only send
/// more requests to a provider that refuses them (seen live on Tenderly: one
/// rate-limited 50k-block chunk became 17 failing requests, down to one
/// block). The answers queued after it stay unread.
#[test]
fn scan_fails_at_once_when_throttled() {
    for retry in PROVIDERS {
        for error in [
            json!({ "code": -32005, "message": "rate limit exceeded" }),
            json!({ "code": 429, "message": "Your app has exceeded its compute units per second capacity" }),
            json!({ "code": 15, "message": "Too many request, try again later" }),
            json!({ "code": -32600, "message": "Monthly capacity limit exceeded." }),
        ] {
            let asserter = Asserter::new();
            let provider = mocked(&asserter, retry);
            asserter.push_failure(serde_json::from_value(error.clone()).unwrap());
            asserter.push_success(&Vec::<Value>::new());
            asserter.push_success(&Vec::<Value>::new());
            let err = block_on(scanner(1_000).scan(&provider, 100, 1_099)).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("eth_getLogs 100-1099") && msg.contains("throttling"),
                "{retry:?} {error}: {msg}"
            );
            assert_eq!(
                asserter.read_q().len(),
                2,
                "{retry:?} {error}: no request after it"
            );
        }
    }
}

/// A range or result-size cap is split and the halves fetched, including
/// Infura's cap, whose `-32005` code is the one it also uses for rate limits
/// (and which alloy's default retry policy retries, then gives up on).
#[test]
fn scan_splits_on_a_range_cap() {
    for retry in PROVIDERS {
        for error in [
            json!({ "code": -32005, "message": "query returned more than 10000 results. Try with this block range [0x64, 0x2bc]." }),
            json!({ "code": -32602, "message": "Log response size exceeded." }),
            json!({ "code": -32005, "message": "Too many logs requested. Max logs per response is 20000." }),
        ] {
            let asserter = Asserter::new();
            let provider = mocked(&asserter, retry);
            asserter.push_failure(serde_json::from_value(error.clone()).unwrap());
            asserter.push_success(&Vec::<Value>::new());
            asserter.push_success(&Vec::<Value>::new());
            let logs = block_on(scanner(1_000).scan(&provider, 100, 1_099)).unwrap();
            assert!(logs.events().is_empty(), "{retry:?} {error}");
            assert!(
                asserter.read_q().is_empty(),
                "{retry:?} {error}: both halves fetched"
            );
        }
    }
}

/// Throttling met on a half of a split chunk also stops the scan there.
#[test]
fn scan_stops_when_throttled_inside_a_split() {
    for retry in PROVIDERS {
        let asserter = Asserter::new();
        let provider = mocked(&asserter, retry);
        asserter.push_failure(
            serde_json::from_value(
                json!({ "code": -32602, "message": "Log response size exceeded." }),
            )
            .unwrap(),
        );
        asserter.push_failure(
            serde_json::from_value(json!({ "code": -32005, "message": "rate limit exceeded" }))
                .unwrap(),
        );
        asserter.push_success(&Vec::<Value>::new());
        let err = block_on(scanner(1_000).scan(&provider, 100, 1_099)).unwrap_err();
        assert!(
            err.to_string().contains("eth_getLogs 100-599"),
            "{retry:?}: {err}"
        );
        assert_eq!(asserter.read_q().len(), 1, "{retry:?}");
    }
}
