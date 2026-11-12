//! PASS/FAIL bookkeeping, timings, and a JSON-RPC request counter that is
//! also the read-only guard: a method outside [`READ_METHODS`] is refused at
//! the transport and never reaches the RPC.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use alloy::rpc::json_rpc::{RequestPacket, ResponsePacket};
use alloy::transports::{TransportError, TransportErrorKind, TransportFut};

pub struct Row {
    pub section: String,
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Default)]
pub struct Report {
    pub rows: Vec<Row>,
    pub timings: Vec<(String, Duration)>,
    section: String,
}

impl Report {
    pub fn section(&mut self, title: &str) {
        println!("\n== {title}");
        self.section = title.to_string();
    }

    pub fn check(&mut self, name: impl Into<String>, ok: bool, detail: impl Into<String>) -> bool {
        let (name, detail) = (name.into(), clip(&detail.into(), 240));
        let tag = if ok { "PASS" } else { "FAIL" };
        if detail.is_empty() {
            println!("  [{tag}] {name}");
        } else {
            println!("  [{tag}] {name} — {detail}");
        }
        self.rows.push(Row {
            section: self.section.clone(),
            name,
            ok,
            detail,
        });
        ok
    }

    pub fn eq<T: PartialEq + Debug>(&mut self, name: impl Into<String>, got: T, want: T) -> bool {
        let ok = got == want;
        let detail = if ok {
            format!("{got:?}")
        } else {
            format!("got {got:?}, want {want:?}")
        };
        self.check(name, ok, detail)
    }

    /// PASS with the value on `Ok`, FAIL with the error on `Err`.
    pub fn ok<T>(&mut self, name: impl Into<String>, r: privacy_pools::Result<T>) -> Option<T> {
        match r {
            Ok(v) => {
                self.check(name, true, "");
                Some(v)
            }
            Err(e) => {
                self.check(name, false, e.to_string());
                None
            }
        }
    }

    pub fn info(&self, line: impl AsRef<str>) {
        println!("         {}", line.as_ref());
    }

    pub fn time(&mut self, what: impl Into<String>, d: Duration) {
        let what = what.into();
        println!("  (time) {what}: {}", secs(d));
        self.timings.push((what, d));
    }

    pub fn failures(&self) -> impl Iterator<Item = &Row> {
        self.rows.iter().filter(|r| !r.ok)
    }
}

pub fn secs(d: Duration) -> String {
    if d.as_secs_f64() >= 1.0 {
        format!("{:.2} s", d.as_secs_f64())
    } else {
        format!("{:.1} ms", d.as_secs_f64() * 1e3)
    }
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}

// --- JSON-RPC request counter + read-only guard --------------------------------------

/// The only JSON-RPC methods this harness (and every crate call it makes)
/// may send. Anything else — `eth_sendRawTransaction`, `eth_sendTransaction`,
/// `eth_sign*`, `personal_*`, … — is refused by [`CountService`] before the
/// HTTP transport.
pub const READ_METHODS: [&str; 10] = [
    "eth_chainId",
    "eth_blockNumber",
    "eth_getBlockByNumber",
    "eth_getLogs",
    "eth_call",
    "eth_getCode",
    "eth_getStorageAt",
    "eth_getBalance",
    "eth_getTransactionByHash",
    "eth_getTransactionReceipt",
];

/// Prefix of the counter entry for a refused (never sent) request.
pub const REFUSED: &str = "REFUSED ";

/// Requests per method: (successful responses, error responses or transport
/// failures). Error responses include reverts and provider caps.
#[derive(Clone, Default)]
pub struct RpcStats(Arc<Mutex<BTreeMap<String, (u64, u64)>>>);

impl RpcStats {
    pub fn snapshot(&self) -> BTreeMap<String, (u64, u64)> {
        self.0.lock().expect("stats lock").clone()
    }

    pub fn get(&self, method: &str) -> (u64, u64) {
        self.snapshot().get(method).copied().unwrap_or_default()
    }
}

pub struct CountLayer(pub RpcStats);

impl<S> tower::Layer<S> for CountLayer {
    type Service = CountService<S>;

    fn layer(&self, inner: S) -> CountService<S> {
        CountService {
            inner,
            stats: self.0.clone(),
        }
    }
}

#[derive(Clone)]
pub struct CountService<S> {
    inner: S,
    stats: RpcStats,
}

impl<S> tower::Service<RequestPacket> for CountService<S>
where
    S: tower::Service<RequestPacket, Response = ResponsePacket, Error = TransportError>
        + Send
        + Sync
        + Clone
        + 'static,
    S::Future: Send + 'static,
{
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: RequestPacket) -> Self::Future {
        let methods: Vec<String> = req.method_names().map(str::to_owned).collect();
        let stats = self.stats.clone();
        let refused: Vec<String> = methods
            .iter()
            .filter(|m| !READ_METHODS.contains(&m.as_str()))
            .cloned()
            .collect();
        if !refused.is_empty() {
            let mut m = stats.0.lock().expect("stats lock");
            for method in &refused {
                m.entry(format!("{REFUSED}{method}")).or_default().1 += 1;
            }
            let msg = format!(
                "read-only harness: refused {} at the transport",
                refused.join(", ")
            );
            return Box::pin(async move { Err(TransportErrorKind::custom_str(&msg)) });
        }
        let fut = self.inner.call(req);
        Box::pin(async move {
            let res = fut.await;
            let failed = res.as_ref().map_or(true, ResponsePacket::is_error);
            let mut m = stats.0.lock().expect("stats lock");
            for method in methods {
                let e = m.entry(method).or_default();
                if failed {
                    e.1 += 1;
                } else {
                    e.0 += 1;
                }
            }
            res
        })
    }
}

/// Offline self-test of the guard: a [`CountService`] over an inner service
/// that records whether it was reached. Write methods must be refused
/// without reaching it; a read must pass through. No network.
pub async fn guard_self_test() -> Result<(), String> {
    use alloy::rpc::json_rpc::{Id, Request, Response, ResponsePayload};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::Service;

    let reached = Arc::new(AtomicUsize::new(0));
    let r = reached.clone();
    let inner = tower::service_fn(move |req: RequestPacket| {
        r.fetch_add(1, Ordering::SeqCst);
        let id = match &req {
            RequestPacket::Single(s) => s.id().clone(),
            RequestPacket::Batch(_) => Id::None,
        };
        async move {
            let ok = serde_json::value::to_raw_value(&"0x1").expect("raw value");
            Ok::<_, TransportError>(ResponsePacket::Single(Response {
                id,
                payload: ResponsePayload::Success(ok),
            }))
        }
    });
    let stats = RpcStats::default();
    let mut svc = CountService {
        inner,
        stats: stats.clone(),
    };
    let packet = |method: &'static str, params: serde_json::Value| -> RequestPacket {
        RequestPacket::Single(
            Request::new(method, Id::Number(1), params)
                .serialize()
                .expect("serialize"),
        )
    };
    let writes = [
        ("eth_sendRawTransaction", serde_json::json!(["0x00"])),
        ("eth_sendTransaction", serde_json::json!([{}])),
        ("eth_sign", serde_json::json!([])),
        ("eth_signTransaction", serde_json::json!([{}])),
        ("personal_sign", serde_json::json!([])),
        ("eth_estimateGas", serde_json::json!([{}])),
    ];
    for (method, params) in writes {
        if svc.call(packet(method, params)).await.is_ok() {
            return Err(format!("{method} was not refused"));
        }
    }
    if reached.load(Ordering::SeqCst) != 0 {
        return Err("a refused request reached the transport".into());
    }
    if svc
        .call(packet("eth_chainId", serde_json::json!([])))
        .await
        .is_err()
        || reached.load(Ordering::SeqCst) != 1
    {
        return Err("a read did not pass through".into());
    }
    let refused = stats
        .snapshot()
        .keys()
        .filter(|k| k.starts_with(REFUSED))
        .count();
    if refused != 6 {
        return Err(format!("{refused} refusals counted, want 6"));
    }
    Ok(())
}
