//! PASS/FAIL bookkeeping, timings, and a JSON-RPC request counter.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use alloy::rpc::json_rpc::{RequestPacket, ResponsePacket};
use alloy::transports::{TransportError, TransportFut};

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

// --- JSON-RPC request counter ------------------------------------------------------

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
