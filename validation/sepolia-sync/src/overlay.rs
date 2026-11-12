//! A local state overlay for positive controls on live state.
//!
//! Sepolia v9 answers "no" to most capability gates (no verifier embeds the
//! ceremony keys, the Keystore has no `setAuthPolicyWithSig`, the pool is
//! unpaused), so a crate that always said "no" would pass the live rows. The
//! overlay substitutes code and storage words *locally* so the same crate
//! calls, over otherwise live state, must say "yes":
//!
//! - `eth_getCode` / `eth_getStorageAt` of an overlaid account / slot are
//!   answered here (never sent);
//! - every `eth_call` is sent with the overlay as its state override (third
//!   parameter, merged into one the caller already passed) — the standard
//!   read-only `eth_call` override, executed by the node on live state.
//!
//! Nothing is written anywhere. Empty (the default), the layer passes every
//! request through untouched; sections set it only inside a scope
//! ([`Overlay::set`] returns a guard that clears it).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use alloy::primitives::{Address as A, B256, U256};
use alloy::rpc::json_rpc::{Id, Request, RequestPacket, Response, ResponsePacket, ResponsePayload};
use alloy::transports::{TransportError, TransportErrorKind, TransportFut};
use serde_json::{json, Value};

use crate::raw::hex0x;

/// Requests the overlay handled: (eth_getCode answered locally,
/// eth_getStorageAt answered locally, eth_call sent with the override).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hits {
    pub code: u64,
    pub storage: u64,
    pub calls: u64,
}

#[derive(Default)]
struct State {
    code: BTreeMap<A, Vec<u8>>,
    storage: BTreeMap<(A, B256), B256>,
    /// Since the last `set`.
    hits: Hits,
    /// Over the whole run.
    total: Hits,
}

impl State {
    fn is_empty(&self) -> bool {
        self.code.is_empty() && self.storage.is_empty()
    }

    /// The overlay as an `eth_call` state-override object.
    fn override_json(&self) -> Value {
        let mut o = serde_json::Map::new();
        for (a, code) in &self.code {
            o.insert(a.to_string(), json!({ "code": hex0x(code) }));
        }
        for ((a, slot), v) in &self.storage {
            let e = o.entry(a.to_string()).or_insert_with(|| json!({}));
            let diff = e
                .as_object_mut()
                .expect("object")
                .entry("stateDiff")
                .or_insert_with(|| json!({}));
            diff[slot.to_string()] = json!(v.to_string());
        }
        Value::Object(o)
    }
}

#[derive(Clone, Default)]
pub struct Overlay(Arc<Mutex<State>>);

/// Clears the overlay when dropped.
pub struct Scope(Overlay);

impl Drop for Scope {
    fn drop(&mut self) {
        let mut s = self.0 .0.lock().expect("overlay lock");
        s.code.clear();
        s.storage.clear();
    }
}

impl Scope {
    /// Requests handled since this scope was set.
    pub fn hits(&self) -> Hits {
        self.0 .0.lock().expect("overlay lock").hits
    }
}

impl Overlay {
    /// Overlay `code` (account → runtime code) and `storage` ((account,
    /// slot) → word) until the returned scope is dropped.
    pub fn set(&self, code: Vec<(A, Vec<u8>)>, storage: Vec<(A, B256, B256)>) -> Scope {
        let mut s = self.0.lock().expect("overlay lock");
        assert!(s.is_empty(), "overlay scopes do not nest");
        s.code = code.into_iter().collect();
        s.storage = storage.into_iter().map(|(a, k, v)| ((a, k), v)).collect();
        s.hits = Hits::default();
        Scope(self.clone())
    }

    pub fn total(&self) -> Hits {
        self.0.lock().expect("overlay lock").total
    }

    fn rewrite(&self, req: RequestPacket) -> Result<Routed, TransportError> {
        let mut s = self.0.lock().expect("overlay lock");
        if s.is_empty() {
            return Ok(Routed::Forward(req));
        }
        let RequestPacket::Single(r) = req else {
            return Err(TransportErrorKind::custom_str(
                "overlay active: batch requests are not supported",
            ));
        };
        let bad = |what: &str| TransportErrorKind::custom_str(&format!("overlay: {what}"));
        let mut params: Vec<Value> = match r.params() {
            Some(p) => serde_json::from_str(p.get()).map_err(|_| bad("params are not an array"))?,
            None => Vec::new(),
        };
        let account = |v: Option<&Value>| -> Result<A, TransportError> {
            v.and_then(Value::as_str)
                .and_then(|x| x.parse().ok())
                .ok_or_else(|| bad("no account parameter"))
        };
        match r.method() {
            "eth_getCode" => {
                let a = account(params.first())?;
                if let Some(code) = s.code.get(&a) {
                    let v = json!(hex0x(code));
                    s.hits.code += 1;
                    s.total.code += 1;
                    return local(r.id(), v);
                }
            }
            "eth_getStorageAt" => {
                let a = account(params.first())?;
                let slot = params
                    .get(1)
                    .and_then(Value::as_str)
                    .and_then(|x| U256::from_str_radix(x.strip_prefix("0x").unwrap_or(x), 16).ok())
                    .ok_or_else(|| bad("no slot parameter"))?;
                if let Some(v) = s.storage.get(&(a, B256::from(slot))) {
                    let v = json!(v.to_string());
                    s.hits.storage += 1;
                    s.total.storage += 1;
                    return local(r.id(), v);
                }
            }
            "eth_call" => {
                if params.is_empty() {
                    return Err(bad("eth_call without a transaction"));
                }
                if params.len() == 1 {
                    params.push(json!("latest"));
                }
                let ours = s.override_json();
                if params.len() == 2 {
                    params.push(ours);
                } else {
                    merge(&mut params[2], ours).map_err(|e| bad(&e))?;
                }
                s.hits.calls += 1;
                s.total.calls += 1;
                let req = Request::new(r.method_clone(), r.id().clone(), params)
                    .serialize()
                    .map_err(|e| bad(&e.to_string()))?;
                return Ok(Routed::Forward(RequestPacket::Single(req)));
            }
            _ => {}
        }
        Ok(Routed::Forward(RequestPacket::Single(r)))
    }
}

/// Merge the overlay `ours` into a caller's state override `theirs`, per
/// account (the overlay wins on code and on the same storage slot).
fn merge(theirs: &mut Value, ours: Value) -> Result<(), String> {
    let t = theirs
        .as_object_mut()
        .ok_or("caller's state override is not an object")?;
    let Value::Object(ours) = ours else {
        return Err("overlay override is not an object".into());
    };
    for (k, v) in ours {
        let a: A = k.parse().map_err(|_| format!("bad account {k}"))?;
        let existing = t
            .iter()
            .find(|(k2, _)| k2.parse::<A>().ok() == Some(a))
            .map(|(k2, _)| k2.clone());
        let Some(key) = existing else {
            t.insert(k, v);
            continue;
        };
        let entry = t[&key]
            .as_object_mut()
            .ok_or("account override is not an object")?;
        if entry.contains_key("state") && v.get("stateDiff").is_some() {
            return Err(format!("{k}: both state and stateDiff"));
        }
        if let Some(code) = v.get("code") {
            entry.insert("code".into(), code.clone());
        }
        if let Some(Value::Object(diff)) = v.get("stateDiff") {
            let d = entry
                .entry("stateDiff")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or("stateDiff is not an object")?;
            for (slot, w) in diff {
                d.insert(slot.clone(), w.clone());
            }
        }
    }
    Ok(())
}

fn local(id: &Id, v: Value) -> Result<Routed, TransportError> {
    let raw = serde_json::value::to_raw_value(&v)
        .map_err(|e| TransportErrorKind::custom_str(&e.to_string()))?;
    Ok(Routed::Local(ResponsePacket::Single(Response {
        id: id.clone(),
        payload: ResponsePayload::Success(raw),
    })))
}

enum Routed {
    Local(ResponsePacket),
    Forward(RequestPacket),
}

pub struct OverlayLayer(pub Overlay);

impl<S> tower::Layer<S> for OverlayLayer {
    type Service = OverlayService<S>;

    fn layer(&self, inner: S) -> OverlayService<S> {
        OverlayService {
            inner,
            overlay: self.0.clone(),
        }
    }
}

#[derive(Clone)]
pub struct OverlayService<S> {
    inner: S,
    overlay: Overlay,
}

impl<S> tower::Service<RequestPacket> for OverlayService<S>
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
        match self.overlay.rewrite(req) {
            Ok(Routed::Local(resp)) => Box::pin(async move { Ok(resp) }),
            Ok(Routed::Forward(req)) => Box::pin(self.inner.call(req)),
            Err(e) => Box::pin(async move { Err(e) }),
        }
    }
}
