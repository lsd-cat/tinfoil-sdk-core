//! pump: docs/ports.md section 2. The loop is the core's `Run`; `feed`
//! runs it on a blocking thread (the Dafny backend is synchronous) and
//! records the outcome. Then the bodies handed to the caller, the
//! conversions at the runtime boundary and the mapping of the core's codes.
#![allow(clippy::manual_async_fn)]

use std::{future::Future, sync::Arc};

use bytes::Bytes;
use dafny_runtime::{DafnyType, Object};
use ehbp_core::{
    EHBPEvents as ev,
    Std::Wrappers as wrappers,
    EHBP::{self as core, string_of, DafnyChar, Sequence},
};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

use super::{
    crypto::Crypto,
    http::{BodyStream, Http},
};
use crate::{Code, Error, Result};

pub(crate) type Headers = Sequence<(Sequence<DafnyChar>, Sequence<DafnyChar>)>;

/// Runs the core's Run on one caller event (Start, DiscoverStart, CallerRead
/// or CallerClose) and records its outcome; None means plaintext was emitted
/// or the exchange closed.
#[rustfmt::skip]
pub(crate) fn feed(x: &Object<Http>, e: ev::Event) -> impl Future<Output = ()> {
    use ev::Action as A;
    let x = x.clone();
    async move {
        tokio::task::spawn_blocking(move || {
            let (h, s) = Http::objects(&x);
            let x = x.as_ref();
            let state = x.state.lock().unwrap().clone();
            let (next, outcome) = ev::_default::Run(&Crypto::object(), &h, &s, &state, &Arc::new(e));
            *x.state.lock().unwrap() = next;
            let wrappers::Option::Some { value: a } = outcome.as_ref() else { return };
            let mut out = x.out.lock().unwrap();
            match a.as_ref() {
                A::Passthrough { .. } => { (out.passthrough, out.status) = (true, u16::from(*a.status())); (out.headers, out.prefix) = (header_pairs(a.headers()), bytes(a.prefix())); }
                A::Done { .. } => { (out.done, out.status, out.headers) = (true, u16::from(*a.status()), header_pairs(a.headers())); }
                A::Finished { .. } => out.finished = true,
                A::Discovered { .. } => out.public_key = bytes(a.publicKey()),
                A::Fail { .. } => { let cause = out.cause.take(); out.failure = Some(error(a.code(), &string(a.message()), cause)); }
                _ => {}
            }
        }).await.expect("Run panicked");
    }
}

/// Held by the caller's future or stream for one exchange; dropping it is cancellation.
pub(crate) struct Guard(pub(crate) Object<Http>);
#[rustfmt::skip]
impl Drop for Guard { fn drop(&mut self) { self.0.as_ref().cancel(); } }

/// The pass-through body: the bytes the core read ahead, then the rest of the native response.
#[rustfmt::skip]
pub(crate) fn passthrough(prefix: Vec<u8>, response: Option<reqwest::Response>, guard: Guard) -> BodyStream {
    Box::pin(async_stream::stream! {
        let _guard = guard;
        if !prefix.is_empty() { yield Ok(Bytes::from(prefix)); }
        if let Some(mut response) = response {
            while let Some(chunk) = response.chunk().await.transpose() {
                let failed = chunk.is_err();
                yield chunk.map_err(Error::from);
                if failed { break; }
            }
        }
    })
}

/// The decrypted body after Done: each pull drives the core with CallerRead until it emits plaintext, finishes or fails.
#[rustfmt::skip]
pub(crate) fn plaintext(guard: Guard) -> BodyStream {
    Box::pin(async_stream::stream! {
        loop {
            feed(&guard.0, ev::Event::CallerRead {}).await;
            let (plain, failure, finished) = {
                let mut out = guard.0.as_ref().out.lock().unwrap();
                (std::mem::take(&mut out.plain), out.failure.take(), out.finished)
            };
            if !plain.is_empty() { yield Ok(Bytes::from(plain)); }
            if let Some(err) = failure { yield Err(err); break; }
            if finished { break; }
        }
    })
}

// conversions: the runtime boundary only.

#[rustfmt::skip]
pub(crate) fn seq(b: &[u8]) -> Sequence<u8> {
    Sequence::from_array_owned(b.to_vec())
}

#[rustfmt::skip]
pub(crate) fn bytes(s: &Sequence<u8>) -> Vec<u8> {
    s.to_array().to_vec()
}

#[rustfmt::skip]
pub(crate) fn str(s: &str) -> Sequence<DafnyChar> {
    string_of(s)
}

#[rustfmt::skip]
pub(crate) fn string(s: &Sequence<DafnyChar>) -> String {
    s.iter().map(|c| c.0).collect()
}

/// The core's header list, one entry per value.
#[rustfmt::skip]
pub(crate) fn header_seq(headers: &HeaderMap) -> Headers {
    headers.iter().map(|(name, value)| (str(name.as_str()), str(&String::from_utf8_lossy(value.as_bytes())))).collect()
}

/// The core's header list back as native name/value pairs; a name or value
/// the native stack cannot hold is dropped.
#[rustfmt::skip]
pub(crate) fn header_pairs(headers: &Headers) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in headers.iter() {
        let (name, value) = (string(&name), string(&value));
        if let (Ok(name), Ok(value)) = (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(&value)) {
            map.append(name, value);
        }
    }
    map
}

pub(crate) fn core_token(exported_secret: &[u8], request_enc: &[u8]) -> Arc<core::Token> {
    Arc::new(core::Token::Token {
        exportedSecret: seq(exported_secret),
        requestEnc: seq(request_enc),
    })
}

// mapping: from the core's CodeString; no table of strings.

/// The canonical code of a core code; Transport has none.
#[rustfmt::skip]
pub(crate) fn code(c: &Arc<core::Code>) -> Option<Code> {
    let name = string(&core::_default::CodeString(c));
    Code::ALL.into_iter().find(|k| k.as_str() == name)
}

/// A core failure as a Rust error: a coded protocol error, or the native
/// cause of a Transport failure.
#[rustfmt::skip]
pub(crate) fn error(c: &Arc<core::Code>, message: &str, cause: Option<Error>) -> Error {
    match (code(c), cause) {
        (Some(code), Some(cause)) => Error::Coded(code, format!("{message}: {cause}")),
        (Some(code), None) => Error::Coded(code, message.to_owned()),
        (None, Some(cause)) => cause,
        (None, None) => Error::Protocol(message.to_owned()),
    }
}

/// Unwraps a core result.
pub(crate) fn result<T: DafnyType>(r: &Arc<wrappers::Result<T, Arc<core::Fault>>>) -> Result<T> {
    match r.as_ref() {
        wrappers::Result::Success { value } => Ok(value.clone()),
        wrappers::Result::Failure { error: f } => Err(error(f.code(), &string(f.message()), None)),
    }
}

// Self-check: the core's primitive vectors through this port's Crypto.

pub(crate) async fn self_check() -> Vec<String> {
    let crypto = Crypto::object();
    let mut results = Vec::new();
    for a in ev::_default::SelfCheckActions().iter() {
        if let ev::Performed::Got { e } = ev::_default::PerformCrypto(&crypto, &a).as_ref() {
            results.push(e.clone());
        }
    }
    let failures = ev::_default::SelfCheckJudge(&results.into_iter().collect());
    failures.iter().map(|line| string(&line)).collect()
}
