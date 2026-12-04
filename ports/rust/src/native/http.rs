//! The impl is hand-formatted so each binding stays the few lines the matrix
//! compares across languages.

use std::{
    future::poll_fn,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use dafny_runtime::{DynAny, Object, UpcastObject, UpcastObjectFn};
use ehbp_core::{EHBPEvents as ev, EHBP::{DafnyChar, DafnyInt, Sequence}};
use futures_core::Stream;
use reqwest::header::HeaderMap;
use tokio::{runtime::Handle, sync::{mpsc, oneshot}, task::AbortHandle};

use super::{pump::{bytes, error, header_pairs, header_seq, seq, string, Headers}, session::Session};
use crate::{Error, Result};

pub(crate) type BodyStream = std::pin::Pin<Box<dyn Stream<Item = Result<Bytes>> + Send>>;
type Head = oneshot::Receiver<Result<(reqwest::Response, bool)>>; // what send started: the response and whether it was redirected

// http: the only block holding native state. One Http per request or
// discovery; the bindings are its methods, called by the core's Run on a
// blocking thread. The transaction runs as a tokio task meanwhile: send
// starts it, read_head waits for its head, write feeds its body channel.

pub(crate) struct Http {
    pub(super) state: Mutex<Arc<ev::State>>,
    pub session: Object<Session>,
    client: reqwest::Client,
    handle: Handle, // the runtime the transaction runs on
    body: Mutex<Option<BodyStream>>, // the caller's request body, None when absent
    tx: Mutex<Option<mpsc::Sender<Result<Bytes>>>>, // the encrypted upload, fed by write
    rx: Mutex<Option<mpsc::Receiver<Result<Bytes>>>>,
    head: Mutex<Option<Head>>,
    pub response: Mutex<Option<reqwest::Response>>, // the native response
    pub out: Mutex<Outcome>,
}

/// The outcome, written by the terminal actions and read by the shim.
#[derive(Default)]
pub(crate) struct Outcome {
    pub failure: Option<Error>,
    pub passthrough: bool,
    pub done: bool,
    pub finished: bool,
    pub status: u16,
    pub headers: HeaderMap,
    pub prefix: Vec<u8>,
    pub public_key: Vec<u8>,
    pub plain: Vec<u8>,                   // EmitPlaintext since the last Read
    pub(super) cause: Option<Error>,      // the native error behind a Transport failure
    pub(super) generation: Option<u64>,   // what begin_session handed out, for cancellation
    pub(super) task: Option<AbortHandle>, // the transaction
}

#[rustfmt::skip]
impl Http {
    /// Binds a core state to the native pieces: `client` performs one HTTP
    /// transaction; `body` is the caller's body or None.
    pub fn new(state: Arc<ev::State>, session: Object<Session>, client: reqwest::Client, body: Option<BodyStream>) -> Object<Self> {
        let (tx, rx) = body.as_ref().map(|_| mpsc::channel(1)).unzip();
        Object::new(Http {
            state: Mutex::new(state), session, client, handle: Handle::current(), body: Mutex::new(body),
            tx: Mutex::new(tx), rx: Mutex::new(rx), head: Default::default(), response: Default::default(), out: Default::default(),
        })
    }

    /// The handles Run takes.
    pub fn objects(this: &Object<Self>) -> (Object<dyn ev::Http>, Object<dyn ev::Session>) {
        (UpcastObject::<dyn ev::Http>::upcast(this.as_ref()), UpcastObject::<dyn ev::Session>::upcast(this.as_ref()))
    }

    // http: the five performers over reqwest (send, read_head, write, read, close), written by hand.
    /// Starts the transaction on the runtime and returns at once; with a body
    /// the channel write feeds is its stream.
    pub(super) fn send(&self, verb: String, url: String, headers: HeaderMap, has_body: bool) {
        let Ok(method) = reqwest::Method::from_bytes(verb.as_bytes()) else { return };
        let mut request = self.client.request(method, url.as_str()).headers(headers);
        if has_body {
            let Some(mut rx) = self.rx.lock().unwrap().take() else { return };
            let upload = async_stream::stream! { while let Some(item) = rx.recv().await { yield item; } };
            request = request.body(reqwest::Body::wrap_stream(upload));
        }
        let (tx, head) = oneshot::channel();
        // redirected: the final URL differs from the one sent (a caller-supplied client may follow).
        let task = self.handle.spawn(async move { let _ = tx.send(request.send().await.map_err(Error::from).map(|r| { let moved = r.url().as_str() != url; (r, moved) })); });
        *self.head.lock().unwrap() = Some(head);
        self.out.lock().unwrap().task = Some(task.abort_handle());
    }

    /// Waits for the head of the transaction send started: the status, the
    /// headers, whether it was redirected; None on a failure, kept as the cause.
    pub(super) fn read_head(&self) -> Option<(u16, HeaderMap, bool)> {
        let head = self.head.lock().unwrap().take()?;
        match head.blocking_recv() {
            Ok(Ok((response, redirected))) => {
                let head = (response.status().as_u16(), response.headers().clone(), redirected);
                *self.response.lock().unwrap() = Some(response);
                Some(head)
            }
            Ok(Err(err)) => { self.out.lock().unwrap().cause = Some(err); None }
            Err(_) => None, // the transaction was cancelled
        }
    }

    /// Feeds one encrypted chunk and, by `end`, ends the upload: Last closes
    /// the channel, Aborted fails it with the code. Blocks until the
    /// transaction took the chunk; returns at once once the transport is gone.
    pub(super) fn write(&self, data: Vec<u8>, end: &ev::BodyEnd) {
        let more = matches!(end, ev::BodyEnd::More {});
        let tx = if more { self.tx.lock().unwrap().clone() } else { self.tx.lock().unwrap().take() };
        let Some(tx) = tx else { return };
        if !data.is_empty() { let _ = tx.blocking_send(Ok(Bytes::from(data))); }
        if let ev::BodyEnd::Aborted { code } = end {
            let cause = self.out.lock().unwrap().cause.take();
            let _ = tx.blocking_send(Err(error(code, "request body failed", cause)));
        }
        if !more { drop(tx); self.body.lock().unwrap().take(); }
    }

    /// Reads once from the caller's body or the native response: the chunk and eof; None on a failure, kept as the cause.
    pub(super) fn read(&self, stream: &ev::Stream) -> Option<(Bytes, bool)> {
        let next = if matches!(stream, ev::Stream::RequestBody {}) {
            let mut guard = self.body.lock().unwrap();
            let body = guard.as_mut()?;
            self.handle.block_on(poll_fn(|cx| body.as_mut().poll_next(cx)))
        } else {
            let mut guard = self.response.lock().unwrap();
            self.handle.block_on(guard.as_mut()?.chunk()).map_err(Error::from).transpose()
        };
        match next {
            Some(Ok(data)) => Some((data, false)),
            None => Some((Bytes::new(), true)),
            Some(Err(err)) => { self.out.lock().unwrap().cause = Some(err); None }
        }
    }

    /// Releases the native stream.
    pub(super) fn close(&self, stream: &ev::Stream) {
        if matches!(stream, ev::Stream::RequestBody {}) { self.body.lock().unwrap().take(); } else { self.response.lock().unwrap().take(); }
    }

    /// Cancellation: the transaction stops and the token this exchange
    /// published, if still current, is cleared.
    pub fn cancel(&self) {
        let mut out = self.out.lock().unwrap();
        if let Some(task) = out.task.take() { task.abort(); }
        if let Some(generation) = out.generation.take() { self.session.as_ref().clear_token(generation); }
    }
}

/// The core's Http: each method converts at the runtime boundary and calls one binding.
#[rustfmt::skip]
impl ev::Http for Http {
    fn Send(&self, verb: &Sequence<DafnyChar>, url: &Sequence<DafnyChar>, headers: &Headers, has_body: bool) { self.send(string(verb), string(url), header_pairs(headers), has_body) }
    fn ReadHead(&self) -> (bool, DafnyInt, Headers, bool) {
        match self.read_head() { Some((status, headers, redirected)) => (true, status.into(), header_seq(&headers), redirected), None => (false, 0.into(), header_seq(&HeaderMap::new()), false) }
    }
    fn Write(&self, data: &Sequence<u8>, end: &Arc<ev::BodyEnd>) { self.write(bytes(data), end) }
    fn Read(&self, stream: &Arc<ev::Stream>) -> (bool, Sequence<u8>, bool) { match self.read(stream) { Some((data, eof)) => (true, seq(&data), eof), None => (false, seq(&[]), false) } }
    fn Close(&self, stream: &Arc<ev::Stream>) { self.close(stream) }
    fn EmitPlaintext(&self, data: &Sequence<u8>) { self.out.lock().unwrap().plain.extend_from_slice(&bytes(data)) }
}

/// The core's Session over this exchange's store; BeginSession keeps the generation for cancellation.
#[rustfmt::skip]
impl ev::Session for Http {
    fn BeginSession(&self) -> u64 { let g = self.session.as_ref().begin_session(); self.out.lock().unwrap().generation = Some(g); g }
    fn PublishToken(&self, generation: u64, exported_secret: &Sequence<u8>, request_enc: &Sequence<u8>) { self.session.as_ref().publish_token(generation, &bytes(exported_secret), &bytes(request_enc)) }
    fn ClearToken(&self, generation: u64) { self.session.as_ref().clear_token(generation) }
}

impl UpcastObject<DynAny> for Http {
    UpcastObjectFn!(DynAny);
}
impl UpcastObject<dyn ev::Http> for Http {
    UpcastObjectFn!(dyn ev::Http);
}
impl UpcastObject<dyn ev::Session> for Http {
    UpcastObjectFn!(dyn ev::Session);
}
