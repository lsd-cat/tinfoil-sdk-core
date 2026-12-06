//! The API shim over the event-driven EHBP core (ehbp/events.dfy).
//! Every protocol decision is made by the core; this file parses URLs,
//! collects headers, wraps bodies as streams, feeds one native `Http` to the
//! core's `Run` and turns its terminal action back into a reqwest-shaped
//! response (docs/ports.md section 3).

use std::{
    future::poll_fn,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::Bytes;
use dafny_runtime::Object;
use ehbp_core::{
    EHBPEvents as ev,
    Std::Wrappers as wrappers,
    EHBP::{self as core, string_of, DafnyInt},
};
use futures_core::Stream;
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue},
    StatusCode, Url,
};

use crate::{
    core::{seq, SessionRecoveryToken},
    error::result,
    native::{
        http::{header_seq, passthrough, plaintext, BodyStream, Guard, Http, Outcome},
        session::Session,
    },
    Code, Error, Result,
};

// constructor: a Client over one server origin and the key a KeySource yields.

/// Where the server's HPKE public key comes from (SPEC 3).
pub enum KeySource {
    /// Fetch `/.well-known/hpke-keys` from the server.
    Discover,
    /// A key configuration (RFC 9458 bytes).
    Config(Vec<u8>),
    /// The public key itself: 32 bytes (X25519) or 1216 (MLKEM768-X25519).
    PublicKey(Vec<u8>),
}

#[derive(Clone)]
pub struct Client {
    base_url: Url,
    origin: Arc<core::Origin>,
    public_key: Vec<u8>,
    http_client: reqwest::Client,
    session: Object<Session>,
}

impl Client {
    /// `server` is an http(s) origin; `http_client` carries the native
    /// transport options (timeouts, pinning) and defaults to one that never
    /// follows redirects.
    pub async fn new(
        server: impl AsRef<str>,
        keys: KeySource,
        http_client: Option<reqwest::Client>,
    ) -> Result<Self> {
        let http_client = match http_client {
            Some(client) => client,
            None => reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
        };
        let (base_url, origin) = parse_base_url(server.as_ref())?;
        let public_key = match keys {
            KeySource::Discover => discover_from(&origin, &http_client).await?,
            KeySource::Config(config) => crate::core::parse_config(&config)?,
            KeySource::PublicKey(key) => crate::core::check_public_key(&key)?,
        };
        Ok(Self {
            base_url,
            origin,
            public_key,
            http_client,
            session: Object::new(Session::default()),
        })
    }

    // discover: the same discovery the constructor runs; the selected public key.

    /// The discovery the constructor runs (SPEC 3.1), for callers that cache
    /// keys: the server's public key, for `KeySource::PublicKey`.
    pub async fn discover(
        server: impl AsRef<str>,
        http_client: Option<reqwest::Client>,
    ) -> Result<Vec<u8>> {
        let client = Self::new(server, KeySource::Discover, http_client).await?;
        Ok(client.public_key)
    }

    // token: the exchange in flight.

    /// The token of the exchange in flight, or none (SPEC 6): none before any
    /// request, after a bodyless one, and once an exchange has ended.
    pub fn session_recovery_token(&self) -> Option<SessionRecoveryToken> {
        self.session
            .as_ref()
            .token()
            .map(|t| SessionRecoveryToken::from_core(&t))
    }

    // request: the one entry point; the core validates, seals, classifies and decrypts.

    /// One exchange: `path` resolves against the server; the core validates
    /// the request and its headers, seals the body when present, classifies
    /// the response and decrypts its body as the caller reads.
    pub async fn request(
        &self,
        method: impl AsRef<str>,
        path: impl AsRef<str>,
        headers: &[(&str, &str)],
        body: Option<Body>,
    ) -> Result<Response> {
        let u = self.base_url.join(path.as_ref())?;
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            let invalid = |err: &dyn std::fmt::Display| {
                Error::Coded(Code::InvalidInput, format!("invalid header: {err}"))
            };
            map.append(
                HeaderName::from_bytes(name.as_bytes()).map_err(|e| invalid(&e))?,
                HeaderValue::from_str(value).map_err(|e| invalid(&e))?,
            );
        }
        let start = ev::Event::Start {
            verb: string_of(method.as_ref()),
            url: string_of(u.as_str()),
            scheme: string_of(u.scheme()),
            host: string_of(u.host_str().unwrap_or_default()),
            port: DafnyInt::from(u.port().unwrap_or(0)),
            hasPort: u.port().is_some(),
            hasUserinfo: !u.username().is_empty() || u.password().is_some(),
            headers: header_seq(&map),
            hasBody: body.is_some(),
        };
        let x = Http::new(
            ev::_default::Initial(&self.origin, &seq(&self.public_key)),
            self.session.clone(),
            self.http_client.clone(),
            body.map(|b| b.0),
        );
        let guard = Guard(x.clone());
        let (status, headers, body) = match Http::feed(&x, start).await? {
            Outcome::Passthrough {
                status,
                headers,
                prefix,
            } => {
                let response = x.as_ref().response.lock().unwrap().take(); // the native response leaves the exchange only here
                (status, headers, passthrough(prefix, response, guard))
            }
            Outcome::Done { status, headers } => (status, headers, plaintext(guard)),
            _ => return Err(Error::Protocol("exchange ended without an outcome".into())),
        };
        let status =
            StatusCode::from_u16(status).map_err(|err| Error::Protocol(err.to_string()))?;
        Ok(Response {
            status,
            headers,
            body,
        })
    }
}

/// Runs discovery (`DiscoverStart`) against `origin`.
async fn discover_from(
    origin: &Arc<core::Origin>,
    http_client: &reqwest::Client,
) -> Result<Vec<u8>> {
    let x = Http::new(
        ev::_default::Initial(origin, &seq(&[])),
        Object::new(Session::default()),
        http_client.clone(),
        None,
    );
    match Http::feed(&x, ev::Event::DiscoverStart {}).await? {
        Outcome::Discovered(key) => Ok(key),
        _ => Err(Error::Protocol("discovery ended without a key".into())),
    }
}

/// A request body: bytes (copied in once), or a stream the core seals
/// chunk by chunk into bounded frames without buffering it.
pub struct Body(BodyStream);

impl Body {
    /// A streamed body; a chunk's error fails the request.
    pub fn stream<S, E>(body: S) -> Self
    where
        S: Stream<Item = std::result::Result<Bytes, E>> + Send + 'static,
        E: std::error::Error + Send + Sync + 'static,
    {
        let mut body = Box::pin(body);
        Body(Box::pin(async_stream::stream! {
            while let Some(chunk) = poll_fn(|cx| body.as_mut().poll_next(cx)).await {
                yield chunk.map_err(|err| Error::Protocol(format!("request body stream failed: {err}")));
            }
        }))
    }
}

impl<T: AsRef<[u8]>> From<T> for Body {
    fn from(body: T) -> Self {
        let chunk = Bytes::copy_from_slice(body.as_ref());
        Body(Box::pin(async_stream::stream! { yield Ok(chunk) }))
    }
}

/// The response; its body is the decrypted stream, or the pass-through, read
/// as a `Stream` of chunks or whole with [`Self::bytes`].
pub struct Response {
    status: StatusCode,
    headers: HeaderMap,
    body: BodyStream,
}

impl Response {
    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub async fn bytes(mut self) -> Result<Bytes> {
        let mut body = Vec::new();
        while let Some(chunk) = poll_fn(|cx| self.body.as_mut().poll_next(cx)).await {
            body.extend_from_slice(&chunk?);
        }
        Ok(Bytes::from(body))
    }
}

impl Stream for Response {
    type Item = Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.body.as_mut().poll_next(cx)
    }
}

/// The validated origin (MakeOrigin) and the URL relative paths resolve under.
fn parse_base_url(base_url: &str) -> Result<(Url, Arc<core::Origin>)> {
    let mut url = Url::parse(base_url)?;
    let origin = result(&origin_of(&url))?;
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok((url, origin))
}

/// Hands the parsed parts of `u` to the core, which validates them.
fn origin_of(u: &Url) -> Arc<wrappers::Result<Arc<core::Origin>, Arc<core::Fault>>> {
    let port = Arc::new(match u.port() {
        Some(port) => wrappers::Option::Some {
            value: DafnyInt::from(port),
        },
        None => wrappers::Option::None {},
    });
    core::_default::MakeOrigin(
        &string_of(u.scheme()),
        &string_of(u.host_str().unwrap_or_default()),
        &port,
        !u.username().is_empty() || u.password().is_some(),
    )
}

// selfCheck: `tinfoil_ehbp::self_check` in lib.rs runs the core's SelfCheck over native::crypto at the crate root.

// The tests are ports/rust/tests/client.rs: what is reqwest- or tokio-specific
// (a streamed body, cancellation, redirect-following clients, the token lifecycle).
