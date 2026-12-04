//! sigstore: the Sigstore bundle verifier (sigstore/SPEC.md) through the
//! Dafny core (docs/sigstore.md): the typed policy to the core's Policy,
//! Verify over the crypto trait object, the result back to native values.
//! Every decision about the bundle, the root and the policy is the core's;
//! this module converts and reports.

use std::sync::Arc;

use dafny_runtime::DafnyType;
use ehbp_core::{
    Sigstore as sigstore,
    Std::Wrappers as wrappers,
    EHBP::{string_of, DafnyChar, DafnyInt, Sequence},
};

use crate::{
    core::{bytes, seq, string},
    native::crypto::CoreCrypto,
};

/// The SAN a certificate identity must carry (3.5): exact, or a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigstoreSan {
    Exact(String),
    Pattern(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigstoreSanType {
    Uri,
    Email,
    OtherName,
}

/// A certificate identity: the SAN, its type, the issuer and the Fulcio extensions as (OID, value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigstoreIdentity {
    pub san: SigstoreSan,
    pub san_type: SigstoreSanType,
    pub issuer: String,
    pub extensions: Vec<(String, String)>,
}

/// A validity window as RFC 3339 timestamps; the core parses them (INVALID_POLICY otherwise).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigstoreWindow {
    pub start: String,
    pub end: Option<String>,
}

/// A trusted key (3.5): an SPKI with its algorithm name (`PKIX_ECDSA_P256_SHA_256`, `PKIX_ED25519`), or a pinned certificate (3.5.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigstoreKey {
    Key { spki: Vec<u8>, algorithm: String, hint: Option<String>, valid_for: Option<SigstoreWindow> },
    Certificate { der: Vec<u8>, hint: Option<String>, valid_for: Option<SigstoreWindow> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigstorePolicyKind {
    Identity(SigstoreIdentity),
    Keys(Vec<SigstoreKey>),
}

/// Which in-toto subject the artifact must match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigstoreSelector {
    Any,
    First,
    Named(String),
}

/// The policy of sigstore/SPEC.md 3.5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigstorePolicy {
    pub kind: SigstorePolicyKind,
    pub tlog_threshold: u64,
    pub sct_threshold: u64,
    pub selector: SigstoreSelector,
    pub require_observer_time: bool,
}

/// The artifact (3.4): its bytes, or its SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigstoreArtifact {
    Data(Vec<u8>),
    Digest(Vec<u8>),
}

/// The verified signer: a certificate identity, or a trusted key by its hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigstoreSigner {
    Identity { san_type: SigstoreSanType, san: String, issuer: Option<String>, extensions: Vec<(String, String)> },
    Key { hint: String },
}

/// What a verified bundle proves (the core's Verified): the signer, the observer
/// times (seconds), the counted logs and the in-toto statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigstoreResult {
    pub signer: SigstoreSigner,
    pub observer_times: Vec<i64>,
    pub logs: u64,
    pub ctlogs: u64,
    pub statement: Option<Vec<u8>>,
}

/// A failed verification; `code` is a code of sigstore/SPEC.md section 6 and the message is `<CODE>: <detail>`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {detail}")]
pub struct SigstoreError {
    pub code: String,
    pub detail: String,
}

/// A trusted root the core has parsed and checked (section 4) once, for many verify calls.
#[derive(Clone)]
pub struct TrustedRoot(Arc<sigstore::Root>);

impl std::fmt::Debug for TrustedRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TrustedRoot")
    }
}

#[rustfmt::skip]
pub(crate) fn opt<T: DafnyType>(v: Option<T>) -> Arc<wrappers::Option<T>> {
    Arc::new(match v { Some(value) => wrappers::Option::Some { value }, None => wrappers::Option::None {} })
}
#[rustfmt::skip]
pub(crate) fn get<T: DafnyType>(o: &wrappers::Option<T>) -> Option<T> {
    match o { wrappers::Option::Some { value } => Some(value.clone()), wrappers::Option::None {} => None }
}
#[rustfmt::skip]
pub(crate) fn pairs(xs: &[(String, String)]) -> Sequence<(Sequence<DafnyChar>, Sequence<DafnyChar>)> {
    Sequence::from_array_owned(xs.iter().map(|(k, v)| (string_of(k), string_of(v))).collect())
}
#[rustfmt::skip]
fn invalid(detail: String) -> SigstoreError { SigstoreError { code: "INVALID_POLICY".into(), detail } }

#[rustfmt::skip]
fn instant(s: &str, what: &str) -> Result<Arc<sigstore::Instant>, SigstoreError> {
    get(&sigstore::_default::ParseTimestamp(&string_of(s))).ok_or_else(|| invalid(format!("{what}: not an RFC 3339 timestamp")))
}

#[rustfmt::skip]
fn window(w: &Option<SigstoreWindow>) -> Result<Arc<wrappers::Option<Arc<sigstore::Window>>>, SigstoreError> {
    let Some(w) = w else { return Ok(opt(None)) };
    let end = w.end.as_deref().map(|e| instant(e, "valid_for.end")).transpose()?;
    Ok(opt(Some(Arc::new(sigstore::Window::Window { start: instant(&w.start, "valid_for.start")?, end: opt(end) }))))
}

#[rustfmt::skip]
fn key_of(k: &SigstoreKey) -> Result<Arc<sigstore::TrustedKey>, SigstoreError> {
    Ok(Arc::new(match k {
        SigstoreKey::Key { spki, algorithm, hint, valid_for } => sigstore::TrustedKey::TrustedKey { spki: seq(spki), keyDetails: string_of(algorithm), hint: opt(hint.as_deref().map(string_of)), validFor: window(valid_for)? },
        SigstoreKey::Certificate { der, hint, valid_for } => sigstore::TrustedKey::PinnedCert { der: seq(der), hint: opt(hint.as_deref().map(string_of)), validFor: window(valid_for)? },
    }))
}

#[rustfmt::skip]
fn policy_of(p: &SigstorePolicy, now: Option<i64>) -> Result<Arc<sigstore::Policy>, SigstoreError> {
    let kind = match &p.kind {
        SigstorePolicyKind::Identity(id) => sigstore::PolicyKind::CertIdentity { id: Arc::new(sigstore::Identity::Identity {
            san: Arc::new(match &id.san { SigstoreSan::Exact(v) => sigstore::SanSpec::Exact { value: string_of(v) }, SigstoreSan::Pattern(v) => sigstore::SanSpec::Pat { pattern: string_of(v) } }),
            sanType: Arc::new(match id.san_type { SigstoreSanType::Uri => sigstore::SanType::URI {}, SigstoreSanType::Email => sigstore::SanType::EMAIL {}, SigstoreSanType::OtherName => sigstore::SanType::OTHER_NAME {} }),
            issuer: string_of(&id.issuer), extensions: pairs(&id.extensions) }) },
        SigstorePolicyKind::Keys(keys) => sigstore::PolicyKind::KeySet { keys: Sequence::from_array_owned(keys.iter().map(key_of).collect::<Result<_, _>>()?) },
    };
    let selector = match &p.selector { SigstoreSelector::Any => sigstore::Selector::Any {}, SigstoreSelector::First => sigstore::Selector::First {}, SigstoreSelector::Named(n) => sigstore::Selector::Named { name: string_of(n) } };
    Ok(Arc::new(sigstore::Policy::Policy { kind: Arc::new(kind), tlogThreshold: DafnyInt::from(p.tlog_threshold as i64), sctThreshold: DafnyInt::from(p.sct_threshold as i64), selector: Arc::new(selector),
                                           requireObserverTime: p.require_observer_time, now: opt(now.map(|s| Arc::new(sigstore::Instant::Instant { sec: DafnyInt::from(s), nanos: DafnyInt::from(0i64) }))) }))
}

#[rustfmt::skip]
fn artifact_of(a: &SigstoreArtifact) -> Arc<sigstore::ArtifactInput> {
    let (data, digest) = match a { SigstoreArtifact::Data(d) => (Some(seq(d)), None), SigstoreArtifact::Digest(d) => (None, Some(seq(d))) };
    Arc::new(sigstore::ArtifactInput::ArtifactInput { data: opt(data), digest: opt(digest) })
}

#[rustfmt::skip]
pub(crate) fn fault(f: &sigstore::SigFault) -> SigstoreError {
    SigstoreError { code: string(&sigstore::_default::CodeString(f.code())), detail: string(f.message()) }
}

#[rustfmt::skip]
fn result(v: &sigstore::Verified) -> SigstoreResult {
    let signer = match v.signer().as_ref() {
        sigstore::SignerOut::KeyOut { hint } => SigstoreSigner::Key { hint: string(hint) },
        sigstore::SignerOut::IdentityOut { san, issuer, fulcio } => SigstoreSigner::Identity {
            san_type: match san.sanType().as_ref() { sigstore::SanType::URI {} => SigstoreSanType::Uri, sigstore::SanType::EMAIL {} => SigstoreSanType::Email, sigstore::SanType::OTHER_NAME {} => SigstoreSanType::OtherName },
            san: string(san.value()), issuer: get(issuer).map(|s| string(&s)), extensions: fulcio.iter().map(|(k, x)| (string(&k), string(&x))).collect() },
    };
    SigstoreResult { signer, observer_times: v.observerTimes().iter().map(|t| i64::from(t.sec().clone())).collect(), logs: u64::from(v.logs().clone()), ctlogs: u64::from(v.ctlogs().clone()),
                     statement: get(v.statement()).map(|s| bytes(&s)) }
}

/// Parses and checks a trusted root (exact JSON bytes) once; `INVALID_TRUSTED_ROOT` otherwise.
#[rustfmt::skip]
pub fn load_trusted_root(root: &[u8]) -> Result<TrustedRoot, SigstoreError> {
    match sigstore::_default::LoadRoot(&CoreCrypto::sigstore(), &seq(root)).as_ref() { sigstore::Chk::Ok { value } => Ok(TrustedRoot(value.clone())), sigstore::Chk::Err { fault: f } => Err(fault(f)) }
}

/// Verifies a Sigstore bundle (exact JSON bytes) against a trusted root (exact JSON bytes)
/// under `policy` for `artifact`; `now` is seconds since the epoch (3.6.2), none when
/// the policy relies on observer times alone.
#[rustfmt::skip]
pub fn verify_bundle(bundle: &[u8], root: &[u8], policy: &SigstorePolicy, artifact: &SigstoreArtifact, now: Option<i64>) -> Result<SigstoreResult, SigstoreError> {
    match sigstore::_default::Verify(&CoreCrypto::sigstore(), &seq(bundle), &seq(root), &policy_of(policy, now)?, &artifact_of(artifact)).as_ref() {
        wrappers::Result::Success { value } => Ok(result(value)),
        wrappers::Result::Failure { error } => Err(fault(error)),
    }
}

/// `verify_bundle` over a root loaded once by `load_trusted_root` (the core's VerifyWithRoot).
#[rustfmt::skip]
pub fn verify_with_root(bundle: &[u8], root: &TrustedRoot, policy: &SigstorePolicy, artifact: &SigstoreArtifact, now: Option<i64>) -> Result<SigstoreResult, SigstoreError> {
    match sigstore::_default::VerifyWithRoot(&CoreCrypto::sigstore(), &seq(bundle), &root.0, &policy_of(policy, now)?, &artifact_of(artifact)).as_ref() {
        sigstore::Chk::Ok { value } => Ok(result(value)),
        sigstore::Chk::Err { fault: f } => Err(fault(f)),
    }
}
