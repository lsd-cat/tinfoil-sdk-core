//! sigstore: the Sigstore bundle verifier (sigstore/SPEC.md) through the
//! Dafny core (docs/sigstore.md): the policy as JSON (SPEC 3.8) to the core's
//! VerifyJson over the native object, the Verified back to native values.
//! Every decision about the bundle, the root and the policy is the core's;
//! this module converts and reports.

use std::sync::Arc;

use dafny_runtime::DafnyType;
use ehbp_core::{Sigstore as sigstore, Std::Wrappers as wrappers};

use crate::{
    core::{bytes, seq, string},
    native::crypto::Native,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigstoreSanType {
    Uri,
    Email,
    OtherName,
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
fn artifact_of(a: &SigstoreArtifact) -> Arc<sigstore::ArtifactInput> {
    let (data, digest) = match a { SigstoreArtifact::Data(d) => (Some(seq(d)), None), SigstoreArtifact::Digest(d) => (None, Some(seq(d))) };
    Arc::new(sigstore::ArtifactInput::ArtifactInput { data: opt(data), digest: opt(digest) })
}

#[rustfmt::skip]
pub(crate) fn fault(f: &sigstore::SigFault) -> SigstoreError {
    SigstoreError { code: string(&sigstore::_default::CodeString(f.code())), detail: string(f.message()) }
}

#[rustfmt::skip]
fn result(r: &wrappers::Result<Arc<sigstore::Verified>, Arc<sigstore::SigFault>>) -> Result<SigstoreResult, SigstoreError> {
    let v = match r { wrappers::Result::Success { value } => value, wrappers::Result::Failure { error } => return Err(fault(error)) };
    let signer = match v.signer().as_ref() {
        sigstore::SignerOut::KeyOut { hint } => SigstoreSigner::Key { hint: string(hint) },
        sigstore::SignerOut::IdentityOut { san, issuer, fulcio } => SigstoreSigner::Identity {
            san_type: match san.sanType().as_ref() { sigstore::SanType::URI {} => SigstoreSanType::Uri, sigstore::SanType::EMAIL {} => SigstoreSanType::Email, sigstore::SanType::OTHER_NAME {} => SigstoreSanType::OtherName },
            san: string(san.value()), issuer: get(issuer).map(|s| string(&s)), extensions: fulcio.iter().map(|(k, x)| (string(&k), string(&x))).collect() },
    };
    Ok(SigstoreResult { signer, observer_times: v.observerTimes().iter().map(|t| i64::from(t.sec().clone())).collect(), logs: u64::from(v.logs().clone()), ctlogs: u64::from(v.ctlogs().clone()),
                        statement: get(v.statement()).map(|s| bytes(&s)) })
}

/// Parses and checks a trusted root (exact JSON bytes) once; `INVALID_TRUSTED_ROOT` otherwise.
#[rustfmt::skip]
pub fn load_trusted_root(root: &[u8]) -> Result<TrustedRoot, SigstoreError> {
    match sigstore::_default::LoadRoot(&Native::sigstore(), &seq(root)).as_ref() { sigstore::Chk::Ok { value } => Ok(TrustedRoot(value.clone())), sigstore::Chk::Err { fault: f } => Err(fault(f)) }
}

/// Verifies a Sigstore bundle (exact JSON bytes) against a trusted root (exact JSON bytes)
/// under `policy` (the JSON object of SPEC 3.8, `now` inside) for `artifact`.
pub fn verify_bundle(bundle: &[u8], root: &[u8], policy: &[u8], artifact: &SigstoreArtifact) -> Result<SigstoreResult, SigstoreError> {
    result(&sigstore::_default::VerifyJson(&Native::sigstore(), &seq(bundle), &seq(root), &seq(policy), &artifact_of(artifact)))
}

/// `verify_bundle` over a root loaded once by `load_trusted_root` (the core's VerifyJsonWithRoot).
pub fn verify_with_root(bundle: &[u8], root: &TrustedRoot, policy: &[u8], artifact: &SigstoreArtifact) -> Result<SigstoreResult, SigstoreError> {
    result(&sigstore::_default::VerifyJsonWithRoot(&Native::sigstore(), &seq(bundle), &root.0, &seq(policy), &artifact_of(artifact)))
}
