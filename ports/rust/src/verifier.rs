//! verifier: the Tinfoil attestation verifier (verifier/SPEC.md) through the
//! Dafny core (docs/verifier.md): the trust material and the policy as JSON
//! (SPEC 3.9) to the core's VerifyJson over the native object, the Outcome
//! back to native values. Every decision about the document, the quote and
//! the policy is the core's; this module converts and reports.

use std::sync::Arc;

use ehbp_core::{
    Sigstore as sigstore,
    Std::Wrappers as wrappers,
    Verifier as verifier,
    EHBP::{string_of, DafnyInt, Sequence},
};

use crate::{
    core::{bytes, seq, string},
    native::crypto::Native,
    sigstore::{get, opt},
};

/// The config identity of SPEC 5.8.3 (config profile).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierConfig {
    pub name: String,
    pub digest: Vec<u8>,
    pub endorsement_ref: String,
    pub signing_key_hint: String,
    pub registry_id: String,
    pub approval_time: i64,
}

/// The code or runtime artifact (5.8.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierCode {
    pub repo: String,
    pub tag: String,
    pub commit: String,
    pub subject_name: String,
}

/// One crypto_material item as sent (5.6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierItem {
    pub id: String,
    pub format: String,
    pub data: String,
}

/// What a verified document proves (SPEC 5.8): the platform, the artifact and its digest,
/// the config identity and the verified container digests (config profile), the code and
/// enclave registers (an unfixed code register empty), the items, the channel keys and the
/// expiry (seconds since the epoch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierResult {
    pub platform: String,
    pub code_digest: Vec<u8>,
    pub code: VerifierCode,
    pub config: Option<VerifierConfig>,
    pub containers: Vec<Vec<u8>>,
    pub items: Vec<VerifierItem>,
    pub code_measurement: Vec<Vec<u8>>,
    pub enclave_measurement: Vec<Vec<u8>>,
    pub tls_key_fingerprint: Vec<u8>,
    pub hpke_key: Vec<u8>,
    pub expiry: i64,
}

/// A failed verification; `code` is a code of verifier/SPEC.md section 6, `cause` the nested
/// Sigstore code under PROVENANCE_BUNDLE (6.1.3), and the message is `<CODE>: <detail>`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {detail}")]
pub struct VerifierError {
    pub code: String,
    pub detail: String,
    pub cause: Option<String>,
}

#[rustfmt::skip]
fn regs(rs: &Sequence<Sequence<u8>>) -> Vec<Vec<u8>> { rs.iter().map(|r| bytes(&r)).collect() }

/// The core's VerFault as a VerifierError: the message is its FaultString.
#[rustfmt::skip]
fn fault(f: &verifier::VerFault) -> VerifierError {
    let cause = get(f.cause()).map(|c| string(&sigstore::_default::CodeString(&c)));
    VerifierError { code: string(&verifier::_default::CodeString(f.code())), detail: cause.iter().map(|c| format!("{c}: ")).collect::<String>() + &string(f.message()), cause }
}

/// Verifies a Tinfoil v3 attestation document (exact JSON bytes) fetched under the caller's 32-byte `nonce`,
/// against `trust` and `policy` (the JSON objects of SPEC 3.9), at `now` seconds since the epoch (SPEC 3.7).
#[rustfmt::skip]
pub fn verify_attestation(document: &[u8], nonce: &[u8], trust: &[u8], policy: &[u8], now: i64) -> Result<VerifierResult, VerifierError> {
    outcome(&verifier::_default::VerifyJson(&Native::verifier(), &seq(document), &seq(nonce), &seq(trust), &seq(policy), &DafnyInt::from(now)))
}

/// Trust material the core has read and derived once (SPEC 3.9.4), for many `verify_with_trust` calls.
#[derive(Clone)]
pub struct Trust(Arc<verifier::LoadedTrust>);

impl std::fmt::Debug for Trust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Trust")
    }
}

/// Reads and derives the trust material (the JSON object of SPEC 3.9.2) once; the parser's fault otherwise.
#[rustfmt::skip]
pub fn load_trust(trust: &[u8]) -> Result<Trust, VerifierError> {
    match verifier::_default::LoadTrust(&Native::verifier(), &seq(trust)).as_ref() { verifier::Chk::Ok { value } => Ok(Trust(value.clone())), verifier::Chk::Err { fault: f } => Err(fault(f)) }
}

/// `verify_attestation` over a trust loaded once by `load_trust` (the core's VerifyWithTrust, SPEC 3.9.5).
pub fn verify_with_trust(document: &[u8], nonce: &[u8], trust: &Trust, policy: &[u8], now: i64) -> Result<VerifierResult, VerifierError> {
    outcome(&verifier::_default::VerifyWithTrust(&Native::verifier(), &seq(document), &seq(nonce), &trust.0, &seq(policy), &DafnyInt::from(now)))
}

#[rustfmt::skip]
fn outcome(r: &wrappers::Result<Arc<verifier::Outcome>, Arc<verifier::VerFault>>) -> Result<VerifierResult, VerifierError> {
    let o = match r {
        wrappers::Result::Failure { error } => return Err(fault(error)),
        wrappers::Result::Success { value } => value.clone(),
    };
    let code = o.code();
    Ok(VerifierResult {
        platform: string(o.platform()),
        code_digest: bytes(code.digest()),
        code: VerifierCode { repo: string(code.repo()), tag: string(code.tag()), commit: string(code.commit()), subject_name: string(code.subjectName()) },
        config: get(o.config()).map(|c| VerifierConfig { name: string(c.name()), digest: bytes(c.digest()), endorsement_ref: string(c.endorsementRef()), signing_key_hint: string(c.signingKeyHint()),
                                                        registry_id: string(c.registryId()), approval_time: i64::from(c.approvalTime().clone()) }),
        containers: regs(o.containers()),
        items: o.items().iter().map(|i| VerifierItem { id: string(i.id()), format: string(i.format()), data: string(i.data()) }).collect(),
        code_measurement: regs(o.codeMeasurement()),
        enclave_measurement: regs(o.enclaveMeasurement()),
        tls_key_fingerprint: bytes(o.tlsKey()),
        hpke_key: bytes(o.hpkeKey()),
        expiry: i64::from(o.expiry().clone()),
    })
}

/// One tinfoil-conformance stage over the core (its RunStage): the verified facts as `name=value;...`,
/// or a VerifierError. For the harness.
#[rustfmt::skip]
pub fn verifier_stage(stage: &str, document: &[u8], nonce: Option<&[u8]>, trust: &[u8], policy: &[u8], now: i64) -> Result<String, VerifierError> {
    match verifier::_default::RunStage(&Native::verifier(), &string_of(stage), &seq(document), &opt(nonce.map(seq)), &seq(trust), &seq(policy), &DafnyInt::from(now)).as_ref() {
        wrappers::Result::Success { value } => Ok(string(value)),
        wrappers::Result::Failure { error } => Err(fault(error)),
    }
}
