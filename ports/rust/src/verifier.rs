//! verifier: the Tinfoil attestation verifier (verifier/SPEC.md) through the
//! Dafny core (docs/verifier.md): the trust material and the policy as JSON
//! (SPEC 3.9) to the core's VerifyJson over the native object, the Outcome
//! back to native values. Every decision about the document, the quote and
//! the policy is the core's; this module converts and reports.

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

/// An artifact of 5.8.3: the code or runtime artifact, or the platform artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierCode {
    pub repo: String,
    pub tag: String,
    pub commit: String,
    pub subject_name: String,
    pub digest: Vec<u8>,
}

/// One crypto_material item as sent (5.6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierItem {
    pub id: String,
    pub format: String,
    pub data: String,
}

/// What a verified document proves (SPEC 5.8): the platform, the artifact and its digest,
/// the platform artifact, the config identity and the verified container digests (config
/// profile), the code and enclave registers (an unfixed code register empty), the items, the
/// channel keys and the expiry (seconds since the epoch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierResult {
    pub platform: String,
    pub code_digest: Vec<u8>,
    pub code: VerifierCode,
    pub platform_artifact: VerifierCode,
    pub config: Option<VerifierConfig>,
    pub containers: Vec<Vec<u8>>,
    pub items: Vec<VerifierItem>,
    pub code_measurement: Vec<Vec<u8>>,
    pub enclave_measurement: Vec<Vec<u8>>,
    pub tls_key_fingerprint: Vec<u8>,
    pub hpke_key: Vec<u8>,
    pub expiry: i64,
}

/// What the layers before a rejection established (SPEC 5.8.5); a `None` member's layer did
/// not pass. `cpu_format` is the envelope's; `code`, `config`, `platform_artifact` and
/// `code_measurement` the provenance layer's; `enclave_measurement` the quote layer's;
/// `expected_measurement` the policy assembly's. The fingerprints are unverified:
/// `tls_key_fingerprint` as the document sent it, `hpke_key_fingerprint` the SHA-256 of the HPKE key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerifierPartial {
    pub cpu_format: Option<String>,
    pub code: Option<VerifierCode>,
    pub config: Option<VerifierConfig>,
    pub platform_artifact: Option<VerifierCode>,
    pub code_measurement: Option<Vec<Vec<u8>>>,
    pub enclave_measurement: Option<Vec<Vec<u8>>>,
    pub expected_measurement: Option<Vec<Vec<u8>>>,
    pub tls_key_fingerprint: Option<Vec<u8>>,
    pub hpke_key_fingerprint: Option<Vec<u8>>,
}

/// A failed verification; `code` is a code of verifier/SPEC.md section 6, `cause` the nested
/// Sigstore code under PROVENANCE_BUNDLE (6.1.3), `partial` the facts of the layers that passed
/// (from verify_attestation; `None` from a stage), and the message is `<CODE>: <detail>`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {detail}")]
pub struct VerifierError {
    pub code: String,
    pub detail: String,
    pub cause: Option<String>,
    pub partial: Option<VerifierPartial>,
}

#[rustfmt::skip]
fn regs(rs: &Sequence<Sequence<u8>>) -> Vec<Vec<u8>> { rs.iter().map(|r| bytes(&r)).collect() }

/// The core's VerFault as a VerifierError: the message is its FaultString.
#[rustfmt::skip]
fn fault(f: &verifier::VerFault) -> VerifierError {
    let cause = get(f.cause()).map(|c| string(&sigstore::_default::CodeString(&c)));
    VerifierError { code: string(&verifier::_default::CodeString(f.code())), detail: cause.iter().map(|c| format!("{c}: ")).collect::<String>() + &string(f.message()), cause, partial: None }
}

#[rustfmt::skip]
fn artifact(a: &verifier::Artifact) -> VerifierCode {
    VerifierCode { repo: string(a.repo()), tag: string(a.tag()), commit: string(a.commit()), subject_name: string(a.subjectName()), digest: bytes(a.digest()) }
}

#[rustfmt::skip]
fn config(c: &verifier::ConfigId) -> VerifierConfig {
    VerifierConfig { name: string(c.name()), digest: bytes(c.digest()), endorsement_ref: string(c.endorsementRef()), signing_key_hint: string(c.signingKeyHint()),
                     registry_id: string(c.registryId()), approval_time: i64::from(c.approvalTime().clone()) }
}

/// The core's Partial; an absent fact is `None`.
#[rustfmt::skip]
fn partial(p: &verifier::Partial) -> VerifierPartial {
    VerifierPartial {
        cpu_format: get(p.cpuFormat()).map(|s| string(&s)),
        code: get(p.code()).map(|a| artifact(&a)),
        config: get(p.config()).map(|c| config(&c)),
        platform_artifact: get(p.platformArtifact()).map(|a| artifact(&a)),
        code_measurement: get(p.codeMeasurement()).map(|r| regs(&r)),
        enclave_measurement: get(p.enclaveMeasurement()).map(|r| regs(&r)),
        expected_measurement: get(p.expectedMeasurement()).map(|r| regs(&r)),
        tls_key_fingerprint: get(p.tlsKey()).map(|b| bytes(&b)),
        hpke_key_fingerprint: get(p.hpkeKeyFp()).map(|b| bytes(&b)),
    }
}

/// Verifies a Tinfoil v3 attestation document (exact JSON bytes) fetched under the caller's 32-byte `nonce`,
/// against `trust` and `policy` (the JSON objects of SPEC 3.9), at `now` seconds since the epoch (SPEC 3.7).
/// The error carries the partial facts of the layers that passed.
#[rustfmt::skip]
pub fn verify_attestation(document: &[u8], nonce: &[u8], trust: &[u8], policy: &[u8], now: i64) -> Result<VerifierResult, VerifierError> {
    let o = match verifier::_default::VerifyJson(&Native::verifier(), &seq(document), &seq(nonce), &seq(trust), &seq(policy), &DafnyInt::from(now)).as_ref() {
        wrappers::Result::Failure { error } => return Err(VerifierError { partial: Some(partial(error.partial())), ..fault(error.fault()) }),
        wrappers::Result::Success { value } => value.clone(),
    };
    Ok(VerifierResult {
        platform: string(o.platform()),
        code_digest: bytes(o.code().digest()),
        code: artifact(o.code()),
        platform_artifact: artifact(o.platformArtifact()),
        config: get(o.config()).map(|c| config(&c)),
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
