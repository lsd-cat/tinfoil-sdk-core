//! verifier: the Tinfoil attestation verifier (verifier/SPEC.md) through the
//! Dafny core (docs/verifier.md): the typed trust and policy to the core's
//! Trust and Policy, Verify over the crypto trait object, the Outcome back to
//! native values. Every decision about the document, the quote and the policy
//! is the core's; this module converts and reports.

use std::sync::Arc;

use ehbp_core::{
    Sigstore as sigstore,
    Std::Wrappers as wrappers,
    Verifier as verifier,
    EHBP::{string_of, DafnyChar, DafnyInt, Sequence},
};

use crate::{
    core::{bytes, seq, string},
    native::crypto::CoreCrypto,
    sigstore::{get, opt},
    stage::run_stage,
};

/// The Tinfoil key sets of SPEC 3.6.6 as SPKI DER (registry roots empty when the config keys are replaced).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TinfoilKeys {
    pub config_keys: Vec<Vec<u8>>,
    pub freshness_keys: Vec<Vec<u8>>,
    pub registry_roots: Vec<Vec<u8>>,
}

/// The trust material of verifier/SPEC.md section 4: the Sigstore trusted root (exact
/// JSON bytes), the AMD KDS cert_chain PEM per product line (ASK then ARK), the Intel
/// SGX root PEM and the Tinfoil keys (none: the signing key of 4.4.1 for each).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierTrust {
    pub sigstore_root: Vec<u8>,
    pub amd_chains: Vec<Vec<u8>>,
    pub intel_root_pem: Vec<u8>,
    pub tinfoil_keys: Option<TinfoilKeys>,
}

/// The pin of SPEC 3.6: `owner/name` or, with `project`, `org/project`; optional tag and SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierPin {
    pub repo: String,
    pub tag: Option<String>,
    pub digest: Option<Vec<u8>>,
    pub project: bool,
}

/// The policy of SPEC 3.6: the pin, the freshness maximum age in seconds (0: 7 days),
/// the pinned SEV-SNP launch register and the registry ids (3.6.5; empty: the public registry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierPolicy {
    pub pin: VerifierPin,
    pub max_age: u64,
    pub pinned_launch: Option<Vec<u8>>,
    pub registry_ids: Vec<String>,
}

impl VerifierPin {
    pub fn repo(repo: &str) -> Self {
        VerifierPin { repo: repo.into(), tag: None, digest: None, project: false }
    }
}

impl VerifierPolicy {
    /// A policy with the defaults of 3.6: no maximum age, no pinned launch, the public registry.
    pub fn new(pin: VerifierPin) -> Self {
        VerifierPolicy { pin, max_age: 0, pinned_launch: None, registry_ids: Vec::new() }
    }
}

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
fn seqs(xs: &[Vec<u8>]) -> Sequence<Sequence<u8>> { Sequence::from_array_owned(xs.iter().map(|x| seq(x)).collect()) }
#[rustfmt::skip]
fn strings(xs: &[String]) -> Sequence<Sequence<DafnyChar>> { Sequence::from_array_owned(xs.iter().map(|x| string_of(x)).collect()) }
#[rustfmt::skip]
fn regs(rs: &Sequence<Sequence<u8>>) -> Vec<Vec<u8>> { rs.iter().map(|r| bytes(&r)).collect() }
#[rustfmt::skip]
fn keys(k: Option<&Vec<Vec<u8>>>) -> Sequence<Sequence<u8>> { k.map_or_else(verifier::_default::DefaultKeys, |ks| seqs(ks)) }

#[rustfmt::skip]
fn trust_of(t: &VerifierTrust) -> Arc<verifier::Trust> {
    let tk = t.tinfoil_keys.as_ref();
    Arc::new(verifier::Trust::Trust { sigstoreRoot: seq(&t.sigstore_root), amdChains: seqs(&t.amd_chains), intelRootPem: seq(&t.intel_root_pem),
                                      configKeys: keys(tk.map(|k| &k.config_keys)), freshnessKeys: keys(tk.map(|k| &k.freshness_keys)), registryRoots: keys(tk.map(|k| &k.registry_roots)) })
}

/// The core's VerFault as a VerifierError: the message is its FaultString.
#[rustfmt::skip]
fn fault(f: &verifier::VerFault) -> VerifierError {
    let cause = get(f.cause()).map(|c| string(&sigstore::_default::CodeString(&c)));
    VerifierError { code: string(&verifier::_default::CodeString(f.code())), detail: cause.iter().map(|c| format!("{c}: ")).collect::<String>() + &string(f.message()), cause }
}

/// Verifies a Tinfoil v3 attestation document (exact JSON bytes) fetched under the caller's
/// 32-byte `nonce`, against `trust` and `policy`, at `now` seconds since the epoch (SPEC 3.7).
#[rustfmt::skip]
pub fn verify_attestation(document: &[u8], nonce: &[u8], trust: &VerifierTrust, policy: &VerifierPolicy, now: i64) -> Result<VerifierResult, VerifierError> {
    let pin = &policy.pin;
    let p = Arc::new(verifier::Policy::Policy {
        pin: Arc::new(verifier::Pin::Pin { repo: string_of(&pin.repo), tag: opt(pin.tag.as_deref().map(string_of)), digest: opt(pin.digest.as_deref().map(seq)), project: pin.project }),
        maxAge: DafnyInt::from(policy.max_age as i64), pinnedLaunch: opt(policy.pinned_launch.as_deref().map(seq)), registryIds: strings(&policy.registry_ids) });
    let o = match verifier::_default::Verify(&CoreCrypto::object(), &seq(document), &seq(nonce), &trust_of(trust), &p, &DafnyInt::from(now)).as_ref() {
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

/// One tinfoil-conformance stage over the core, as RunStage of verifier/fixtures.dfy: the
/// verified facts as `name=value;...` (registers comma-separated, an unfixed one empty), or
/// a VerifierError whose message is the outcome text. For the harness.
#[rustfmt::skip]
#[allow(clippy::too_many_arguments)]
pub fn verifier_stage(stage: &str, document: &[u8], nonce: Option<&[u8]>, repo: &str, trust: &VerifierTrust, now: i64, project: bool, registry_ids: &[String]) -> Result<String, VerifierError> {
    match run_stage(&CoreCrypto::object(), stage, &seq(document), &opt(nonce.map(seq)), repo, project, &strings(registry_ids), &trust_of(trust), &DafnyInt::from(now)).as_ref() {
        wrappers::Result::Success { value } => Ok(string(value)),
        wrappers::Result::Failure { error } => Err(fault(error)),
    }
}
