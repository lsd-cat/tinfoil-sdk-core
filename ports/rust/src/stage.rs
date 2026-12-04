//! The conformance stage runner of the verifier core: `RunStage` of
//! verifier/fixtures.dfy (the fixture driver, never translated) replayed over
//! the core, for the harness. One file for the port (`verifier_stage`) and
//! the C ABI (`ehbp_verifier_stage` includes it by `#[path]`), so it uses
//! ehbp-core alone: the facts as `name=value;...`, or the core's fault.

use std::sync::Arc;

use dafny_runtime::Object;
use ehbp_core::{
    Kit::Hex as hex,
    Std::Wrappers as wrappers,
    Verifier as verifier,
    EHBP::{string_of, DafnyChar, DafnyInt, Sequence},
};

type Facts = Arc<wrappers::Result<Sequence<DafnyChar>, Arc<verifier::VerFault>>>;

#[rustfmt::skip]
fn text(s: &Sequence<DafnyChar>) -> String { s.iter().map(|c| c.0).collect() }
#[rustfmt::skip]
fn hex_of(b: &Sequence<u8>) -> String { text(&hex::_default::EncodeHex(b)) }
#[rustfmt::skip]
fn regs(rs: &[Sequence<u8>]) -> String { rs.iter().map(hex_of).collect::<Vec<_>>().join(",") }
#[rustfmt::skip]
fn ok(facts: String) -> Facts { Arc::new(wrappers::Result::Success { value: string_of(&facts) }) }
#[rustfmt::skip]
fn fail(code: verifier::VerCode, message: &str) -> Facts {
    Arc::new(wrappers::Result::Failure { error: Arc::new(verifier::VerFault::VerFault { code: Arc::new(code), message: string_of(message), cause: Arc::new(wrappers::Option::None {}) }) })
}

/// The value of a Chk, or its fault returned.
macro_rules! chk {
    ($c:expr) => {
        match $c.as_ref() {
            verifier::Chk::Ok { value } => value.clone(),
            verifier::Chk::Err { fault } => return Arc::new(wrappers::Result::Failure { error: fault.clone() }),
        }
    };
}

/// One stage over `c`, as RunStage: `nonce` is the fixture's (none when absent), `now` seconds since the epoch.
#[rustfmt::skip]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_stage(c: &Object<dyn verifier::Crypto>, stage: &str, document: &Sequence<u8>, nonce: &Arc<wrappers::Option<Sequence<u8>>>, repo: &str, project: bool,
                        registry_ids: &Sequence<Sequence<DafnyChar>>, trust: &Arc<verifier::Trust>, now: &DafnyInt) -> Facts {
    use verifier::{_default as v, VerCode};
    let pin = chk!(v::ParsePinOf(&string_of(repo), project));
    let policy = Arc::new(verifier::Policy::Policy { pin, maxAge: DafnyInt::from(0i64), pinnedLaunch: Arc::new(wrappers::Option::None {}), registryIds: registry_ids.clone() });
    let given = match nonce.as_ref() { wrappers::Option::Some { value } => Some(value), wrappers::Option::None {} => None };
    if stage == "verify-attestation-v3" {
        let Some(nonce) = given.filter(|n| n.cardinality_usize() == 32) else { return fail(VerCode::InvalidInput {}, "nonce: not 32 bytes") };
        return match v::Verify(c, document, nonce, trust, &policy, now).as_ref() {
            wrappers::Result::Failure { error } => Arc::new(wrappers::Result::Failure { error: error.clone() }),
            wrappers::Result::Success { value: o } => {
                let config = match o.config().as_ref() {
                    wrappers::Option::Some { value: cfg } => format!(";config_digest={};config_name={};registry_id={};runtime_tag={};container_digests={}",
                                                                    hex_of(cfg.digest()), text(cfg.name()), text(cfg.registryId()), text(o.code().tag()), regs(&o.containers().to_array())),
                    wrappers::Option::None {} => String::new(),
                };
                ok(format!("code_digest={};code_measurement={};enclave_measurement={};tls_public_key_fp={};hpke_public_key={}{config}",
                           hex_of(o.code().digest()), regs(&o.codeMeasurement().to_array()), regs(&o.enclaveMeasurement().to_array()), hex_of(o.tlsKey()), hex_of(o.hpkeKey())))
            }
        };
    }
    if given.is_some_and(|n| n.cardinality_usize() != 32) { return fail(VerCode::InvalidInput {}, "nonce: not 32 bytes"); }
    let doc = chk!(v::CheckEnvelope(c, document, nonce)).doc().clone();
    let fmt = text(doc.cpuFormat());
    match stage {
        "v3-check-envelope" => ok(format!("cpu_evidence_format={fmt}")),
        "v3-authenticate-provenance" => {
            let out = chk!(v::AuthenticateCode(c, &doc, &chk!(v::ParsePin(&string_of(repo))), trust.sigstoreRoot()));
            let vals = out.values();
            ok(format!("code_digest={};code_measurement={}", hex_of(out.artifact().digest()), regs(&[vals.launch().clone(), vals.rtmr1().clone(), vals.rtmr2().clone()])))
        }
        "v3-assemble-policy" => { chk!(v::AuthenticatePlatform(c, &doc, trust.sigstoreRoot())); ok(String::new()) }
        "v3-authenticate-quote" if fmt == text(&v::SevFormat()) => ok(format!("enclave_measurement={}", hex_of(chk!(v::AuthenticateSev(c, &doc, trust, now)).report().measurement()))),
        "v3-authenticate-quote" if fmt == text(&v::TdxFormat()) => ok(format!("enclave_measurement={}", regs(&v::Registers(chk!(v::AuthenticateTdx(c, &doc, trust, now)).quote()).to_array()))),
        "v3-authenticate-quote" => fail(VerCode::Internal {}, "cpu_evidence.format: not a known platform"),
        _ => fail(VerCode::InvalidInput {}, &format!("unknown stage {stage}")),
    }
}
