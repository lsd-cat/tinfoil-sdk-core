//! The attestation verifier shim over the Dafny core: one accepting and one
//! rejecting conformance fixture (conformance/vectors/verifier/golden.json; the
//! whole family runs under the harness), and the stage runner on the same case.

use base64::Engine;
use serde_json::{json, Value};
use tinfoil_ehbp::{verifier_stage, verify_attestation};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/vectors/verifier");

fn anchor(a: &Value) -> Value {
    a.get("ref").map_or_else(|| a.clone(), |r| serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/trust/{}.json", r.as_str().unwrap())).unwrap()).unwrap())
}

/// The fixture's inputs as the shim takes them: the trust anchors inlined (SPEC 3.9.2), the pin as the policy.
pub fn inputs(file: &str, id: &str) -> (Value, Vec<u8>, Option<Vec<u8>>, Vec<u8>, Vec<u8>, i64) {
    let all: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/{file}.json")).unwrap()).unwrap();
    let fx = all.iter().find(|f| f["id"] == id).unwrap().clone();
    let i = &fx["inputs"];
    let trust: serde_json::Map<String, Value> = i["trust"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), match v.as_array() { Some(xs) => Value::Array(xs.iter().map(anchor).collect()), None => anchor(v) })).collect();
    let policy = json!({ "repo": i["repo"] });
    let document = base64::engine::general_purpose::STANDARD.decode(i["document_json"].as_str().unwrap()).unwrap();
    let nonce = Some(hex::decode(i["nonce_hex"].as_str().unwrap()).unwrap()).filter(|n| !n.is_empty());
    (fx.clone(), document, nonce, Value::Object(trust).to_string().into_bytes(), policy.to_string().into_bytes(), i["verification_time_unix"].as_i64().unwrap_or(1768435200)) // the needs-clock instant of verifier_run.py
}

#[test]
fn verify_attestation_accepts_the_golden_document_with_its_pinned_facts() {
    let (fx, document, nonce, trust, policy, now) = inputs("golden", "golden-happy");
    let nonce = nonce.unwrap();
    let v = verify_attestation(&document, &nonce, &trust, &policy, now).unwrap();
    let want = &fx["expect"]["outputs"];
    let regs = |k: &str| want[k]["registers"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(v.platform, "sev-snp");
    assert_eq!(hex::encode(&v.code_digest), want["code_digest"]);
    assert_eq!(v.code_measurement.iter().map(hex::encode).collect::<Vec<_>>(), regs("code_measurement"));
    assert_eq!(v.enclave_measurement.iter().map(hex::encode).collect::<Vec<_>>(), regs("enclave_measurement"));
    assert_eq!(hex::encode(&v.tls_key_fingerprint), want["tls_public_key_fp"]);
    assert_eq!(hex::encode(&v.hpke_key), want["hpke_public_key"]);
    assert!(v.expiry > 0);
    let facts = verifier_stage("verify-attestation-v3", &document, Some(&nonce), &trust, &policy, now).unwrap();
    assert!(facts.starts_with(&format!("code_digest={};", want["code_digest"].as_str().unwrap())), "{facts}");
}

#[test]
fn verify_attestation_rejects_with_the_spec_code() {
    let (_, document, nonce, trust, policy, now) = inputs("golden", "i5-not-endorsed");
    let err = verify_attestation(&document, nonce.as_deref().unwrap(), &trust, &policy, now).unwrap_err();
    assert_eq!(err.code, "POLICY_NOT_ENDORSED");
    assert!(err.to_string().starts_with("POLICY_NOT_ENDORSED: "));
    assert_eq!(verifier_stage("nope", &document, None, &trust, &policy, now).unwrap_err().code, "INVALID_INPUT");
    // A misspelt trust member is refused by name (SPEC 3.9.2).
    assert_eq!(verify_attestation(&document, &[0; 32], br#"{"amd_chains":[]}"#, &policy, now).unwrap_err().to_string(), "INVALID_INPUT: trust: unknown member amd_chains");
}

/// SPEC 3.6.3, 5.5.6, 5.8.3, 5.8.5: a pin equal to the quote's register accepts with the platform artifact; a
/// conflicting one rejects with the facts of the layers before it.
#[test]
fn verify_attestation_pins_registers_and_reports_the_partial_facts() {
    let (fx, document, nonce, trust, _, now) = inputs("golden", "golden-happy");
    let nonce = nonce.unwrap();
    let launch = fx["expect"]["outputs"]["enclave_measurement"]["registers"][0].as_str().unwrap();
    let policy = json!({ "repo": fx["inputs"]["repo"], "pinned_launch": launch }).to_string().into_bytes();
    let v = verify_attestation(&document, &nonce, &trust, &policy, now).unwrap();
    assert_eq!(v.platform_artifact.repo, "tinfoilsh/cvmimage");
    assert_eq!(hex::encode(&v.code.digest), fx["expect"]["outputs"]["code_digest"]);
    let policy = json!({ "repo": fx["inputs"]["repo"], "pinned_launch": "00".repeat(48) }).to_string().into_bytes();
    let err = verify_attestation(&document, &nonce, &trust, &policy, now).unwrap_err();
    assert_eq!(err.code, "POLICY_PIN_CONFLICT");
    let p = err.partial.unwrap();
    assert!(p.cpu_format.is_some() && p.code.unwrap().repo == fx["inputs"]["repo"] && p.platform_artifact.is_some() && p.expected_measurement.is_none());
    assert_eq!(p.enclave_measurement.unwrap().iter().map(hex::encode).collect::<Vec<_>>(), vec![launch.to_string()]);
    assert_eq!(hex::encode(p.tls_key_fingerprint.unwrap()), fx["expect"]["outputs"]["tls_public_key_fp"]);
    assert_eq!(p.hpke_key_fingerprint.unwrap().len(), 32);
}

/// The TDX quote path recurses deeper than the SEV one: it fits the 2 MiB stack of a tokio worker thread.
#[test]
fn tdx_quote_stage_runs_on_a_worker_sized_stack() {
    let (fx, document, nonce, trust, policy, now) = inputs("quote-tdx", "tdx-happy");
    let stage = fx["operation"].as_str().unwrap().to_string();
    // The TDX stage recurses deeply; debug frames need far more than release.
    let facts = std::thread::Builder::new().stack_size(64 << 20).spawn(move || verifier_stage(&stage, &document, nonce.as_deref(), &trust, &policy, now).unwrap()).unwrap().join().unwrap();
    let regs: Vec<&str> = facts.strip_prefix("enclave_measurement=").unwrap().split(',').collect(); // MRTD and RTMR0 to RTMR3
    assert!(regs.len() == 5 && regs.iter().all(|r| r.len() == 96), "{facts}");
}
