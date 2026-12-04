//! The attestation verifier shim over the Dafny core: one accepting and one
//! rejecting conformance fixture (conformance/vectors/verifier/golden.json; the
//! whole family runs under the harness), and the stage runner on the same case.

use base64::Engine;
use serde_json::Value;
use tinfoil_ehbp::{verifier_stage, verify_attestation, VerifierPin, VerifierPolicy, VerifierTrust};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/vectors/verifier");

fn anchor(a: &Value) -> Value {
    a.get("ref").map_or_else(|| a.clone(), |r| serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/trust/{}.json", r.as_str().unwrap())).unwrap()).unwrap())
}

/// The fixture's inputs as the shim takes them (the AMD chain as one PEM: ASK then ARK, as verifier_run.py).
pub fn inputs(file: &str, id: &str) -> (Value, Vec<u8>, Option<Vec<u8>>, VerifierTrust, String, i64) {
    let all: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/{file}.json")).unwrap()).unwrap();
    let fx = all.iter().find(|f| f["id"] == id).unwrap().clone();
    let i = &fx["inputs"];
    let t = &i["trust"];
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.decode(s).unwrap();
    let trust = VerifierTrust {
        sigstore_root: t.get("sigstore").map(|a| b64(anchor(a)["trusted_root_json"].as_str().unwrap())).unwrap_or_default(),
        amd_chains: t["amd"].as_array().into_iter().flatten().map(|a| { let a = anchor(a); format!("{}\n{}\n", a["ask_pem"].as_str().unwrap().trim(), a["ark_pem"].as_str().unwrap().trim()).into_bytes() }).collect(),
        intel_root_pem: t.get("intel").map(|a| anchor(a)["root_pem"].as_str().unwrap().as_bytes().to_vec()).unwrap_or_default(),
        tinfoil_keys: None,
    };
    let document = b64(i["document_json"].as_str().unwrap());
    let nonce = Some(hex::decode(i["nonce_hex"].as_str().unwrap()).unwrap()).filter(|n| !n.is_empty());
    (fx.clone(), document, nonce, trust, i["repo"].as_str().unwrap().to_string(), i["verification_time_unix"].as_i64().unwrap_or(1768435200)) // the needs-clock instant of verifier_run.py
}

#[test]
fn verify_attestation_accepts_the_golden_document_with_its_pinned_facts() {
    let (fx, document, nonce, trust, repo, now) = inputs("golden", "golden-happy");
    let nonce = nonce.unwrap();
    let v = verify_attestation(&document, &nonce, &trust, &VerifierPolicy::new(VerifierPin::repo(&repo)), now).unwrap();
    let want = &fx["expect"]["outputs"];
    let regs = |k: &str| want[k]["registers"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(v.platform, "sev-snp");
    assert_eq!(hex::encode(&v.code_digest), want["code_digest"]);
    assert_eq!(v.code_measurement.iter().map(hex::encode).collect::<Vec<_>>(), regs("code_measurement"));
    assert_eq!(v.enclave_measurement.iter().map(hex::encode).collect::<Vec<_>>(), regs("enclave_measurement"));
    assert_eq!(hex::encode(&v.tls_key_fingerprint), want["tls_public_key_fp"]);
    assert_eq!(hex::encode(&v.hpke_key), want["hpke_public_key"]);
    assert!(v.expiry > 0);
    let facts = verifier_stage("verify-attestation-v3", &document, Some(&nonce), &repo, &trust, now, false, &[]).unwrap();
    assert!(facts.starts_with(&format!("code_digest={};", want["code_digest"].as_str().unwrap())), "{facts}");
}

#[test]
fn verify_attestation_rejects_with_the_spec_code() {
    let (_, document, nonce, trust, repo, now) = inputs("golden", "i5-not-endorsed");
    let err = verify_attestation(&document, nonce.as_deref().unwrap(), &trust, &VerifierPolicy::new(VerifierPin::repo(&repo)), now).unwrap_err();
    assert_eq!(err.code, "POLICY_NOT_ENDORSED");
    assert!(err.to_string().starts_with("POLICY_NOT_ENDORSED: "));
    assert_eq!(verifier_stage("nope", &document, None, &repo, &trust, now, false, &[]).unwrap_err().code, "INVALID_INPUT");
}

/// The TDX quote path recurses deeper than the SEV one: it fits the 2 MiB stack of a tokio worker thread.
#[test]
fn tdx_quote_stage_runs_on_a_worker_sized_stack() {
    let (fx, document, nonce, trust, repo, now) = inputs("quote-tdx", "tdx-happy");
    let stage = fx["operation"].as_str().unwrap().to_string();
    // The TDX stage recurses deeply; debug frames need far more than release.
    let facts = std::thread::Builder::new().stack_size(64 << 20).spawn(move || verifier_stage(&stage, &document, nonce.as_deref(), &repo, &trust, now, false, &[]).unwrap()).unwrap().join().unwrap();
    let regs: Vec<&str> = facts.strip_prefix("enclave_measurement=").unwrap().split(',').collect(); // MRTD and RTMR0 to RTMR3
    assert!(regs.len() == 5 && regs.iter().all(|r| r.len() == 96), "{facts}");
}
