//! Times verify_attestation over the golden document (conformance/vectors/verifier/golden.json,
//! golden-happy: SEV-SNP, two AMD RSA-PSS links and the CRL) for N rounds and prints the median
//! as one JSON line:  cargo run --release --example bench_verifier -- [rounds]

use base64::Engine;
use serde_json::Value;
use tinfoil_ehbp::{verify_attestation, VerifierPin, VerifierPolicy, VerifierTrust};

fn main() {
    let rounds: usize = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(5);
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/vectors/verifier");
    let anchor = |a: &Value| a.get("ref").map_or_else(|| a.clone(), |r| serde_json::from_str(&std::fs::read_to_string(format!("{dir}/trust/{}.json", r.as_str().unwrap())).unwrap()).unwrap());
    let all: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/golden.json")).unwrap()).unwrap();
    let fx = all.iter().find(|f| f["id"] == "golden-happy").unwrap();
    let i = &fx["inputs"];
    let t = &i["trust"];
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.decode(s).unwrap();
    let trust = VerifierTrust {
        sigstore_root: b64(anchor(&t["sigstore"])["trusted_root_json"].as_str().unwrap()),
        amd_chains: t["amd"].as_array().unwrap().iter().map(|a| { let a = anchor(a); format!("{}\n{}\n", a["ask_pem"].as_str().unwrap().trim(), a["ark_pem"].as_str().unwrap().trim()).into_bytes() }).collect(),
        intel_root_pem: t.get("intel").map(|a| anchor(a)["root_pem"].as_str().unwrap().as_bytes().to_vec()).unwrap_or_default(),
        tinfoil_keys: None,
    };
    let document = b64(i["document_json"].as_str().unwrap());
    let nonce = hex::decode(i["nonce_hex"].as_str().unwrap()).unwrap();
    let policy = VerifierPolicy::new(VerifierPin::repo(i["repo"].as_str().unwrap()));
    let now = i["verification_time_unix"].as_i64().unwrap();
    let mut times: Vec<f64> = (0..rounds).map(|_| {
        let t0 = std::time::Instant::now();
        verify_attestation(&document, &nonce, &trust, &policy, now).unwrap();
        t0.elapsed().as_secs_f64() * 1000.0
    }).collect();
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!("{{\"fixture\": \"golden-happy\", \"rounds\": {rounds}, \"median_ms\": {:.1}, \"min_ms\": {:.1}, \"document_bytes\": {}}}", times[rounds / 2], times[0], document.len());
}
