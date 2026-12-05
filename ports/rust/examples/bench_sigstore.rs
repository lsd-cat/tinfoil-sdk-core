//! Times verify_with_root over every accepting Sigstore fixture (conformance/vectors/sigstore/*.json), the
//! root loaded once per fixture, for N rounds; prints the per-fixture medians as one JSON line
//! (conformance/tools/bench_ports.py reads it):  cargo run --release --example bench_sigstore -- [rounds]

use base64::Engine;
use serde_json::{json, Value};
use tinfoil_ehbp::{load_trusted_root, verify_with_root, SigstoreArtifact};

fn main() {
    let rounds: usize = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(3);
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/vectors/sigstore");
    let b64 = |v: &Value| base64::engine::general_purpose::STANDARD.decode(v.as_str().unwrap()).unwrap();
    let mut per = serde_json::Map::new();
    for file in ["synthetic", "tinfoil", "upstream"] {
        let all: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{file}.json")).unwrap()).unwrap();
        for fx in all.iter().filter(|f| f["expect"]["outcome"] == "ok") {
            let i = &fx["inputs"];
            let raw = match i["trusted_root_ref"].as_str() { Some(r) => std::fs::read(format!("{dir}/roots/{r}.json")).unwrap(), None => b64(&i["trusted_root_json"]) };
            let root = load_trusted_root(&raw).unwrap();
            let (bundle, policy) = (b64(&i["bundle_json"]), i["policy"].to_string());
            let artifact = SigstoreArtifact::Digest(hex::decode(i["digest_hex"].as_str().unwrap()).unwrap());
            let mut times: Vec<f64> = (0..rounds).map(|_| {
                let t0 = std::time::Instant::now();
                verify_with_root(&bundle, &root, policy.as_bytes(), &artifact).unwrap();
                t0.elapsed().as_secs_f64() * 1000.0
            }).collect();
            times.sort_by(|a, b| a.partial_cmp(b).unwrap());
            per.insert(fx["id"].as_str().unwrap().to_string(), json!((times[rounds / 2] * 100.0).round() / 100.0));
        }
    }
    println!("{}", json!({"rounds": rounds, "handle": true, "per_fixture": per}));
}
