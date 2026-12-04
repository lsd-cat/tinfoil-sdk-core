//! Times verify_with_root over every accepting Sigstore fixture (conformance/vectors/sigstore/*.json), the
//! root loaded once per fixture, for N rounds; prints the per-fixture medians as one JSON line
//! (conformance/tools/bench_ports.py reads it):  cargo run --release --example bench_sigstore -- [rounds]

use base64::Engine;
use serde_json::{json, Value};
use tinfoil_ehbp::{load_trusted_root, verify_with_root, SigstoreArtifact, SigstoreIdentity, SigstoreKey, SigstorePolicy, SigstorePolicyKind, SigstoreSan, SigstoreSanType, SigstoreSelector, SigstoreWindow};

/// The fixture policy (sigstore/SPEC.md 3.5 in the fixture shape) as the library's typed policy, as the conformance adapter spells it.
fn policy(p: &Value) -> SigstorePolicy {
    let s = |v: &Value| v.as_str().unwrap_or("").to_string();
    let kind = match p.get("identity").filter(|v| v.is_object()) {
        Some(id) => SigstorePolicyKind::Identity(SigstoreIdentity {
            san: id["san"].as_str().map_or_else(|| SigstoreSan::Pattern(s(&id["san_pattern"])), |v| SigstoreSan::Exact(v.into())),
            san_type: match id["san_type"].as_str() { Some("URI") => SigstoreSanType::Uri, Some("EMAIL") => SigstoreSanType::Email, _ => SigstoreSanType::OtherName },
            issuer: s(&id["issuer"]),
            extensions: id["extensions"].as_array().into_iter().flatten().map(|e| (s(&e["oid"]), s(&e["value"]))).collect(),
        }),
        None => SigstorePolicyKind::Keys(p["keys"].as_array().into_iter().flatten().map(|k| {
            let (hint, valid_for) = (k["hint"].as_str().map(String::from), k.get("valid_for").filter(|v| v.is_object()).map(|w| SigstoreWindow { start: s(&w["start"]), end: w["end"].as_str().map(String::from) }));
            match k["certificate_der_hex"].as_str() {
                Some(der) => SigstoreKey::Certificate { der: hex::decode(der).unwrap_or_default(), hint, valid_for },
                None => SigstoreKey::Key { spki: hex::decode(k["spki_hex"].as_str().unwrap_or("")).unwrap_or_default(), algorithm: s(&k["algorithm"]), hint, valid_for },
            }
        }).collect()),
    };
    let selector = match p["subject_selector"].as_str() { None | Some("any") => SigstoreSelector::Any, Some("first") => SigstoreSelector::First, Some(n) => SigstoreSelector::Named(n.into()) };
    SigstorePolicy { kind, tlog_threshold: p["tlog_threshold"].as_u64().unwrap_or(1), sct_threshold: p["sct_threshold"].as_u64().unwrap_or(1), selector, require_observer_time: p["require_observer_time"].as_bool().unwrap_or(true) }
}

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
            let (bundle, policy) = (b64(&i["bundle_json"]), policy(&i["policy"]));
            let artifact = SigstoreArtifact::Digest(hex::decode(i["digest_hex"].as_str().unwrap()).unwrap());
            let mut times: Vec<f64> = (0..rounds).map(|_| {
                let t0 = std::time::Instant::now();
                verify_with_root(&bundle, &root, &policy, &artifact, i["policy"]["now"].as_i64()).unwrap();
                t0.elapsed().as_secs_f64() * 1000.0
            }).collect();
            times.sort_by(|a, b| a.partial_cmp(b).unwrap());
            per.insert(fx["id"].as_str().unwrap().to_string(), json!((times[rounds / 2] * 100.0).round() / 100.0));
        }
    }
    println!("{}", json!({"rounds": rounds, "handle": true, "per_fixture": per}));
}
