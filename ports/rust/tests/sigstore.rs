//! The Sigstore shim over the Dafny core: one accepting and one rejecting
//! conformance fixture (conformance/vectors/sigstore/synthetic.json; the whole
//! family runs under the harness). The native bindings are pinned by the
//! fixtures too; `verify_bundle_rejects_with_the_spec_code` exercises them.

use base64::Engine;
use serde_json::Value;
use tinfoil_ehbp::{load_trusted_root, verify_bundle, verify_with_root, SigstoreArtifact, SigstoreKey, SigstorePolicy, SigstorePolicyKind, SigstoreSelector, SigstoreSigner};

fn fixture(id: &str) -> (Vec<u8>, Vec<u8>, SigstorePolicy, SigstoreArtifact, Option<i64>) {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/vectors/sigstore");
    let all: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/synthetic.json")).unwrap()).unwrap();
    let fx = all.iter().find(|f| f["id"] == id).unwrap();
    let i = &fx["inputs"];
    let p = &i["policy"];
    let keys = p["keys"].as_array().unwrap().iter().map(|k| SigstoreKey::Certificate { der: hex::decode(k["certificate_der_hex"].as_str().unwrap()).unwrap(), hint: None, valid_for: None }).collect();
    let policy = SigstorePolicy { kind: SigstorePolicyKind::Keys(keys), tlog_threshold: p["tlog_threshold"].as_u64().unwrap(), sct_threshold: p["sct_threshold"].as_u64().unwrap(), selector: SigstoreSelector::Any, require_observer_time: p["require_observer_time"].as_bool().unwrap() };
    let b64 = |s: &Value| base64::engine::general_purpose::STANDARD.decode(s.as_str().unwrap()).unwrap();
    let root = std::fs::read(format!("{dir}/roots/{}.json", i["trusted_root_ref"].as_str().unwrap())).unwrap();
    (b64(&i["bundle_json"]), root, policy, SigstoreArtifact::Digest(hex::decode(i["digest_hex"].as_str().unwrap()).unwrap()), p["now"].as_i64())
}

#[test]
fn verify_bundle_accepts_the_pinned_certificate_fixture() {
    let (bundle, root, policy, artifact, now) = fixture("synthetic-pinned-certificate-accepts");
    let v = verify_bundle(&bundle, &root, &policy, &artifact, now).unwrap();
    assert!(matches!(v.signer, SigstoreSigner::Key { .. })); // a key signer with the default hint
    assert_eq!((v.observer_times.len(), v.logs, v.ctlogs), (0, 0, 0)); // the policy waives logs and observer time
    assert!(v.statement.unwrap().starts_with(b"{")); // the DSSE statement
    assert_eq!(verify_with_root(&bundle, &load_trusted_root(&root).unwrap(), &policy, &artifact, now).unwrap(), verify_bundle(&bundle, &root, &policy, &artifact, now).unwrap());
    assert_eq!(load_trusted_root(b"{}").unwrap_err().code, "INVALID_TRUSTED_ROOT");
}

#[test]
fn verify_bundle_rejects_with_the_spec_code() {
    let (bundle, root, policy, artifact, now) = fixture("synthetic-pinned-certificate-other-cert-rejects");
    let err = verify_bundle(&bundle, &root, &policy, &artifact, now).unwrap_err();
    assert_eq!(err.code, "KEY_NOT_TRUSTED");
    assert!(err.to_string().starts_with("KEY_NOT_TRUSTED: "));
}
