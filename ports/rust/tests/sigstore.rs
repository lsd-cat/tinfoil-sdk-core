//! The Sigstore shim over the Dafny core: one accepting and one rejecting
//! conformance fixture (conformance/vectors/sigstore/synthetic.json; the whole
//! family runs under the harness). The native bindings are pinned by the
//! fixtures too; `verify_bundle_rejects_with_the_spec_code` exercises them.

use base64::Engine;
use serde_json::{json, Value};
use tinfoil_ehbp::{load_trusted_root, verify_bundle, verify_with_root, SigstoreArtifact, SigstoreSigner};

fn fixture(id: &str) -> (Vec<u8>, Vec<u8>, Value, SigstoreArtifact) {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/vectors/sigstore");
    let all: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/synthetic.json")).unwrap()).unwrap();
    let fx = all.iter().find(|f| f["id"] == id).unwrap();
    let i = &fx["inputs"];
    let b64 = |s: &Value| base64::engine::general_purpose::STANDARD.decode(s.as_str().unwrap()).unwrap();
    let root = std::fs::read(format!("{dir}/roots/{}.json", i["trusted_root_ref"].as_str().unwrap())).unwrap();
    (b64(&i["bundle_json"]), root, i["policy"].clone(), SigstoreArtifact::Digest(hex::decode(i["digest_hex"].as_str().unwrap()).unwrap()))
}

#[test]
fn verify_bundle_accepts_the_pinned_certificate_fixture() {
    let (bundle, root, policy, artifact) = fixture("synthetic-pinned-certificate-accepts");
    let policy = policy.to_string();
    let v = verify_bundle(&bundle, &root, policy.as_bytes(), &artifact).unwrap();
    assert!(matches!(v.signer, SigstoreSigner::Key { .. })); // a key signer with the default hint
    assert_eq!((v.observer_times.len(), v.logs, v.ctlogs), (0, 0, 0)); // the policy waives logs and observer time
    assert!(v.statement.unwrap().starts_with(b"{")); // the DSSE statement
    assert_eq!(verify_with_root(&bundle, &load_trusted_root(&root).unwrap(), policy.as_bytes(), &artifact).unwrap(), verify_bundle(&bundle, &root, policy.as_bytes(), &artifact).unwrap());
    assert_eq!(load_trusted_root(b"{}").unwrap_err().code, "INVALID_TRUSTED_ROOT");
}

#[test]
fn verify_bundle_rejects_with_the_spec_code() {
    let (bundle, root, policy, artifact) = fixture("synthetic-pinned-certificate-other-cert-rejects");
    let err = verify_bundle(&bundle, &root, policy.to_string().as_bytes(), &artifact).unwrap_err();
    assert_eq!(err.code, "KEY_NOT_TRUSTED");
    assert!(err.to_string().starts_with("KEY_NOT_TRUSTED: "));
    // A misspelt policy member is refused by name (SPEC 3.8.1).
    let mut typo = policy.clone();
    typo["sct_treshold"] = json!(0);
    assert_eq!(verify_bundle(&bundle, &root, typo.to_string().as_bytes(), &artifact).unwrap_err().to_string(), "INVALID_POLICY: policy: unknown member sct_treshold");
}
