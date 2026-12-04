//! Rust client for the encrypted HTTP body protocol: an API shim over the
//! shared event-driven Dafny core (ehbp/events.dfy) through the
//! native glue in `native/` (docs/ports.md section 1); the Sigstore bundle
//! verifier (`sigstore`) and the Tinfoil attestation verifier (`verifier`)
//! over the same bundle.

mod client;
mod error;
mod native;
mod protocol;
mod sigstore;
mod stage;
mod verifier;

pub use client::{Body, Client, KeySource, Response};
pub use error::{Code, Error, Result};
pub use protocol::*;
pub use sigstore::{
    load_trusted_root, verify_bundle, verify_with_root, SigstoreArtifact, SigstoreError, SigstoreIdentity, SigstoreKey, SigstorePolicy, SigstorePolicyKind,
    SigstoreResult, SigstoreSan, SigstoreSanType, SigstoreSelector, SigstoreSigner, SigstoreWindow, TrustedRoot,
};
pub use verifier::{
    verifier_stage, verify_attestation, TinfoilKeys, VerifierCode, VerifierConfig, VerifierError, VerifierItem, VerifierPin, VerifierPolicy, VerifierResult,
    VerifierTrust,
};

/// Helpers over the pure core, for the conformance adapter and tests only
/// (docs/ports.md section 3); not part of the client API.
pub mod core;

/// Runs the core's shared known-answer vectors (ehbp/events.dfy
/// `SelfCheckActions`) through this crate's crypto bindings, judged by the
/// core's `SelfCheckJudge`; the failed checks, empty on pass.
pub async fn self_check() -> Vec<String> {
    ehbp_core::EHBPEvents::_default::SelfCheck(&native::crypto::Crypto::object())
        .iter()
        .map(|line| core::string(&line))
        .collect()
}
