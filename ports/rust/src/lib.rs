//! Rust client for the encrypted HTTP body protocol: an API shim over the
//! shared event-driven Dafny core (ehbp/events.dfy) through the
//! native glue in `native/` (docs/ports.md section 1).

mod client;
mod error;
mod native;
mod protocol;

pub use client::{Body, Client, KeySource, Response};
pub use error::{Code, Error, Result};
pub use protocol::*;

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
