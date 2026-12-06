// verifier: the Tinfoil attestation verifier (verifier/SPEC.md) through the
// Dafny core behind the C ABI (docs/verifier.md, docs/swift-ffi.md): the
// trust material and the policy as JSON (SPEC 3.9) to the core's VerifyJson,
// the generated VerifierOutcome (5.8) back. Every decision about the
// document, the quote and the policy is the core's; this file is the entry
// points and the error.

import EHBPCore
import Foundation

/// A failed verification; `code` is a code of verifier/SPEC.md section 6, `cause` the nested Sigstore code
/// under PROVENANCE_BUNDLE (6.1.3), `partial` the generated VerifierPartial (SPEC 5.8.5: the facts of the layers
/// that passed, each nil until its layer passed; `hpkeKeyFp` is the SHA-256 of the HPKE key) from verifyAttestation
/// and nil from a stage, and the description is `<CODE>: <detail>`. Equality is on the code, detail and cause.
public struct VerifierError: Error, LocalizedError, Equatable {
    public let code: String
    public let detail: String
    public let cause: String?
    public let partial: VerifierPartial?
    public var errorDescription: String? { "\(code): \(detail)" }
    public static func == (a: VerifierError, b: VerifierError) -> Bool { a.code == b.code && a.detail == b.detail && a.cause == b.cause }
}

func error(_ f: VerifierVerFault, partial: VerifierPartial? = nil) -> Error {
    let cause = f.cause.map { Core.sigstoreCodeString($0) }
    return VerifierError(code: Core.verifierCodeString(f.code), detail: (cause.map { "\($0): " } ?? "") + f.message, cause: cause, partial: partial)
}

func error(_ r: VerifierRejection) -> Error { error(r.fault, partial: r.partial) }

/// Verifies a Tinfoil v3 attestation document (exact JSON bytes) fetched under the caller's 32-byte `nonce`,
/// against `trust` and `policy` (the JSON objects of SPEC 3.9), at `now` seconds since the epoch (SPEC 3.7). Throws a VerifierError with the partial facts.
public func verifyAttestation(_ document: Data, nonce: Data, trust: Data, policy: Data, now: Int64) throws -> VerifierOutcome {
    try Core.verifierVerifyJson(document, nonce, trust, policy, now)
}

/// One tinfoil-conformance stage over the core (its RunStage): the verified facts as `name=value;...`, or a
/// VerifierError. For the harness.
public func verifierStage(_ stage: String, document: Data, nonce: Data?, trust: Data, policy: Data, now: Int64) throws -> String {
    try Core.verifierRunStage(stage, document, nonce, trust, policy, now)
}
