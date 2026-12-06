// verifier: the Tinfoil attestation verifier (verifier/SPEC.md) through the
// Dafny core behind the C ABI (docs/verifier.md, docs/swift-ffi.md): the
// trust material and the policy as JSON (SPEC 3.9) to the core's VerifyJson,
// the generated VerifierOutcome (5.8) back. Every decision about the
// document, the quote and the policy is the core's; this file is the entry
// points and the error.

import EHBPCore
import Foundation

/// A failed verification; `code` is a code of verifier/SPEC.md section 6, `cause` the nested Sigstore code
/// under PROVENANCE_BUNDLE (6.1.3), and the description is `<CODE>: <detail>`.
public struct VerifierError: Error, LocalizedError, Equatable {
    public let code: String
    public let detail: String
    public let cause: String?
    public var errorDescription: String? { "\(code): \(detail)" }
}

func error(_ f: VerifierVerFault) -> Error {
    let cause = f.cause.map { Core.sigstoreCodeString($0) }
    return VerifierError(code: Core.verifierCodeString(f.code), detail: (cause.map { "\($0): " } ?? "") + f.message, cause: cause)
}

/// Verifies a Tinfoil v3 attestation document (exact JSON bytes) fetched under the caller's 32-byte `nonce`,
/// against `trust` and `policy` (the JSON objects of SPEC 3.9), at `now` seconds since the epoch (SPEC 3.7). Throws VerifierError.
public func verifyAttestation(_ document: Data, nonce: Data, trust: Data, policy: Data, now: Int64) throws -> VerifierOutcome {
    try Core.verifierVerifyJson(document, nonce, trust, policy, now)
}

/// Trust material the core has read and derived once (SPEC 3.9.4), for many verifyWithTrust calls; the opaque core
/// value is released on deinit.
public final class Trust: @unchecked Sendable {
    let ptr: OpaquePointer

    /// Reads and derives the trust material (the JSON object of SPEC 3.9.2) once (the core's LoadTrust); throws VerifierError.
    public init(_ trust: Data) throws {
        var ptr: OpaquePointer? = nil
        var r = Reader(trust.withUnsafeBytes { bytes in Core.buffer { ehbp_verifier_load_trust(bytes.baseAddress, bytes.count, callback, nil, &ptr, $0, $1) } })
        if r.u8() == 1 { throw error(r.verifierVerFault()) }
        precondition(r.atEnd, "core: trailing bytes")
        self.ptr = ptr!
    }

    deinit { ehbp_verifier_trust_free(ptr) }
}

public func loadTrust(_ trust: Data) throws -> Trust { try Trust(trust) }

/// verifyAttestation over a trust loaded once by loadTrust (the core's VerifyWithTrust, SPEC 3.9.5).
public func verifyWithTrust(_ document: Data, nonce: Data, trust: Trust, policy: Data, now: Int64) throws -> VerifierOutcome {
    var w = Writer(); w.bytes(document); w.bytes(nonce); w.bytes(policy); w.int(now)
    var r = Reader(w.data.withUnsafeBytes { bytes in Core.buffer { ehbp_verifier_verify_with_trust(trust.ptr, bytes.baseAddress, bytes.count, callback, nil, $0, $1) } })
    defer { precondition(r.atEnd, "core: trailing bytes") }
    return try r.resultVerifierOutcomeVerifierVerFault()
}

/// One tinfoil-conformance stage over the core (its RunStage): the verified facts as `name=value;...`, or a
/// VerifierError. For the harness.
public func verifierStage(_ stage: String, document: Data, nonce: Data?, trust: Data, policy: Data, now: Int64) throws -> String {
    try Core.verifierRunStage(stage, document, nonce, trust, policy, now)
}
