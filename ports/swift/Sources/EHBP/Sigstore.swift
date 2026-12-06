// sigstore: the Sigstore bundle verifier (sigstore/SPEC.md) through the Dafny
// core behind the C ABI (docs/sigstore.md, docs/swift-ffi.md): the policy as
// JSON (SPEC 3.8) to the core's VerifyJson, the generated SigstoreVerified
// (what a bundle proves) back. Every decision about the bundle, the root and
// the policy is the core's; this file is the entry points and the error.

import EHBPCore
import Foundation

/// A failed verification; `code` is a code of sigstore/SPEC.md section 6 and the description is `<CODE>: <detail>`.
public struct SigstoreError: Error, LocalizedError, Equatable {
    public let code: String
    public let detail: String
    public var errorDescription: String? { "\(code): \(detail)" }
}

func error(_ f: SigstoreSigFault) -> Error { SigstoreError(code: Core.sigstoreCodeString(f.code), detail: f.message) }

/// A trusted root the core has parsed and checked (section 4) once, for many verifyWithRoot calls.
public final class TrustedRoot: @unchecked Sendable {
    let ptr: OpaquePointer

    /// Parses and checks a trusted root (exact JSON bytes); throws SigstoreError (INVALID_TRUSTED_ROOT).
    public init(_ json: Data) throws {
        var root: OpaquePointer? = nil
        var r = Reader(json.withUnsafeBytes { bytes in Core.buffer { ehbp_sigstore_load_root(bytes.baseAddress, bytes.count, callback, nil, &root, $0, $1) } })
        if r.u8() == 1 { throw error(r.sigstoreSigFault()) }
        precondition(r.atEnd, "core: trailing bytes")
        ptr = root!
    }

    deinit { ehbp_sigstore_root_free(ptr) }
}

/// Parses and checks a trusted root (exact JSON bytes) once (the core's LoadRoot); throws SigstoreError (INVALID_TRUSTED_ROOT).
public func loadTrustedRoot(_ json: Data) throws -> TrustedRoot { try TrustedRoot(json) }

/// Verifies a Sigstore bundle (exact JSON bytes) against a trusted root (exact JSON bytes) under `policy`
/// (the JSON object of SPEC 3.8, `now` inside) for `artifact`.
public func verifyBundle(_ bundle: Data, trustedRoot: Data, policy: Data, artifact: SigstoreArtifactInput) throws -> SigstoreVerified {
    try Core.sigstoreVerifyJson(bundle, trustedRoot, policy, artifact)
}

/// verifyBundle over a root loaded once (the core's VerifyJsonWithRoot).
public func verifyWithRoot(_ bundle: Data, root: TrustedRoot, policy: Data, artifact: SigstoreArtifactInput) throws -> SigstoreVerified {
    var w = Writer(); w.bytes(bundle); w.bytes(policy); w.sigstoreArtifactInput(artifact)
    var r = Reader(w.data.withUnsafeBytes { bytes in Core.buffer { ehbp_sigstore_verify_with_root(root.ptr, bytes.baseAddress, bytes.count, callback, nil, $0, $1) } })
    defer { precondition(r.atEnd, "core: trailing bytes") }
    return try r.resultSigstoreVerifiedSigstoreSigFault()
}
