// sigstore: the Sigstore bundle verifier (sigstore/SPEC.md) through the Dafny
// core behind the C ABI (docs/sigstore.md, docs/swift-ffi.md). The generated
// types of Core.swift are the surface: SigstorePolicy (3.5), SigstoreArtifactInput
// (3.4: the bytes or the SHA-256 digest), SigstoreVerified (what a bundle proves).
// Every decision about the bundle, the root and the policy is the core's; this
// file is the entry points and the error.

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
        var r = Reader(json.withUnsafeBytes { bytes in Core.buffer { ehbp_sigstore_load_root(bytes.baseAddress, bytes.count, cryptoCallback, nil, &root, $0, $1) } })
        if r.u8() == 1 { throw error(r.sigstoreSigFault()) }
        precondition(r.atEnd, "core: trailing bytes")
        ptr = root!
    }

    deinit { ehbp_sigstore_root_free(ptr) }
}

/// Verifies a Sigstore bundle (exact JSON bytes) against a trusted root (exact JSON bytes) under `policy`
/// for `artifact`; `policy.now` is the clock in seconds (3.6.2), nil when the policy relies on observer times alone.
public func verifyBundle(_ bundle: Data, trustedRoot: Data, policy: SigstorePolicy, artifact: SigstoreArtifactInput) throws -> SigstoreVerified {
    try Core.sigstoreVerify(bundle, trustedRoot, policy, artifact)
}

/// verifyBundle over a root loaded once (the core's VerifyWithRoot).
public func verifyWithRoot(_ bundle: Data, root: TrustedRoot, policy: SigstorePolicy, artifact: SigstoreArtifactInput) throws -> SigstoreVerified {
    var w = Writer(); w.bytes(bundle); w.sigstorePolicy(policy); w.sigstoreArtifactInput(artifact)
    var r = Reader(w.data.withUnsafeBytes { bytes in Core.buffer { ehbp_sigstore_verify_with_root(root.ptr, bytes.baseAddress, bytes.count, cryptoCallback, nil, $0, $1) } })
    defer { precondition(r.atEnd, "core: trailing bytes") }
    return try r.resultSigstoreVerifiedSigstoreSigFault()
}
