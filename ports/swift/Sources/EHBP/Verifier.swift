// verifier: the Tinfoil attestation verifier (verifier/SPEC.md) through the
// Dafny core behind the C ABI (docs/verifier.md, docs/swift-ffi.md). The
// generated types of Core.swift are the surface: VerifierTrust (section 4),
// VerifierPolicy over VerifierPin (3.6), VerifierOutcome (5.8). Every decision
// about the document, the quote and the policy is the core's; this file is the
// entry points and the error.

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

public extension VerifierTrust {
    /// The trust material with the Tinfoil key sets of 3.6.6 at their default, the signing key of 4.4.1.
    init(sigstoreRoot: Data, amdChains: [Data], intelRootPem: Data) {
        let keys = Core.verifierDefaultKeys()
        self.init(sigstoreRoot: sigstoreRoot, amdChains: amdChains, intelRootPem: intelRootPem, configKeys: keys, freshnessKeys: keys, registryRoots: keys)
    }
}

/// Verifies a Tinfoil v3 attestation document (exact JSON bytes) fetched under the caller's 32-byte `nonce`,
/// against `trust` and `policy`, at `now` seconds since the epoch (SPEC 3.7). Throws VerifierError.
public func verifyAttestation(_ document: Data, nonce: Data, trust: VerifierTrust, policy: VerifierPolicy, now: Int64) throws -> VerifierOutcome {
    try Core.verifierVerify(document, nonce, trust, policy, now)
}

/// One tinfoil-conformance stage over the core, as RunStage of verifier/fixtures.dfy: the verified facts as
/// `name=value;...` (registers comma-separated, an unfixed one empty), or a VerifierError whose message is the
/// outcome text. For the harness.
public func verifierStage(_ stage: String, document: Data, nonce: Data?, repo: String, project: Bool = false, registryIds: [String] = [],
                          trust: VerifierTrust, now: Int64) throws -> String {
    var w = Writer(); w.str(stage); w.bytes(document); w.optionBytes(nonce); w.str(repo); w.bool(project)
    w.len(registryIds.count); for id in registryIds { w.str(id) }
    w.verifierTrust(trust); w.int(now)
    var r = Reader(w.data.withUnsafeBytes { bytes in Core.buffer { ehbp_verifier_stage(bytes.baseAddress, bytes.count, cryptoCallback, nil, $0, $1) } })
    defer { precondition(r.atEnd, "core: trailing bytes") }
    return try r.resultStringVerifierVerFault()
}
