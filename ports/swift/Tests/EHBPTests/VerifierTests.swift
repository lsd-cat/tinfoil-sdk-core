import XCTest
@testable import EHBP

/// The attestation verifier shim over the core behind the C ABI: the golden-happy fixture of
/// conformance/vectors/verifier/golden.json (the whole family runs under the harness) through
/// verifyAttestation and through a trust loaded once; both outcomes are one.
final class VerifierTests: XCTestCase {
    private var vectors: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("conformance").appendingPathComponent("vectors").appendingPathComponent("verifier")
    }

    /// The fixture's inputs as the shim takes them: the trust anchors inlined (SPEC 3.9.2), the pin as the policy.
    private func inputs(_ id: String) throws -> (document: Data, nonce: Data, trust: Data, policy: Data, now: Int64) {
        let all = try JSONSerialization.jsonObject(with: Data(contentsOf: vectors.appendingPathComponent("golden.json"))) as! [[String: Any]]
        let i = all.first { $0["id"] as? String == id }!["inputs"] as! [String: Any]
        func anchor(_ a: [String: Any]) throws -> Any {
            guard let ref = a["ref"] as? String else { return a }
            return try JSONSerialization.jsonObject(with: Data(contentsOf: vectors.appendingPathComponent("trust").appendingPathComponent("\(ref).json")))
        }
        let trust = try (i["trust"] as! [String: Any]).mapValues { v -> Any in
            if let list = v as? [[String: Any]] { return try list.map(anchor) }
            return try anchor(v as! [String: Any])
        }
        return (Data(base64Encoded: i["document_json"] as! String)!, Data(hexString: i["nonce_hex"] as! String)!,
                try JSONSerialization.data(withJSONObject: trust), try JSONSerialization.data(withJSONObject: ["repo": i["repo"]!]), Int64(i["verification_time_unix"] as! Int))
    }

    func testVerifyWithTrustOverATrustLoadedOnceAgreesWithVerifyAttestation() throws {
        let (document, nonce, trust, policy, now) = try inputs("golden-happy")
        let direct = try verifyAttestation(document, nonce: nonce, trust: trust, policy: policy, now: now)
        let loaded = try verifyWithTrust(document, nonce: nonce, trust: loadTrust(trust), policy: policy, now: now)
        XCTAssertEqual(direct.platform, "sev-snp")
        XCTAssertEqual(Core.verifierOutcomeJson(loaded), Core.verifierOutcomeJson(direct))
        XCTAssertThrowsError(try loadTrust(Data(#"{"amd_chains":[]}"#.utf8))) { e in
            XCTAssertEqual((e as? VerifierError)?.errorDescription, "INVALID_INPUT: trust: unknown member amd_chains")
        }
    }
}
