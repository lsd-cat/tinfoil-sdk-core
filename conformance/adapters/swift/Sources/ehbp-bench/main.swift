// In-process benchmarks of the Swift port over the package (bench_ports.py --lang swift runs
// them): `ehbp-bench exchange N` times one encrypted 1 KiB POST to ORACLE_URL/s/echo and its
// decrypted reply on a warm client; `ehbp-bench full N` times verifyAttestation over golden-happy
// (conformance/vectors/verifier/golden.json) then a new client (key discovery) and one exchange,
// the client's connection-setup cost. The first round is discarded; the median prints as one JSON line.
import EHBP
import Foundation

let args = CommandLine.arguments
let mode = args.count > 1 ? args[1] : "exchange"
let rounds = args.count > 2 ? Int(args[2]) ?? 20 : 20
let base = ProcessInfo.processInfo.environment["ORACLE_URL"] ?? ""
let body = Data(repeating: 0x61, count: 1024)

let vectors = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../../../vectors/verifier").standardized
func json(_ path: String) -> Any { try! JSONSerialization.jsonObject(with: Data(contentsOf: vectors.appendingPathComponent(path))) }
func anchor(_ a: [String: Any]) -> [String: Any] { (a["ref"] as? String).map { json("trust/\($0).json") as! [String: Any] } ?? a }
let fx = (json("golden.json") as! [[String: Any]]).first { $0["id"] as? String == "golden-happy" }!
let ins = fx["inputs"] as! [String: Any]
let trustIn = ins["trust"] as! [String: Any]
let amd = (trustIn["amd"] as! [[String: Any]]).map(anchor).map { Data("\(($0["ask_pem"] as! String).trimmingCharacters(in: .whitespacesAndNewlines))\n\(($0["ark_pem"] as! String).trimmingCharacters(in: .whitespacesAndNewlines))\n".utf8) }
let intel = (trustIn["intel"] as? [String: Any]).map { Data((anchor($0)["root_pem"] as! String).utf8) } ?? Data()
let trust = VerifierTrust(sigstoreRoot: Data(base64Encoded: anchor(trustIn["sigstore"] as! [String: Any])["trusted_root_json"] as! String)!, amdChains: amd, intelRootPem: intel)
let document = Data(base64Encoded: ins["document_json"] as! String)!
let nonce = Data(hexString: ins["nonce_hex"] as! String)!
let policy = VerifierPolicy(pin: VerifierPin(repo: ins["repo"] as! String, tag: nil, digest: nil, project: false), maxAge: 0, pinnedLaunch: nil, registryIds: [])
let now = (ins["verification_time_unix"] as! NSNumber).int64Value

func exchange(_ client: EHBPClient) async throws {
    let (data, response) = try await client.request(method: "POST", path: "/s/echo", body: body)
    guard response.statusCode == 200, data == body else { fatalError("echo failed: \(response.statusCode)") }
}

var times = [Double]()
let warm = try await EHBPClient(server: base, keys: .discover)
for _ in 0...rounds {
    let t0 = DispatchTime.now().uptimeNanoseconds
    switch mode {
    case "exchange": try await exchange(warm)
    case "full":
        _ = try verifyAttestation(document, nonce: nonce, trust: trust, policy: policy, now: now)
        try await exchange(try await EHBPClient(server: base, keys: .discover))
    default: fatalError("unknown mode \(mode)")
    }
    times.append(Double(DispatchTime.now().uptimeNanoseconds - t0) / 1e6)
}
times.removeFirst()
times.sort()
print(#"{"fixture": "golden-happy", "mode": "\#(mode)", "rounds": \#(rounds), "median_ms": \#(String(format: "%.1f", times[rounds / 2])), "min_ms": \#(String(format: "%.1f", times[0])), "document_bytes": \#(document.count)}"#)
