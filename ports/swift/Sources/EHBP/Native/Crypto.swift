// crypto: the native primitives of the Swift glue (docs/ports.md section 1),
// bytes in and bytes out: the twelve methods of the Native trait
// (shared/native.dfy), reached from every core through the one C callback of
// Http.swift by method tag (docs/swift-ffi.md).
//
// | method              | used by  | library                                                                 |
// | x25519              | EHBP     | CryptoKit Curve25519.KeyAgreement                                       |
// | mlKem768Encaps      | EHBP     | the Rust ml-kem crate behind ehbp_mlkem768_encaps (CryptoKit's needs OS 26) |
// | sha3                | EHBP     | the Rust sha3 crate behind ehbp_sha3_256 (CryptoKit has no SHA3)        |
// | hmacSha256          | EHBP     | CryptoKit HMAC<SHA256>                                                  |
// | aeadSeal            | EHBP     | CryptoKit AES.GCM                                                       |
// | aeadOpen            | EHBP     | CryptoKit AES.GCM                                                       |
// | randomBytes         | EHBP     | SystemRandomNumberGenerator                                             |
// | sha256              | Sigstore | CryptoKit SHA256                                                        |
// | sha384              | Sigstore | CryptoKit SHA384                                                        |
// | verifyEcdsa         | Sigstore | CryptoKit P256/P384 over a Digest wrapping the bytes, DER signature (the artifact signature only) |
// | verifyEcdsaSha256   | Sigstore | CryptoKit SHA256 then verifyEcdsa                                       |
// | verifyEcdsaSha384   | Sigstore | CryptoKit SHA384 then verifyEcdsa                                       |
// | verifyEd25519       | Sigstore | CryptoKit Curve25519.Signing                                            |
// | verifyRsaPssSha384  | Verifier | Security SecKeyVerifySignature rsaSignatureMessagePSSSHA384 (salt 48, over the message) |

import CryptoKit
import EHBPCore
import Foundation
import Security

// crypto: one native call each, bytes in, bytes out. A failure is an empty
// result (or ok false for aeadOpen), which the core rejects by length.
// CryptoKit: Curve25519.KeyAgreement (its raw output; the core refuses an all-zero one), HMAC<SHA256>, AES.GCM,
// SystemRandomNumberGenerator. ML-KEM-768 and SHA3-256 come from the Rust crate the core is linked with, so the
// hybrid KEM works on every OS the package supports.

func x25519(_ scalar: Data, _ point: Data) -> Data {
    guard let sk = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: scalar),
          let pk = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: point),
          let shared = try? sk.sharedSecretFromKeyAgreement(with: pk) else { return Data() }
    return shared.withUnsafeBytes { Data($0) }
}

func mlKem768Encaps(_ pk: Data) -> (Data, Data) {
    let r = pk.withUnsafeBytes { bytes in Core.buffer { ehbp_mlkem768_encaps(bytes.baseAddress, bytes.count, $0, $1) } }
    guard r.count == 32 + 1088 else { return (Data(), Data()) }
    return (r.prefix(32), r.suffix(1088))
}

func sha3(_ data: Data) -> Data {
    data.withUnsafeBytes { bytes in Core.buffer { ehbp_sha3_256(bytes.baseAddress, bytes.count, $0, $1) } }
}

func hmacSha256(_ key: Data, _ data: Data) -> Data {
    return Data(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
}

func aeadSeal(_ key: Data, _ nonce: Data, _ plaintext: Data) -> Data {
    guard key.count == 32, nonce.count == 12, let n = try? AES.GCM.Nonce(data: nonce),
          let box = try? AES.GCM.seal(plaintext, using: SymmetricKey(data: key), nonce: n) else { return Data() }
    return box.ciphertext + box.tag
}

func aeadOpen(_ key: Data, _ nonce: Data, _ ciphertext: Data) -> (Bool, Data) {
    guard key.count == 32, nonce.count == 12, ciphertext.count >= 16, let n = try? AES.GCM.Nonce(data: nonce),
          let box = try? AES.GCM.SealedBox(nonce: n, ciphertext: ciphertext.dropLast(16), tag: ciphertext.suffix(16)),
          let plaintext = try? AES.GCM.open(box, using: SymmetricKey(data: key)) else { return (false, Data()) }
    return (true, plaintext)
}

func randomBytes(_ length: Int) -> Data {
    var rng = SystemRandomNumberGenerator()
    return Data((0..<length).map { _ in UInt8.random(in: .min ... .max, using: &rng) })
}

// Sigstore (sigstore/core.dfy, trait Crypto): the key is SPKI DER, parsed by
// CryptoKit; any malformation is false. Verifier adds RSASSA-PSS.

func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }
func sha384(_ data: Data) -> Data { Data(SHA384.hash(data: data)) }

/// A precomputed digest as CryptoKit's Digest, so the digest form verifies without rehashing.
struct RawDigest<H: HashFunction>: Digest {
    let data: Data
    static var byteCount: Int { H.Digest.byteCount }
    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R { try data.withUnsafeBytes(body) }
    func makeIterator() -> Data.Iterator { data.makeIterator() }
    var description: String { data.hexString }
}

/// ECDSA over a precomputed digest (SHA-256 or SHA-384 by its length), P-256 or P-384 by the key, DER Ecdsa-Sig-Value.
func verifyEcdsa(_ spki: Data, _ digest: Data, _ sig: Data) -> Bool {
    func check<D: Digest>(_ d: D) -> Bool {
        if let key = try? P256.Signing.PublicKey(derRepresentation: spki), let s = try? P256.Signing.ECDSASignature(derRepresentation: sig) { return key.isValidSignature(s, for: d) }
        if let key = try? P384.Signing.PublicKey(derRepresentation: spki), let s = try? P384.Signing.ECDSASignature(derRepresentation: sig) { return key.isValidSignature(s, for: d) }
        return false
    }
    switch digest.count {
    case 32: return check(RawDigest<SHA256>(data: digest))
    case 48: return check(RawDigest<SHA384>(data: digest))
    default: return false
    }
}

func verifyEcdsaSha256(_ spki: Data, _ msg: Data, _ sig: Data) -> Bool { verifyEcdsa(spki, sha256(msg), sig) }
func verifyEcdsaSha384(_ spki: Data, _ msg: Data, _ sig: Data) -> Bool { verifyEcdsa(spki, sha384(msg), sig) }

/// Ed25519 over the message, 64-byte signature. The SPKI of an Ed25519 key has one encoding (RFC 8410): a 12-byte prefix then the point.
func verifyEd25519(_ spki: Data, _ msg: Data, _ sig: Data) -> Bool {
    let prefix = Data([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00])
    guard spki.count == 44, spki.prefix(12) == prefix, sig.count == 64, let key = try? Curve25519.Signing.PublicKey(rawRepresentation: spki.suffix(32)) else { return false }
    return key.isValidSignature(sig, for: msg)
}

/// The RSAPublicKey inside an SPKI (SecKeyCreateWithData takes PKCS#1): SEQUENCE { AlgorithmIdentifier, BIT STRING { 0, RSAPublicKey } }.
/// shortcut: a DER walk of this one shape, lengths up to two bytes; reach for the core's DER kit if the surface grows.
func rsaPublicKey(_ spki: Data) -> Data? {
    let b = [UInt8](spki)
    func tlv(_ at: Int, _ tag: UInt8) -> (start: Int, end: Int)? {
        guard at + 1 < b.count, b[at] == tag else { return nil }
        var (len, start) = (Int(b[at + 1]), at + 2)
        if len >= 0x80 {
            let n = len & 0x7f
            guard n >= 1, n <= 2, at + 1 + n < b.count else { return nil }
            len = (0..<n).reduce(0) { $0 << 8 | Int(b[at + 2 + $1]) }
            start = at + 2 + n
        }
        return start + len <= b.count ? (start, start + len) : nil
    }
    guard let outer = tlv(0, 0x30), outer.end == b.count, let alg = tlv(outer.start, 0x30), let bits = tlv(alg.end, 0x03),
          bits.end == outer.end, bits.start < bits.end, b[bits.start] == 0 else { return nil }
    return Data(b[bits.start + 1..<bits.end])
}

/// RSASSA-PSS with SHA-384, MGF1-SHA-384 and a 48-byte salt (the digest length) over the message.
func verifyRsaPssSha384(_ spki: Data, _ msg: Data, _ sig: Data) -> Bool {
    let attrs = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic] as CFDictionary
    guard let der = rsaPublicKey(spki), let key = SecKeyCreateWithData(der as CFData, attrs, nil) else { return false }
    return SecKeyVerifySignature(key, .rsaSignatureMessagePSSSHA384, msg as CFData, sig as CFData, nil)
}
