// The native interface: the one trait a port implements and hands to every
// core (docs/surface.md section 3). It extends the three cores' Crypto
// traits unchanged, so a port that carries one core implements that core's
// trait alone. Included by build/program.dfy and translated for every
// backend; a port's object is trusted to agree with the ghost models of the
// traits it extends. Nothing else is decided here.
include "../ehbp/events.dfy"
include "../verifier/core.dfy"

module Native {
  import EHBPEvents
  import Verifier

  /** The fourteen native methods, bytes in and bytes out; a failure is an empty result (or `ok` false), which the
      core rejects by length. Keys are SPKI DER; an ECDSA signature is a DER Ecdsa-Sig-Value, an Ed25519 one 64 bytes.

      | Method | Core | Contract |
      | --- | --- | --- |
      | `X25519(scalar, point)` | EHBP | the raw 32-byte X25519 output |
      | `MlKem768Encaps(pk)` | EHBP | ML-KEM-768 encapsulation (FIPS 203) to the 1184-byte key: the 32-byte shared secret and the 1088-byte ciphertext |
      | `Sha3(data)` | EHBP | SHA3-256, 32 bytes |
      | `HmacSha256(key, data)` | EHBP | HMAC-SHA-256, 32 bytes |
      | `AeadSeal(key, nonce, plaintext)` | EHBP | AES-256-GCM, empty AAD: the ciphertext then its 16-byte tag |
      | `AeadOpen(key, nonce, ciphertext)` | EHBP | AES-256-GCM, empty AAD: `ok` false when the tag fails |
      | `RandomBytes(length)` | EHBP | `length` cryptographically random bytes |
      | `Sha256(b)` | Sigstore | SHA-256, 32 bytes |
      | `Sha384(b)` | Sigstore | SHA-384, 48 bytes |
      | `VerifyEcdsa(spki, digest, sig)` | Sigstore | ECDSA P-256 or P-384 by the key, over a precomputed digest |
      | `VerifyEd25519(spki, msg, sig)` | Sigstore | Ed25519 over the message, strict RFC 8032 |
      | `VerifyEcdsaSha256(spki, msg, sig)` | Sigstore | hash the message with SHA-256, then `VerifyEcdsa` |
      | `VerifyEcdsaSha384(spki, msg, sig)` | Sigstore | hash the message with SHA-384, then `VerifyEcdsa` |
      | `VerifyRsaPssSha384(spki, msg, sig)` | Verifier | RSASSA-PSS, SHA-384, MGF1-SHA-384, salt 48, over the message | */
  @AssumeCrossModuleTermination
  trait Native extends EHBPEvents.Crypto, Verifier.Crypto {}
}
