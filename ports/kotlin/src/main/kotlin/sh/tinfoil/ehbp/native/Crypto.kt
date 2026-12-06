// crypto: the native primitives of the Kotlin glue (docs/ports.md section 1),
// bytes in and bytes out, and `Native`, the one object of the Native trait
// (shared/native.dfy) handed to every core.
//
// | method             | used by  | library                                                                |
// | x25519             | EHBP     | BouncyCastle X25519 (the JDK's needs Android 33)                       |
// | mlKem768Encaps     | EHBP     | BouncyCastle MLKEMGenerator                                            |
// | sha3               | EHBP     | BouncyCastle SHA3Digest                                                |
// | hmacSha256         | EHBP     | BouncyCastle HMac (the JDK's rejects the empty key)                    |
// | aeadSeal           | EHBP     | JDK Cipher AES/GCM                                                     |
// | aeadOpen           | EHBP     | JDK Cipher AES/GCM                                                     |
// | randomBytes        | EHBP     | JDK SecureRandom                                                       |
// | sha256             | Sigstore | JDK MessageDigest                                                      |
// | sha384             | Sigstore | JDK MessageDigest                                                      |
// | verifyEcdsa        | Sigstore | JDK Signature NONEwithECDSA over the digest, P-256/P-384 by the key, DER signature (the artifact signature only) |
// | verifyEcdsaSha256  | Sigstore | JDK Signature SHA256withECDSA                                          |
// | verifyEcdsaSha384  | Sigstore | JDK Signature SHA384withECDSA                                          |
// | verifyEd25519      | Sigstore | BouncyCastle Ed25519Signer (the JDK's needs 15, Android 33)            |
// | verifyRsaPssSha384 | Verifier | BouncyCastle PSSSigner: SHA-384, MGF1-SHA-384, salt 48, over the message (the JDK's RSASSA-PSS parameters need Android 23) |
package sh.tinfoil.ehbp.native

import Native.Native as NativeTrait
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.engines.RSAEngine
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.PSSSigner
import org.bouncycastle.crypto.util.PublicKeyFactory
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import org.bouncycastle.math.ec.rfc7748.X25519
import dafny.DafnySequence
import dafny.Tuple2
import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import sh.tinfoil.ehbp.Bytes
import sh.tinfoil.ehbp.bytes

// crypto: one native call each, bytes in, bytes out. A failure is an empty
// result (or ok false for aeadOpen), which the core rejects by length.
// X25519 (raw output; the core refuses an all-zero one), ML-KEM-768, SHA3-256 and HMAC are BouncyCastle's: the
// JDK's X25519 needs Android 33, it has no ML-KEM below 24, and its HMAC rejects the empty key HPKE extracts
// with; AES-GCM and randomness are the JDK's.

// One Cipher per mode and thread, re-initialised per call: Cipher.getInstance is
// a provider lookup that costs more than sealing a frame until the JIT has warmed up.
private val ciphers = object : ThreadLocal<Array<Cipher?>>() {
    override fun initialValue(): Array<Cipher?> = arrayOfNulls(Cipher.DECRYPT_MODE + 1) // withInitial needs API 26
}

private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray): Cipher {
    require(nonce.size == 12)
    val slot = ciphers.get()!!
    val cipher = slot[mode] ?: Cipher.getInstance("AES/GCM/NoPadding").also { slot[mode] = it }
    return cipher.also { it.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce)) }
}

private val random = SecureRandom()

internal fun x25519(scalar: ByteArray, point: ByteArray): ByteArray {
    val out = ByteArray(32)
    return try { out.takeIf { scalar.size == 32 && point.size == 32 && X25519.calculateAgreement(scalar, 0, point, 0, out, 0) } } catch (e: Exception) { null } ?: ByteArray(0)
}

internal fun mlKem768Encaps(pk: ByteArray): Pair<ByteArray, ByteArray> {
    return try { MLKEMGenerator(random).generateEncapsulated(MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, pk)).let { it.secret to it.encapsulation } } catch (e: Exception) { ByteArray(0) to ByteArray(0) }
}

internal fun sha3(data: ByteArray): ByteArray {
    return SHA3Digest(256).let { d -> d.update(data, 0, data.size); ByteArray(d.digestSize).also { d.doFinal(it, 0) } }
}

internal fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
    val mac = HMac(SHA256Digest()).also { it.init(KeyParameter(key)); it.update(data, 0, data.size) }
    return try { ByteArray(mac.macSize).also { mac.doFinal(it, 0) } } catch (e: Exception) { null } ?: ByteArray(0)
}

internal fun aeadSeal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray): ByteArray {
    return try { gcm(Cipher.ENCRYPT_MODE, key, nonce).doFinal(plaintext) } catch (e: Exception) { null } ?: ByteArray(0)
}

internal fun aeadOpen(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray): Pair<Boolean, ByteArray> {
    return try { true to gcm(Cipher.DECRYPT_MODE, key, nonce).doFinal(ciphertext) } catch (e: Exception) { false to ByteArray(0) }
}

internal fun randomBytes(length: Int): ByteArray {
    return try { ByteArray(length).also { random.nextBytes(it) } } catch (e: Exception) { null } ?: ByteArray(0)
}

// Sigstore (sigstore/core.dfy, trait Crypto): the key is SPKI DER, parsed by the
// JDK's KeyFactory or BouncyCastle; any malformation is false.

internal fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
internal fun sha384(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-384").digest(data)

private fun ecdsa(algorithm: String, spki: ByteArray, data: ByteArray, sig: ByteArray): Boolean = try {
    Signature.getInstance(algorithm).run { initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))); update(data); verify(sig) }
} catch (e: Exception) { false }

/** ECDSA over a precomputed digest, P-256 or P-384 by the key, DER Ecdsa-Sig-Value. */
internal fun verifyEcdsa(spki: ByteArray, digest: ByteArray, sig: ByteArray): Boolean = ecdsa("NONEwithECDSA", spki, digest, sig)
internal fun verifyEcdsaSha256(spki: ByteArray, msg: ByteArray, sig: ByteArray): Boolean = ecdsa("SHA256withECDSA", spki, msg, sig)
internal fun verifyEcdsaSha384(spki: ByteArray, msg: ByteArray, sig: ByteArray): Boolean = ecdsa("SHA384withECDSA", spki, msg, sig)

/** Ed25519 over the message, 64-byte signature; strict RFC 8032 as BouncyCastle verifies. */
internal fun verifyEd25519(spki: ByteArray, msg: ByteArray, sig: ByteArray): Boolean = try {
    val key = PublicKeyFactory.createKey(spki) as? Ed25519PublicKeyParameters
    key != null && sig.size == 64 && Ed25519Signer().run { init(false, key); update(msg, 0, msg.size); verifySignature(sig) }
} catch (e: Exception) { false }

// Verifier (verifier/core.dfy, trait Crypto): RSASSA-PSS with SHA-384,
// MGF1-SHA-384 and a 48-byte salt over the message.

internal fun verifyRsaPssSha384(spki: ByteArray, msg: ByteArray, sig: ByteArray): Boolean = try {
    val key = PublicKeyFactory.createKey(spki) as? RSAKeyParameters
    key != null && PSSSigner(RSAEngine(), SHA384Digest(), 48).run { init(false, key); update(msg, 0, msg.size); verifySignature(sig) }
} catch (e: Exception) { false }

/** The Native trait (shared/native.dfy): each method converts at the runtime boundary and calls one binding; the one object every core takes. */
internal object Native : NativeTrait {
    override fun X25519(scalar: Bytes, point: Bytes): Bytes = DafnySequence.fromBytes(x25519(bytes(scalar), bytes(point)))
    override fun MlKem768Encaps(pk: Bytes): Tuple2<Bytes, Bytes> = mlKem768Encaps(bytes(pk)).let { (ss, ct) -> Tuple2.create(DafnySequence.fromBytes(ss), DafnySequence.fromBytes(ct)) }
    override fun Sha3(data: Bytes): Bytes = DafnySequence.fromBytes(sha3(bytes(data)))
    override fun HmacSha256(key: Bytes, data: Bytes): Bytes = DafnySequence.fromBytes(hmacSha256(bytes(key), bytes(data)))
    override fun AeadSeal(key: Bytes, nonce: Bytes, plaintext: Bytes): Bytes = DafnySequence.fromBytes(aeadSeal(bytes(key), bytes(nonce), bytes(plaintext)))
    override fun AeadOpen(key: Bytes, nonce: Bytes, ciphertext: Bytes): Tuple2<Boolean, Bytes> = aeadOpen(bytes(key), bytes(nonce), bytes(ciphertext)).let { (ok, plaintext) -> Tuple2.create(ok, DafnySequence.fromBytes(plaintext)) }
    override fun RandomBytes(length: BigInteger): Bytes = DafnySequence.fromBytes(randomBytes(length.toInt()))
    override fun Sha256(b: Bytes): Bytes = DafnySequence.fromBytes(sha256(bytes(b)))
    override fun Sha384(b: Bytes): Bytes = DafnySequence.fromBytes(sha384(bytes(b)))
    override fun VerifyEcdsa(spki: Bytes, digest: Bytes, sig: Bytes): Boolean = verifyEcdsa(bytes(spki), bytes(digest), bytes(sig))
    override fun VerifyEcdsaSha256(spki: Bytes, msg: Bytes, sig: Bytes): Boolean = verifyEcdsaSha256(bytes(spki), bytes(msg), bytes(sig))
    override fun VerifyEcdsaSha384(spki: Bytes, msg: Bytes, sig: Bytes): Boolean = verifyEcdsaSha384(bytes(spki), bytes(msg), bytes(sig))
    override fun VerifyEd25519(spki: Bytes, msg: Bytes, sig: Bytes): Boolean = verifyEd25519(bytes(spki), bytes(msg), bytes(sig))
    override fun VerifyRsaPssSha384(spki: Bytes, msg: Bytes, sig: Bytes): Boolean = verifyRsaPssSha384(bytes(spki), bytes(msg), bytes(sig))
}
