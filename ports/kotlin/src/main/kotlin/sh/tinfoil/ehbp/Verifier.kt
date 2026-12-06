// verifier: the Tinfoil attestation verifier (verifier/SPEC.md) through the
// Dafny core (docs/verifier.md): the trust material and the policy as JSON
// (SPEC 3.9) to the core's VerifyJson over the native object, the Outcome
// back to native values. Every decision about the document, the quote and
// the policy is the core's; this file converts and throws.
package sh.tinfoil.ehbp

import Std.Wrappers.Option
import Verifier.VerFault
import dafny.DafnySequence
import dafny.TypeDescriptor
import java.math.BigInteger
import sh.tinfoil.ehbp.native.Native

private val bytesTd: TypeDescriptor<Bytes> = DafnySequence._typeDescriptor(TypeDescriptor.BYTE)

/** The config identity of SPEC 5.8.3 (config profile). */
data class VerifierConfig(val name: String, val digest: ByteArray, val endorsementRef: String, val signingKeyHint: String, val registryId: String, val approvalTime: Long)

/** An artifact of 5.8.3: the code or runtime artifact, or the platform artifact. */
data class VerifierCode(val repo: String, val tag: String, val commit: String, val subjectName: String, val digest: ByteArray)

/** One crypto_material item as sent (5.6.4). */
data class VerifierItem(val id: String, val format: String, val data: String)

/** What a verified document proves (SPEC 5.8): the platform, the artifact and its digest, the platform artifact, the config identity and the verified container digests (config profile), the code and enclave registers (an unfixed code register empty), the items, the channel keys and the expiry (seconds since the epoch). */
data class VerifierResult(
    val platform: String,
    val codeDigest: ByteArray,
    val code: VerifierCode,
    val platformArtifact: VerifierCode,
    val config: VerifierConfig?,
    val containers: List<ByteArray>,
    val items: List<VerifierItem>,
    val codeMeasurement: List<ByteArray>,
    val enclaveMeasurement: List<ByteArray>,
    val tlsKeyFingerprint: ByteArray,
    val hpkeKey: ByteArray,
    val expiry: Long,
)

/**
 * What the layers before a rejection established (SPEC 5.8.5); a null member's layer did not pass. [cpuFormat] is the envelope's; [code], [config],
 * [platformArtifact] and [codeMeasurement] the provenance layer's; [enclaveMeasurement] the quote layer's; [expectedMeasurement] the policy assembly's.
 * The fingerprints are unverified: [tlsKeyFingerprint] as the document sent it, [hpkeKeyFingerprint] the SHA-256 of the HPKE key.
 */
data class VerifierPartial(
    val cpuFormat: String?,
    val code: VerifierCode?,
    val config: VerifierConfig?,
    val platformArtifact: VerifierCode?,
    val codeMeasurement: List<ByteArray>?,
    val enclaveMeasurement: List<ByteArray>?,
    val expectedMeasurement: List<ByteArray>?,
    val tlsKeyFingerprint: ByteArray?,
    val hpkeKeyFingerprint: ByteArray?,
)

/** A failed verification; [code] is a code of verifier/SPEC.md section 6, [causeCode] the nested Sigstore code under PROVENANCE_BUNDLE (6.1.3; `cause` is Throwable's), [partial] the facts of the layers that passed (from [verifyAttestation]; null from a stage), and the message is `<CODE>: <detail>`. */
class VerifierError(val code: String, detail: String, val causeCode: String? = null, val partial: VerifierPartial? = null) : Exception("$code: $detail")

private fun regs(rs: DafnySequence<out Bytes>): List<ByteArray> = rs.map { bytes(it) }

private fun artifact(a: Verifier.Artifact) = VerifierCode(a.dtor_repo().verbatimString(), a.dtor_tag().verbatimString(), a.dtor_commit().verbatimString(), a.dtor_subjectName().verbatimString(), bytes(a.dtor_digest()))

private fun config(c: Verifier.ConfigId) = VerifierConfig(c.dtor_name().verbatimString(), bytes(c.dtor_digest()), c.dtor_endorsementRef().verbatimString(), c.dtor_signingKeyHint().verbatimString(), c.dtor_registryId().verbatimString(), c.dtor_approvalTime().toLong())

private fun <T, U> opt(o: Option<out T>, f: (T) -> U): U? = if (o.is_Some) f(o.dtor_value()) else null

/** The core's Partial; an absent fact is null. */
private fun partial(p: Verifier.Partial) = VerifierPartial(
    cpuFormat = opt(p.dtor_cpuFormat()) { it.verbatimString() },
    code = opt(p.dtor_code(), ::artifact),
    config = opt(p.dtor_config(), ::config),
    platformArtifact = opt(p.dtor_platformArtifact(), ::artifact),
    codeMeasurement = opt(p.dtor_codeMeasurement(), ::regs),
    enclaveMeasurement = opt(p.dtor_enclaveMeasurement(), ::regs),
    expectedMeasurement = opt(p.dtor_expectedMeasurement(), ::regs),
    tlsKeyFingerprint = opt(p.dtor_tlsKey(), ::bytes),
    hpkeKeyFingerprint = opt(p.dtor_hpkeKeyFp(), ::bytes),
)

/** The core's VerFault as a VerifierError: the message is its FaultString. */
private fun fault(f: VerFault, partial: VerifierPartial? = null): VerifierError {
    val cause = f.dtor_cause().takeIf { it.is_Some }?.let { Sigstore.__default.CodeString(it.dtor_value()).verbatimString() }
    return VerifierError(Verifier.__default.CodeString(f.dtor_code()).verbatimString(), (if (cause == null) "" else "$cause: ") + f.dtor_message().verbatimString(), cause, partial)
}

/** Verifies a Tinfoil v3 attestation document (exact JSON bytes) fetched under the caller's 32-byte [nonce], against [trust] and [policy] (the JSON objects of SPEC 3.9), at [now] seconds since the epoch (SPEC 3.7). Throws a [VerifierError] with the partial facts of the layers that passed. */
fun verifyAttestation(document: ByteArray, nonce: ByteArray, trust: String, policy: String, now: Long): VerifierResult {
    val res = Verifier.__default.VerifyJson(Native, seq(document), seq(nonce), seq(trust.toByteArray()), seq(policy.toByteArray()), BigInteger.valueOf(now))
    if (res.is_Failure) throw fault(res.dtor_error().dtor_fault(), partial(res.dtor_error().dtor_partial()))
    val o = res.dtor_value()
    return VerifierResult(
        platform = o.dtor_platform().verbatimString(),
        codeDigest = bytes(o.dtor_code().dtor_digest()),
        code = artifact(o.dtor_code()),
        platformArtifact = artifact(o.dtor_platformArtifact()),
        config = opt(o.dtor_config(), ::config),
        containers = regs(o.dtor_containers()),
        items = o.dtor_items().map { VerifierItem(it.dtor_id().verbatimString(), it.dtor_format().verbatimString(), it.dtor_data().verbatimString()) },
        codeMeasurement = regs(o.dtor_codeMeasurement()),
        enclaveMeasurement = regs(o.dtor_enclaveMeasurement()),
        tlsKeyFingerprint = bytes(o.dtor_tlsKey()),
        hpkeKey = bytes(o.dtor_hpkeKey()),
        expiry = o.dtor_expiry().toLong(),
    )
}

/** One tinfoil-conformance stage over the core (its RunStage): the verified facts as `name=value;...`, or a [VerifierError]. For the harness. */
fun verifierStage(stage: String, document: ByteArray, nonce: ByteArray?, trust: String, policy: String, now: Long): String {
    val n = if (nonce == null) Option.create_None(bytesTd) else Option.create_Some(bytesTd, seq(nonce))
    val res = Verifier.__default.RunStage(Native, DafnySequence.asUnicodeString(stage), seq(document), n, seq(trust.toByteArray()), seq(policy.toByteArray()), BigInteger.valueOf(now))
    if (res.is_Failure) throw fault(res.dtor_error())
    return res.dtor_value().verbatimString()
}
