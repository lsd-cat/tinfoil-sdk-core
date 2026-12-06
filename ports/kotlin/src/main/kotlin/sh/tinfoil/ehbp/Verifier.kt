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

/** The code or runtime artifact (5.8.3). */
data class VerifierCode(val repo: String, val tag: String, val commit: String, val subjectName: String)

/** One crypto_material item as sent (5.6.4). */
data class VerifierItem(val id: String, val format: String, val data: String)

/** What a verified document proves (SPEC 5.8): the platform, the artifact and its digest, the config identity and the verified container digests (config profile), the code and enclave registers (an unfixed code register empty), the items, the channel keys and the expiry (seconds since the epoch). */
data class VerifierResult(
    val platform: String,
    val codeDigest: ByteArray,
    val code: VerifierCode,
    val config: VerifierConfig?,
    val containers: List<ByteArray>,
    val items: List<VerifierItem>,
    val codeMeasurement: List<ByteArray>,
    val enclaveMeasurement: List<ByteArray>,
    val tlsKeyFingerprint: ByteArray,
    val hpkeKey: ByteArray,
    val expiry: Long,
)

/** A failed verification; [code] is a code of verifier/SPEC.md section 6, [causeCode] the nested Sigstore code under PROVENANCE_BUNDLE (6.1.3; `cause` is Throwable's), and the message is `<CODE>: <detail>`. */
class VerifierError(val code: String, detail: String, val causeCode: String? = null) : Exception("$code: $detail")

private fun regs(rs: DafnySequence<out Bytes>): List<ByteArray> = rs.map { bytes(it) }

/** The core's VerFault as a VerifierError: the message is its FaultString. */
private fun fault(f: VerFault): VerifierError {
    val cause = f.dtor_cause().takeIf { it.is_Some }?.let { Sigstore.__default.CodeString(it.dtor_value()).verbatimString() }
    return VerifierError(Verifier.__default.CodeString(f.dtor_code()).verbatimString(), (if (cause == null) "" else "$cause: ") + f.dtor_message().verbatimString(), cause)
}

/** Verifies a Tinfoil v3 attestation document (exact JSON bytes) fetched under the caller's 32-byte [nonce], against [trust] and [policy] (the JSON objects of SPEC 3.9), at [now] seconds since the epoch (SPEC 3.7). Throws [VerifierError]. */
fun verifyAttestation(document: ByteArray, nonce: ByteArray, trust: String, policy: String, now: Long): VerifierResult =
    result(Verifier.__default.VerifyJson(Native, seq(document), seq(nonce), seq(trust.toByteArray()), seq(policy.toByteArray()), BigInteger.valueOf(now)))

/** Trust material the core has read and derived once (SPEC 3.9.4), for many [verifyWithTrust] calls. */
class Trust internal constructor(internal val trust: Verifier.LoadedTrust)

/** Reads and derives the trust material (the JSON object of SPEC 3.9.2) once; throws [VerifierError]. */
fun loadTrust(trust: String): Trust {
    val c = Verifier.__default.LoadTrust(Native, seq(trust.toByteArray()))
    if (c.is_Err) throw fault(c.dtor_fault())
    return Trust(c.dtor_value())
}

/** [verifyAttestation] over a trust loaded once by [loadTrust] (the core's VerifyWithTrust, SPEC 3.9.5). */
fun verifyWithTrust(document: ByteArray, nonce: ByteArray, trust: Trust, policy: String, now: Long): VerifierResult =
    result(Verifier.__default.VerifyWithTrust(Native, seq(document), seq(nonce), trust.trust, seq(policy.toByteArray()), BigInteger.valueOf(now)))

private fun result(res: Std.Wrappers.Result<Verifier.Outcome, VerFault>): VerifierResult {
    if (res.is_Failure) throw fault(res.dtor_error())
    val o = res.dtor_value()
    val a = o.dtor_code()
    val cfg = o.dtor_config().takeIf { it.is_Some }?.dtor_value()
    return VerifierResult(
        platform = o.dtor_platform().verbatimString(),
        codeDigest = bytes(a.dtor_digest()),
        code = VerifierCode(a.dtor_repo().verbatimString(), a.dtor_tag().verbatimString(), a.dtor_commit().verbatimString(), a.dtor_subjectName().verbatimString()),
        config = cfg?.let { VerifierConfig(it.dtor_name().verbatimString(), bytes(it.dtor_digest()), it.dtor_endorsementRef().verbatimString(), it.dtor_signingKeyHint().verbatimString(), it.dtor_registryId().verbatimString(), it.dtor_approvalTime().toLong()) },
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
