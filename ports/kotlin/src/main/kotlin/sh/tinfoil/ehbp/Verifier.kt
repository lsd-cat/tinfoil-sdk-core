// verifier: the Tinfoil attestation verifier (verifier/SPEC.md) through the
// Dafny core (docs/verifier.md): the typed trust and policy to the core's Trust
// and Policy, Verify over the cryptography trait object, the Outcome back to
// native values. Every decision about the document, the quote and the policy
// is the core's; this file converts and throws.
package sh.tinfoil.ehbp

import Std.Wrappers.Option
import Verifier.Chk
import Verifier.VerFault
import dafny.DafnySequence
import dafny.TypeDescriptor
import java.math.BigInteger
import sh.tinfoil.ehbp.native.VerifierCrypto

private val crypto = VerifierCrypto
private val strTd: TypeDescriptor<Str> = DafnySequence._typeDescriptor(TypeDescriptor.UNICODE_CHAR)
private val bytesTd: TypeDescriptor<Bytes> = DafnySequence._typeDescriptor(TypeDescriptor.BYTE)

/** The Tinfoil key sets of SPEC 3.6.6 as SPKI DER (registry roots empty when the config keys are replaced). */
data class TinfoilKeys(val configKeys: List<ByteArray>, val freshnessKeys: List<ByteArray>, val registryRoots: List<ByteArray>)

/** The trust material of verifier/SPEC.md section 4: the Sigstore trusted root (exact JSON bytes), the AMD KDS cert_chain PEM per product line (ASK then ARK), the Intel SGX root PEM and the Tinfoil keys (null: the signing key of 4.4.1 for each). */
data class VerifierTrust(val sigstoreRoot: ByteArray, val amdChains: List<ByteArray>, val intelRootPem: ByteArray, val tinfoilKeys: TinfoilKeys? = null)

/** The pin of SPEC 3.6: `owner/name` or, with [project], `org/project`; optional tag and SHA-256 digest. */
data class VerifierPin(val repo: String, val tag: String? = null, val digest: ByteArray? = null, val project: Boolean = false)

/** The policy of SPEC 3.6: the pin, the freshness maximum age in seconds (0: 7 days), the pinned SEV-SNP launch register and the registry ids (3.6.5; empty: the public registry). */
data class VerifierPolicy(val pin: VerifierPin, val maxAge: Long = 0, val pinnedLaunch: ByteArray? = null, val registryIds: List<String> = emptyList())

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

private fun str(s: String): Str = DafnySequence.asUnicodeString(s)
private fun <T> opt(td: TypeDescriptor<T>, v: T?): Option<T> = if (v == null) Option.create_None(td) else Option.create_Some(td, v)
private fun seqOfBytes(bs: List<ByteArray>): DafnySequence<out Bytes> = DafnySequence.fromList(bytesTd, bs.map { DafnySequence.fromBytes(it) })
private fun regs(rs: DafnySequence<out Bytes>): List<ByteArray> = rs.map { bytes(it) }
private fun hexList(rs: List<ByteArray>) = rs.joinToString(",") { Core.encodeHex(it) }

/** The core's VerFault as a VerifierError: the message is its FaultString. */
private fun fault(f: VerFault): VerifierError {
    val cause = f.dtor_cause().takeIf { it.is_Some }?.let { Sigstore.__default.CodeString(it.dtor_value()).verbatimString() }
    return VerifierError(Verifier.__default.CodeString(f.dtor_code()).verbatimString(), (if (cause == null) "" else "$cause: ") + f.dtor_message().verbatimString(), cause)
}

/** The value of a Chk, or its fault thrown. */
private fun <T> chk(c: Chk<T>): T = if (c.is_Err) throw fault(c.dtor_fault()) else c.dtor_value()

private fun keys(k: List<ByteArray>?) = if (k == null) Verifier.__default.DefaultKeys() else seqOfBytes(k)

private fun trust(t: VerifierTrust): Verifier.Trust = Verifier.Trust.create_Trust(DafnySequence.fromBytes(t.sigstoreRoot), seqOfBytes(t.amdChains), DafnySequence.fromBytes(t.intelRootPem),
    keys(t.tinfoilKeys?.configKeys), keys(t.tinfoilKeys?.freshnessKeys), keys(t.tinfoilKeys?.registryRoots))

private fun verify(document: ByteArray, nonce: ByteArray, trust: VerifierTrust, pin: Verifier.Pin, policy: VerifierPolicy, now: Long): VerifierResult {
    val p = Verifier.Policy.create_Policy(pin, BigInteger.valueOf(policy.maxAge), opt(bytesTd, policy.pinnedLaunch?.let { DafnySequence.fromBytes(it) }),
        DafnySequence.fromList(strTd, policy.registryIds.map(::str)))
    val res = Verifier.__default.Verify(crypto, DafnySequence.fromBytes(document), DafnySequence.fromBytes(nonce), trust(trust), p, BigInteger.valueOf(now))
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

/** Verifies a Tinfoil v3 attestation document (exact JSON bytes) fetched under the caller's 32-byte [nonce], against [trust] and [policy], at [now] seconds since the epoch (SPEC 3.7). Throws [VerifierError]. */
fun verifyAttestation(document: ByteArray, nonce: ByteArray, trust: VerifierTrust, policy: VerifierPolicy, now: Long): VerifierResult {
    val pin = policy.pin
    return verify(document, nonce, trust, Verifier.Pin.create_Pin(str(pin.repo), opt(strTd, pin.tag?.let(::str)), opt(bytesTd, pin.digest?.let { DafnySequence.fromBytes(it) }), pin.project), policy, now)
}

/** One tinfoil-conformance stage over the core, as RunStage of verifier/fixtures.dfy: the verified facts as `name=value;...` (registers comma-separated, an unfixed one empty), or a [VerifierError] whose message is the outcome text. For the harness. */
fun verifierStage(stage: String, document: ByteArray, nonce: ByteArray?, repo: String, trust: VerifierTrust, now: Long, project: Boolean = false, registryIds: List<String> = emptyList()): String {
    val t = trust(trust)
    if (stage == "verify-attestation-v3") {
        if (nonce == null || nonce.size != 32) throw VerifierError("INVALID_INPUT", "nonce: not 32 bytes")
        val pin = chk(Verifier.__default.ParsePinOf(str(repo), project)) // the pin text of the fixture, as RunStage parses it
        val o = verify(document, nonce, trust, pin, VerifierPolicy(VerifierPin(repo), registryIds = registryIds), now)
        val config = o.config?.let { ";config_digest=${Core.encodeHex(it.digest)};config_name=${it.name};registry_id=${it.registryId};runtime_tag=${o.code.tag};container_digests=${hexList(o.containers)}" } ?: ""
        return "code_digest=${Core.encodeHex(o.codeDigest)};code_measurement=${hexList(o.codeMeasurement)};enclave_measurement=${hexList(o.enclaveMeasurement)}" +
            ";tls_public_key_fp=${Core.encodeHex(o.tlsKeyFingerprint)};hpke_public_key=${Core.encodeHex(o.hpkeKey)}" + config
    }
    if (nonce != null && nonce.size != 32) throw VerifierError("INVALID_INPUT", "nonce: not 32 bytes")
    val doc = chk(Verifier.__default.CheckEnvelope(crypto, DafnySequence.fromBytes(document), opt(bytesTd, nonce?.let { DafnySequence.fromBytes(it) }))).dtor_doc()
    val format = doc.dtor_cpuFormat().verbatimString()
    return when (stage) {
        "v3-check-envelope" -> "cpu_evidence_format=$format"
        "v3-authenticate-provenance" -> {
            val out = chk(Verifier.__default.AuthenticateCode(crypto, doc, chk(Verifier.__default.ParsePin(str(repo))), t.dtor_sigstoreRoot()))
            val values = out.dtor_values()
            "code_digest=${Core.encodeHex(bytes(out.dtor_artifact().dtor_digest()))};code_measurement=${hexList(listOf(values.dtor_launch(), values.dtor_rtmr1(), values.dtor_rtmr2()).map { bytes(it) })}"
        }
        "v3-assemble-policy" -> { chk(Verifier.__default.AuthenticatePlatform(crypto, doc, t.dtor_sigstoreRoot())); "" }
        "v3-authenticate-quote" -> when (format) {
            Verifier.__default.SevFormat().verbatimString() -> "enclave_measurement=${Core.encodeHex(bytes(chk(Verifier.__default.AuthenticateSev(crypto, doc, t, BigInteger.valueOf(now))).dtor_report().dtor_measurement()))}"
            Verifier.__default.TdxFormat().verbatimString() -> "enclave_measurement=${hexList(regs(Verifier.__default.Registers(chk(Verifier.__default.AuthenticateTdx(crypto, doc, t, BigInteger.valueOf(now))).dtor_quote())))}"
            else -> throw VerifierError("INTERNAL", "cpu_evidence.format: not a known platform")
        }
        else -> throw VerifierError("INVALID_INPUT", "unknown stage $stage")
    }
}
