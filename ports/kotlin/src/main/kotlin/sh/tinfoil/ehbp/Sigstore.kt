// sigstore: the Sigstore bundle verifier (sigstore/SPEC.md) through the Dafny
// core (docs/sigstore.md): the policy mapping to the core's Policy, Verify over
// the cryptography trait object, the result back to native values. Every
// decision about the bundle, the root and the policy is the core's; this file
// converts and throws.
//
// The policy is the mapping of sigstore/SPEC.md 3.5 in the shape of the
// conformance fixtures (conformance/schema/sigstore-fixture.schema.json).
package sh.tinfoil.ehbp

import Sigstore.ArtifactInput
import Sigstore.Instant
import Sigstore.PolicyKind
import Sigstore.SanSpec
import Sigstore.SanType
import Sigstore.Selector
import Sigstore.SigFault
import Sigstore.TrustedKey
import Sigstore.Verified
import Sigstore.Window
import Std.Wrappers.Option
import dafny.DafnySequence
import dafny.Tuple2
import dafny.TypeDescriptor
import java.math.BigInteger
import sh.tinfoil.ehbp.native.SigstoreCrypto

private val crypto = SigstoreCrypto()
private val strTd: TypeDescriptor<Str> = DafnySequence._typeDescriptor(TypeDescriptor.UNICODE_CHAR)
private val bytesTd: TypeDescriptor<Bytes> = DafnySequence._typeDescriptor(TypeDescriptor.BYTE)
private val extTd: TypeDescriptor<Tuple2<Str, Str>> = Tuple2._typeDescriptor(strTd, strTd)

/** The policy of SPEC 3.5: a certificate [identity] or a [keys] set, the log thresholds, the observer time rule, the subject selector ("any", "first" or a name) and the clock (seconds since the epoch, 3.6.2; null when the policy relies on observer times alone). */
data class SigstorePolicy(
    val tlogThreshold: Long,
    val sctThreshold: Long,
    val requireObserverTime: Boolean,
    val subjectSelector: String,
    val identity: SigstoreIdentity? = null,
    val keys: List<SigstoreTrustedKey> = emptyList(),
    val now: Long? = null,
)

/** A certificate identity: exactly one of [san] and [sanPattern], the SAN type ("URI", "EMAIL", "OTHER_NAME"), the issuer and the Fulcio extensions (OID to value). */
data class SigstoreIdentity(val sanType: String, val issuer: String, val san: String? = null, val sanPattern: String? = null, val extensions: List<Pair<String, String>> = emptyList())

/** A key of a key set: [spkiHex] with [algorithm], or [certificateDerHex] (3.5.9); an optional hint and validity window. */
data class SigstoreTrustedKey(val spkiHex: String? = null, val algorithm: String? = null, val certificateDerHex: String? = null, val hint: String? = null, val validFor: SigstoreWindow? = null)

/** A validity window of RFC 3339 timestamps; [end] null is open. */
data class SigstoreWindow(val start: String, val end: String? = null)

/** The artifact (3.4): its bytes, or its SHA-256 digest. */
data class SigstoreArtifact(val data: ByteArray? = null, val digest: ByteArray? = null)

/** The verified signer: a certificate identity ([san]) or a trusted key ([hint]). */
data class SigstoreSigner(val hint: String? = null, val sanType: String? = null, val san: String? = null, val issuer: String? = null, val extensions: List<Pair<String, String>> = emptyList())

/** What a verified bundle proves (the core's Verified): the signer, the observer times (seconds), the counted logs and the in-toto statement. */
data class SigstoreResult(val signer: SigstoreSigner, val observerTimes: List<Long>, val logs: Long, val ctlogs: Long, val statement: ByteArray?)

/** A failed verification; [code] is a code of sigstore/SPEC.md section 6 and the message is `<CODE>: <detail>`. */
class SigstoreError(val code: String, detail: String) : Exception("$code: $detail")

/** A trusted root the core has parsed and checked (section 4) once, for many verify calls. */
class TrustedRoot internal constructor(internal val root: Sigstore.Root)

private fun invalid(detail: String): Nothing = throw SigstoreError("INVALID_POLICY", detail)
private fun str(s: String): Str = DafnySequence.asUnicodeString(s)
private fun <T> opt(td: TypeDescriptor<T>, v: T?): Option<T> = if (v == null) Option.create_None(td) else Option.create_Some(td, v)
private fun optStr(s: String?): Option<Str> = opt(strTd, s?.let(::str))
private fun hex(h: String, what: String): Bytes = Core.decodeHex(h)?.let { DafnySequence.fromBytes(it) } ?: invalid("$what: not hex")
private fun nat(n: Long, what: String): BigInteger = if (n >= 0) BigInteger.valueOf(n) else invalid("$what: not a natural number")
private fun instant(s: String, what: String): Instant = Sigstore.__default.ParseTimestamp(str(s)).takeIf { it.is_Some }?.dtor_value() ?: invalid("$what: not an RFC 3339 timestamp")

private fun sanType(name: String): SanType = when (name) {
    "URI" -> SanType.create_URI()
    "EMAIL" -> SanType.create_EMAIL()
    "OTHER_NAME" -> SanType.create_OTHER__NAME()
    else -> invalid("san_type: unknown")
}

private fun key(k: SigstoreTrustedKey): TrustedKey {
    val window = k.validFor?.let { Window.create_Window(instant(it.start, "valid_for.start"), opt(Instant._typeDescriptor(), it.end?.let { e -> instant(e, "valid_for.end") })) }
    if (k.certificateDerHex != null) {
        if (k.spkiHex != null) invalid("keys: both spki_hex and certificate_der_hex")
        return TrustedKey.create_PinnedCert(hex(k.certificateDerHex, "certificate_der_hex"), optStr(k.hint), opt(Window._typeDescriptor(), window))
    }
    if (k.spkiHex == null || k.algorithm == null) invalid("keys: spki_hex and algorithm required")
    return TrustedKey.create_TrustedKey(hex(k.spkiHex, "spki_hex"), str(k.algorithm), optStr(k.hint), opt(Window._typeDescriptor(), window))
}

private fun policyOf(p: SigstorePolicy): Sigstore.Policy {
    val kind = if (p.identity != null) {
        val id = p.identity
        if ((id.san == null) == (id.sanPattern == null)) invalid("exactly one of san and san_pattern")
        val san = if (id.san != null) SanSpec.create_Exact(str(id.san)) else SanSpec.create_Pat(str(id.sanPattern!!))
        val exts = DafnySequence.fromList(extTd, id.extensions.map { (oid, value) -> Tuple2.create<Str, Str>(str(oid), str(value)) })
        PolicyKind.create_CertIdentity(Sigstore.Identity.create_Identity(san, sanType(id.sanType), str(id.issuer), exts))
    } else {
        PolicyKind.create_KeySet(DafnySequence.fromList(TrustedKey._typeDescriptor(), p.keys.map(::key)))
    }
    val selector = when (p.subjectSelector) { "any" -> Selector.create_Any(); "first" -> Selector.create_First(); else -> Selector.create_Named(str(p.subjectSelector)) }
    val now = opt(Instant._typeDescriptor(), p.now?.let { Instant.create_Instant(nat(it, "now"), BigInteger.ZERO) })
    return Sigstore.Policy.create_Policy(kind, nat(p.tlogThreshold, "tlog_threshold"), nat(p.sctThreshold, "sct_threshold"), selector, p.requireObserverTime, now)
}

private fun fault(f: SigFault) = SigstoreError(Sigstore.__default.CodeString(f.dtor_code()).verbatimString(), f.dtor_message().verbatimString())

private fun result(v: Verified): SigstoreResult {
    val s = v.dtor_signer()
    val signer = if (s.is_KeyOut) SigstoreSigner(hint = s.dtor_hint().verbatimString()) else SigstoreSigner(
        sanType = s.dtor_san().dtor_sanType().let { if (it.is_URI) "URI" else if (it.is_EMAIL) "EMAIL" else "OTHER_NAME" },
        san = s.dtor_san().dtor_value().verbatimString(),
        issuer = s.dtor_issuer().takeIf { it.is_Some }?.dtor_value()?.verbatimString(),
        extensions = s.dtor_fulcio().map { it.dtor__0().verbatimString() to it.dtor__1().verbatimString() },
    )
    return SigstoreResult(signer, v.dtor_observerTimes().map { it.dtor_sec().toLong() }, v.dtor_logs().toLong(), v.dtor_ctlogs().toLong(),
        v.dtor_statement().takeIf { it.is_Some }?.let { bytes(it.dtor_value()) })
}

private fun artifact(a: SigstoreArtifact) = ArtifactInput.create_ArtifactInput(opt(bytesTd, a.data?.let { DafnySequence.fromBytes(it) }), opt(bytesTd, a.digest?.let { DafnySequence.fromBytes(it) }))

/** Parses and checks a trusted root (exact JSON bytes) once; throws [SigstoreError] (INVALID_TRUSTED_ROOT). */
fun loadTrustedRoot(root: ByteArray): TrustedRoot {
    val c = Sigstore.__default.LoadRoot(crypto, DafnySequence.fromBytes(root))
    if (c.is_Err) throw fault(c.dtor_fault())
    return TrustedRoot(c.dtor_value())
}

/** Verifies a Sigstore bundle (exact JSON bytes) against a trusted root (exact JSON bytes) under [policy] for [artifact]; throws [SigstoreError]. */
fun verifyBundle(bundle: ByteArray, root: ByteArray, policy: SigstorePolicy, artifact: SigstoreArtifact): SigstoreResult {
    val res = Sigstore.__default.Verify(crypto, DafnySequence.fromBytes(bundle), DafnySequence.fromBytes(root), policyOf(policy), artifact(artifact))
    if (res.is_Failure) throw fault(res.dtor_error())
    return result(res.dtor_value())
}

/** [verifyBundle] over a root loaded once by [loadTrustedRoot] (the core's VerifyWithRoot). */
fun verifyWithRoot(bundle: ByteArray, root: TrustedRoot, policy: SigstorePolicy, artifact: SigstoreArtifact): SigstoreResult {
    val res = Sigstore.__default.VerifyWithRoot(crypto, DafnySequence.fromBytes(bundle), root.root, policyOf(policy), artifact(artifact))
    if (res.is_Err) throw fault(res.dtor_fault())
    return result(res.dtor_value())
}
