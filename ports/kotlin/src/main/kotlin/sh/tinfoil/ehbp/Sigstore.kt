// sigstore: the Sigstore bundle verifier (sigstore/SPEC.md) through the Dafny
// core (docs/sigstore.md): the policy as JSON (SPEC 3.8) to the core's
// VerifyJson over the native object, the Verified back to native values.
// Every decision about the bundle, the root and the policy is the core's;
// this file converts and throws.
package sh.tinfoil.ehbp

import Sigstore.ArtifactInput
import Sigstore.SigFault
import Sigstore.Verified
import Std.Wrappers.Option
import Std.Wrappers.Result
import dafny.DafnySequence
import dafny.TypeDescriptor
import sh.tinfoil.ehbp.native.Native

private val bytesTd: TypeDescriptor<Bytes> = DafnySequence._typeDescriptor(TypeDescriptor.BYTE)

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

internal fun seq(b: ByteArray): Bytes = DafnySequence.fromBytes(b)
private fun opt(v: ByteArray?): Option<Bytes> = if (v == null) Option.create_None(bytesTd) else Option.create_Some(bytesTd, seq(v))
private fun artifact(a: SigstoreArtifact) = ArtifactInput.create_ArtifactInput(opt(a.data), opt(a.digest))

private fun fault(f: SigFault) = SigstoreError(Sigstore.__default.CodeString(f.dtor_code()).verbatimString(), f.dtor_message().verbatimString())

private fun result(res: Result<Verified, SigFault>): SigstoreResult {
    if (res.is_Failure) throw fault(res.dtor_error())
    val v = res.dtor_value()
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

/** Parses and checks a trusted root (exact JSON bytes) once; throws [SigstoreError] (INVALID_TRUSTED_ROOT). */
fun loadTrustedRoot(root: ByteArray): TrustedRoot {
    val c = Sigstore.__default.LoadRoot(Native, seq(root))
    if (c.is_Err) throw fault(c.dtor_fault())
    return TrustedRoot(c.dtor_value())
}

/** Verifies a Sigstore bundle (exact JSON bytes) against a trusted root (exact JSON bytes) under [policy] (the JSON object of SPEC 3.8) for [artifact]; throws [SigstoreError]. */
fun verifyBundle(bundle: ByteArray, root: ByteArray, policy: String, artifact: SigstoreArtifact): SigstoreResult =
    result(Sigstore.__default.VerifyJson(Native, seq(bundle), seq(root), seq(policy.toByteArray()), artifact(artifact)))

/** [verifyBundle] over a root loaded once by [loadTrustedRoot] (the core's VerifyJsonWithRoot). */
fun verifyWithRoot(bundle: ByteArray, root: TrustedRoot, policy: String, artifact: SigstoreArtifact): SigstoreResult =
    result(Sigstore.__default.VerifyJsonWithRoot(Native, seq(bundle), root.root, seq(policy.toByteArray()), artifact(artifact)))
