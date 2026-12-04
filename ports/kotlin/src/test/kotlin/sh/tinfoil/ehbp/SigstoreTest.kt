package sh.tinfoil.ehbp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import sh.tinfoil.ehbp.native.sha256
import sh.tinfoil.ehbp.native.sha384
import sh.tinfoil.ehbp.native.verifyEcdsa
import sh.tinfoil.ehbp.native.verifyEcdsaSha256
import sh.tinfoil.ehbp.native.verifyEd25519
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The Sigstore shim over the Dafny core: one accepting and one rejecting conformance fixture
 * (conformance/vectors/sigstore/synthetic.json; the whole family runs under the harness) and the
 * native bindings against known vectors (FIPS 180-4 "abc"; RFC 6979 A.2.5 P-256 over "sample"; RFC 8032 7.1 test 1).
 */
class SigstoreTest {
    private val vectors = File("../../conformance/vectors/sigstore")
    private val fixtures = Json.parseToJsonElement(vectors.resolve("synthetic.json").readText()).jsonArray.map { it.jsonObject }.associateBy { it["id"]!!.jsonPrimitive.content }

    /** The fixture's policy (the schema shape) as the shim's [SigstorePolicy]. */
    private fun policy(p: JsonObject): SigstorePolicy {
        fun JsonObject.str(k: String) = this[k]?.jsonPrimitive?.content
        return SigstorePolicy(
            tlogThreshold = p["tlog_threshold"]!!.jsonPrimitive.long, sctThreshold = p["sct_threshold"]!!.jsonPrimitive.long,
            requireObserverTime = p["require_observer_time"]!!.jsonPrimitive.boolean, subjectSelector = p.str("subject_selector")!!,
            identity = p["identity"]?.jsonObject?.let { i -> SigstoreIdentity(i.str("san_type")!!, i.str("issuer")!!, i.str("san"), i.str("san_pattern"), i["extensions"]!!.jsonArray.map { e -> e.jsonObject.str("oid")!! to e.jsonObject.str("value")!! }) },
            keys = p["keys"]?.jsonArray?.map { k -> k.jsonObject.let { SigstoreTrustedKey(it.str("spki_hex"), it.str("algorithm"), it.str("certificate_der_hex"), it.str("hint")) } } ?: emptyList(),
            now = p["now"]?.jsonPrimitive?.long,
        )
    }

    private fun inputs(id: String): Array<Any> {
        val i = fixtures[id]!!["inputs"]!!.jsonObject
        val root = vectors.resolve("roots/${i["trusted_root_ref"]!!.jsonPrimitive.content}.json").readBytes()
        return arrayOf(Base64.getDecoder().decode(i["bundle_json"]!!.jsonPrimitive.content), root, policy(i["policy"]!!.jsonObject), SigstoreArtifact(digest = hex(i["digest_hex"]!!.jsonPrimitive.content)))
    }

    private fun verify(id: String): SigstoreResult = inputs(id).let { (b, r, p, a) -> verifyBundle(b as ByteArray, r as ByteArray, p as SigstorePolicy, a as SigstoreArtifact) }

    @Test
    fun verifyBundleAcceptsThePinnedCertificateFixture() {
        val v = verify("synthetic-pinned-certificate-accepts")
        assertNotNull(v.signer.hint); assertNull(v.signer.san) // a key signer with the default hint
        assertEquals(Triple(emptyList<Long>(), 0L, 0L), Triple(v.observerTimes, v.logs, v.ctlogs)) // the policy waives logs and observer time
        assertEquals('{'.code.toByte(), v.statement!![0]) // the DSSE statement
    }

    @Test
    fun aLoadedRootVerifiesLikeItsBytesAndABadOneFailsOnLoad() {
        val (b, r, p, a) = inputs("synthetic-pinned-certificate-accepts")
        val withRoot = verifyWithRoot(b as ByteArray, loadTrustedRoot(r as ByteArray), p as SigstorePolicy, a as SigstoreArtifact)
        val plain = verifyBundle(b, r, p, a)
        assertEquals(plain.signer, withRoot.signer); assertContentEquals(plain.statement, withRoot.statement)
        assertEquals("INVALID_TRUSTED_ROOT", assertFailsWith<SigstoreError> { loadTrustedRoot("{}".toByteArray()) }.code)
    }

    @Test
    fun verifyBundleRejectsWithTheSpecCode() {
        val err = assertFailsWith<SigstoreError> { verify("synthetic-pinned-certificate-other-cert-rejects") }
        assertEquals("KEY_NOT_TRUSTED", err.code); assertTrue(err.message!!.startsWith("KEY_NOT_TRUSTED: "))
    }

    @Test
    fun hashesMatchFips1804() {
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", sha256("abc".toByteArray()).toHex())
        assertEquals("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7", sha384("abc".toByteArray()).toHex())
    }

    @Test
    fun ecdsaP256OverADigestAndOverTheMessage() {
        val spki = hex("3059301306072a8648ce3d020106082a8648ce3d0301070342000460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
        val sig = hex("3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
        assertTrue(verifyEcdsa(spki, sha256("sample".toByteArray()), sig))
        assertFalse(verifyEcdsa(spki, sha256("samplf".toByteArray()), sig))
        assertFalse(verifyEcdsa(spki.copyOfRange(1, spki.size), sha256("sample".toByteArray()), sig)) // not an SPKI
        assertTrue(verifyEcdsaSha256(spki, "sample".toByteArray(), sig))
        assertFalse(verifyEcdsaSha256(spki, "sample".toByteArray(), sig.copyOf(sig.size - 1))) // truncated DER
    }

    @Test
    fun ed25519OverTheMessage() {
        val spki = hex("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val sig = hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        assertTrue(verifyEd25519(spki, ByteArray(0), sig))
        assertFalse(verifyEd25519(spki, byteArrayOf(1), sig))
    }
}
