package sh.tinfoil.ehbp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import sh.tinfoil.ehbp.native.verifyRsaPssSha384
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The golden-happy inputs of conformance/vectors/verifier/golden.json as the shim takes them: the trust anchors inlined (SPEC 3.9.2), the pin as the policy. */
object GoldenFixtures {
    private val vectors = File("../../conformance/vectors/verifier").let { if (it.isDirectory) it else File("ports/kotlin").resolve(it) }
    val fixtures = Json.parseToJsonElement(vectors.resolve("golden.json").readText()).jsonArray.map { it.jsonObject }.associateBy { it["id"]!!.jsonPrimitive.content }

    private fun anchor(a: JsonObject): JsonObject = a["ref"]?.let { Json.parseToJsonElement(vectors.resolve("trust/${it.jsonPrimitive.content}.json").readText()).jsonObject } ?: a
    private fun JsonObject.str(k: String) = this[k]!!.jsonPrimitive.content

    fun inputs(id: String): Inputs {
        val i = fixtures[id]!!["inputs"]!!.jsonObject
        val trust = JsonObject(i["trust"]!!.jsonObject.mapValues { (_, v) -> if (v is JsonArray) JsonArray(v.map { anchor(it.jsonObject) }) else anchor(v.jsonObject) })
        return Inputs(Base64.getDecoder().decode(i.str("document_json")), hex(i.str("nonce_hex")), trust.toString(), JsonObject(mapOf("repo" to JsonPrimitive(i.str("repo")))).toString(), i["verification_time_unix"]!!.jsonPrimitive.long)
    }

    class Inputs(val document: ByteArray, val nonce: ByteArray, val trust: String, val policy: String, val now: Long) {
        fun verify() = verifyAttestation(document, nonce, trust, policy, now)
    }
}

/**
 * The attestation verifier shim over the Dafny core: one accepting and one rejecting conformance fixture
 * (conformance/vectors/verifier/golden.json; the whole family runs under the harness) and the RSASSA-PSS
 * binding against a vector made with cryptography (SHA-384, MGF1-SHA-384, salt 48, over "abc").
 */
class VerifierTest {
    @Test
    fun verifyAttestationAcceptsTheGoldenDocumentWithItsPinnedFacts() {
        val v = GoldenFixtures.inputs("golden-happy").verify()
        val want = GoldenFixtures.fixtures["golden-happy"]!!["expect"]!!.jsonObject["outputs"]!!.jsonObject
        fun registers(k: String) = want[k]!!.jsonObject["registers"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertEquals("sev-snp", v.platform)
        assertEquals(want["code_digest"]!!.jsonPrimitive.content, v.codeDigest.toHex())
        assertEquals(registers("code_measurement"), v.codeMeasurement.map { it.toHex() })
        assertEquals(registers("enclave_measurement"), v.enclaveMeasurement.map { it.toHex() })
        assertEquals(want["tls_public_key_fp"]!!.jsonPrimitive.content, v.tlsKeyFingerprint.toHex())
        assertEquals(want["hpke_public_key"]!!.jsonPrimitive.content, v.hpkeKey.toHex())
        assertTrue(v.expiry > 0)
    }

    @Test
    fun verifyAttestationRejectsWithTheSpecCode() {
        val err = assertFailsWith<VerifierError> { GoldenFixtures.inputs("i5-not-endorsed").verify() }
        assertEquals("POLICY_NOT_ENDORSED", err.code); assertTrue(err.message!!.startsWith("POLICY_NOT_ENDORSED: "))
        // A misspelt trust member is refused by name (SPEC 3.9.2).
        assertEquals("INVALID_INPUT: trust: unknown member amd_chains", assertFailsWith<VerifierError> { verifyAttestation(ByteArray(0), ByteArray(32), """{"amd_chains":[]}""", """{"repo":"o/n"}""", 0) }.message)
    }

    /** SPEC 3.6.3, 5.5.6, 5.8.3, 5.8.5: a pin equal to the quote's register accepts with the platform artifact; a conflicting one rejects with the facts of the layers before it. */
    @Test
    fun verifyAttestationPinsRegistersAndReportsThePartialFacts() {
        val i = GoldenFixtures.inputs("golden-happy")
        val want = GoldenFixtures.fixtures["golden-happy"]!!["expect"]!!.jsonObject["outputs"]!!.jsonObject
        val launch = want["enclave_measurement"]!!.jsonObject["registers"]!!.jsonArray[0].jsonPrimitive.content
        val repo = GoldenFixtures.fixtures["golden-happy"]!!["inputs"]!!.jsonObject["repo"]!!.jsonPrimitive.content
        val v = verifyAttestation(i.document, i.nonce, i.trust, """{"repo":"$repo","pinned_launch":"$launch"}""", i.now)
        assertEquals("tinfoilsh/cvmimage", v.platformArtifact.repo); assertEquals(want["code_digest"]!!.jsonPrimitive.content, v.code.digest.toHex())
        val err = assertFailsWith<VerifierError> { verifyAttestation(i.document, i.nonce, i.trust, """{"repo":"$repo","pinned_launch":"${"00".repeat(48)}"}""", i.now) }
        assertEquals("POLICY_PIN_CONFLICT", err.code)
        val p = err.partial!!
        assertTrue(p.cpuFormat != null && p.code!!.repo == repo && p.platformArtifact != null && p.expectedMeasurement == null)
        assertEquals(listOf(launch), p.enclaveMeasurement!!.map { it.toHex() })
        assertEquals(want["tls_public_key_fp"]!!.jsonPrimitive.content, p.tlsKeyFingerprint!!.toHex()); assertEquals(32, p.hpkeKeyFingerprint!!.size)
    }

    @Test
    fun rsassaPssSha384Salt48OverTheMessage() {
        val spki = hex("30820122300d06092a864886f70d01010105000382010f003082010a0282010100b284684656c993bd3a22a3e2d4282da3630fee7eb09938746fba87e1304037182bd4fc04f4d9e9f707273781e766072bb8c91432434f1750a61d3e53260443120e7c1f9814cebf8619cbdf1082e991daa8751cda03a713a23b942eb11e429927022b28808f863b9a1444675675707351cef4d626879962f94ac250f547da4bc69bf094970c02c99dfb133d2b33d245076af8457df3d029a515308a54679a8d7e2b9281f151714164f874fd9b8457664f1a7114033c4ab9b2d6570c765245149562ba8b0576a346b67b7353cab19c0b15f3d46c56bcf3b1d06117891acca731ec68a9c31710dc0f76777443266cc4665dff5743f7e473c596f5f5a69ae1cc4d090203010001")
        val sig = hex("4abe020efb1ea41acb480ec99e759566ed0061a5b6ef755ad7c5114650a61d6e91a6287ca72bcd71f264e5530faaa1dea367cb76ac842a7cc67a9a47a075d4b62c0dc8e545b954c6aef6823a72872633c33df17646f7e6312fe59dcb5037cf80034950d1cb32c00b195a26aca88c94673d9aea0f43c6fa695b9b49178885ae20b24489cfbe56231ae605e9fef08d8696e5e97681c706b9d4c41da0ffc1145d68bde939a254ffd0d2bc003e52f214e99bdab0b9a262afbcc56f35d00bc10cfc0b23f9c3f6305d57a68e15683400d55cdc162c8e886a3664144687a9247ae882dc01bcd7609354d26bc026c7716a50cc223ec7c6dad81f79f5494a76946245af62")
        val flipped = sig.copyOf().also { it[100] = (it[100].toInt() xor 1).toByte() }
        assertTrue(verifyRsaPssSha384(spki, "abc".toByteArray(), sig))
        assertFalse(verifyRsaPssSha384(spki, "abd".toByteArray(), sig))
        assertFalse(verifyRsaPssSha384(spki, "abc".toByteArray(), flipped))
        assertFalse(verifyRsaPssSha384(spki.copyOfRange(1, spki.size), "abc".toByteArray(), sig)) // not an SPKI
    }
}
