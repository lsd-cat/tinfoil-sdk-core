// Times verifyAttestation over the golden document (golden-happy: SEV-SNP, two AMD
// RSA-PSS links and the CRL) for N rounds in one JVM and prints the median as one JSON line.
//
// With -Pbench=sigstore: verifyWithRoot over every accepting Sigstore fixture, the root loaded once per
// fixture, printing the per-fixture medians (conformance/tools/bench_ports.py reads all four).
// -Pbench=exchange and -Pbench=full need ORACLE_URL (the Go oracle): exchange times one encrypted
// 1 KiB POST to /s/echo and its decrypted reply on a warm Transport; full times the verifier then a
// new Transport (key discovery) and one exchange, the client's connection-setup cost. The first
// round of each is discarded.
//
//     cd ports/kotlin && ./gradlew -q -PnoAndroid bench [-Prounds=5] [-Pbench=sigstore|exchange|full]
package sh.tinfoil.ehbp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import sh.tinfoil.ehbp.client.KeySource
import sh.tinfoil.ehbp.client.Transport
import java.io.File
import java.util.Base64

fun main(args: Array<String>) {
    val rounds = args.firstOrNull()?.toInt() ?: 5
    val mode = args.getOrNull(1) ?: "verifier"
    if (mode == "sigstore") return benchSigstore(rounds)
    val inputs = GoldenFixtures.inputs("golden-happy")
    val base = System.getenv("ORACLE_URL") ?: ""
    val body = ByteArray(1024) { 'a'.code.toByte() }
    fun exchange(tr: Transport) = tr.roundTrip(Request.Builder().url("$base/s/echo").post(body.toRequestBody()).build()).use {
        check(it.code == 200 && it.body!!.bytes().contentEquals(body)) { "echo failed: ${it.code}" }
    }
    val warm = if (mode == "verifier") null else Transport(base, KeySource.Discover)
    val step: () -> Unit = when (mode) {
        "verifier" -> { { inputs.verify() } }
        "exchange" -> { { exchange(warm!!) } }
        "full" -> { { inputs.verify(); exchange(Transport(base, KeySource.Discover)) } }
        else -> error("unknown mode $mode")
    }
    val discard = if (warm == null) 0 else 1
    val times = (1..rounds + discard).map { val t0 = System.nanoTime(); step(); (System.nanoTime() - t0) / 1e6 }.drop(discard).sorted()
    println("""{"fixture": "golden-happy", "mode": "$mode", "rounds": $rounds, "median_ms": ${"%.1f".format(times[rounds / 2])}, "min_ms": ${"%.1f".format(times[0])}, "document_bytes": ${inputs.document.size}}""")
}

private fun benchSigstore(rounds: Int) {
    val vectors = File("../../conformance/vectors/sigstore")
    val per = mutableListOf<String>()
    for (file in listOf("synthetic", "tinfoil", "upstream")) {
        for (fx in Json.parseToJsonElement(vectors.resolve("$file.json").readText()).jsonArray.map { it.jsonObject }) {
            if (fx["expect"]!!.jsonObject["outcome"]!!.jsonPrimitive.content != "ok") continue
            val i = fx["inputs"]!!.jsonObject
            val raw = i["trusted_root_ref"]?.let { vectors.resolve("roots/${it.jsonPrimitive.content}.json").readBytes() } ?: Base64.getDecoder().decode(i["trusted_root_json"]!!.jsonPrimitive.content)
            val root = loadTrustedRoot(raw)
            val bundle = Base64.getDecoder().decode(i["bundle_json"]!!.jsonPrimitive.content)
            val policy = fixturePolicy(i["policy"]!!.jsonObject)
            val artifact = SigstoreArtifact(digest = hex(i["digest_hex"]!!.jsonPrimitive.content))
            val times = (1..rounds).map { val t0 = System.nanoTime(); verifyWithRoot(bundle, root, policy, artifact); (System.nanoTime() - t0) / 1e6 }.sorted()
            per += "\"${fx["id"]!!.jsonPrimitive.content}\": ${"%.2f".format(times[rounds / 2])}"
        }
    }
    println("""{"rounds": $rounds, "handle": true, "per_fixture": {${per.joinToString(", ")}}}""")
}
