// Times verifyAttestation over the golden document (golden-happy: SEV-SNP, two AMD
// RSA-PSS links and the CRL) for N rounds in one JVM and prints the median as one JSON line.
//
// With -Pbench=sigstore: verifyWithRoot over every accepting Sigstore fixture, the root loaded once per
// fixture, printing the per-fixture medians (conformance/tools/bench_ports.py reads both).
//
//     cd ports/kotlin && ./gradlew -q -PnoAndroid bench [-Prounds=5] [-Pbench=sigstore]
package sh.tinfoil.ehbp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.util.Base64

fun main(args: Array<String>) {
    val rounds = args.firstOrNull()?.toInt() ?: 5
    if (args.getOrNull(1) == "sigstore") return benchSigstore(rounds)
    val inputs = GoldenFixtures.inputs("golden-happy")
    val times = (1..rounds).map { val t0 = System.nanoTime(); inputs.verify(); (System.nanoTime() - t0) / 1e6 }.sorted()
    println("""{"fixture": "golden-happy", "rounds": $rounds, "median_ms": ${"%.1f".format(times[rounds / 2])}, "min_ms": ${"%.1f".format(times[0])}, "document_bytes": ${inputs.document.size}}""")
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
