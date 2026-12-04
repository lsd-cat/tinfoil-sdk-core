// Times verifyAttestation over the golden document (golden-happy: SEV-SNP, two AMD
// RSA-PSS links and the CRL) for N rounds in one JVM and prints the median as one JSON line.
//
//     cd ports/kotlin && ./gradlew -q -PnoAndroid bench [-Prounds=5]
package sh.tinfoil.ehbp

fun main(args: Array<String>) {
    val rounds = args.firstOrNull()?.toInt() ?: 5
    val inputs = GoldenFixtures.inputs("golden-happy")
    val times = (1..rounds).map { val t0 = System.nanoTime(); inputs.verify(); (System.nanoTime() - t0) / 1e6 }.sorted()
    println("""{"fixture": "golden-happy", "rounds": $rounds, "median_ms": ${"%.1f".format(times[rounds / 2])}, "min_ms": ${"%.1f".format(times[0])}, "document_bytes": ${inputs.document.size}}""")
}
