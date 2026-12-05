# Benchmarks

Two sets of numbers. The Dafny ports are measured in CI on every run:
`conformance/tools/bench_ports.py --lang <l>` writes `conformance/bench/<l>.json`
(schema `conformance/schema/bench.schema.json`), the `site` job renders them on
each port page (the tiles and the full table) and on the home page (one row per
language, then the per-core charts). The hand-written Tinfoil SDKs are the
static reference below, measured once by hand. The site shows both, and the ratio.
`bench_ports.py` starts the Go oracle itself (`bench.py`'s `start_oracle`, a
`go build` of `ports/go/internal/conformance/oracle`), so every port job needs Go.

## What is measured

| Core | Workload | Metric | Dafny port, how |
| --- | --- | --- | --- |
| verifier | `golden-happy` | median ms | `verify_attestation` over the golden document (SEV-SNP, two AMD RSA-PSS links and the CRL), N rounds in one process: `ports/js/scripts/bench-verifier.mjs`, `ports/python/scripts/bench_verifier.py`, Go `BenchmarkGoldenHappy` (`go test -bench`, a mean), Kotlin `./gradlew -PnoAndroid bench`, Rust `cargo run --release --example bench_verifier`; Swift times the conformance adapter, one process per call |
| sigstore | `accepting bundles` | median of the per-bundle medians, ms | `verify_with_root` over every accepting fixture of `conformance/vectors/sigstore`, the trusted root loaded once per fixture: `ports/js/scripts/bench-sigstore.mjs --handle`, `ports/python/scripts/bench_sigstore.py`, Go `BenchmarkAccepting`, Kotlin `bench -Pbench=sigstore`, Rust `bench_sigstore`; Swift as above, the root passed as bytes |
| sigstore | `tinfoil-001-happy-path-snp-tdx-multiplatform`, `upstream-happy-path-intoto-in-dsse-v3` | median ms | the same run, the two named bundles |
| ehbp | `exchange-1KiB` | median ms | one encrypted 1 KiB POST to the oracle's `/s/echo` and its decrypted reply on a warm client, in process, the first round discarded, 50 rounds: the verifier scripts above with `--mode exchange` (Rust: `bench_verifier -- 50 exchange`, Kotlin `-Pbench=exchange`, Go `BenchmarkExchange`), Swift the `ehbp-bench` target of `conformance/adapters/swift` |
| ehbp | `full-flow` | median ms | the verifier over `golden-happy`, then a new client (key discovery) and one exchange as above: the client's connection-setup cost, 20 rounds, `--mode full` (`BenchmarkFullFlow`, `-Pbench=full`, `ehbp-bench full`) |
| ehbp | `echo-64KiB` | median ms | `conformance/tools/bench.py`: the conformance adapter against the Go oracle, one process per request |
| ehbp | `upload-16MiB`, `upload-128MiB` | MiB/s and peak RSS MiB | `bench.py`, the `large_body` operation (`digest` scenario) |
| artifact | `bundle` | size KiB | what the port ships, built by `bench_ports.py`: JS the browser bundle of `npm run build:browser` (minified by esbuild there) gzipped; Python the wheel (`python -m build`, else the generated package on disk, the note says which); Go the conformance adapter binary stripped (`-ldflags=-s -w`); Rust the release rlibs of `tinfoil-ehbp` and the generated crate; Kotlin the jar; Swift the macOS slice of `EHBPCore.xcframework` |

CI runners are shared machines. Compare the ratio to the reference, not the ms
between two runs. Each JSON records the runner's OS, core count and load.

## The hand-written SDKs

Measured on 2026-12-04 on an Apple M-series laptop, load about 2 to 3. EHBP:
each SDK's own client against the same Go oracle, one upload of 128 MiB and
the median of twenty 64 KiB echoes. Sigstore: the library the SDK uses, the
root parsed once, the median of the per-bundle medians over the accepting
fixtures. Verifier: the SDK's attestation verifier over the golden document.
Kotlin and Swift ship the Go verifier binary, so their Sigstore and verifier
rows are Go's. The `echo-64KiB` rows are process-level numbers (the SDK's client
started per request); the in-process `exchange-1KiB` and `full-flow` rows of the
hand-written SDKs are pending. `pending` rows are measured later; the site shows
no ratio for them. `build.py` reads this table by the header below; keep the
column order.

| Port | Core | Workload | Metric | Value | Unit | Measured with |
| --- | --- | --- | --- | --- | --- | --- |
| go | ehbp | upload-128MiB | throughput | 548 | MiB/s | tinfoil-go client, the same oracle |
| python | ehbp | upload-128MiB | throughput | 313 | MiB/s | tinfoil-python client |
| js | ehbp | upload-128MiB | throughput | 253 | MiB/s | tinfoil-js client (Node) |
| rust | ehbp | upload-128MiB | throughput | 742 | MiB/s | tinfoil-rs against the old oracle, not like-for-like |
| swift | ehbp | upload-128MiB | throughput | 295 | MiB/s | tinfoil-swift client |
| kotlin | ehbp | upload-128MiB | throughput | 44 | MiB/s | tinfoil-kotlin client |
| go | ehbp | echo-64KiB | median | 12.0 | ms | tinfoil-go client |
| python | ehbp | echo-64KiB | median | 193 | ms | tinfoil-python client |
| js | ehbp | echo-64KiB | median | 299 | ms | tinfoil-js client (Node) |
| rust | ehbp | echo-64KiB | median | 10.3 | ms | tinfoil-rs, old oracle |
| swift | ehbp | echo-64KiB | median | 119 | ms | tinfoil-swift client |
| kotlin | ehbp | echo-64KiB | median | 481 | ms | tinfoil-kotlin client |
| go | ehbp | exchange-1KiB | median | pending | ms | tinfoil-go client |
| python | ehbp | exchange-1KiB | median | 0.8 | ms | tinfoil-python's hand-written `tinfoil-ehbp` 0.4.2 client, warm, in process (2026-12-05, load 8) |
| js | ehbp | exchange-1KiB | median | pending | ms | tinfoil-js client (Node) |
| rust | ehbp | exchange-1KiB | median | pending | ms | tinfoil-rs |
| swift | ehbp | exchange-1KiB | median | pending | ms | tinfoil-swift client |
| kotlin | ehbp | exchange-1KiB | median | pending | ms | tinfoil-kotlin client |
| go | ehbp | full-flow | median | pending | ms | tinfoil-go |
| python | ehbp | full-flow | median | pending | ms | tinfoil-python |
| js | ehbp | full-flow | median | pending | ms | tinfoil-js (Node) |
| rust | ehbp | full-flow | median | pending | ms | tinfoil-rs |
| swift | ehbp | full-flow | median | pending | ms | tinfoil-swift |
| kotlin | ehbp | full-flow | median | pending | ms | tinfoil-kotlin |
| js | sigstore | tinfoil-001-happy-path-snp-tdx-multiplatform | median | 4.71 | ms | sigstore-browser |
| js | sigstore | upstream-happy-path-intoto-in-dsse-v3 | median | 4.30 | ms | sigstore-browser |
| python | sigstore | tinfoil-001-happy-path-snp-tdx-multiplatform | median | 1.25 | ms | sigstore-python |
| python | sigstore | upstream-happy-path-intoto-in-dsse-v3 | median | 1.24 | ms | sigstore-python |
| go | sigstore | tinfoil-001-happy-path-snp-tdx-multiplatform | median | pending | ms | sigstore-go |
| go | sigstore | upstream-happy-path-intoto-in-dsse-v3 | median | pending | ms | sigstore-go |
| rust | sigstore | tinfoil-001-happy-path-snp-tdx-multiplatform | median | pending | ms | tinfoil-rs |
| rust | sigstore | upstream-happy-path-intoto-in-dsse-v3 | median | pending | ms | tinfoil-rs |
| kotlin | sigstore | tinfoil-001-happy-path-snp-tdx-multiplatform | median | pending | ms | the Go binary the SDK ships |
| kotlin | sigstore | upstream-happy-path-intoto-in-dsse-v3 | median | pending | ms | the Go binary the SDK ships |
| swift | sigstore | tinfoil-001-happy-path-snp-tdx-multiplatform | median | pending | ms | the Go binary the SDK ships |
| swift | sigstore | upstream-happy-path-intoto-in-dsse-v3 | median | pending | ms | the Go binary the SDK ships |
| js | verifier | golden-happy | median | 8.5 | ms | tinfoil-js |
| python | verifier | golden-happy | median | 13.7 | ms | tinfoil-python |
| go | verifier | golden-happy | median | pending | ms | tinfoil-go |
| rust | verifier | golden-happy | median | pending | ms | tinfoil-rs |
| kotlin | verifier | golden-happy | median | pending | ms | the Go binary the SDK ships |
| swift | verifier | golden-happy | median | pending | ms | the Go binary the SDK ships |

## The Dafny ports, as last measured by hand

The same laptop, the same day; the site carries the live CI numbers. Verifier
`golden-happy`: JS 62 ms, Python 355 ms, Go 183 ms, Kotlin 268 ms cold and 121
best, Rust 117 ms, Swift 0.11 s whole process. Sigstore with the root handle:
JS 16.5 to 20 ms, Python 70 to 81 ms per bundle. The gap to the hand-written
SDKs is the price of the translated core: boxed sequences and big integers in
the Dafny runtimes, and the trait call per native operation. The EHBP upload
numbers sit within a few percent of the hand-written clients, because the bytes
go through the native HTTP file and the core only decides.
