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
| artifact | `bundle` | size KiB | what the port ships, built by `bench_ports.py`: JS the browser bundle of `npm run build:browser` (minified by esbuild there) gzipped; Python the wheel (`python -m build`, else the generated package on disk, the note says which); Go the conformance adapter binary stripped (`-ldflags=-s -w`); Rust the conformance adapter binary, stripped by its size profile; Kotlin the jar; Swift the macOS slice of `EHBPCore.xcframework`, stripped by `build-core.sh` |

### Peak RSS is mostly headroom

The `upload-128MiB` peak RSS of Kotlin and JavaScript is not what the port
holds. Measured by hand on 2026-12-06 (the laptop below, one process per
fixture, the adapter's own JVM and Node flags; Go, Rust and Swift report their
live set because their runtimes return memory as they go):

| Port | peak RSS, 128 MiB | live heap during the upload | the rest |
| --- | --- | --- | --- |
| kotlin | 150 MiB (148 at 16 MiB, 110 at 1 MiB) | 9 MiB after every young collection (`-Xlog:gc*`: `78M->9M(247M)`); the class histogram holds 5 MiB of `byte[]` and no `Byte[]` | 55 MiB is the JVM with the adapter's classes and no upload; the young generation of the serial 256 MiB heap (`-Xmx256m` in `conformance/adapters/kotlin/build.gradle.kts`) fills to 78 MiB between collections. `-Xmx64m` gives 95 MiB, `-Xmx32m` 75, `-Xmx16m` fails. The cap is adapter configuration; a library consumer's JVM sizes its own heap |
| js | 118 to 131 MiB (110 at 16 MiB, 80 at 1 MiB) | 15 MiB used of a 20 MiB V8 heap, 13 to 32 MiB of ArrayBuffers in flight (the fetch stack's socket buffers and the chunk queue) | a bare `node` peaks at 37 MiB while it starts, 55 once the port is imported and compiled; RSS during the upload is a steady 75 MiB, and the high-water mark above it is the young generation's semi-spaces, which V8 commits and releases between samples (`--max-semi-space-size=1` gives 90 MiB) |

Neither port boxes bytes. Kotlin's `DafnySequence.fromBytes` and `toByteArray`
keep a `byte[]`-backed sequence through the runtime's concatenation and slice
(`Array.newArray` under `TypeDescriptor.BYTE`); JavaScript's `_dafny.Bytes` is
a `Uint8Array` whose slices are views (`build/patch-runtime.py`). Size a client
by the live heap column, not the RSS row.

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
| go | sigstore | tinfoil-001-happy-path-snp-tdx-multiplatform | median | 2.22 | ms | sigstore-go through tinfoil-go origin/main f7cfa26, root parsed once, in process (2026-12-04, load 8) |
| go | sigstore | upstream-happy-path-intoto-in-dsse-v3 | median | 2.25 | ms | sigstore-go through tinfoil-go, same run |
| rust | sigstore | tinfoil-001-happy-path-snp-tdx-multiplatform | median | 3.53 | ms | tinfoil-rs a2cc5da `--release`, in process (2026-12-04, load 7.5) |
| rust | sigstore | upstream-happy-path-intoto-in-dsse-v3 | median | 3.54 | ms | tinfoil-rs, same run |
| kotlin | sigstore | tinfoil-001-happy-path-snp-tdx-multiplatform | median | 2.22 | ms | the Go binary the SDK ships (TinfoilGo.aar); the Go number, not timed through the binary |
| kotlin | sigstore | upstream-happy-path-intoto-in-dsse-v3 | median | 2.25 | ms | the Go binary the SDK ships; the Go number |
| swift | sigstore | tinfoil-001-happy-path-snp-tdx-multiplatform | median | 2.22 | ms | the Go binary the SDK ships (Tinfoil.xcframework); the Go number, not timed through the binary |
| swift | sigstore | upstream-happy-path-intoto-in-dsse-v3 | median | 2.25 | ms | the Go binary the SDK ships; the Go number |
| js | verifier | golden-happy | median | 8.5 | ms | tinfoil-js |
| python | verifier | golden-happy | median | 13.7 | ms | tinfoil-python |
| go | verifier | golden-happy | median | 5.3 | ms | tinfoil-go origin/main f7cfa26 verify-only, in process, 20 rounds (2026-12-04, load 8) |
| rust | verifier | golden-happy | median | 14.7 | ms | tinfoil-rs a2cc5da `--release`, in process (2026-12-04, load 7.5) |
| kotlin | verifier | golden-happy | median | 5.3 | ms | the Go binary the SDK ships; the Go number, not timed through the binary |
| swift | verifier | golden-happy | median | 5.3 | ms | the Go binary the SDK ships; the Go number, not timed through the binary |

## The Dafny ports, as last measured by hand

The same laptop, the same day; the site carries the live CI numbers. Verifier
`golden-happy`: JS 62 ms, Python 355 ms, Go 183 ms, Kotlin 268 ms cold and 121
best, Rust 117 ms, Swift 0.11 s whole process. Sigstore with the root handle:
JS 16.5 to 20 ms, Python 70 to 81 ms per bundle. The gap to the hand-written
SDKs is the price of the translated core: boxed sequences and big integers in
the Dafny runtimes, and the trait call per native operation. The EHBP upload
numbers sit within a few percent of the hand-written clients, because the bytes
go through the native HTTP file and the core only decides.

## Artifact size

Size is measured on what ships, stripped: a linked binary, never an rlib (an
rlib carries bitcode and metadata the linker drops). The Rust crates build with
a size profile (`ports/rust/Cargo.toml`, `ports/rust/ffi/Cargo.toml`: `opt-level
= "s"`, fat LTO, one codegen unit, symbols stripped; the FFI keeps `panic =
"unwind"` so a panic becomes an error at the Swift boundary). Cargo reads only
the root manifest's profile, so the conformance adapter and any binary that
depends on `tinfoil-ehbp` set the same profile themselves. `build-core.sh` runs
`strip -S -x` over every xcframework slice. Measured on 2026-12-05, bytes,
before and after the profile:

| Artifact | Before | After |
| --- | --- | --- |
| Rust conformance adapter, stripped, macOS arm64 | 9 380 472 | 5 660 808 |
| Rust conformance adapter, stripped, Linux x86_64 | 10 692 568 | 6 175 824 |
| a binary calling `verify_attestation` and `verify_bundle` once, stripped, macOS arm64 | 4 869 264 | 2 967 736 |
| the same binary, Linux x86_64 | 4 474 824 | 2 912 472 |
| `EHBPCore.xcframework`, macOS arm64 slice | 27 408 624 | 6 359 736 |
| a Swift executable over the EHBP package, `-c release`, stripped, macOS arm64 | 4 719 888 | 3 448 768 |
| `libehbp_ffi.a`, Linux x86_64, as cargo writes it | 37 214 674 | 15 792 216 |

The generated core is two thirds of the text of a linked binary (`cargo bloat
--crates`: 2.3 MiB of 3.5 MiB before the profile); `num-bigint` and the Dafny
integer are 200 KiB, the `Sequence` monomorphizations 570 KiB. The verifier
bench is unchanged under the profile: back to back on the same laptop, 48 to
51 ms with it, 51 to 55 ms without (fat LTO inlines the runtime into the core
and pays for `opt-level = "s"`). `opt-level = "z"` saved another ten percent
of bytes at 83 ms and was not kept.
