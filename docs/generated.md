# Generated code

The rule: derived from a machine-readable source, generated; otherwise committed code with a check.
Two generators feed the tree.

| Generator | Output | Section |
| --- | --- | --- |
| the Dafny compiler | the bundles under `ports/<lang>/generated/` | 2 |
| `conformance/tools/gen.py` | the error and protocol files, the `core` accessor regions, the FFI coders and the JavaScript bundle typings, rendered from the Dafny declarations | 1 |

Nothing under `ports/<lang>/generated/` is edited by hand. A reviewer does not read it.
Nothing generated is committed. CI generates everything (section 4).

## 1. What `gen.py` renders

The rule: derived from a machine-readable source, generated; otherwise committed code with a check.
One entry point: `python3 conformance/tools/gen.py [--check] [target ...]`.
`all` is the default. Exit 1 on drift with `--check`, 2 on an unknown target.
One package, `conformance/tools/gen/`, with a module per target.
The `conformance/tools/gen_<target>.py` scripts forward to it.

Nothing per-language lives in a target module. A language is two things.

| Piece | Where | Note |
| --- | --- | --- |
| one profile | `gen/profiles/<lang>.py` | short spellings with `$name` holes |
| one Jinja template per target | `gen/templates/<lang>/<target>.<ext>.j2` | rendered with `trim_blocks`, `lstrip_blocks` and `keep_trailing_newline` (`gen/__init__.py`) |

A region inside a hand-written file is `<comment> <name>:begin (<note>)` .. `<comment> <name>:end`.
It is replaced whole (`gen/markers.py`). A whole file carries a "do not edit" header.

| Target | Source | Output | Languages (`LANGS`) | Profile keys (`PROFILE_KEYS`) |
| --- | --- | --- | --- | --- |
| `errors` | `CodeString` and the typed `const` block of `ehbp/core.dfy` (`gen/dafny_decls.py`) | the whole `errors` and `protocol` files (templates `errors`, `protocol`; Rust through `rustfmt`): the error type, one class or case per code, and the mapping from the core's `CodeString` (`code`, `error`, `unwrap`) | all six | `files`, `error_native` |
| `core` | `ACCESSOR` in `gen/core.py`: the ops of `OPS` (`gen/ffi.py`) that take and return bytes and strings (`ParseConfig`, `MarshalConfig`, `CheckPublicKey`, `NonceFor`, `EncodeHex`, `DecodeHex`, `FormatToken`) plus `ParseToken` (parse and `ValidateTokenFields` in one call, returning the native token type); the profile's `core` section | the `core` region of the accessor file; Swift's is every op of `OPS` over the ABI | all six | `files`, `comment`, `end_gap`, `region_indent`, `casing`, `types`, `core` |
| `ffi` | `ROOTS`, `OPS` and `METHODS` in `gen/ffi.py` over the datatypes of the EHBP files (`SOURCES`) and of the two cores (`CORES`: `sigstore/core.dfy`, `verifier/core.dfy`, each parsed on its own and its names prefixed by the module, `SigstoreVerified`, `VerifierOutcome`) | the `ffi` region of `ports/rust/ffi/src/lib.rs` (the coders, the `call` and `method` op tables, the round-trip test) and `ports/swift/Sources/EHBP/Core.swift` (the types, public for the two cores, and their coders) | rust, swift | `files`, `ffi_ty`, `ffi_name`, `ffi_enc`, `ffi_dec`, `ffi_coder` |
| `bundle` | the roots `prune.ENTRY` and `ffi.OPS` over the modules of `build/program.dfy` (`MODULES` in `gen/bundle.py`), and every datatype their signatures reach field by field | the `bundle` region of `ports/js/src/bundle.ts`: per module the reachable datatypes (`is_<Ctor>`, `dtor_<field>`, a `create_<Ctor>` companion) and the `__default` members (a `method` with a trait parameter is a `Promise`: the asyncify pass); Sigstore and Verifier names carry the module as a prefix; the runtime's own shapes stay hand-written around the region | js | `files`, `comment` |

The parsers:

| Parser | Reads | Checks |
| --- | --- | --- |
| `gen/dafny_decls.py` | declaration lines only: datatypes with constructor and field order, aliases, newtypes, traits, function and method signatures (a method's `returns` as its result, ghost parameters dropped), typed consts and untyped literal ones, the `CodeString` table; `ghost` marks what the compiler leaves out | every `OPS` entry exists in the core with the listed module and arity; every `bundle` root is a function, const or datatype of its module |
| `gen/operations_md.py` | the first two columns of the operations table (`same as X` inherits) | feeds `check.py operations` |

Committed code, checked:

| Code | Where described |
| --- | --- |
| the native files | [ports.md](ports.md) section 1; the loop is `Run` in the core, ports.md section 2 |
| the shims | ports.md section 3 |
| the adapters | section 3 |
| the accessor file's exchange helpers and native token type | – |
| the ABI's primitive coders and six entry points | – |
| Go's server operations and RSS probe | – |

Gates: `python3 conformance/tools/check.py [section ...]` runs these sections.

| Section | Note |
| --- | --- |
| `layout` | |
| `bindings` | |
| `budgets` | |
| `actions` | |
| `operations` | |
| `api` | |
| `generated` | the `--check` of `errors`, `core`, `ffi` and `bundle` |
| `docs` | |
| `rules` | |
| `dead` | section 5 |

The generator tests run with `conformance/.venv/bin/python -m pytest conformance/tools/tests -q`.

| Test file |
| --- |
| `test_cli.py` |
| `test_dafny_decls.py` |
| `test_golden.py` |
| `test_markers.py` |
| `test_operations_md.py` |
| `test_profiles.py` |
| `test_docs.py` |
| `test_spec_rules.py` |
| `test_prune.py` |

They render every target into a temporary tree and compare it with the committed one.
They check rendering is idempotent. They name a profile key or template a target lacks.
They run the `docs` and `rules` sections.

## 2. The Dafny bundles in `ports/<lang>/generated/`

Two scripts write the bundles. Both run from any directory: they cd to the repository root.

| Script | Translates | Target | Output | Modules |
| --- | --- | --- | --- | --- |
| `build/generate.sh` | `ehbp/core.dfy` with its runtime | Go | `ports/go/generated/<pkg>` | `EHBP`, `Kit_Bytes`, `Kit_Hex`, `Std_Wrappers`, `Std_BoundedInts`, `dafny`, `System_` |
| `build/generate-events.sh` | `ehbp/server.dfy` | Go | `ports/go/generated/<pkg>` | `EHBPEvents`, `EHBPServer`, `Kit_Utf8`, `Kit_Json`, `Kit_Hkdf`, `Std_Math`, `Std_Relations`, `Std_Collections_Seq`; imports the same `EHBP`, `Kit_Bytes`, `Kit_Hex` and runtime |
| `build/generate-events.sh` | `verifier/core.dfy` (which includes `sigstore/core.dfy`) | Go | `ports/go/generated/<pkg>` | `Sigstore`, `Verifier`, `Kit_Base64`, `Kit_Utf8Strict`, `Kit_Jcs`, `Kit_Der`, `Kit_Merkle`, `Kit_Time`, `Kit_Pattern`; imports the modules above and the runtime |
| `build/generate-events.sh` | `build/program.dfy`: `ehbp/events.dfy` (client only), `sigstore/core.dfy`, `verifier/core.dfy` and `shared/native.dfy` | JavaScript | `ports/js/generated/ehbp.js` | one program: `EHBP`, `EHBPEvents`, `Sigstore`, `Verifier`, `Native` and the kit and Std modules they include; no server, no tests. The EHBP modules are the same as alone; Sigstore adds about 470 KB raw (283 KB to 751 KB) |
| `build/generate-events.sh` | `build/program.dfy`, as JavaScript | Python | `ports/python/generated/` | one module per Dafny module: `EHBP`, `EHBPEvents`, `Sigstore`, `Verifier` and the kit and Std modules they include |
| `build/generate-events.sh` | `build/program.dfy`, as JavaScript, with `--enforce-determinism --rust-sync` | Rust | `ports/rust/generated/` (crate `ehbp-events-core`, 2.9 MB of source) | one crate, one module per Dafny module: `EHBP`, `EHBPEvents`, `Sigstore`, `Verifier`, `Kit`, `Std` |
| `build/generate-events.sh` | `build/program.dfy`, as JavaScript | Java | `ports/kotlin/generated/` | one directory per Dafny module: `EHBP`, `EHBPEvents`, `Sigstore`, `Verifier` and the kit and Std modules they include. The Java backend renames a datatype field that starts with `module` (`Verifier.TcbInfo`) in its definition but not at its uses; the script renames the uses back |

Every bundle carries the Sigstore and verifier cores (Swift links the Rust
crate through `ports/rust/ffi`). Two things the Rust backend needed: the
runtime's `small-int` feature is off (`DafnyInt` is a big integer; the
Sigstore core's curve-point check and the verifier's DER integers exceed 64
bits), and `Kit.Utf8Strict` casts its code point through `int` before `char`
(`shared/kit/Utf8Strict.dfy`, marked `shortcut:`): the backend emits `cp as
char` for a `uint32`, which is not Rust. The crate builds in about 45 s
(debug, with the runtime) to a 65 MB debug rlib, 12 MB in release.

Both scripts then run `build/patch-runtime.py`. It patches whichever bundles exist.
It rewrites one verbatim anchor per patch. It fails when an anchor is in neither its original nor its patched form.

| Patched file | Patch |
| --- | --- |
| `ports/js/generated/ehbp.js` | `require('bignumber.js')` replaced by `build/bigint-shim.js` inlined (the same BigNumber API: an integer is a native number below 2^53 and a `bigint` beyond, no dependency; `node build/bigint-shim.test.mjs` is its self-test, run by `npm test`); a `seq<uint8>` built from native bytes is `_dafny.Bytes`, a `Uint8Array` whose slices are views and whose concatenations stay bytes; no array spread anywhere (`Seq.Concat`, `Seq.UnicodeFromString`, `Seq#slice` loop, the generated `Seq.of(...a.slice())` becomes `Seq.from`), so a 200,000-element sequence passes; `asyncify`: every static member of the `Sigstore`, `Verifier` and `EHBPEvents` modules that reaches a trait method (`Sha256` .. `VerifyRsaPssSha384`; EHBP's `X25519` .. `ClearToken`), directly or through another member (`Run`, `Perform*`), becomes `static async` and each call site of one (the `_outN = X(...)` statements Dafny emits for method calls) gets `await`, so the trait object is WebCrypto; the pass computes the set backward from the trait calls, prints its size, and fails when a call of an async member is left unawaited (an expression, a function, another module) or an `await` lands outside an async member; `Step`, `EHBP` and the kit stay synchronous |
| `ports/python/generated/_dafny/__init__.py` | a `seq<uint8>` built from `bytes` stays `bytes`; an `int` index on a sequence over a `list` or `bytes` store returns the element without the runtime's `isinstance` chain (the cores' `s[i]`, half a million reads per verifier run); a slice of a `list` store is the list's own slice (a C copy; the runtime's lazy `Slice` is a Python generator per element when read); a one-dimensional array is the Python list itself, so `a[i]` and `a[i] := v` stay in C (a multi-dimensional one keeps the runtime's nested lists; arrays compare by reference) |
| `ports/go/generated/dafny/dafny.go` and `ports/go/generated/dafny/dafnyFromDafny.go` | a `[]byte`-backed `GoByteArray` |

What each patch buys, construct by construct, is measured in [constructs.md](constructs.md) (`shared/bench/constructs.dfy`, timed by `conformance/tools/bench_constructs.py`).

`python3 build/patch-runtime.py --native-codecs` (experimental, off by default, run after the generate scripts) replaces the compiled bodies of the kit's codecs with the platform's: `Kit.Utf8Strict.DecodeStrict`/`Encode`, `Kit.Base64.DecodeStrict`/`Encode` and `Kit.Hex.DecodeHex`/`EncodeHex` in JavaScript, Python and Go, plus the scanners `Kit.Json.LiteralEnd`/`SkipWs` and `Sigstore.AsciiBytes`/`Lines` in JavaScript and Python (a regex over a native string memoized on the sequence; Rust and Java are not substituted).
Each translation stays in the bundle as `<Name>__dafny`, and the cross-checks (`conformance/tools/tests/test_native_codecs.py`, `ports/js/src/test/native-codecs.test.ts`, `go test -tags nativecodecs ./internal/nativecodecs/` in `ports/go`) run both on every string and byte sequence of the fixtures plus adversarial inputs; the fixture runners take the same flag.
A substituted function is no longer the verified code: what runs is the platform's codec, trusted to implement Unicode table 3-7, RFC 4648 canonical form and hex as the Dafny function does.

The SDKs import the bundles as-is. How each port finds its bundle:

| Port | Bundle | How it is wired |
| --- | --- | --- |
| Go | `ports/go/generated/<pkg>` | one import root, `github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/<pkg>`, inside the Go module `github.com/lsd-cat/tinfoil-sdk-core/ports/go`; no replace directive is needed |
| JavaScript | `ports/js/generated/ehbp.js` | copied into the gitignored src/gen and dist/*/gen directories of `ports/js/` by `ports/js/scripts/copy-core.js` |
| Python | `ports/python/generated/` | imported through `ports/python/src/ehbp/_gen/__init__.py`; copied into wheels by the `force-include` of `ports/python/pyproject.toml` |
| Rust | `ports/rust/generated/` | the path dependency `generated` of `ports/rust/Cargo.toml` and `../generated` of `ports/rust/ffi/Cargo.toml` (both named `ehbp-core`, package `ehbp-events-core`) |
| Kotlin | `ports/kotlin/generated/` | a `srcDir` of `ports/kotlin/build.gradle.kts`; JitPack builds it from the tag (`jitpack.yml`) |
| Swift | `ports/rust/generated/` | linked through `ports/rust/ffi` ([swift-ffi.md](swift-ffi.md)) |

Nothing generated is committed: `.gitignore` has `ports/*/generated/`.
`.gitattributes` marks `generated/**` `linguist-generated`.
After a checkout run `./build/generate.sh && ./build/generate-events.sh`. Then each port builds with one command.

| Port | Build |
| --- | --- |
| Go | `cd ports/go && go build ./...` |
| JavaScript | `cd ports/js && npm ci && npm run build` |
| Python | `pip install -e ports/python` |
| Rust | `cd ports/rust && cargo build` |
| Kotlin | `cd ports/kotlin && ./gradlew -PnoAndroid assemble` |
| Swift | `./ports/swift/build-core.sh && swift build` |

Besides the three performance patches and `asyncify`, `build/patch-runtime.py` redacts the printers of every secret-bearing constructor.
Every backend generates a string rendering for each datatype.

| Backend | Printer |
| --- | --- |
| Go | `String` |
| JS | `toString` |
| Python | `__dafnystr__` and `__repr__` |
| Rust | `Debug` and `DafnyPrint` |
| Java | `toString` |

The patch step (`SECRET_TYPES` in `build/patch-runtime.py`) rewrites the generated printer of every constructor that holds key material.
The replacement prints `<Module>.<Datatype>.<Ctor>(<redacted>)`.

| Module | Redacted constructors |
| --- | --- |
| `EHBP` | `Token` |
| `EHBPEvents` | the `Event` results `RandomResult`, `X25519Result`, `HmacResult`; the `Action`s `PublishToken`, `X25519`, `HmacSha256`, `AeadSeal`, `AeadOpen`; `Ctx`, `Hpke.HEnc`, `Hpke.HSchedule` and `Response.AwaitKeys` |
| `Kit.Hkdf` | both `Job` constructors and `JobOut.Output` |
| `EHBPServer` | the same crypto events and actions, `Phase.Deriving` and `SState` |

Containers (`State`, `SessionStore`, `HpkeOut`, the `Response` body phases) print those fields through the constructor's own printer.
So logging any core value cannot expose a secret. Equality and hashing are unchanged.

## 3. The adapters

The adapters are committed code (`ADAPTERS` in `check.py`). They are the same program per language, one dispatch over the operation name.

| Language | Adapter |
| --- | --- |
| go | `ports/go/internal/conformance/adapter` (inside the Go module, as it imports `ports/go/internal/native`) |
| python | `conformance/adapters/python` |
| js | `conformance/adapters/js` |
| rust | `conformance/adapters/rust` |
| kotlin | `conformance/adapters/kotlin` |
| swift | `conformance/adapters/swift` |

Every operation of the table in `docs/conformance.md` is one of seven shapes.

| Shape | What it covers |
| --- | --- |
| pure | one core call, bytes out |
| decrypt | whole or streaming |
| exchange | body bytes, stream or pattern; the token read 500 ms after sending, one byte then close, the token once ended, the RSS probe |
| discover | |
| hardening | reserved header, cross-origin, credentials |
| selfcheck | |
| server | Go only: `decrypt_request`, `middleware_request`, `SERVER_OPS` |

`check.py operations` fails when an adapter's dispatch does not name an operation of the table.
An operation missing from the harness side fails the run.

What every adapter agrees on:

| Item | Value |
| --- | --- |
| the nonce header | |
| the reported header subset | `ehbp-response-nonce`, `content-length`, `transfer-encoding`, `content-type` |
| the probe path and cross-origin target | |
| the hold delay | 500 ms |
| the reserved-header and `Host` values | |
| the pattern block shift | |

Go adds `server.go` and `rss_*.go`.

`conformance/harness/run.py` builds the adapters it is asked for (`build_adapters`).

| Adapter | Build |
| --- | --- |
| go | `go build` inside `ports/go` |
| python | the conformance venv |
| js | `ports/js/dist` for Node |
| rust | `cargo build --release` |
| swift | `ports/swift/build-core.sh` then `swift build -c release` |
| kotlin | `./gradlew -PnoAndroid :adapter:installDist` |
| `js-chromium`, `js-firefox` | Playwright |

It starts the oracle (`ports/go/internal/conformance/oracle`) and runs the fixtures.
Flags: `--adapter <name>` (repeatable) and `--heavy`.
`conformance/tools/bench.py` times built adapters against the oracle.

## 4. CI

One workflow, `.github/workflows/ci.yml`, on push and pull_request. No secrets, no publishing.

| Job | Runs on | Needs | Does | Artifact |
| --- | --- | --- | --- | --- |
| `verify` | ubuntu | – | dotnet 8 + dafny 4.11.0: `dafny verify --verification-time-limit 120 shared/kit/*.dfy ehbp/*.dfy sigstore/*.dfy verifier/*.dfy shared/native.dfy`; `dafny test` of `ehbp/tests.dfy`, `shared/kit/tests.dfy`, `sigstore/tests.dfy` | – |
| `generate` | ubuntu | – | `build/generate.sh --no-verify`, `build/generate-events.sh --no-verify` (the runtime patches fail the job if an anchor is missing), `conformance/tools/gen.py --check` | `generated` (`ports/*/generated`) |
| `go` | ubuntu | generate | `go build ./...`, `go vet`, `go test -race ./...`, harness `--adapter go` | `go-module` (tarball of `ports/go` with generated code) |
| `js` | ubuntu | generate | `npm ci`, `npm test`, `npm run build:browser`, harness `--adapter js --adapter js-chromium` | `js-package` (`npm pack`) |
| `python` | ubuntu | generate | pytest `ports/python/tests`, harness `--adapter python`, `python -m build --wheel` | `python-wheel` |
| `rust` | ubuntu | generate | `cargo test` in `ports/rust` and `ports/rust/ffi`, `cargo build --release`, harness `--adapter rust` | `rust-crate` (the built rlib and the ffi staticlib) |
| `kotlin` | ubuntu | generate | `./gradlew -PnoAndroid test assemble`, two clean builds compared byte for byte (reproducible jar), the Android compile check, harness `--adapter kotlin` | `kotlin-jar` |
| `swift` | macos | generate | `ports/swift/build-core.sh`, `swift build`, `swift test`, harness `--adapter swift` | `swift-xcframework` |
| `check` | macos | generate | `conformance/tools/check.py`, `fixture_check.py`, `sigstore_run.py`, `sigstore_spec_check.py`, `verifier/spec_check.py`, `pytest conformance/tools/tests`, the harness cross-diff over all adapters (go, python, js, rust, swift, kotlin, js-chromium, js-firefox) | `conformance-report` |

Every port job also runs `conformance/tools/bench_ports.py` and uploads `bench-<lang>`; the `site` job (after `check`) builds `docs/site` with those results and deploys it to GitHub Pages on `main`. `zizmor.yml` lints the workflows.
The old workflows (test, conformance, release, reproducibility) are gone.

## 5. What the bundles leave out

Dafny translates every compiled declaration of an included file. So the bundles carry what the sources carry.
`conformance/tools/gen/prune.py` (`build/prune.py` forwards to it) cuts the sources into declarations.
It then follows the names each one references from the roots.

| Input | Files |
| --- | --- |
| sources | `ehbp/*.dfy, sigstore/*.dfy`, `shared/kit/*.dfy` and `shared/std/*.dfy` |
| roots | the C ABI ops and types (`OPS`, `ROOTS` in `gen/ffi.py`) plus `ENTRY` |

`ENTRY` is one list: the entry points and helpers the native files, shims and port tests call.

| `ENTRY` names |
| --- |
| `Step` |
| `Run` |
| `PerformCrypto` |
| `Initial` |
| `KeysOf` |
| `Push` |
| `HpkeStep` |
| .. |

`check.py dead` fails in two cases.

| Case | Detail |
| --- | --- |
| a compiled declaration is unreachable | a declaration of a kit module, `ehbp/core.dfy`, `ehbp/events.dfy` or `ehbp/server.dfy` is reachable neither from the roots nor from a `{:test}` method (`ehbp/tests.dfy`, `shared/kit/tests.dfy`) or `Main` |
| `shared/std/KEEP` is stale | `KEEP` is the Std closure of everything in `ehbp/*.dfy, sigstore/*.dfy` and `shared/kit/*.dfy`, proofs included (`build/prune.py --keep`) |

So a helper the tests alone need moves to `ehbp/tests.dfy`, as the reference SHA-256, HMAC and X25519 did.
One only a proof names becomes `ghost`.

`shared/std/sync.sh` copies the six Std files from the tag.
`build/prune.py --std` deletes every declaration outside `KEEP`, `export` sets included.
`shared/std/README.md` lists what stays.

A kit module only the Sigstore core includes (`Kit.Base64` .. `Kit.Pattern`) is translated into every bundle (`build/program.dfy`; `verifier/core.dfy` for Go).
Its declarations stay live through `shared/kit/tests.dfy`.
`build/prune.py` alone prints the reachability per file.
