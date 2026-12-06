# The Swift SDK over the C ABI

Swift has no Dafny backend. Its core is the Rust bundle of
`build/program.dfy` (`ports/rust/generated`, the same crate the Rust SDK
links: the EHBP client, the Sigstore core and the verifier core) behind a
C ABI in `ports/rust/ffi` (`ehbp-ffi`, cdylib and staticlib), packaged as
`ports/swift/EHBPCore.xcframework` by `ports/swift/build-core.sh`.
The Swift native files (`ports/swift/Sources/EHBP/Native/`) have the layout of
[ports.md](ports.md) section 1 and reach the core through `Core.swift`: the
generated types and coders (`ffi` region), the hand-written `CoreState` whose
`run` is the core's `Run` over the three trait objects, the generated `Core`
enum of op wrappers (`core` region) and the hand-written `CoreHelpers` the
conformance adapter and the tests reach through `Client.core` (ports.md
section 3). The native object and the Http and Session objects are one C
callback with one tag table (below), so Swift writes no loop and no
dispatch: `Run` calls back for every trait method. The Sigstore and verifier
cores cross the same way: their JSON entry points and the stage runner are
`ehbp_method` over the same callback with a nil context, their outcome
datatypes are generated Swift types (public, the shims' surface), and
`Sigstore.swift` and `Verifier.swift` are the entry points.

## Functions

| Function | Contract |
| --- | --- |
| `EhbpState *ehbp_state_new(in, len)` | A core `State` from an encoded constructor (table below); NULL on malformed input. Opaque. |
| `void ehbp_state_free(state)` | Releases it. |
| `int32_t ehbp_run(state, event, len, callback, ctx, out, out_len)` | `Run(state, event)` over the three trait objects behind `callback`: replaces the state in place and returns the encoded `Option<Action>`, the outcome (`None` when the step emitted plaintext or closed the exchange). Blocks for as long as the callback does. |
| `int32_t ehbp_keys_of(state, out, out_len)` | `KeysOf(state)`: encoded `Option<(bytes, bytes)>`, the derived key and nonce base after `Done`. |
| `int32_t ehbp_self_check(callback, ctx, out, out_len)` | `SelfCheck` over the `Crypto` behind `callback` (`ctx` may be NULL: no other method is called): the encoded `seq<string>` of failed checks, empty on pass. |
| `int32_t ehbp_call(op, in, len, out, out_len)` | One pure core function by op number (`OPS` in `conformance/tools/gen/ffi.py`), encoded arguments in, encoded result out. |
| `void ehbp_free_buf(buf, len)` | Releases a buffer the core handed out. |
| `int32_t ehbp_method(op, in, len, callback, ctx, out, out_len)` | One trait-taking method of the Sigstore or verifier core by op number (`METHODS` in `gen/ffi.py`: 0 `Sigstore.VerifyJson(bundle, root, policyJson, artifact)`, 1 `Verifier.VerifyJson(document, nonce, trustJson, policyJson, now)`, 2 `Verifier.RunStage(stage, document, nonce, trustJson, policyJson, now)`) over the native object behind `callback` (tags 14 to 20 of the table below; `ctx` may be NULL): the arguments encoded in order (the JSON objects of [surface.md](surface.md) section 3 as bytes), the encoded `Result<Verified, SigFault>`, `Result<Outcome, VerFault>` or `Result<string, VerFault>` out. |
| `int32_t ehbp_sigstore_load_root(in, len, callback, ctx, root, out, out_len)` | `Sigstore.LoadRoot` over the trusted root bytes: `*root` is the opaque `EhbpRoot` and `out` the byte `0`, or `*root` is NULL and `out` is `1` then the encoded `SigFault`. |
| `void ehbp_sigstore_root_free(root)` | Releases a root. |
| `int32_t ehbp_sigstore_verify_with_root(root, in, len, callback, ctx, out, out_len)` | `Sigstore.VerifyJsonWithRoot`: `in` is bytes bundle, bytes policyJson, `ArtifactInput`; `out` as op 0 of `ehbp_method`. |
| `int32_t ehbp_verifier_load_trust(in, len, callback, ctx, trust, out, out_len)` | `Verifier.LoadTrust` over the trust JSON: `*trust` is the opaque `EhbpTrust` and `out` the byte `0`, or `*trust` is NULL and `out` is `1` then the encoded `VerFault`. |
| `void ehbp_verifier_trust_free(trust)` | Releases a trust. |
| `int32_t ehbp_verifier_verify_with_trust(trust, in, len, callback, ctx, out, out_len)` | `Verifier.VerifyWithTrust`: `in` is bytes document, bytes nonce, bytes policyJson, int now; `out` as op 1 of `ehbp_method`. |

Status: `0` ok, `1` malformed input, `2` unknown op, `-1` the core panicked
or the callback failed (never unwound into the caller). Every buffer written
to `out` is allocated by Rust and released once with `ehbp_free_buf`; inputs
are borrowed for the call.

Every entry point runs under `catch_unwind` (`guarded` in `lib.rs`). The
EHBP ones run on the caller's thread: the core parses JSON without deep
recursion, so a 512 KiB thread is enough, and the test
`deep_problem_body_runs_from_a_small_stack` runs a 50 000-deep problem body
from one. Swift calls `ehbp_run` off the cooperative pool (`blocking` in
`Native/Http.swift`), since its `Http` bindings block on the transport. The
Sigstore and verifier entry points run their core call on a thread with an
32 MiB stack (`big_stack`) and join it: the verifier's TDX path recurses past
512 KiB, which a Swift pool thread has.

### The callback (`ehbp_run`)

`int32_t callback(void *ctx, uint8_t method, const uint8_t *in, size_t len, uint8_t **out, size_t *out_len)`,
`EhbpCallback` in `ehbp.h`. `Bridge` in `lib.rs` implements the Native,
Http and Session traits over it: every method encodes its arguments in
trait declaration order with the coders below, calls back, and decodes the
result; `ctx` is the Swift `Http` of the exchange, or NULL from the Sigstore
and verifier entry points, whose methods (tags 14 to 20) carry no state. The result is written to `out` malloc'd by the
callback and released by Rust with `free`; a method without a result returns
an empty buffer. A status other than `0` fails the run (`-1`); a result the
Rust reader cannot decode is a codec bug and fails it the same way. The Swift
side is `callback` in `Native/Http.swift`, a `switch` over `Method`, the same table.

| Tag | Method | Arguments | Result |
| --- | --- | --- | --- |
| 0 | `X25519` | bytes scalar, bytes point | bytes |
| 1 | `HmacSha256` | bytes key, bytes data | bytes |
| 2 | `AeadSeal` | bytes key, bytes nonce, bytes plaintext | bytes |
| 3 | `AeadOpen` | bytes key, bytes nonce, bytes ciphertext | bool ok, bytes plaintext |
| 4 | `RandomBytes` | int length | bytes |
| 5 | `Send` | string verb, string url, Headers, bool hasBody | – |
| 6 | `ReadHead` | – | bool ok, int status, Headers, bool redirected |
| 7 | `Write` | bytes data, BodyEnd | – |
| 8 | `Read` | Stream | bool ok, bytes data, bool eof |
| 9 | `Close` | Stream | – |
| 10 | `EmitPlaintext` | bytes data | – |
| 11 | `BeginSession` | – | uint64 generation |
| 12 | `PublishToken` | uint64 generation, bytes exportedSecret, bytes requestEnc | – |
| 13 | `ClearToken` | uint64 generation | – |
| 14 | `Sha256` | bytes | bytes |
| 15 | `Sha384` | bytes | bytes |
| 16 | `VerifyEcdsa` | bytes spki, bytes digest, bytes sig | bool |
| 17 | `VerifyEd25519` | bytes spki, bytes msg, bytes sig | bool |
| 18 | `VerifyEcdsaSha256` | bytes spki, bytes msg, bytes sig | bool |
| 19 | `VerifyEcdsaSha384` | bytes spki, bytes msg, bytes sig | bool |
| 20 | `VerifyRsaPssSha384` | bytes spki, bytes msg, bytes sig | bool |

The tags are the traits' methods in declaration order: EHBP's `Crypto`,
`Http` and `Session` (`ehbp/events.dfy`), then the rest of the `Native`
trait (`shared/native.dfy`: Sigstore's methods, then the verifier's). This
one table is kept by hand on both sides (`Method` in `Native/Http.swift`,
`Bridge` in `lib.rs`).

## Encoding

Big-endian, length-prefixed, no alignment. Both sides' coders are rendered
from the Dafny datatype declarations of `ehbp/core.dfy`, `ehbp/events.dfy`,
`shared/kit/Hex.dfy`, `sigstore/core.dfy` and `verifier/core.dfy` by
`python3 conformance/tools/gen.py ffi` into the
`ffi:begin`..`ffi:end` region of `ports/rust/ffi/src/lib.rs` and
`ports/swift/Sources/EHBP/Core.swift`; `gen.py --check ffi` is the drift gate
(`check.py generated` runs it). Nothing about a type's wire form is typed by
hand, so adding a constructor or a field to a datatype regenerates both sides
in lockstep. The rules the generator applies:

| Dafny type | Bytes |
| --- | --- |
| `bool` | 1: `0` or `1` |
| `int`, `nat` | 8, two's-complement big-endian |
| `uint64` | 8, big-endian |
| `bytes` (`seq<uint8>`) | u32 length, then the bytes |
| `string` | u32 byte length, then UTF-8 |
| `seq<T>` | u32 count, then each `T` |
| `(A, B)` | `A` then `B` |
| datatype, several constructors | 1: the constructor's index in declaration order, then its fields in declaration order (`Code`, `Stream`, `BodyEnd`, `Event`, `Action`, `SessionAction`, and `Option<T>`: `None` 0, `Some` 1 then `T`; `Result<T, Fault>`: `Success` 0 then `T`, `Failure` 1 then the `Fault`, a one-constructor datatype: `Code` then the message `string`) |
| datatype, one constructor | no tag, the fields in declaration order (`Fault`, `Token`, `Origin`, `SessionStore`) |
| type alias (`Headers`) | its target (`seq<(string, string)>`) |

What crosses the ABI is `ROOTS` and the op signatures `OPS` and `METHODS` in
`gen/ffi.py`; the closure over their field types is what gets a coder, so a
Dafny type the renderer cannot encode (a newtype other than `uint64`, a type
in a position the Swift side has no value for) fails the generation loudly
rather than silently. The two cores are parsed on their own (`CORES`) and
their names carry the module as a prefix on both sides (`SigstorePolicy`,
`VerifierTrust`; Rust coder `sigstore_policy`), since `Policy` is declared
twice. On the Swift side a multi-constructor datatype is an `enum` whose
cases carry the Dafny field names as labels (an all-caps constructor is
lowerCamel: `OTHER_NAME` is `.otherName`; a Swift keyword is backticked), a
one-constructor datatype a `struct`, `Option<T>` is `T?`, and `Result<T, E>`
decodes to `T` or throws `error(E)`, the fault's error (`EHBPError`,
`SigstoreError`, `VerifierError`; Swift never encodes one). The types of the
two cores are `public` with a memberwise `init`: they are the inputs and
outputs of `Sigstore.swift` and `Verifier.swift`.

### State constructors (`ehbp_state_new`)

| Tag | Core | Fields |
| --- | --- | --- |
| 0 | `Initial(origin, publicKey)` | Origin, publicKey bytes |
| 1 | `ResponseOnly(NoOrigin, token)` | Token |

The token-only helpers are the core's own `DeriveStart` and `DecryptStart`:
a `ResponseOnly` state run from `ResponseHead(200, [(Ehbp-Response-Nonce,
hex(nonce))], false)`, then `KeysOf` after `Done` (derivation), or
`CallerRead` events over the framed body, which `Read(ResponseBody)` serves
from the supplied chunks (decryption).

### Pure helpers (`ehbp_call`)

The op number is the index into `OPS` in `gen/ffi.py`, which names the core
function, its module, its argument types and its result type; the Rust `call`
table is rendered from it (arguments decoded in order, the result encoded).
The Swift `Core` wrappers in `Core.swift` are rendered by `gen.py core`
(one per op of `OPS`, and one per method of `METHODS` over `ehbp_method` and
`callback`: `Core.sigstoreVerifyJson`, `Core.verifierVerifyJson`,
`Core.verifierRunStage`) over the generated coders.

The generated Rust test round-trips every constructor of every type the ABI
crosses (its sample list is rendered from the same parse, so a new constructor
cannot be missed) and checks that the tag is the declaration index; the
hand-written tests drive `Run` through the C entry points with a test
callback and run the 50 000-deep problem body from a 512 KiB thread.

## Build and release

`ports/swift/build-core.sh` runs `cargo build --release` in `ports/rust/ffi` for every
Apple target rustup has installed (macOS always; arm64 and x86_64 are lipo'd
when both are present; iOS device and simulator slices only if their targets
are installed; it never installs one), assembles the xcframework by hand (no
Xcode needed: an `Info.plist` and one `libehbp_ffi.a` plus `Headers/ehbp.h`
and a module map per slice; `strip -S -x` on each slice drops the debug info and
local symbols, the app's link strips the rest) and writes it to `ports/swift/EHBPCore.xcframework`,
which `ports/swift/.gitignore` keeps out of the tree. `Package.swift` declares it as the
`EHBPCore` binary target the `EHBP` target depends on, by local path; the
conformance harness runs the script before building the Swift adapter.

Release: CI builds the xcframework on a macOS runner with the macOS, iOS and
iOS-simulator targets installed, zips it, attaches it to the GitHub release
of the tag, and `Package.swift` switches the binary target to
`url: .../v<version>/EHBPCore.xcframework.zip` with its `checksum` (from
`swift package compute-checksum`), so consumers of the package never need
Rust. That workflow does not exist yet.
