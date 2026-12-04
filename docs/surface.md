# The standard surface

What an SDK takes from this repository, and what it writes itself. One page.
The long forms are [ports.md](ports.md) for the glue and the API,
[generated.md](generated.md) for what is rendered, and [errors.md](errors.md)
for the codes.

## 1. What an SDK reuses

| Piece | Source | How it reaches the port |
| --- | --- | --- |
| the verified client core | `ehbp/core.dfy`, `ehbp/events.dfy` | translated into `ports/<lang>/generated/` by `build/generate.sh` and `build/generate-events.sh` |
| the verified server core (Go only) | `ehbp/server.dfy` | translated with the client core |
| the verified Sigstore verifier (every port) | `sigstore/core.dfy` | translated with the client core into every bundle (`build/program.dfy`; `verifier/core.dfy` for Go; Swift links the Rust one through the C ABI, [swift-ffi.md](swift-ffi.md)); the Go shim is `ports/go/sigstore/sigstore.go` (`VerifyBundle`, `LoadTrustedRoot`, `VerifyWithRoot`, `Error`), the Kotlin shim `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Sigstore.kt` (`verifyBundle`, `loadTrustedRoot`, `verifyWithRoot`, `SigstoreError`); the Python shim is `ports/python/src/ehbp/sigstore.py` (`verify_bundle`, `load_trusted_root`, `verify_with_root`, `SigstoreError`); the Rust shim `ports/rust/src/sigstore.rs` (the same three, typed `SigstorePolicy` and `SigstoreArtifact`, `SigstoreResult`, `SigstoreError`), the Swift shim `ports/swift/Sources/EHBP/Sigstore.swift` (`verifyBundle`, `TrustedRoot`, `verifyWithRoot` over the generated `SigstorePolicy`, `SigstoreArtifactInput` and `SigstoreVerified`); the JavaScript shim is `ports/js/src/sigstore.ts`: `verifyBundle(bundleJson, trustedRoot, policy, artifact, now?)` with `trustedRoot` the JSON bytes or a `TrustedRoot` from `loadTrustedRoot(trustedRootJson)` (the core's `LoadRoot` once, `VerifyWithRoot` per bundle), a `SigstoreError` with the SPEC section 6 `code` on failure, the four trait methods in `ports/js/src/native/crypto.ts` |
| the verified attestation verifier (every port) | `verifier/core.dfy` | translated into the same bundles; the Go shim is `ports/go/verifier/verifier.go` (`VerifyAttestation`, `Error`), the Kotlin shim `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Verifier.kt` (`verifyAttestation`, `VerifierError`); the Python shim is `ports/python/src/ehbp/verifier.py` (`verify_attestation`, `VerifierError`); the Rust shim `ports/rust/src/verifier.rs` (`verify_attestation`, `verifier_stage`, `VerifierTrust`, `VerifierPolicy`, `VerifierResult`, `VerifierError`), the Swift shim `ports/swift/Sources/EHBP/Verifier.swift` (`verifyAttestation`, `verifierStage` over the generated `VerifierTrust`, `VerifierPolicy` and `VerifierOutcome`); the JavaScript shim is `ports/js/src/verifier.ts`: `verifyAttestation(document, nonce, trust, policy, now)` returning the SPEC 5.8 facts, a `VerifierError` with the section 6 `code` and the nested Sigstore `cause` on failure, the fifth trait method `verifyRsaPss` in `ports/js/src/native/crypto.ts`; every port's trait objects (`verifierCrypto`, `VerifierCrypto`) serve all three cores from one `crypto` file |
| the kit | `shared/kit/` | translated with the core; the modules a core includes |
| the error codes and constants | the core's code list and constants | rendered into the port's `errors` and `protocol` files by `conformance/tools/gen.py` |
| the `core` accessor region | the core's byte and string operations | rendered into the port's `core` file by `conformance/tools/gen.py` |
| the bundle typings (JavaScript) | the declarations the port reaches | rendered into the `bundle` region of `ports/js/src/bundle.ts` by `conformance/tools/gen.py` |
| the Swift C ABI | `ports/rust/ffi/` | the coders are rendered; the xcframework is built by `ports/swift/build-core.sh` ([swift-ffi.md](swift-ffi.md)) |

Nothing generated is committed. After a checkout run
`./build/generate.sh && ./build/generate-events.sh`.

## 2. What an SDK writes

Three native files, one shim per core, and the hand-written helpers of the
`core` file. The declaration order is in [ports.md](ports.md) section 1.

| File | Implements | One rule |
| --- | --- | --- |
| `crypto` | the `Crypto` trait | one native call per method, bytes in, bytes out |
| `http` | the `Http` trait | the only native state: one object per request or discovery; its `feed` calls the core's `Run` on one caller event and hands the terminal action back |
| `session` | the `Session` trait | a mutex around one `SessionStore`; every decision is `SessionApply` |
| `client` | the five entry points | idiomatic types, the language's casing, nothing else at the top level |

## 3. The native traits

The three traits are declared in `ehbp/events.dfy`. `Run` loops `Step` and `Perform`, which dispatches every action to one of them.

| Trait | Methods | Performs |
| --- | --- | --- |
| `Crypto` | `X25519`, `HmacSha256`, `AeadSeal`, `AeadOpen`, `RandomBytes` | the primitives, each a pure call |
| `Http` | `Send`, `ReadHead`, `Write`, `Read`, `Close`, `EmitPlaintext` | the request (started, then its head awaited), the upload, the response stream, the plaintext to the caller |
| `Session` | `BeginSession`, `PublishToken`, `ClearToken` | the session recovery token's lifecycle |

Every port implements the traits and calls `Run`; the concurrency of the
transaction lives inside its `Http` ([ports.md](ports.md) section 2).
JavaScript's trait methods are `async` (the asyncify pass); Swift's are
reached through one C callback ([swift-ffi.md](swift-ffi.md)).

## 4. The entry points

EHBP has five. Sigstore has three and the verifier one; today they exist in
every port.

| Entry point | Does |
| --- | --- |
| constructor `Client(server, keys)` | binds an origin to a key source: discover, a key configuration, or a public key |
| `request(method, path, headers, body)` | one exchange; the body is absent, bytes or a native stream; returns the native response with the decrypted body |
| `discover(server)` | fetches the key configuration and returns the 32-byte public key |
| `sessionRecoveryToken()` | the token of the exchange in flight, or none |
| `selfCheck()` | the core's self-check through this language's bindings; the failed checks, empty on pass |

The spelling of every EHBP member per language, with the key sources, the
token fields and the `core` accessor, is the `| Member |` table of
[ports.md](ports.md) section 3. `check.py api` holds each port to it.

### The Sigstore verifier

A second core, [sigstore.md](sigstore.md), verifies a Sigstore bundle. Its
entry points are `verifyBundle(bundle, trustedRoot, policy, artifact, now?)`
over the core's `Verify`, `loadTrustedRoot(trustedRoot)` (the core's
`LoadRoot`, once per root) and `verifyWithRoot`: the same `verifyBundle`
given a loaded root, over the core's `VerifyWithRoot`. The bundle and the
root are exact JSON bytes. It returns the verified signer and times or one
code of `sigstore/SPEC.md` section 6.

### The attestation verifier

A third core, [verifier.md](verifier.md), verifies a Tinfoil v3 attestation
document. Its entry point is `verify(document, nonce, trust, policy, now)`
(JavaScript: `verifyAttestation` in `ports/js/src/verifier.ts`; Python:
`verify_attestation` in `ports/python/src/ehbp/verifier.py`; Go:
`verifier.VerifyAttestation` in `ports/go/verifier/verifier.go`; Kotlin:
`verifyAttestation` in `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Verifier.kt`; Rust:
`verify_attestation` in `ports/rust/src/verifier.rs`; Swift:
`verifyAttestation` in `ports/swift/Sources/EHBP/Verifier.swift`):
the document bytes, the caller's 32-byte nonce, the trust material (the
Sigstore trusted root, the AMD KDS chains, the Intel root, the Tinfoil key
sets of 3.6.6, by default the embedded signing key `DefaultKeys`; a
production port embeds them), the policy (the repository or project pin, the
freshness maximum age, the pinned launch register, the registry ids) and the
verification time. It returns the verified facts of `verifier/SPEC.md` 5.8
(for the config profile the config identity and the verified container
digests too) or one code of its section 6; a Sigstore failure is
`PROVENANCE_BUNDLE` with the Sigstore code nested. Its native
trait extends `Sigstore.Crypto` with `VerifyRsaPssSha384`, so the same crypto
class serves all three cores.

### The surface per language

One row per entry point, one column per language, each cell the spelling in
that language linked to its file. The site renders this table on its home
page and each port's column on the port's page.

| Entry point | Go | JavaScript | Python | Rust | Kotlin | Swift |
| --- | --- | --- | --- | --- | --- | --- |
| EHBP: constructor | [`client.New(server, keys, opts...)`](../ports/go/client/client.go) | [`Transport.create(server, keys, options?)`](../ports/js/src/client.ts) | [`Client(server, keys, http_client=)`](../ports/python/src/ehbp/client.py) | [`Client::new(server, keys, http_client)`](../ports/rust/src/client.rs) | [`Transport(server, keys, httpClient)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/client/Client.kt) | [`EHBPClient(server:keys:session:)`](../ports/swift/Sources/EHBP/Client.swift) |
| EHBP: request | [`tr.RoundTrip(*http.Request)`](../ports/go/client/client.go) | [`transport.request(input, init?)`](../ports/js/src/client.ts) | [`client.request(method, path, headers=, body=)`](../ports/python/src/ehbp/client.py) | [`client.request(method, path, headers, body)`](../ports/rust/src/client.rs) | [`transport.roundTrip(request)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/client/Client.kt) | [`client.request(method:path:headers:body:)`](../ports/swift/Sources/EHBP/Client.swift) |
| EHBP: discover | [`client.Discover(ctx, server, opts...)`](../ports/go/client/client.go) | [`discover(server, options?)`](../ports/js/src/client.ts) | [`discover(server, http_client=)`](../ports/python/src/ehbp/client.py) | [`Client::discover(server, http_client)`](../ports/rust/src/client.rs) | [`discover(server, httpClient)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/client/Client.kt) | [`EHBPClient.discover(server, session:)`](../ports/swift/Sources/EHBP/Client.swift) |
| EHBP: sessionRecoveryToken | [`tr.SessionRecoveryToken()`](../ports/go/client/client.go) | [`transport.sessionRecoveryToken()`](../ports/js/src/client.ts) | [`client.session_recovery_token()`](../ports/python/src/ehbp/client.py) | [`client.session_recovery_token()`](../ports/rust/src/client.rs) | [`transport.sessionRecoveryToken()`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/client/Client.kt) | [`client.sessionRecoveryToken()`](../ports/swift/Sources/EHBP/Client.swift) |
| EHBP: selfCheck | [`client.SelfCheck()`](../ports/go/client/client.go) | [`selfCheck()`](../ports/js/src/client.ts) | [`self_check()`](../ports/python/src/ehbp/client.py) | [`tinfoil_ehbp::self_check()`](../ports/rust/src/lib.rs) | [`selfCheck()`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/client/Client.kt) | [`EHBPClient.selfCheck()`](../ports/swift/Sources/EHBP/Client.swift) |
| Sigstore: verifyBundle | [`sigstore.VerifyBundle(bundle, root, policy, artifact)`](../ports/go/sigstore/sigstore.go) | [`verifyBundle(bundleJson, trustedRoot, policy, artifact, now?)`](../ports/js/src/sigstore.ts) | [`verify_bundle(bundle, root, policy, artifact, now=None)`](../ports/python/src/ehbp/sigstore.py) | [`verify_bundle(bundle, root, policy, artifact, now)`](../ports/rust/src/sigstore.rs) | [`verifyBundle(bundle, root, policy, artifact)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Sigstore.kt) | [`verifyBundle(bundle, trustedRoot:policy:artifact:)`](../ports/swift/Sources/EHBP/Sigstore.swift) |
| Sigstore: loadTrustedRoot | [`sigstore.LoadTrustedRoot(root)`](../ports/go/sigstore/sigstore.go) | [`loadTrustedRoot(trustedRootJson)`](../ports/js/src/sigstore.ts) | [`load_trusted_root(root)`](../ports/python/src/ehbp/sigstore.py) | [`load_trusted_root(root)`](../ports/rust/src/sigstore.rs) | [`loadTrustedRoot(root)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Sigstore.kt) | [`TrustedRoot(json)`](../ports/swift/Sources/EHBP/Sigstore.swift) |
| Sigstore: verifyWithRoot | [`sigstore.VerifyWithRoot(bundle, root, policy, artifact)`](../ports/go/sigstore/sigstore.go) | [`verifyBundle(bundleJson, trustedRoot: TrustedRoot, ...)`](../ports/js/src/sigstore.ts) | [`verify_with_root(bundle, root, policy, artifact, now=None)`](../ports/python/src/ehbp/sigstore.py) | [`verify_with_root(bundle, root, policy, artifact, now)`](../ports/rust/src/sigstore.rs) | [`verifyWithRoot(bundle, root, policy, artifact)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Sigstore.kt) | [`verifyWithRoot(bundle, root:policy:artifact:)`](../ports/swift/Sources/EHBP/Sigstore.swift) |
| Verifier: verifyAttestation | [`verifier.VerifyAttestation(document, nonce, trust, policy, now)`](../ports/go/verifier/verifier.go) | [`verifyAttestation(document, nonce, trust, policy, now)`](../ports/js/src/verifier.ts) | [`verify_attestation(document, nonce, trust, policy, now)`](../ports/python/src/ehbp/verifier.py) | [`verify_attestation(document, nonce, trust, policy, now)`](../ports/rust/src/verifier.rs) | [`verifyAttestation(document, nonce, trust, policy, now)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Verifier.kt) | [`verifyAttestation(document, nonce:trust:policy:now:)`](../ports/swift/Sources/EHBP/Verifier.swift) |

## 5. The error codes

Sixteen codes, listed in [errors.md](errors.md). Every SDK attaches the code to
its native error and the message is `<CODE>: <detail>`. The conformance suite
asserts the code, never the detail. How each SDK exposes the code is the
`| SDK |` table of errors.md.

## 6. Where each port keeps the surface

| Port | Native directory | `client` | `core` | `errors` | `protocol` |
| --- | --- | --- | --- | --- | --- |
| Go | `ports/go/internal/native/` | `ports/go/client/client.go` | `ports/go/client/core.go` | `ports/go/protocol/errors.go` | `ports/go/protocol/protocol.go` |
| Python | `ports/python/src/ehbp/native/` | `ports/python/src/ehbp/client.py` | `ports/python/src/ehbp/core.py` | `ports/python/src/ehbp/errors.py` | `ports/python/src/ehbp/protocol.py` |
| JavaScript | `ports/js/src/native/` | `ports/js/src/client.ts` | `ports/js/src/core.ts` | `ports/js/src/errors.ts` | `ports/js/src/protocol.ts` |
| Rust | `ports/rust/src/native/` | `ports/rust/src/client.rs` | `ports/rust/src/core.rs` | `ports/rust/src/error.rs` | `ports/rust/src/protocol.rs` |
| Kotlin | `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/native/` | `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/client/Client.kt` | `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Core.kt` | `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/protocol/Errors.kt` | `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/protocol/Protocol.kt` |
| Swift | `ports/swift/Sources/EHBP/Native/` | `ports/swift/Sources/EHBP/Client.swift` | `ports/swift/Sources/EHBP/Core.swift` | `ports/swift/Sources/EHBP/Errors.swift` | `ports/swift/Sources/EHBP/Protocol.swift` |

Go adds the server: `ports/go/identity/` and `ports/go/internal/native/server.go`.
JavaScript adds the Sigstore shim, `ports/js/src/sigstore.ts` (the `sigstore` role), and the attestation verifier shim, `ports/js/src/verifier.ts` (the `verifier` role);
Python the same two, `ports/python/src/ehbp/sigstore.py` and `ports/python/src/ehbp/verifier.py`;
Go `ports/go/sigstore/sigstore.go` and `ports/go/verifier/verifier.go`;
Kotlin `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Sigstore.kt` and `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Verifier.kt`.
Rust `ports/rust/src/sigstore.rs` and `ports/rust/src/verifier.rs` (with `ports/rust/src/stage.rs`, the stage runner the C ABI shares);
Swift `ports/swift/Sources/EHBP/Sigstore.swift` and `ports/swift/Sources/EHBP/Verifier.swift`.
`NATIVE` and `ROLES` in `conformance/tools/check.py` are these lists; `check.py layout` fails on a missing file.

## 7. Adding a language

Write the three native files and the shim of [ports.md](ports.md). Add a profile
and templates for `conformance/tools/gen.py`, described in [generated.md](generated.md).
Add an adapter for the harness, described in [conformance.md](conformance.md).
