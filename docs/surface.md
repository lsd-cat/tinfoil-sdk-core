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
| the verified Sigstore verifier (every port) | `sigstore/core.dfy` | translated with the client core into every bundle (`build/program.dfy`; `verifier/core.dfy` for Go; Swift links the Rust one through the C ABI, [swift-ffi.md](swift-ffi.md)); the shims call `VerifyJson` (section 3): Go `ports/go/sigstore/sigstore.go` (`VerifyBundle`, `LoadTrustedRoot`, `VerifyWithRoot`, `Error`), Kotlin `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Sigstore.kt` (`verifyBundle`, `loadTrustedRoot`, `verifyWithRoot`, `SigstoreError`), Python `ports/python/src/ehbp/sigstore.py` (`verify_bundle`, `load_trusted_root`, `verify_with_root`, `SigstoreError`), Rust `ports/rust/src/sigstore.rs` (the same three, `SigstoreArtifact`, `SigstoreResult`, `SigstoreError`), Swift `ports/swift/Sources/EHBP/Sigstore.swift` (`verifyBundle`, `TrustedRoot`, `verifyWithRoot` over the generated `SigstoreArtifactInput` and `SigstoreVerified`), JavaScript `ports/js/src/sigstore.ts` (`verifyBundle(bundleJson, trustedRoot, policy, artifact)` with `trustedRoot` the JSON bytes or a `TrustedRoot` from `loadTrustedRoot(trustedRootJson)`, a `SigstoreError` with the SPEC section 6 `code` on failure) |
| the verified attestation verifier (every port) | `verifier/core.dfy` | translated into the same bundles; the shims call `VerifyJson` (or `LoadTrust` once and `VerifyWithTrust`) and, for the harness, `RunStage` (section 3): Go `ports/go/verifier/verifier.go` (`VerifyAttestation`, `LoadTrust`, `VerifyWithTrust`, `Stage`, `Error`), Kotlin `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Verifier.kt` (`verifyAttestation`, `loadTrust`, `verifyWithTrust`, `verifierStage`, `VerifierError`), Python `ports/python/src/ehbp/verifier.py` (`verify_attestation`, `load_trust`, `verify_with_trust`, `verifier_stage`, `VerifierError`), Rust `ports/rust/src/verifier.rs` (the same three, `verifier_stage`, `VerifierResult`, `VerifierError`), Swift `ports/swift/Sources/EHBP/Verifier.swift` (`verifyAttestation`, `loadTrust` into a `Trust` freed on deinit, `verifyWithTrust`, `verifierStage` over the generated `VerifierOutcome`), JavaScript `ports/js/src/verifier.ts` (`verifyAttestation(document, nonce, trust, policy, now)` returning the SPEC 5.8 facts, `loadTrust` into a `Trust` and `verifyWithTrust`, a `VerifierError` with the section 6 `code` and the nested Sigstore `cause` on failure) |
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
| `crypto` | the `Native` trait (section 3) | one native call per method, bytes in, bytes out; one object for every core |
| `http` | the `Http` trait | the only native state: one object per request or discovery; its `feed` calls the core's `Run` on one caller event and hands the terminal action back |
| `session` | the `Session` trait | a mutex around one `SessionStore`; every decision is `SessionApply` |
| `client` | the five entry points | idiomatic types, the language's casing, nothing else at the top level |

## 3. The native interface

The handoff between the cores and a port is one standard interface: one
native object, JSON-shaped inputs, typed outcomes with a JSON rendering, and
one error form. Everything below is synchronous; JavaScript awaits it,
because the asyncify pass of `build/patch-runtime.py` makes every core
member that reaches a native method `async` ([generated.md](generated.md)
section 2); Swift reaches it through the one C callback and the entry
points of [swift-ffi.md](swift-ffi.md).

**One object.** `Native` (`shared/native.dfy`) extends `EHBPEvents.Crypto`
and `Verifier.Crypto` (which extends `Sigstore.Crypto`); the three traits
stay as they are, so a port carrying one core implements that core's trait
alone. Its doc comment is the table of the twelve methods and their
contracts. Each port's `crypto` file implements it once (Go `native.Native`,
Python `Native`, JavaScript the `native` object, Rust `Native`, Kotlin
`Native`, Swift the tags of `callback`) and passes that same object to
every core: `Run` and `SelfCheck` for EHBP, `VerifyJson` for the two
verifiers. The `Http` and `Session` traits of `ehbp/events.dfy` are EHBP's
alone:

| Trait | Methods | Performs |
| --- | --- | --- |
| `Native` | EHBP's `X25519`, `HmacSha256`, `AeadSeal`, `AeadOpen`, `RandomBytes`; Sigstore's `Sha256`, `Sha384`, `VerifyEcdsa`, `VerifyEd25519`, `VerifyEcdsaSha256`, `VerifyEcdsaSha384`; the verifier's `VerifyRsaPssSha384` | the primitives, each a pure call, bytes in and bytes out |
| `Http` | `Send`, `ReadHead`, `Write`, `Read`, `Close`, `EmitPlaintext` | the request (started, then its head awaited), the upload, the response stream, the plaintext to the caller |
| `Session` | `BeginSession`, `PublishToken`, `ClearToken` | the session recovery token's lifecycle |

**JSON inputs.** The policy and the trust material cross as JSON bytes and
are parsed inside the core, so a shim converts bytes and strings and calls
one method:

| Entry point | Inputs | Shape |
| --- | --- | --- |
| `Sigstore.VerifyJson(c, bundle, root, policyJson, artifact)`; `VerifyJsonWithRoot` over a `LoadRoot` result | the exact bundle and root bytes, the policy, the artifact (bytes or digest) | `policyJson`: the `policy` object of `conformance/schema/sigstore-fixture.schema.json`, `now` inside (`sigstore/SPEC.md` 3.8) |
| `Verifier.VerifyJson(c, document, nonce, trustJson, policyJson, now)` | the exact document bytes, the 32-byte nonce, the trust, the policy, the clock | `trustJson`: the `trust` object of `conformance/schema/verifier-fixture.schema.json` with every anchor inline; `policyJson`: `repo` or `project`, `tag`, `digest`, `max_age`, `pinned_launch`, `registry_ids` (`verifier/SPEC.md` 3.9) |
| `Verifier.LoadTrust(c, trustJson)`, `Verifier.VerifyWithTrust(c, document, nonce, trust, policyJson, now)` | the trust read and derived once (the Sigstore root loaded, the AMD chains and the Intel root parsed), then many verifications over it | the same `trustJson`; the outcome `VerifyJson` has over the same JSON (`verifier/SPEC.md` 3.9.4, 3.9.5) |
| `Verifier.RunStage(c, stage, document, nonce, trustJson, policyJson, now)` | one tinfoil-conformance stage, for the harness | the same two objects; the facts as `name=value;...` |

A member outside the shape, a required one missing or one of the wrong
type is refused with the member named (`INVALID_POLICY` for Sigstore,
`INVALID_INPUT` for the verifier), so a misspelt member never drops a pin.
Hex and base64 are decoded strictly; PEM public keys become their SPKI DER.

**Outcomes.** `Verified` and `Outcome` stay datatypes with generated
accessors; `Sigstore.VerifiedJson` and `Verifier.OutcomeJson` render them as
one JSON object (bytes as lowercase hex; the members are `sigstore/SPEC.md`
3.8.4 and `verifier/SPEC.md` 3.9.3), so a caller can be bytes in, bytes out.
The C ABI offers both through `ehbp_call`.

**Errors.** A failure is the core's fault, `SigFault` or `VerFault`, whose
text is `FaultString`: `<CODE>: <detail>`, the nested Sigstore code between
the two under `PROVENANCE_BUNDLE`. Each shim maps the code (`CodeString`) to
the language's error type and keeps the message.

## 4. The entry points

EHBP has five. Sigstore has three and the verifier three, all over the JSON
inputs of section 3; today they exist in every port.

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
entry points are `verifyBundle(bundle, trustedRoot, policy, artifact)` over
the core's `VerifyJson`, `loadTrustedRoot(trustedRoot)` (the core's
`LoadRoot`, once per root) and `verifyWithRoot`: the same `verifyBundle`
given a loaded root, over the core's `VerifyJsonWithRoot`. The bundle and
the root are exact JSON bytes; the policy is the JSON object of
`sigstore/SPEC.md` 3.8 (`now` inside). It returns the verified signer and
times or one code of `sigstore/SPEC.md` section 6.

### The attestation verifier

A third core, [verifier.md](verifier.md), verifies a Tinfoil v3 attestation
document. Its entry point is `verify(document, nonce, trust, policy, now)`
(JavaScript: `verifyAttestation` in `ports/js/src/verifier.ts`; Python:
`verify_attestation` in `ports/python/src/ehbp/verifier.py`; Go:
`verifier.VerifyAttestation` in `ports/go/verifier/verifier.go`; Kotlin:
`verifyAttestation` in `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Verifier.kt`; Rust:
`verify_attestation` in `ports/rust/src/verifier.rs`; Swift:
`verifyAttestation` in `ports/swift/Sources/EHBP/Verifier.swift`),
with `loadTrust(trust)` (the core's `LoadTrust`: the trust JSON read, the
Sigstore root loaded, the AMD chains and the Intel root parsed, once) and
`verifyWithTrust`: the same `verify` given a loaded trust, over the core's
`VerifyWithTrust`, with the outcome `verify` has over the same JSON
(`verifier/SPEC.md` 3.9.4, 3.9.5). `verify` takes
the document bytes, the caller's 32-byte nonce, the trust material as the
JSON object of `verifier/SPEC.md` 3.9.2 (the Sigstore trusted root, the AMD
KDS chains, the Intel root, the Tinfoil key sets of 3.6.6, by default the
embedded signing key; a production port embeds them), the policy as the
JSON object of 3.9.1 (the repository or project pin, the freshness maximum
age, the pinned launch register, the registry ids) and the verification
time. It returns the verified facts of `verifier/SPEC.md` 5.8 (for the
config profile the config identity and the verified container digests too)
or one code of its section 6; a Sigstore failure is `PROVENANCE_BUNDLE` with
the Sigstore code nested.

### The surface per language

One row per entry point, one column per language, each cell the spelling in
that language linked to its file. The site renders this table on its home
page and each port's column on the port's page.

| Entry point | Go | JavaScript | Python | Rust | Kotlin | Swift |
| --- | --- | --- | --- | --- | --- | --- |
| EHBP: constructor | [`client.New(server, keys, opts...)`](../ports/go/client/client.go) | [`Client.create(server, keys, options?)`](../ports/js/src/client.ts) | [`Client(server, keys, http_client=)`](../ports/python/src/ehbp/client.py) | [`Client::new(server, keys, http_client)`](../ports/rust/src/client.rs) | [`Client(server, keys, httpClient)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/client/Client.kt) | [`Client(server:keys:session:)`](../ports/swift/Sources/EHBP/Client.swift) |
| EHBP: request | [`tr.RoundTrip(*http.Request)`](../ports/go/client/client.go) | [`client.request(input, init?)`](../ports/js/src/client.ts) | [`client.request(method, path, headers=, body=)`](../ports/python/src/ehbp/client.py) | [`client.request(method, path, headers, body)`](../ports/rust/src/client.rs) | [`client.request(request)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/client/Client.kt) | [`client.request(method:path:headers:body:)`](../ports/swift/Sources/EHBP/Client.swift) |
| EHBP: discover | [`client.Discover(ctx, server, opts...)`](../ports/go/client/client.go) | [`discover(server, options?)`](../ports/js/src/client.ts) | [`discover(server, http_client=)`](../ports/python/src/ehbp/client.py) | [`Client::discover(server, http_client)`](../ports/rust/src/client.rs) | [`discover(server, httpClient)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/client/Client.kt) | [`Client.discover(server, session:)`](../ports/swift/Sources/EHBP/Client.swift) |
| EHBP: sessionRecoveryToken | [`tr.SessionRecoveryToken()`](../ports/go/client/client.go) | [`client.sessionRecoveryToken()`](../ports/js/src/client.ts) | [`client.session_recovery_token()`](../ports/python/src/ehbp/client.py) | [`client.session_recovery_token()`](../ports/rust/src/client.rs) | [`client.sessionRecoveryToken()`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/client/Client.kt) | [`client.sessionRecoveryToken()`](../ports/swift/Sources/EHBP/Client.swift) |
| EHBP: selfCheck | [`client.SelfCheck()`](../ports/go/client/client.go) | [`selfCheck()`](../ports/js/src/client.ts) | [`self_check()`](../ports/python/src/ehbp/client.py) | [`tinfoil_ehbp::self_check()`](../ports/rust/src/lib.rs) | [`selfCheck()`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/client/Client.kt) | [`Client.selfCheck()`](../ports/swift/Sources/EHBP/Client.swift) |
| Sigstore: verifyBundle | [`sigstore.VerifyBundle(bundle, root, policy, artifact)`](../ports/go/sigstore/sigstore.go) | [`verifyBundle(bundleJson, trustedRoot, policy, artifact)`](../ports/js/src/sigstore.ts) | [`verify_bundle(bundle, root, policy, artifact)`](../ports/python/src/ehbp/sigstore.py) | [`verify_bundle(bundle, root, policy, artifact)`](../ports/rust/src/sigstore.rs) | [`verifyBundle(bundle, root, policy, artifact)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Sigstore.kt) | [`verifyBundle(bundle, trustedRoot:policy:artifact:)`](../ports/swift/Sources/EHBP/Sigstore.swift) |
| Sigstore: loadTrustedRoot | [`sigstore.LoadTrustedRoot(root)`](../ports/go/sigstore/sigstore.go) | [`loadTrustedRoot(trustedRootJson)`](../ports/js/src/sigstore.ts) | [`load_trusted_root(root)`](../ports/python/src/ehbp/sigstore.py) | [`load_trusted_root(root)`](../ports/rust/src/sigstore.rs) | [`loadTrustedRoot(root)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Sigstore.kt) | [`loadTrustedRoot(json)`](../ports/swift/Sources/EHBP/Sigstore.swift) |
| Sigstore: verifyWithRoot | [`sigstore.VerifyWithRoot(bundle, root, policy, artifact)`](../ports/go/sigstore/sigstore.go) | [`verifyWithRoot(bundleJson, root, policy, artifact)`](../ports/js/src/sigstore.ts) | [`verify_with_root(bundle, root, policy, artifact)`](../ports/python/src/ehbp/sigstore.py) | [`verify_with_root(bundle, root, policy, artifact)`](../ports/rust/src/sigstore.rs) | [`verifyWithRoot(bundle, root, policy, artifact)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Sigstore.kt) | [`verifyWithRoot(bundle, root:policy:artifact:)`](../ports/swift/Sources/EHBP/Sigstore.swift) |
| Verifier: verifyAttestation | [`verifier.VerifyAttestation(document, nonce, trust, policy, now)`](../ports/go/verifier/verifier.go) | [`verifyAttestation(document, nonce, trust, policy, now)`](../ports/js/src/verifier.ts) | [`verify_attestation(document, nonce, trust, policy, now)`](../ports/python/src/ehbp/verifier.py) | [`verify_attestation(document, nonce, trust, policy, now)`](../ports/rust/src/verifier.rs) | [`verifyAttestation(document, nonce, trust, policy, now)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Verifier.kt) | [`verifyAttestation(document, nonce:trust:policy:now:)`](../ports/swift/Sources/EHBP/Verifier.swift) |
| Verifier: loadTrust | [`verifier.LoadTrust(trust)`](../ports/go/verifier/verifier.go) | [`loadTrust(trust)`](../ports/js/src/verifier.ts) | [`load_trust(trust)`](../ports/python/src/ehbp/verifier.py) | [`load_trust(trust)`](../ports/rust/src/verifier.rs) | [`loadTrust(trust)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Verifier.kt) | [`loadTrust(trust)`](../ports/swift/Sources/EHBP/Verifier.swift) |
| Verifier: verifyWithTrust | [`verifier.VerifyWithTrust(document, nonce, trust, policy, now)`](../ports/go/verifier/verifier.go) | [`verifyWithTrust(document, nonce, trust, policy, now)`](../ports/js/src/verifier.ts) | [`verify_with_trust(document, nonce, trust, policy, now)`](../ports/python/src/ehbp/verifier.py) | [`verify_with_trust(document, nonce, trust, policy, now)`](../ports/rust/src/verifier.rs) | [`verifyWithTrust(document, nonce, trust, policy, now)`](../ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Verifier.kt) | [`verifyWithTrust(document, nonce:trust:policy:now:)`](../ports/swift/Sources/EHBP/Verifier.swift) |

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
Rust `ports/rust/src/sigstore.rs` and `ports/rust/src/verifier.rs`;
Swift `ports/swift/Sources/EHBP/Sigstore.swift` and `ports/swift/Sources/EHBP/Verifier.swift`.
`NATIVE` and `ROLES` in `conformance/tools/check.py` are these lists; `check.py layout` fails on a missing file.

## 7. Adding a language

Write the three native files and the shim of [ports.md](ports.md). Add a profile
and templates for `conformance/tools/gen.py`, described in [generated.md](generated.md).
Add an adapter for the harness, described in [conformance.md](conformance.md).
