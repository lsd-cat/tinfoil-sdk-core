# The ports: native glue, the call into Run and the API surface

Every port is the same program in a different language. Each port has three
small objects of *native glue* driven by the core's actions, one call into
the core's loop, and an API shim. The three objects are `Crypto`, `Http` and `Session`. The
core itself is [core.md](core.md). What is rendered rather than written is
[generated.md](generated.md). The SDK-facing summary of this surface is
[surface.md](surface.md). `conformance/tools/check.py` holds every port to
the shape described here. Its sections are `layout`, `bindings`, `budgets`,
`actions` and `api`. Older text called the native glue a *residue*.

## 1. The native layout

Every port has three files in a directory named `native` (`NATIVE` in
`conformance/tools/check.py`), one per object. Each file has the same
declarations in the same order (`CANONICAL`). Names are compared with case
and underscores removed. The files implement the three Dafny traits of
`ehbp/events.dfy`; Swift implements them behind the C callback of the FFI
([swift-ffi.md](swift-ffi.md)), which lives in its `http` file.

| File | Trait (`ehbp/events.dfy`) | Declarations, in order | What it is |
| --- | --- | --- | --- |
| `crypto` | `Crypto`: `X25519`, `HmacSha256`, `AeadSeal`, `AeadOpen`, `RandomBytes` | `x25519`, `hmacSha256`, `aeadSeal`, `aeadOpen`, `randomBytes` | one native call each, bytes in, bytes out; then the trait methods, one conversion and one binding call each |
| `http` | `Http`: `Send`, `ReadHead`, `Write`, `Read`, `Close`, `EmitPlaintext` | `feed`; `send`, `readHead`, `write`, `read`, `close`; `headerSeq`, `headerPairs` | the only block holding native state: one `Http` per request or discovery with its core state, request and response handles and body readers; `feed` is the one call into the core's `Run` (section 2); `send` starts the transaction on its own goroutine, thread or task and returns at once, `readHead` waits for its response head, `write` blocks until the chunk is accepted; `read` and `close` dispatch on the `Stream` tag, `write` on the `BodyEnd` tag. `EmitPlaintext` is here because the plaintext goes to the caller of this exchange, and so are the bodies handed to the caller (the decrypted body drives `feed` with `CallerRead`) and the header conversions, the one shape the runtime lacks |
| `session` | `Session`: `BeginSession`, `PublishToken`, `ClearToken` | `beginSession`, `publishToken`, `clearToken`, `token` | a mutex around one `SessionStore`; every decision is `SessionApply`; `token` is the shim's accessor, not an action |

Nothing in `native` is rendered. The directory per port is `NATIVE` in
`check.py` (with the line budget per file that `check.py budgets` enforces):

| Port | Directory |
| --- | --- |
| Go | `ports/go/internal/native/` (package `native`; `server.go` beside the four is the server, section 4) |
| Python | `ports/python/src/ehbp/native/` |
| JavaScript | `ports/js/src/native/` |
| Rust | `ports/rust/src/native/` (`mod.rs` declares the four) |
| Kotlin | `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/native/` (`Crypto.kt` ..) |
| Swift | `ports/swift/Sources/EHBP/Native/` (`Crypto.swift` ..) |

The conversions of bytes and strings at the runtime boundary are the
runtime's own, patched in by `build/patch-runtime.py` where it lacked one
([generated.md](generated.md) section 2): Go `SeqOfBytes`, `ToByteArray`,
`UnicodeSeqOfUtf8Bytes`, `VerbatimString`; JavaScript `new _dafny.Bytes`,
`toBytes`, `Seq.UnicodeFromString`, `toVerbatimString`; Python `_dafny.Seq`,
`bytes()`, `_dafny.SeqOfStr`, `VerbatimString`; Kotlin's `DafnySequence`
has all four. The Rust runtime is a crate and Kotlin's a jar, so the
one-liners they lack (`seq`, `bytes`, `string`; Kotlin's `bytes` cast and
type aliases) sit at the top of the `core` file. Swift's bytes and strings
cross the FFI as they are. The error mapping from the core's `CodeString`
(`code`, `error`, `unwrap`) is in the generated `errors` file.

JavaScript's `new _dafny.Bytes` copies native bytes into the runtime's
byte-backed sequence and `toBytes` returns a view of it, not a copy: the
core never writes a sequence, so a caller must not mutate the `Uint8Array`
it gets back while the core may still hold it.

JavaScript's `crypto` also carries the Sigstore core's `Crypto` trait
(`sigstore/core.dfy`): `sha256`, `sha384`, `verifyEcdsa` (over a digest, DER
signature), `verifyEcdsaSha256` and `verifyEcdsaSha384` (over the message)
and `verifyEd25519` after EHBP's five, and `sigstoreCrypto`, the trait
object the shim hands `Sigstore.Verify`. Its header table says which core
uses each method and through which library. The core's methods are made
`async` by the `asyncify` pass of `build/patch-runtime.py`
([generated.md](generated.md) section 2), so the trait object is WebCrypto:
`subtle.digest`, `subtle.verify` for ECDSA over the message (the key
imported as SPKI, the DER signature converted to fixed-width `r || s` here,
malformed DER refused) and Ed25519 (noble where the runtime lacks it). Only
the digest form `verifyEcdsa`, which the artifact signature needs when the
artifact is given as a digest, stays on @noble/curves (`prehash: false`);
the curve and raw point come from the core's own `ParseSpki`. The verifier
core's trait (`verifier/core.dfy`, `Verifier.Crypto`) adds `verifyRsaPssSha384`
(RSASSA-PSS, SHA-384, MGF1-SHA-384, salt 48, over the message), WebCrypto
too. `verifierCrypto` is `sigstoreCrypto` plus that method; `verifier.ts`
hands it `Verifier.Verify`.

Python's `crypto` carries the same two traits, synchronous, over
`cryptography` and `hashlib`: the seven primitives after EHBP's five, then
`SigstoreCrypto` and `VerifierCrypto`, classes over the translated traits as
`Crypto` is over EHBP's; `sigstore.py` and `verifier.py` hand them to the
cores. Its header carries the same used-by table. Go's `crypto.go` does the
same on the standard library's `sha256`, `sha512`, `ecdsa`, `ed25519` and
`rsa` packages (`x509` parses the SPKI) with `SigstoreCrypto` and `VerifierCrypto` structs; Kotlin's `Crypto.kt` on
the JDK's `MessageDigest` and `Signature` for the hashes and ECDSA and on
BouncyCastle for Ed25519 and RSA-PSS (the JDK's need Android 33 and 23).

Rust's `crypto` does the same over `sha2`, `p256` and `p384` (ECDSA, the
digest form through `verify_prehash`, the curve chosen by which crate parses
the SPKI), `ed25519-dalek` (`verify_strict`, the SPKI's one fixed prefix
checked by hand) and `rsa` (`Pss::new_with_salt::<Sha384>(48)` over the
message digest); `CoreCrypto` implements both translated traits and
`CoreCrypto::object()` is the handle `sigstore.rs` and `verifier.rs` pass.
Swift's `Crypto.swift` has the seven primitives on CryptoKit (`SHA256`,
`SHA384`, `P256`/`P384.Signing` with a `Digest` wrapper so the digest form
verifies without rehashing, `Curve25519.Signing`) and Security
(`SecKeyVerifySignature` with `.rsaSignatureMessagePSSSHA384`, over the
PKCS#1 key a small DER walk lifts out of the SPKI); the two cores reach them
through `cryptoCallback`, the C callback of [swift-ffi.md](swift-ffi.md) by
method tag, as EHBP's traits reach `callback` in `Http.swift`.

`check.py` fails on four things. A native or role file is missing
(`layout`). A declaration is missing or misordered (`bindings`). A file
grew past its budget (`budgets`). An action tag has no trait method (Swift:
no case of its callback dispatch) (`actions`). Everything the core does not
emit as an action is not in `native`.

`read` hands the core one native chunk at a time:

| Port | Chunk | Where |
| --- | --- | --- |
| Go | 128 KiB | `readChunk` in `http.go` |
| Python | 64 KiB | `bounded` in `http.py`; re-slices larger caller chunks, since the runtime holds a chunk as a list of ints |
| JavaScript | 64 KiB | `ReadChunkBytes` in `http.ts` |
| Kotlin | 64 KiB | `readChunk` in `Http.kt` |
| Rust | the transport's own chunks | `read` in `http.rs` |
| Swift | the transport's own chunks | `read` in `Http.swift` |

The core seals at most `RequestFrameBytes` (64 KiB, `ehbp/core.dfy`) per
frame. It refuses a chunk of 2^32 bytes or more (`MaxReadBytes`,
`ehbp/events.dfy`).


## 2. The loop: `Run`

The loop is the core's. `Run` in `ehbp/events.dfy` drives `Step` over the
three trait objects until a terminal action; no port writes a loop or a
dispatch. A port supplies the three objects and makes one call, `feed` on
its `Http`: `Run` on one caller event, the terminal action back. The shim
reads that action's fields through the generated accessors (`Passthrough`:
status, headers, prefix; `Done`: status, headers; `Discovered`: the key;
`Fail`: the code and message, mapped to the native error with the native
cause). Rust copies them to native values on the blocking thread, since the
core's values are `Rc`-based; Swift gets them decoded by the FFI.

```
method Run(c: Crypto, h: Http, s: Session, state: State, e: Event) returns (final: State, outcome: Option<Action>)
  requires Inv(state)
  ensures Inv(final)
  ensures outcome.Some? ==> KindOf(outcome.value) == KTerminal
  ensures outcome.Some? && !outcome.value.Done? ==> !final.published
  decreases *
```

From event `e`, `Step` decides and `Perform` acts, each result event fed
back, until a terminal action (`Passthrough`, `Done`, `Finished`,
`Discovered`, `Fail`): the outcome, with the state it was reached in. `None`
means the step produced neither an event nor an outcome: plaintext was
emitted for the caller, or `CallerClose` ended the exchange. The shim then
feeds the next caller event. The ghost invariant `Inv` is carried across
every step (`StepInv`), so the driving protocol is proved, not trusted: an
outcome other than `Done` leaves the token unpublished, and `Ending` says
the clear was the action before it, so `Run` has performed it when it
returns.

`Perform(c, h, s, a)` is the dispatch. `KindOf` matches every `Action`
constructor to the object that performs it: `KCrypto`, `KHttp`, `KSession`,
or `KTerminal` for `Run`'s. `PerformCrypto`, `PerformHttp` and
`PerformSession` each call the trait method of the same name and wrap the
result in the event of the same name:

```
PerformCrypto:  X25519(s, q)      -> Got(X25519Result(c.X25519(s, q)))
                HmacSha256(k, d)  -> Got(HmacResult(c.HmacSha256(k, d)))
                AeadSeal(k, n, m) -> Got(AeadSealResult(c.AeadSeal(k, n, m)))
                AeadOpen(k, n, c) -> Got(AeadOpenResult(c.AeadOpen(k, n, c)))
                RandomBytes(n)    -> Got(RandomResult(c.RandomBytes(n)))
PerformHttp:    Send(...)         -> h.Send(...); Quiet                        # starts the transaction, returns at once
                ReadHead          -> Got(ResponseHead(..)) or Got(StreamFailed(ResponseBody)), by h.ReadHead's ok
                Write(d, end)     -> h.Write(d, end); Quiet                    # returns once the native accepted the chunk
                Read(stream)      -> Got(Chunk(stream, ..)) or Got(StreamFailed(stream)), by h.Read's ok
                Close(stream)     -> h.Close(stream); Quiet
                EmitPlaintext(d)  -> h.EmitPlaintext(d); Quiet                 # bytes for the caller
PerformSession: BeginSession      -> Got(SessionBegun(s.BeginSession()))
                PublishToken      -> s.PublishToken(generation, secret, enc); Quiet
                ClearToken        -> s.ClearToken(generation); Quiet
Perform:        terminal actions  -> Quiet                                     # Run's outcome
```

Each trait has one method per action of its kind, so a port cannot miss an
action: a new constructor fails to compile in `KindOf`, a missing method
fails the port's build. Every port implements the three traits and calls the
generated `Run`. In JavaScript the asyncify pass of `build/patch-runtime.py`
makes `Run`, the `Perform*` members and the trait calls `async` while `Step`
stays synchronous ([generated.md](generated.md) section 2), so its trait
methods await inside. Swift reaches `Run` over the C ABI: its three objects
are one C callback into which the Rust side encodes each trait call
([swift-ffi.md](swift-ffi.md)). `check.py actions` holds all six ports to
the tag list. The server driver (`SHttp`, `SPerform` over the client's
`Crypto` in `EHBPServer`, Go only) has the same shape with `Option<SEvent>`
as its result and a loop of its own in `server.go`.

`stream` is `RequestBody` (the caller's body) or `ResponseBody` (the native
response). `end` is `More`, `Last` (the upload ends after `d`) or
`Aborted(code)` (the upload fails with that code). The terminal set above is
`Run`'s. The core's `EndsExchange` (`ehbp/events.dfy`) differs by design.
`Done` starts the decrypted body and does not end the exchange.
`Close(ResponseBody)`, the last action of a `CallerClose` step, does end it.
The caller's reads of a decrypted body feed `CallerRead` events (`feed`: one
`Run` per caller event; `Finished` ends the body, `Fail` fails it). Its
close feeds `CallerClose`. `Done` hands the caller a body whose read runs
the same loop.

`Run` is sequential, so the event model keeps the transaction from blocking
it: `Send` starts the request and returns at once; the `Write`s that follow
feed the upload and return when the native accepted the chunk (the
backpressure); `ReadHead`, which `Step` emits once the upload ended (or right
after a bodyless `Send`), waits for the response head. The concurrency lives
inside each `Http`: a goroutine, thread, task or unawaited promise pumps the
upload to the HTTP client while `Run` seals the next frame. `Step` itself
still holds the two lanes and accepts the head at any time (the tests feed
it mid-upload); only `Run`'s order is fixed. A `Write` to a sink the server
already closed returns at once and the data is dropped: the head then
reports what the server answered.

## 3. The API surface

Every SDK exposes the same five EHBP entry points and nothing else at the
top level; the Sigstore and verifier entry points are [surface.md](surface.md)
section 4. Idiomatic types differ. Names follow the language's casing. The shim
is committed code. `check.py api` checks that every name spelled in the
table below appears in the port's files (the column's).

| Entry point | Contract |
| --- | --- |
| constructor `Client(server, keys)` | `server` is an http(s) origin; `keys` is one of: `discover` (fetch `/.well-known/hpke-keys`), a key configuration (RFC 9458 bytes), or a public key (32 bytes). Native transport options (client, timeouts, pinning) are one optional argument. |
| `request(method, path, headers, body)` | one entry point; `body` absent, bytes, or a native stream. Returns the native response whose body is the decrypted stream or the pass-through. Convenience verbs, if any, are one-line wrappers. |
| `discover(server)` | the same discovery the constructor runs; returns the 32-byte public key the core's `Discovered` action carries, which callers cache and pass back as the public-key source. |
| `sessionRecoveryToken()` | the token of the exchange in flight, or none: a value with the two 32-byte fields `exportedSecret` and `requestEnc` and a JSON form (SPEC 6.1.1), never the JSON alone. |
| `selfCheck()` | the core's `SelfCheck` over this language's `Crypto` (`SelfCheckActions` performed, judged by `SelfCheckJudge`): the failed checks, empty on pass. |

Helpers over the pure core live behind a single `core` accessor. Each SDK
exports it for the conformance adapter and the tests only. Its generated
members are the ABI ops that take and return bytes and strings
([generated.md](generated.md) section 1). Each SDK adds hand-written helpers
that run an exchange from a token. Error classes and protocol constants are
generated from the core's code list and constants.

The spelling of each member per port follows. A KeySource is always three
forms spelled `Discover`, `Config`, `PublicKey` in the language's casing.
The discover *function* keeps the verb. So Go, where both are package-level,
spells the KeySource form `Discovered()`:

| Member | Go (`ports/go/client/client.go`, `core.go`) | Python (`ports/python/src/ehbp/client.py`, `core.py`) | JavaScript (`ports/js/src/client.ts`, `core.ts`) | Rust (`ports/rust/src/client.rs`, `core.rs`, `lib.rs`) | Kotlin (`ports/kotlin/.../client/Client.kt`, `Core.kt`) | Swift (`ports/swift/Sources/EHBP/Client.swift`, `Core.swift`) |
| --- | --- | --- | --- | --- | --- | --- |
| constructor | `client.New(server, keys, opts...)` | `Client(server, keys, http_client=)` | `await Transport.create(server, keys, options?)`; `new Transport(server, resolvedKeys, options?)` | `Client::new(server, keys, http_client).await` | `Transport(server, keys, httpClient)` | `try await EHBPClient(server:keys:session:)` |
| KeySource: discover | `client.Discovered()` | `Discover` | `{ discover: true }` | `KeySource::Discover` | `KeySource.Discover` | `.discover` |
| KeySource: config | `client.Config(bytes)` | `Config(bytes)` | `{ config }` | `KeySource::Config(vec)` | `KeySource.Config(bytes)` | `.config(data)` |
| KeySource: public key | `client.PublicKey(key)` | `PublicKey(bytes)` | `{ publicKey }` | `KeySource::PublicKey([u8; 32])` | `KeySource.PublicKey(bytes)` | `.publicKey(data)` |
| transport options | `client.WithHTTPClient(c)` | `http_client=httpx.Client` | `{ fetch, discoverInit }` | `Option<reqwest::Client>` | `OkHttpClient` | `URLSession` |
| request | `tr.RoundTrip(*http.Request)` (an `http.Client` `Transport`) | `client.request(method, path, headers=, body=)` | `transport.request(input, init?)`; `get`/`post`/`put`/`delete` | `client.request(method, path, headers, body).await` | `transport.roundTrip(request)` | `client.request(method:path:headers:body:)` or `(..., bodySource:)`; `requestStream(...)` likewise |
| discover | `client.Discover(ctx, server, opts...)` → `[]byte` | `discover(server, http_client=)` → `bytes` | `await discover(server, options?)` → `Uint8Array` | `Client::discover(server, http_client).await` → `[u8; 32]` | `discover(server, httpClient)` → `ByteArray` | `try await EHBPClient.discover(server, session:)` → `Data` |
| sessionRecoveryToken | `tr.SessionRecoveryToken()` → `*SessionRecoveryToken` | `client.session_recovery_token()` → `SessionRecoveryToken \| None` | `transport.sessionRecoveryToken()` → `SessionRecoveryToken \| undefined` | `client.session_recovery_token()` → `Option<SessionRecoveryToken>` | `transport.sessionRecoveryToken()` → `SessionRecoveryToken?` | `client.sessionRecoveryToken()` → `SessionRecoveryToken?` |
| token fields; JSON | `ExportedSecret`, `RequestEnc`; `json.Marshal`/`json.Unmarshal` | `exported_secret`, `request_enc`; `.json`, `core.parse_token` | `exportedSecret`, `requestEnc`; `core.formatToken`/`core.parseToken` | `exported_secret`, `request_enc`; `to_json()`, `core::parse_token` | `exportedSecret`, `requestEnc`; `Core.formatToken`/`Core.parseToken` | `exportedSecret`, `requestEnc`; `.json`, `init(json:)` |
| selfCheck | `client.SelfCheck()` → `[]string` | `self_check()` → `list[str]` | `await selfCheck()` → `string[]` | `tinfoil_ehbp::self_check().await` → `Vec<String>` | `selfCheck()` → `List<String>` | `await EHBPClient.selfCheck()` → `[String]` |
| `core` accessor | `client.Core()` (`CoreAPI`) | `ehbp.core` (the `core` module) | `core` | `tinfoil_ehbp::core` (module) | `sh.tinfoil.ehbp.Core` | `EHBPClient.core` (`CoreHelpers`, over the internal `Core` enum, both in `Core.swift`) |
| generated members | `ParseConfig`, `MarshalConfig`, `CheckPublicKey`, `NonceFor`, `EncodeHex`, `DecodeHex`, `FormatToken`, `ParseToken` | `parse_config`, `marshal_config`, `check_public_key`, `nonce_for`, `encode_hex`, `decode_hex`, `format_token`, `parse_token` | `parseConfig`, `marshalConfig`, `checkPublicKey`, `nonceFor`, `encodeHex`, `decodeHex`, `formatToken`, `parseToken` | `parse_config`, `marshal_config`, `check_public_key`, `nonce_for`, `encode_hex`, `decode_hex`, `format_token`, `parse_token` | `parseConfig`, `marshalConfig`, `checkPublicKey`, `nonceFor`, `encodeHex`, `decodeHex`, `formatToken`, `parseToken` | the internal `Core` enum: every op of `OPS` (`parseConfig` .. `newSession`) |
| hand-written members | `DeriveKeys`, `DecryptResponse`, `EncryptRequest` | `derive_keys`, `decrypt`, `decrypted_body` | `deriveKeys`, `decryptWithToken` | `derive_response_keys`, `ResponseDecryptor`, `SessionRecoveryToken::new`/`response_decryptor` | `deriveKeys`, `decryptWithToken` | `CoreHelpers`: `parseConfig`, `marshalConfig`, `computeNonce`, `deriveResponseKeys`, `decryptWithToken` |


## 4. The files of a port

Every port keeps the same role files under the same names. Two ports are
compared by opening the same file in both.

| Role file | What it is |
| --- | --- |
| the three `native` files | sections 1 and 2 |
| `client` | section 3, the shim |
| `core` | the test accessor: the generated `core` region plus the hand-written exchange helpers and native token type |
| `errors`, `protocol` | generated whole ([generated.md](generated.md) section 1) |

Some ports add files:

| Port | Extra file | Why |
| --- | --- | --- |
| Go | `ports/go/identity/`, `ports/go/internal/native/server.go` | the server |
| JavaScript | `ports/js/src/bundle.ts` | the typed view of the Dafny bundle: the `bundle` region rendered from the Dafny declarations ([generated.md](generated.md) section 1), the runtime's shapes by hand |
| JavaScript | `ports/js/src/sigstore.ts` | the Sigstore verifier shim: `verifyBundle(bundleJson, trustedRoot, policy, artifact, now?)` over `Sigstore.Verify` of the same bundle, or over `Sigstore.VerifyWithRoot` when `trustedRoot` is a `TrustedRoot` from `loadTrustedRoot(trustedRootJson)` (`Sigstore.LoadRoot` once per root) ([generated.md](generated.md) section 2), a `SigstorePolicy` in the fixture shape, `SigstoreError` carrying the SPEC section 6 code; the `sigstore` role of `ROLES` |
| JavaScript | `ports/js/src/verifier.ts` | the attestation verifier shim ([verifier.md](verifier.md)): `verifyAttestation(document, nonce, trust, policy, now)` over `Verifier.Verify`, a `VerifierTrust` (the Sigstore root bytes, the AMD chain PEMs, the Intel root PEM, the optional `TinfoilKeys`), a `VerifierPolicy` (the pin and its kind, the maximum age, the pinned launch, the registry ids), a `VerifierResult` of the SPEC 5.8 facts (with the `VerifierConfig` identity and the container digests under the config profile), `VerifierError` carrying the section 6 `code` and the nested Sigstore `cause`; `verifierStage` runs one conformance stage as `RunStage` of `verifier/fixtures.dfy` for the harness; the `verifier` role of `ROLES` |
| Python | `ports/python/src/ehbp/sigstore.py`, `ports/python/src/ehbp/verifier.py` | the same two shims in Python: `verify_bundle(bundle, root, policy, artifact, now=None)`, `load_trusted_root(root)` and `verify_with_root(bundle, root, policy, artifact, now=None)` with `SigstoreArtifact`, `SigstoreResult` and `SigstoreError`; `verify_attestation(document, nonce, trust, policy, now)` with `VerifierTrust`, `VerifierPolicy` (over `VerifierPin`), `VerifierResult` and `VerifierError`, and `verifier_stage(...)` for the harness; the `sigstore` and `verifier` roles of `ROLES` |
| Go | `ports/go/sigstore/sigstore.go`, `ports/go/verifier/verifier.go` | the same two shims as packages `sigstore` and `verifier`: `VerifyBundle(bundle, root, policy, artifact)`, `LoadTrustedRoot(root)` and `VerifyWithRoot(bundle, root, policy, artifact)` with a typed `Policy` (the fixture shape as JSON tags, the clock inside it), `Artifact`, `Result` and `*Error` (`Code`); `VerifyAttestation(document, nonce, trust, policy, now)` with `Trust`, `Policy` (over `Pin`), `Result` and `*Error` (`Code`, `Cause`), and `Stage(...)` for the harness; the `sigstore` and `verifier` roles of `ROLES` |
| Kotlin | `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Sigstore.kt`, `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Verifier.kt` | the same two shims in Kotlin: `verifyBundle(bundle, root, policy, artifact)`, `loadTrustedRoot(root)` and `verifyWithRoot(bundle, root, policy, artifact)` with `SigstorePolicy` (typed, the clock inside it), `SigstoreArtifact`, `SigstoreResult` and `SigstoreError`; `verifyAttestation(document, nonce, trust, policy, now)` with `VerifierTrust`, `VerifierPolicy` (over `VerifierPin`), `VerifierResult` and `VerifierError` (`code`, `causeCode`), and `verifierStage(...)` for the harness; the `sigstore` and `verifier` roles of `ROLES` |
| Rust | `ports/rust/src/sigstore.rs`, `ports/rust/src/verifier.rs`, `ports/rust/src/stage.rs` | the same two shims in Rust, typed in the core's shape: `verify_bundle(bundle, root, policy, artifact, now)`, `load_trusted_root(root)` and `verify_with_root(..)` with `SigstorePolicy` (`SigstorePolicyKind::Identity` or `Keys`, `SigstoreSelector`), `SigstoreArtifact`, `SigstoreResult` and `SigstoreError` (`code`, `detail`); `verify_attestation(document, nonce, trust, policy, now)` with `VerifierTrust`, `VerifierPolicy` (over `VerifierPin`), `VerifierResult` and `VerifierError` (`code`, `detail`, `cause`); `verifier_stage(..)` over `stage.rs`, the stage runner (`RunStage` of `verifier/fixtures.dfy` replayed over the core) that `ports/rust/ffi` includes by `#[path]` for Swift |
| Swift | `ports/swift/Sources/EHBP/Sigstore.swift`, `ports/swift/Sources/EHBP/Verifier.swift` | the same two shims over the C ABI ([swift-ffi.md](swift-ffi.md)): the generated public types of `Core.swift` are the inputs and outputs (`SigstorePolicy`, `SigstoreArtifactInput`, `SigstoreVerified`; `VerifierTrust`, `VerifierPolicy`, `VerifierOutcome`); `verifyBundle`, `TrustedRoot` (an opaque core root, freed on deinit) with `verifyWithRoot`, `SigstoreError`; `verifyAttestation`, `verifierStage`, `VerifierError`; the `sigstore` and `verifier` roles of `ROLES` |
| Swift | the `ffi` region of `Core.swift` | the same typed view |
| Kotlin | `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/identity/Identity.kt` | the public token type stays here because its package name is API |

The table with every path is in [WALKTHROUGH.md](WALKTHROUGH.md) section 5.
`NATIVE` and `ROLES` in `conformance/tools/check.py` are the lists
`check.py layout` fails on.
