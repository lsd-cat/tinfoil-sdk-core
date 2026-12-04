# The ports: native glue, pump and API surface

Every port is the same program in a different language. Each port has three
small objects of *native glue* driven by the core's actions, the pump loop,
and an API shim. The three objects are `Crypto`, `Http` and `Session`. The
core itself is [core.md](core.md). What is rendered rather than written is
[generated.md](generated.md). The SDK-facing summary of this surface is
[surface.md](surface.md). `conformance/tools/check.py` holds every port to
the shape described here. Its sections are `layout`, `bindings`, `budgets`,
`actions` and `api`. Older text called the native glue a *residue*.

## 1. The native layout

Every port has four files in a directory named `native` (`NATIVE` in
`conformance/tools/check.py`). There is one file per object plus the pump.
Each file has the same declarations in the same order (`CANONICAL`). Names
are compared with case and underscores removed. The first three files
implement the three Dafny traits of `ehbp/events.dfy` where the backend has
traits (Go, Python, Kotlin). The other ports keep the same names as plain
types.

| File | Trait (`ehbp/events.dfy`) | Declarations, in order | What it is |
| --- | --- | --- | --- |
| `crypto` | `Crypto`: `X25519`, `HmacSha256`, `AeadSeal`, `AeadOpen`, `RandomBytes` | `x25519`, `hmacSha256`, `aeadSeal`, `aeadOpen`, `randomBytes` | one native call each, bytes in, bytes out; then the trait methods, one conversion and one binding call each |
| `http` | `Http`: `Send`, `Write`, `Read`, `Close`, `EmitPlaintext` | `send`, `write`, `read`, `close` | the only block holding native state: one `Http` per request or discovery with its request and response handles, body readers and outcome; `read` and `close` dispatch on the `Stream` tag, `write` on the `BodyEnd` tag. `EmitPlaintext` is here because the plaintext goes to the caller of this exchange |
| `session` | `Session`: `BeginSession`, `PublishToken`, `ClearToken` | `beginSession`, `publishToken`, `clearToken`, `token` | a mutex around one `SessionStore`; every decision is `SessionApply`; `token` is the shim's accessor, not an action |
| `pump` | – | `perform` (JavaScript, Rust, Swift only), `run`; `seq`, `bytes`, `str`, `string`, `headerSeq`, `headerPairs`; `code`, `error` | section 2; the conversions at the runtime boundary only; the mapping from the core's `CodeString`, no table of strings |

Nothing in `native` is rendered. The directory and the line budget per file
are in `NATIVE` in `check.py`:

| Port | Directory | crypto | http | session | pump |
| --- | --- | --- | --- | --- | --- |
| Go | `ports/go/internal/native/` (package `native`; `server.go` beside the four is the server, section 4) | 120 | 170 | 60 | 225 |
| Python | `ports/python/src/ehbp/native/` | 90 | 125 | 60 | 155 |
| JavaScript | `ports/js/src/native/` | 180 | 150 | 50 | 195 |
| Rust | `ports/rust/src/native/` (`mod.rs` declares the four) | 90 | 165 | 90 | 280 |
| Kotlin | `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/native/` (`Crypto.kt` ..) | 75 | 165 | 50 | 160 |
| Swift | `ports/swift/Sources/EHBP/Native/` (`Crypto.swift` ..) | 50 | 170 | 40 | 185 |

Swift has no `seq`, `bytes`, `str`, `string`. Its bytes and strings cross
the FFI as they are.

JavaScript's `seq` copies native bytes into the runtime's byte-backed
sequence (`_dafny.Bytes`) and `bytes` returns a view of it, not a copy: the
core never writes a sequence, so a caller must not mutate the `Uint8Array` it
gets back while the core may still hold it.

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

`check.py` fails on four things. A native or role file is missing
(`layout`). A declaration is missing or misordered (`bindings`). A file is
over budget (`budgets`). An action tag has no trait method, `perform` case
or `run` case (`actions`). Everything the core does not emit as an action is
not in `native`.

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


## 2. The pump

Every port writes this loop once, by hand:

```
run(first):
    events = [first]
    loop:
        if events is empty: return                   # a step may produce no event
        actions = Step(state, events.pop())          # the core decides
        for action in actions:
            if action is terminal (Passthrough, Done, Finished, Discovered, Fail):
                record the outcome; return
            if action is Send with a body:
                lane = run on the remaining actions  # the upload: performed concurrently
            match Perform(crypto, http, session, action):   # the core dispatches
                Got(event) -> events.push(event)
                Quiet      -> nothing
                Stop       -> return                 # the upload sink is gone; this lane ends
            if action is Send with a body: break     # the lane owns the rest of this list
```

`Perform(c: Crypto, h: Http, s: Session, a: Action): Performed` in
`ehbp/events.dfy` is the dispatch. `KindOf` matches every `Action`
constructor to the object that performs it: `KCrypto`, `KHttp`, `KSession`,
or `KTerminal` for the loop's. `PerformCrypto`, `PerformHttp` and
`PerformSession` each call the trait method of the same name. Each wraps the
result in the event of the same name:

```
PerformCrypto:  X25519(s, q)      -> Got(X25519Result(c.X25519(s, q)))
                HmacSha256(k, d)  -> Got(HmacResult(c.HmacSha256(k, d)))
                AeadSeal(k, n, m) -> Got(AeadSealResult(c.AeadSeal(k, n, m)))
                AeadOpen(k, n, c) -> Got(AeadOpenResult(c.AeadOpen(k, n, c)))
                RandomBytes(n)    -> Got(RandomResult(c.RandomBytes(n)))
PerformHttp:    Send(...)         -> Got(ResponseHead(..)) or Got(StreamFailed(ResponseBody)), by h.Send's ok
                Write(d, end)     -> Quiet, or Stop when h.Write returns false
                Read(stream)      -> Got(Chunk(stream, ..)) or Got(StreamFailed(stream)), by h.Read's ok
                Close(stream)     -> h.Close(stream); Quiet
                EmitPlaintext(d)  -> h.EmitPlaintext(d); Quiet                  # bytes for the caller
PerformSession: BeginSession      -> Got(SessionBegun(s.BeginSession()))
                PublishToken      -> s.PublishToken(generation, secret, enc); Quiet
                ClearToken        -> s.ClearToken(generation); Quiet
Perform:        terminal actions  -> Quiet                                      # the loop's
```

Each trait has one method per action of its kind. So a port on `Perform`
cannot miss an action. A new constructor fails to compile in `KindOf`. A
missing method fails the port's build. How each port dispatches:

| Port | Dispatch |
| --- | --- |
| Go, Python, Kotlin | on `Perform`; `Crypto`, `Http` and `Session` implement the traits, each method one conversion at the runtime boundary and one binding call |
| Rust | a hand-written `perform` for the four `Http` cases; the rest goes to `PerformCrypto` and `PerformSession` (its `Crypto` and `Session` implement the traits) |
| JavaScript | a hand-written `perform` for the four `Http` cases and the five crypto cases (WebCrypto is asynchronous too); the rest goes to `PerformSession` |
| Swift | writes all thirteen; it drives the core over a C ABI that carries `Step` only |

JavaScript, Rust and Swift await inside their HTTP bindings. A Dafny trait
method cannot await. That is why they keep a hand-written `perform`.
`check.py actions` holds all six ports to the tag list. The server driver
(`SHttp`, `SPerform` over the client's `Crypto` in `EHBPServer`, Go only)
has the same shape with `Option<SEvent>` as its result.

`stream` is `RequestBody` (the caller's body) or `ResponseBody` (the native
response). `end` is `More`, `Last` (the upload ends after `d`) or
`Aborted(code)` (the upload fails with that code). The terminal set above is
the pump's. The core's `EndsExchange` (`ehbp/events.dfy`) differs by design.
`Done` starts the decrypted body and does not end the exchange.
`Close(ResponseBody)`, the last action of a `CallerClose` step, does end it.
`Ending` proves that a step which ends the exchange puts `ClearToken`
immediately before its last action. So the pump has performed the clear by
the time it returns on a terminal action. The caller's reads of a decrypted
body feed `CallerRead` events. Its close feeds `CallerClose`. `Done` hands
the caller a body whose read runs the same loop. The actions after a `Send`
with a body are the upload. The pump performs them on a concurrent lane: a
goroutine, thread, generator, task or unawaited promise, per language. This
is because `send` only returns once the response head arrives. For a
streamed request that happens after the body was written.


## 3. The API surface

Every SDK exposes the same five entry points and nothing else at the top
level. Idiomatic types differ. Names follow the language's casing. The shim
is committed code. `check.py api` checks that every name spelled in the
table below appears in the port's files (the column's).

| Entry point | Contract |
| --- | --- |
| constructor `Client(server, keys)` | `server` is an http(s) origin; `keys` is one of: `discover` (fetch `/.well-known/hpke-keys`), a key configuration (RFC 9458 bytes), or a public key (32 bytes). Native transport options (client, timeouts, pinning) are one optional argument. |
| `request(method, path, headers, body)` | one entry point; `body` absent, bytes, or a native stream. Returns the native response whose body is the decrypted stream or the pass-through. Convenience verbs, if any, are one-line wrappers. |
| `discover(server)` | the same discovery the constructor runs; returns the 32-byte public key the core's `Discovered` action carries, which callers cache and pass back as the public-key source. |
| `sessionRecoveryToken()` | the token of the exchange in flight, or none: a value with the two 32-byte fields `exportedSecret` and `requestEnc` and a JSON form (SPEC 6.1.1), never the JSON alone. |
| `selfCheck()` | `SelfCheckActions` performed through this language's bindings, judged by `SelfCheckJudge`: the failed checks, empty on pass. |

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
| generated members | `ParseConfig`, `MarshalConfig`, `CheckPublicKey`, `NonceFor`, `EncodeHex`, `DecodeHex`, `FormatToken`, `ParseToken` | `parse_config`, `marshal_config`, `check_public_key`, `nonce_for`, `encode_hex`, `decode_hex`, `format_token`, `parse_token` | `parseConfig`, `marshalConfig`, `checkPublicKey`, `nonceFor`, `encodeHex`, `decodeHex`, `formatToken`, `parseToken` | `parse_config`, `marshal_config`, `check_public_key`, `nonce_for`, `encode_hex`, `decode_hex`, `format_token`, `parse_token` | `parseConfig`, `marshalConfig`, `checkPublicKey`, `nonceFor`, `encodeHex`, `decodeHex`, `formatToken`, `parseToken` | the internal `Core` enum: every op of `OPS` (`parseConfig` .. `selfCheckJudge`) |
| hand-written members | `DeriveKeys`, `DecryptResponse`, `EncryptRequest` | `derive_keys`, `decrypt`, `decrypted_body` | `deriveKeys`, `decryptWithToken` | `derive_response_keys`, `ResponseDecryptor`, `SessionRecoveryToken::new`/`response_decryptor` | `deriveKeys`, `decryptWithToken` | `CoreHelpers`: `parseConfig`, `marshalConfig`, `computeNonce`, `deriveResponseKeys`, `decryptWithToken` |


## 4. The files of a port

Every port keeps the same role files under the same names. Two ports are
compared by opening the same file in both.

| Role file | What it is |
| --- | --- |
| the four `native` files | sections 1 and 2 |
| `client` | section 3, the shim |
| `core` | the test accessor: the generated `core` region plus the hand-written exchange helpers and native token type |
| `errors`, `protocol` | generated whole ([generated.md](generated.md) section 1) |

Some ports add files:

| Port | Extra file | Why |
| --- | --- | --- |
| Go | `ports/go/identity/`, `ports/go/internal/native/server.go` | the server |
| JavaScript | `ports/js/src/bundle.ts` | the typed view of the Dafny bundle |
| JavaScript | `ports/js/src/sigstore.ts` | the Sigstore verifier shim: `verifyBundle(bundleJson, trustedRoot, policy, artifact, now?)` over `Sigstore.Verify` of the same bundle, or over `Sigstore.VerifyWithRoot` when `trustedRoot` is a `TrustedRoot` from `loadTrustedRoot(trustedRootJson)` (`Sigstore.LoadRoot` once per root) ([generated.md](generated.md) section 2), a `SigstorePolicy` in the fixture shape, `SigstoreError` carrying the SPEC section 6 code; the `sigstore` role of `ROLES` |
| JavaScript | `ports/js/src/verifier.ts` | the attestation verifier shim ([verifier.md](verifier.md)): `verifyAttestation(document, nonce, trust, policy, now)` over `Verifier.Verify`, a `VerifierTrust` (the Sigstore root bytes, the AMD chain PEMs, the Intel root PEM, the optional `TinfoilKeys`), a `VerifierPolicy` (the pin and its kind, the maximum age, the pinned launch, the registry ids), a `VerifierResult` of the SPEC 5.8 facts (with the `VerifierConfig` identity and the container digests under the config profile), `VerifierError` carrying the section 6 `code` and the nested Sigstore `cause`; `verifierStage` runs one conformance stage as `RunStage` of `verifier/fixtures.dfy` for the harness; the `verifier` role of `ROLES` |
| Swift | the `ffi` region of `Core.swift` | the same typed view |
| Kotlin | `ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/identity/Identity.kt` | the public token type stays here because its package name is API |

The table with every path is in [WALKTHROUGH.md](WALKTHROUGH.md) section 5.
`NATIVE` and `ROLES` in `conformance/tools/check.py` are the lists
`check.py layout` fails on.
