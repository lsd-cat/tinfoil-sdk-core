# The verified EHBP core

Everything the protocol decides is Dafny. The files are listed below, one
role each, in reading order. `ehbp/rules.dfy` holds the rule lemmas and
`ehbp/tests.dfy` the tests. Neither is translated.

The cores sit over the protocol-independent kit under `shared/kit`
(`shared/kit/README.md`). One module per concern:

| Module | Holds | Used by |
| --- | --- | --- |
| `Kit.Bytes` | big-endian integers, ASCII, `Iota`, `ByteAt` | `EHBP` |
| `Kit.Hex` | strict hex | `EHBP` |
| `Kit.Utf8` | lenient UTF-8, U+FFFD | `EHBP` |
| `Kit.Json` | bounded RFC 8259 parser, `Escape` | `EHBP` |
| `Kit.Hkdf` | HKDF-SHA256 as a job over HMAC results | `EHBP` |
| `Kit.Base64`, `Kit.Utf8Strict`, `Kit.Jcs`, `Kit.Der`, `Kit.Merkle`, `Kit.Time`, `Kit.Pattern` | the modules the Sigstore core builds on | the Sigstore core |

`EHBP` does not include the Sigstore seven, so no EHBP bundle carries them.
The kit's tests are in `shared/kit/tests.dfy`. Proofs travel with the code.

Each SDK keeps its *native glue*: three objects, the entry into `Run` and an API shim
([ports.md](ports.md)). The core drives the three objects (`Crypto`, `Http`,
`Session`) through events and actions. Older text called the glue a residue.
What is derived from a machine-readable source is rendered by
`conformance/tools/gen.py` ([generated.md](generated.md)). Everything else is
committed code. `conformance/tools/check.py` holds it to the shape described
in these documents. Every sentence names the file it can be checked against.

The core builds on six modules of the Dafny standard library, vendored under
`shared/std` and pruned to what the sources reach. `shared/std/README.md`
names the tag and the keep list. `shared/std/sync.sh` re-copies and re-prunes
them ([generated.md](generated.md) section 5).

| Module | Used for |
| --- | --- |
| `Std.Wrappers` | `Option`, `Result` |
| `Std.BoundedInts` | `uint8` .. `uint64`, `bytes` |
| `Std.Math` | `Min`, `Max` |
| `Std.Collections.Seq` | `Repeat`, `Last`, `Flatten` |
| `Std.Relations` | what `Seq` imports |

Every failing `Result` carries `EHBP.Fault(code, message)`. `Result<T, Fault>`
is `Success(value)` or `Failure(Fault(code, message))`. The files are
`include`d, so every translation compiles them into its bundle. `dafny verify`
leaves them alone: included files are not verified unless
`--verify-included-files` is passed.

Six Dafny files and the kit, one role each, in reading order:

| File | Role | Translated into |
|---|---|---|
| `shared/kit/*.dfy` | The protocol-independent kit, one module per concern (the table above). Proofs travel with the code (`shared/kit/README.md`). | every port (the EHBP five); none yet (the Sigstore seven) |
| `ehbp/core.dfy` | Module `EHBP`: pure protocol functions. Key configuration (SPEC 3), headers and nonce (SPEC 4.1–4.2), framing (4.3), nonce computation (4.4.1), response classification (5.1, 5.3, 5.4.2), origin and request validation (5.1). | every port |
| `ehbp/events.dfy` | Module `EHBPEvents`: the client as a pure state machine. Events, actions, HPKE (RFC 9180) over the kit's HKDF, the two JSON documents over the kit's parser, the frame decoder, session-recovery rules (SPEC 6), `Step`, the self-check vectors, then the ghost proofs. | every port |
| `ehbp/server.dfy` | Module `EHBPServer`: the server as a state machine over the same primitives (SPEC 5.2, 7.4), and its proofs. | Go only |
| `ehbp/rules.dfy` | One lemma per normative SPEC rule, named `Spec_<section>_<rule>`, each quoting the rule in its comment. The table in section 3 maps all 79 rules to a lemma or a fixture. | never (ghost) |
| `ehbp/tests.dfy` | The 20 `{:test}` drivers: RFC vectors, happy paths, failure paths. | never |
| `ehbp/fixtures.dfy` | Emits the non-crypto conformance fixtures; run through two backends and diffed by `conformance/tools/fixture_check.py`. | Go and Python, at check time |
| `sigstore/core.dfy`, `sigstore/rules.dfy`, `sigstore/tests.dfy` | The Sigstore bundle verifier of `sigstore/SPEC.md` in the same shape, over the kit's seven Sigstore modules: [sigstore.md](sigstore.md). | none yet (the Python fixture run only) |
| `verifier/core.dfy`, `verifier/rules.dfy`, `verifier/tests.dfy` | The Tinfoil v3 attestation verifier of `verifier/SPEC.md` in the same shape, over the Sigstore core (every endorsement bundle) and its X.509 node helpers; stage 1 is the release profile on SEV-SNP: [verifier.md](verifier.md). | none yet (the Python fixture run only) |

`dafny verify --verification-time-limit 120 shared/kit/*.dfy ehbp/*.dfy sigstore/*.dfy verifier/*.dfy` is the proof.
`dafny test ehbp/tests.dfy` runs the drivers. `dafny test shared/kit/tests.dfy`
runs the kit's vectors. `build/generate.sh` and `build/generate-events.sh`
translate into `ports/<lang>/generated/` and patch the runtimes
(`build/patch-runtime.py`, [generated.md](generated.md) section 2).

## 1. Purpose and trust boundary

Verified (`dafny verify`, run by the `verify` job of
`.github/workflows/ci.yml`):

| File | Module | Verified content |
| --- | --- | --- |
| `shared/kit/*.dfy` | the kit | hex (`Kit.Hex.DecodeHex`, `EncodeHex`), the big-endian and ASCII helpers (`Kit.Bytes`), lenient UTF-8 (`Kit.Utf8.Decode`), the JSON parser (`Kit.Json.ParseJson`, `Escape`) and HKDF as a job over HMAC results (`Kit.Hkdf.Job`, `JobStep`) |
| `ehbp/core.dfy` | `EHBP` | the error codes (`Code`, `CodeString`, `Codes`), the two KEMs and the protocol constants (`Kem` .. `MaxEmptyReads`), the nonce (`ComputeNonce`, `NonceFor`), the ML-KEM key check (`MlKemKeyValid`), the key configuration (`ParseConfig`, `MarshalConfig`, `CheckPublicKey`), the token (`Token`, `ValidateTokenFields`), the response classifier (`Classify`, `ClassifyProblem`, `ClassifyDiscovery`), the origin and request guards (`MakeOrigin`, `ValidateRequest`, `DropFraming`) |
| `ehbp/events.dfy` | `EHBPEvents` | the client exchange as a pure step function (`Step`), the kit's HKDF job as an action (`JobAction`), HPKE base mode under either KEM over `RandomBytes`, `X25519`, `MlKem768Encaps`, `Sha3` and `HmacSha256` (`Hpke`, `HpkeStep`, the X-Wing combiner `XWingCombinerInput`), the frame decoder (`Dec`, `Push`, `Finish`), the two JSON documents (`ParseProblem`, `ParseToken`, `FormatToken`), the session rules (`SessionStore`, `SessionApply`) and the self-check vectors (`SelfCheckActions`, `SelfCheckJudge`) |
| `ehbp/server.dfy` | `EHBPServer` | the server exchange (`ServerInitial`, `ServerStep`), used by the Go middleware only (`ports/go/internal/native/server.go`, `ports/go/identity/middleware.go`) |
| `ehbp/rules.dfy` | `SpecRules` | the normative rules of `ehbp/SPEC.md` as lemmas over the two machines and the pure functions (section 3); verified, never translated |

Native and trusted, per language:

| Trusted | Detail |
| --- | --- |
| Seven crypto primitives | one per `Action` constructor: `RandomBytes`, `X25519`, `MlKem768Encaps` (ML-KEM-768, FIPS 203), `Sha3` (SHA3-256), `HmacSha256`, `AeadSeal` (AES-256-GCM, empty AAD), `AeadOpen`; the Go server adds `MlKem768Decaps` |
| One HTTP transaction | `send`, `write`, `read`, `close`, and `emitPlaintext` for its caller ([ports.md](ports.md) section 1) |
| A mutex | around one `SessionStore` value |
| The Dafny backends and their runtimes | `generated/{go,js,python,rust,java}` and the runtime patches of `build/patch-runtime.py` ([generated.md](generated.md) section 2), including `asyncify`, which makes the JavaScript Sigstore and verifier methods `async` so their trait object can be WebCrypto |
| For Swift, the Rust bundle | behind the C ABI of `ports/rust/ffi`, and the coders on both sides of it ([swift-ffi.md](swift-ffi.md)) |

A port's native files inspect no status code, header value, nonce, frame
length, JSON member or crypto result. They hand them to the core as events. The core checks every result's length. It refuses an all-zero
X25519 output, the mark of a low-order point (RFC 9180 section 7.1.1,
`HpkeStep`, `WellFormed`). So no port carries that check itself.

Every backend generates a string rendering for each datatype:

| Backend | Printer |
| --- | --- |
| Go | `String` |
| JS | `toString` |
| Python | `__dafnystr__` and `__repr__` |
| Rust | `Debug` and `DafnyPrint` |
| Java | `toString` |

The patch step (`SECRET_TYPES` in `build/patch-runtime.py`) rewrites the
generated printer of every constructor that holds key material to
`<Module>.<Datatype>.<Ctor>(<redacted>)`:

| Module | Redacted constructors |
| --- | --- |
| `EHBP` | `EHBP.Token` |
| `EHBPEvents` | the `Event` results `RandomResult`, `X25519Result`, `MlKemEncapsResult`, `Sha3Result`, `HmacResult`; the `Action`s `PublishToken`, `X25519`, `Sha3`, `HmacSha256`, `AeadSeal`, `AeadOpen`; `Ctx`, `Hpke.HEnc`, `Hpke.HEncaps`, `Hpke.HDecaps`, `Hpke.HSchedule` and `RespKdf` (the response key derivation both machines run) |
| `Kit.Hkdf` | both `Job` constructors and `JobOut.Output` |
| `EHBPServer` | the same crypto events and actions plus `MlKem768Decaps`, `Phase.AwaitNonce` (the exported secret), `Phase.DecapHybrid` (the X25519 scalar), `KeyPair` and `SState` |

Containers (`State`, `SessionStore`, `HpkeOut`, the `Response` body phases)
print those fields through the constructor's own printer. So logging any core
value cannot expose a secret. Equality and hashing are unchanged.


## 2. The event model

The declarations of `ehbp/events.dfy`, verbatim in constructor order. The
order is the wire tag of the C ABI (`docs/swift-ffi.md`):

```
datatype Stream  = RequestBody | ResponseBody
datatype BodyEnd = More | Last | Aborted(code: Code)

datatype Event =
  | Start(verb, url, scheme, host, port, hasPort, hasUserinfo, headers, hasBody)
  | DiscoverStart
  | SessionBegun(generation)
  | RandomResult(data) | X25519Result(point) | MlKemEncapsResult(ss, ct) | Sha3Result(digest) | HmacResult(mac)
  | AeadSealResult(ciphertext) | AeadOpenResult(ok, plaintext)
  | ResponseHead(status, headers, redirected)
  | Chunk(stream, data, eof) | StreamFailed(stream)
  | CallerRead | CallerClose

datatype Action =
  | BeginSession | PublishToken(generation, exportedSecret, requestEnc) | ClearToken(generation)
  | RandomBytes(length) | X25519(scalar, point) | MlKem768Encaps(pk) | Sha3(data) | HmacSha256(key, data)
  | AeadSeal(key, nonce, plaintext) | AeadOpen(key, nonce, ciphertext)
  | Send(verb, url, headers, hasBody) | Write(data, end) | Read(stream) | Close(stream)
  | EmitPlaintext(data)
  | Passthrough(status, headers, prefix) | Done(status, headers) | Finished
  | Discovered(publicKey) | Fail(code, message)
```

Every field is a tag, integer, boolean, byte sequence, string or `Headers`
(`seq<(string, string)>`). So the same `Step` is driven over a C interface.
The result of a crypto or I/O action is the event of the same name. The other
actions answer as follows:

| Action | Answered by |
| --- | --- |
| `Send` | `ResponseHead` or `StreamFailed(ResponseBody)` |
| `Read(stream)` | `Chunk(stream, ..)` or `StreamFailed(stream)` |
| `BeginSession` | `SessionBegun` |
| `PublishToken`, `ClearToken`, `Write`, `Close` | no event |

`Write`'s `end` is `More`, `Last` or `Aborted(code)`. `Last` means the upload
ends after this data. `Aborted(code)` means the upload fails with that code.
The caller's reads of a decrypted body are `CallerRead` events. Its close is
`CallerClose`.

Entry points:

| Entry point | What it is |
| --- | --- |
| `Initial(origin, publicKey)` | the state of a client; a request starts with `Start(..)` and discovery with `DiscoverStart` |
| `ResponseOnly(origin, token)` | a state that only decrypts; `DecryptStart` and `DeriveStart` pair it with the `ResponseHead` event `Run` starts from |
| `KeysOf` | reads the derived key and nonce base once `Done` was emitted |

That is what the two token helpers every SDK exposes rest on
([ports.md](ports.md) section 3).

The server has its own `SEvent` and `SAction`. The crypto events and actions
are mapped one to one (`ToEvent`, `ToAction`).

| Kind | Constructors |
| --- | --- |
| `SEvent` | `RequestStart`, `HandlerRead`, `HandlerHead`, `HandlerChunk`, `HandlerDone` |
| `SAction` | `PassRequest`, `Respond`, `Dispatch`, `StartResponse`, .. |


## 3. Proven properties

Predicates of `ehbp/events.dfy`, each stated in one sentence:

| Predicate | States |
| --- | --- |
| `EndsExchange(a)` | `Fail`, `Finished`, `Passthrough`, `Discovered` and `Close` are the actions that end the exchange. This is not `Run`'s terminal set ([ports.md](ports.md) section 2: `Passthrough`, `Done`, `Finished`, `Discovered`, `Fail`). `Done` starts the decrypted body and does not end the exchange. `Close(ResponseBody)`, the last action of a `CallerClose` step, does. |
| `Ends(acts)` | the list contains an action that ends the exchange |
| `NoClear(acts)` | no `ClearToken` |
| `ClearsOnce(acts, g)` | exactly one `ClearToken`, and it carries generation `g` |
| `NoEmit(acts)` | no `EmitPlaintext` |
| `Contract(s, e, r)` | what `Step` ensures. A list that ends leaves the token unpublished. It clears the token exactly once if it was published, and never otherwise. A list that does not end never clears it. Plaintext is emitted only by the step whose event is a successful `AeadOpenResult` in the `Opening` response state. Every emitted chunk is that open's plaintext or a chunk `Opening` already held (`EmitsOpened`). The chunks `Opening` holds are empty when a body chunk starts. Otherwise they grow only by the plaintext of the successful open the step consumed (`ChunksFromOpens`). So by induction every released byte came out of an `AeadOpen` that succeeded. |
| `Ending(s, r)` | what `End`, `Abort` and `Unexpected` ensure. The last action ends the exchange. A published token is cleared exactly once by the action just before it. So `Run` has performed the clear when it returns on the last action. The token is unpublished, and nothing is emitted. |
| `Kit.Hkdf.JobStep` | ensures an `Output` has the requested length (`HashLength` for extract); `Piece` ensures it is the slice it stands for |

Predicates of the server (`EHBPServer`):

| Predicate | States |
| --- | --- |
| `Inv(s)` | an `Exporting`, `AwaitNonce`, `Deriving` or `Running` phase has seen an authenticated plaintext byte |
| `TerminalLast(acts)` | a terminal server action (`PassRequest`, `Respond`, `Dispatch`, `Close(ResponseBody)`, `Write(_, Aborted)`) is the last of its list |
| `Contract(s, e, r)` | what `ServerStep` ensures. Plaintext only on a successful `AeadOpenResult`, and only that open's plaintext. The payload flag is first set only by a successful open of a non-empty plaintext (`PayloadOnlyFromPlaintext`, SPEC 5.2's "at least one byte"). `Dispatch` only in `Running` with a payload. `TerminalLast`, and `Inv`. |

Lemmas of `ehbp/core.dfy`. `CodeStringsAreDistinct` and
`MarshalParseRoundTrip` come first. The rest are ghost only, at the end of the
file:

| Lemma | States |
| --- | --- |
| `CodeStringsAreDistinct` | – |
| `MarshalParseRoundTrip` | – |
| `ComputeNonceInjective` | `ComputeNonce(base, a) != ComputeNonce(base, b)` for `a != b`, through `Kit.Bytes.ByteAtDetermines` (the eight low bytes determine a `uint64`) |
| `ComputeNonceZero` | `ComputeNonce(base, 0) == base` |
| `NonceByte` | byte `j >= 4` of the nonce is `base[j] XOR` byte `11 - j` of the sequence number |
| `ValidateHeadersOk` / `ValidateHeadersFromReserved` | a request validates iff no header is reserved |
| `DropFramingKeeps` / `DropFramingComplete` | `DropFraming` removes exactly the framing headers |
| `NoHeaderValues` | – |

Lemmas of the kit:

| Module | Lemmas |
| --- | --- |
| `Kit.Hex` | `DecodeEncodeHex` (`DecodeHex(EncodeHex(b)) == Some(b)`), `EncodeHexLowercase` |
| `Kit.Bytes` | `U32BE32`, `U16BE16`, `U32Slice`, `ByteAtDetermines` |
| `Kit.Json` | `EscapePlain` |
| `Kit.Hkdf` | `JobStepContinues` |

Ghost proofs at the end of `EHBPEvents` follow. Nothing is compiled. The
bundles are unchanged apart from `expect` positions.

The decoder as a stream:

| Name | States |
| --- | --- |
| `Consecutive(fs, acc, from, upto)` | `fs` extends `acc` by frames numbered `from .. upto-1` |
| `FramesConsecutive`, `PushConsecutive` | `Push` numbers the frames it yields consecutively from `d.next` |
| `WFPending`, `FramesPendingWF` | what is left pending is never a complete, empty or oversized frame |
| `FramesShift`, `FramesAppend`, `FramesPendingIrrelevant`, `FramesAcc`, `PushIsOneShot`, `PushAllIsOneShot` | `Push` over any chunking yields the frames, decoder and error of `Frames` over the concatenation |
| `Wire`, `Numbered`, `FramesOneFrame`, `WireFrames`, `FramingRoundTrip` | the concatenation of `Frame(ct_i)`, split however, decodes to `Framed(d.next + i, ct_i)` in order with no error |

The sequence number is not on the wire (SPEC 4.3). The decoder assigns it. So
a replayed or reordered frame is caught by the AEAD nonce, not the framing
(`decrypt-response-replayed-frame`, `decrypt-response-reordered-frames`).

The invariant `Inv(s)` is preserved by `Step` (`StepInv`). It is true of
`Initial` and `ResponseOnly`. Its clauses:

| Clause | States |
| --- | --- |
| commitment | encryption is committed to only with a plaintext byte in hand |
| `AwaitExport` | runs the export job of this exchange's context (`Continues(job, ExportJob(s.ctx, "ehbp response", 32))`) |
| `AwaitKeys` | runs the response key derivation `RespKdf` over `token.requestEnc`, the head's nonce and `token.exportedSecret` (`AwaitKeysInv`). `RespKdfStart`, `RespKdfStep`: `Extract(enc + nonce, secret)`, then `Expand(prk, "key", 32)`, then `Expand(prk, "nonce", 12)`. It is the one machine both the client and the server drive. `RespKdfInv` is preserved by `RespKdfStepInv`. |
| `Opening` | its frames are consecutive and end just before `dec.next` (`FramesEndAt`); its chunks are non-empty |
| request headers | the kept request headers are never reserved |

Nonce uniqueness. A lane (`View`: live, dead, outstanding call, mark, key,
base) is what one direction's AEAD calls look like from the state.

| Name | States |
| --- | --- |
| `SealView` | the request lane: mark `ctx.seqNo`, outstanding while `Sealing` |
| `OpenView` | the response lane: mark the frame being opened, else `dec.next` |
| `ViewStep(v, w, issued)` | what one step may do to a lane |
| `StepSealView`, `StepOpenView` | `Step` does only that, and every `AeadSeal` / `AeadOpen` it issues uses the lane's key and `ComputeNonce(base, mark)` |
| `MarksIncrease` | along any run of views the marks of the issuing steps strictly increase under one key and base |
| `IsRun(states, events)`, `Acts`, `RunInv` | – |
| `RequestNoncesDistinct`, `ResponseNoncesDistinct` | two seals (two opens) of one run use the same key and different nonces |

Result validation:

| Name | States |
| --- | --- |
| `WellFormed(s, e)` | a `RandomResult` of 32 bytes; an `X25519Result` of 32 bytes that are not all zero; an `MlKemEncapsResult` of 32 and 1088 bytes; a `Sha3Result` of 32; an `HmacResult` of 32; an `AeadSealResult` of the outstanding plaintext plus the tag; an `AeadOpenResult` that is `ok` and the outstanding ciphertext minus the tag |
| `MalformedResultRefused` | any other result ends the exchange or aborts the upload (`Refused`), issues no crypto (`NoCrypto`), emits nothing, and leaves `ctx` and the response keys (`RespKeys`) unchanged |

Key binding: five named predicates, proved by `StepKeyFacts`. Each is restated
by its own lemma (`StepCtxSetOnce` ..), which `ehbp/rules.dfy` cites clause by
clause.

| Predicate | States |
| --- | --- |
| `CtxSetOnce` | `ctx` is set once, by `HReady` of this exchange's HPKE setup with `seqNo` 0, and afterwards only `Bump`ed |
| `TokenSetOnce` | the token is set once, when published, and is constant while `Exchanging` |
| `PublishShape` | `PublishToken(g, secret, enc)` is action 0 of the step that completes the export job, with `g` the current generation, `enc` the setup's `enc` and `secret` the job's output; `Send` (carrying `Ehbp-Encapsulated-Key: hex(enc)`) is action 1 |
| `RespDerivationStart` | the response derivation starts from the token in flight and the nonce `Classify` returned for this head |
| `RespCtxOnce` | the response context is created once, from the two expansions |

The step lemmas are proved per phase, split the same way:

| Lemma | Per-phase helpers |
| --- | --- |
| `StepKeyFacts` | `KeyFactsSetup`, `KeyFactsExport`, `KeyFactsUpload`, `KeyFactsResponse`, `KeyFactsElsewhere` |
| `StepSealView` (`SealFacts`) | `SealFactsExport`, `SealFactsUpload`, `SealFactsElsewhere` |
| `StepInv` | `InvStart`, `InvExport`, `InvResponse`, `InvElsewhere` |
| `StepOpenView` (`OpenFacts`) | `OpenFactsResponse`, `OpenFactsElsewhere` |

Ghost proofs at the end of `EHBPServer`, the same shape:

| Name | States |
| --- | --- |
| `ReqOf` | – |
| `SInv` | `Inv` plus: `Opening` frames consecutive before `dec.next` and, once a payload byte authenticated, all at sequence number 1 or more; a `ReqFailed(422)` lane and `Idle` / `Decap` have no payload; `Exporting` runs the export job of `s.ctx`; `DerivingInv`: `Deriving` runs `RespKdf` (`RespKdfInv`) over `s.enc` and a 32-byte nonce; `Running` carries a 32-byte nonce |
| `LaneStepInv`, `ServerStepInv` | `ServerStepInv` is split over `SInvPeek`, `SInvDerive`, `SInvRunning`, `SInvElsewhere` |
| `SealView` | the response lane |
| `OpenView` | the request lane |
| `StepSealView`, `StepOpenView` | `SealFacts` and `OpenFacts` likewise, split over `SealFactsResponse`, `SealFactsElsewhere`, `OpenFactsLane`, `OpenFactsElsewhere` |
| `IsRun`, `Acts`, `RunInv` | – |
| `ResponseNoncesDistinct`, `RequestNoncesDistinct` | – |
| `WellFormed`, `MalformedResultRefused` | a malformed result ends the exchange or fails the request lane for good, issues no AEAD, emits nothing, never dispatches, and leaves `ctx` and the response keys unchanged |
| `StepKeyFacts` | per phase as on the client, over `CtxSetOnce` (`ctx` is set once by decapsulating this request's `enc`), `RespCtxOnce` (the response context is created once from the last expansion, then is only `Bump`ed) and `HeadCarriesNonce` (`StartResponse` sends the nonce the keys were derived from) |

### The ten properties, in plain words

Every `Step` carries `ensures Contract(s, e, r)` ([`ehbp/events.dfy#L628`](../ehbp/events.dfy#L843)). Every `ServerStep` likewise ([`ehbp/server.dfy#L269`](../ehbp/server.dfy#L471)). The predicates it is built from (`Terminal`, `Ends`, `NoClear`, `ClearsOnce`, `NoEmit`) are at [`ehbp/events.dfy#L95`](../ehbp/events.dfy#L116). Each property below is stated once. Then come the lemmas that prove it. Then what it means to a reader who does not read Dafny.

**1. Plaintext only after authentication** (SPEC 5.4.1, 4.3)
- **Property:** a step releases plaintext only on one event: a successful AEAD open of a response frame in the `Opening` state. What it releases is that open's plaintext or a chunk `Opening` already held. That chunk in turn came from an earlier successful open (`EmitsOpened`, `ChunksFromOpens`). The server's `Contract` says the same of its request frames: each `EmitPlaintext` carries `e.plaintext` of the successful open. It sets its payload flag only on a non-empty authenticated plaintext (`PayloadOnlyFromPlaintext`).
- **Lemma(s):** `Contract` (client, server), `Spec_5_4_1_FailClosed`, `Spec_4_3_NoPlaintextAfterFailure`.
- **Means:** the application never sees a byte that did not come out of a frame that authenticated. It sees nothing after the first frame that fails.

**2. The recovery token is cleared exactly once, and only when the exchange ends** (SPEC 6.3)
- **Property:** a terminal action list clears a published token once, under the generation it was published with. A non-terminal step never clears it. In Dafny: `Ends(r.1) ==> !r.0.published && (if s.published then ClearsOnce(r.1, s.generation) else NoClear(r.1))` and `!Ends(r.1) ==> NoClear(r.1)`.
- **Lemma(s):** `Contract`, `Ending`, `SessionApply`, `Spec_6_3_TokenClearedExactlyOnceWhenExchangeEnds`, `Spec_6_3_NewRequestSupersedesToken`, `Spec_6_3_TokenSetOncePerExchange`, `Spec_6_TokenPublishedBeforeSend`.
- **Means:** every port consumes the token the same way on pass-through, early close, failure and completion. A stale exchange cannot clear a newer one's token.

**3. Nonces never repeat under a key** (SPEC 4.4.1)
- **Property:** two `AeadSeal` actions (or two `AeadOpen`) in one run under the same key carry different nonces.
- **Lemma(s):** [`RequestNoncesDistinct` `#L1615`](../ehbp/events.dfy#L1912) on the client. [`ResponseNoncesDistinct` `#L1632`](../ehbp/events.dfy#L1929) likewise. The server has the same two lemmas. The first is at [`#L754`](../ehbp/server.dfy#L817). The second is at [`#L772`](../ehbp/server.dfy#L817). They are built from `ComputeNonceInjective` ([`ehbp/core.dfy#L586`](../ehbp/core.dfy#L702)): the nonce is injective in the sequence number for a fixed base. `SealView`/`OpenView` ([`#L1526`](../ehbp/events.dfy#L1746)) project each step onto the key, base and sequence number it issued. `MarksIncrease` ([`#L1495`](../ehbp/events.dfy#L1669)) says the sequence number strictly increases per direction. `StepInv` ([`#L1421`](../ehbp/events.dfy#L1613)) is the invariant `Step` preserves. Then `Spec_4_4_1_NoncesNeverRepeat`, `Spec_4_4_1_NoncesNeverRepeatOnTheServer`, `Spec_4_4_1_NonceIsBaseXorSequence`, `Spec_4_4_1_SequenceStartsAtZero`, `Spec_6_2_1_SequenceFromZeroPerNonEmptyFrame`.
- **Means:** AES-GCM is only safe while no nonce is reused under a key. The core cannot issue a repeat in either direction on either side.

**4. The two directions use different keys** (SPEC 4.4.1)
- **Property:** the request and response keys come from distinct HKDF invocations of the exporter secret. The labels and lengths are the ones the SPEC fixes.
- **Lemma(s):** `Spec_4_4_1_DirectionsUseDistinctDerivations`, `Spec_4_4_1_ResponseKeyDerivation`, `Spec_4_4_1_ExportLabelAndLength`.
- **Means:** a response can never be decrypted with the request key or the other way round. So the two streams cannot be confused or swapped.

**5. Wrong-length or all-zero results are refused**
- **Property:** a crypto result event of the wrong length (shared secret, ML-KEM secret or ciphertext, digest, HMAC, AEAD output, random bytes) is refused. So is an all-zero X25519 output (a low-order point, RFC 9180 section 7.1.1). Refusing ends the exchange or aborts the upload without issuing further crypto, emitting plaintext, or changing the context or response keys.
- **Lemma(s):** [`MalformedResultRefused` `#L1693`](../ehbp/events.dfy#L1888) on the client. The server's `MalformedResultRefused` is at [`#L829`](../ehbp/server.dfy#L892). Both are over `WellFormed` ([`#L1665`](../ehbp/events.dfy#L1963)).
- **Means:** a buggy or hostile native binding can make the exchange fail. It cannot feed the key schedule a result of the wrong shape. A result of the right shape but the wrong value is another matter: a MAC of 32 bytes that is not the HMAC, say. That is what the native primitives are trusted for (section 1).

**6. Key binding across the exchange**
- **Property:** the request context is created once by the HPKE setup with sequence number 0 and afterwards only advanced. The published token equals this exchange's `(exporterSecret, requestEnc)`. `PublishToken` is the first action of its step and precedes `Send`. The response context is derived once, from the in-flight token and this response's nonce.
- **Lemma(s):** [`StepKeyFacts` `#L1705`](../ehbp/events.dfy#L1987) on the client. The server's `StepKeyFacts` is at [`#L843`](../ehbp/server.dfy#L960). Then `Spec_7_2_FreshHpkePerExchange`, `Spec_6_1_TokenIsExportAndEnc`, `Spec_6_2_DecryptWithToken`.
- **Means:** the keys of a response are tied to the very request that produced them. So a response cannot be replayed against or mixed with another exchange.

**7. Framing is lossless and bounded** (SPEC 4.3)
- **Property:** the concatenation of encoded frames, split at any chunk boundaries, decodes to exactly those frames in order. A length prefix above the cap is rejected on the prefix. A frame shorter than the tag fails. EOF inside a frame is `FRAMING_TRUNCATED`.
- **Lemma(s):** [`FramingRoundTrip` `#L1362`](../ehbp/events.dfy#L1610), `PushAllIsOneShot`, `PushConsecutive`, `Spec_4_3_FramingRoundTrip`, `Spec_4_3_ChunkTooLargeRejectedOnThePrefix`, `Spec_4_3_SenderFramesBounded`, `Spec_6_2_1_PartialFrameRejectedAtEof`, `Spec_4_3_ZeroLengthFrameSkipped`.
- **Means:** however the network chops the body, the receiver sees the frames the sender wrote. Memory stays bounded by one frame. A cut-off body is reported rather than silently accepted.

**8. The server dispatches only after authenticated plaintext** (SPEC 5.2, 7.4)
- **Property:** `Inv` (keys derived and the handler running imply a payload byte authenticated). `Dispatches(r.1) ==> r.0.phase.Running? && r.0.payload`. `TerminalLast` (a terminal action ends its list, which the server loop relies on).
- **Lemma(s):** `Inv` and `Contract` ([`ehbp/server.dfy#L134`](../ehbp/server.dfy#L319)), `Spec_7_4_ServerDispatchAfterAuth`, `Spec_5_2_PlaintextBeforeDispatch`, `Spec_5_2_MalformedKeyRejectedBeforeDispatch`, `Spec_5_4_2_422OnlyBeforePlaintext`.
- **Means:** an application handler never runs on a request whose first byte did not authenticate. So forged ciphertext cannot trigger it.

**9. Error responses do not leak the cause** (SPEC 5.4.4)
- **Property:** a 422 body and headers do not depend on which step failed.
- **Lemma(s):** `Spec_5_4_4_StableProblemTitle`.
- **Means:** a client that sees a 422 learns only that its key configuration is stale. It does not learn whether decapsulation or a frame failed. (A finding: the Go reference titled the two differently.)

**10. Fail closed on the wire** (SPEC 5.1, 5.3, 4.2)
- **Property:** any 3xx or redirected head is refused, including a browser's opaque redirect reported as status 0. So is a missing, repeated, coalesced or invalid nonce, a bodyless success, a reserved header, or a cross-origin or credentialed target. Only error statuses pass through.
- **Lemma(s):** `Spec_5_3_RedirectFailsClosed`, `Spec_5_3_PassthroughOnlyOnErrors`, `Spec_5_1_InvalidOrMissingNonceFails`, `Spec_4_2_RepeatedHeaderRefused`, `Spec_4_2_CoalescedNonceIsInvalid`, `Spec_5_3_BodylessSuccessFails`, `Spec_5_1_ReservedHeadersRefused`, `Spec_5_1_CrossOriginAndCredentialsRefused`.
- **Means:** when the wire is not exactly what the protocol expects, the client stops rather than guesses. So a downgrade or redirect trick cannot expose plaintext.

### What is not proven

The Dafny backends and runtimes, the runtime patches of `build/patch-runtime.py`, the native crypto, the HTTP stacks and the hand-written native files are trusted. `conformance/tools/fixture_check.py` diffs two backends against each other. The harness runs every fixture through every port against the Go oracle. Section 1 states the boundary.

### SPEC rule to lemma or fixture

Every normative rule of `ehbp/SPEC.md` that the core decides is a lemma of
`ehbp/rules.dfy`. The lemma is named `Spec_<section>_<slug>` and documented
by the sentence it pins. A rule about the native glue or the HTTP stack names
the fixture of `conformance/vectors/conformance` or the Dafny test that checks
it. `conformance/tools/tests/test_spec_rules.py` checks that every lemma,
fixture and test named here exists. It also checks that every `Spec_*` lemma
is listed.

| SPEC | Rule | Proof |
| --- | --- | --- |
| 3.1 | discovery accepts only a 200 with the keys media type; no redirect is followed | `Spec_3_1_DiscoveryAccepts200AndKeysMediaTypeOnly` |
| 3.1 | media type compared case-insensitively, parameters ignored | test: `ClassifierPinsTheSpec`; native: `discover-content-type-params` |
| 3.1 | the most widely supported KEM's config comes first | native: `e2e-hybrid-kem-used` (the oracle serves X25519 first) |
| 3.1 | the discovery body is bounded at 64 KiB | `Spec_3_1_DiscoveryBodyBounded` |
| 3.2 | the KEM table: ids, `Npk`, `Nenc`, distinct lengths | `Spec_3_2_SupportedKems` |
| 3.2 | configs are parsed in sequence; parsing stops at an unknown KEM, the rest is ignored | `Spec_3_2_ParsingStopsAtUnknownKem` |
| 3.2 | the first MLKEM768-X25519 config is selected; an X25519 config is validated, never selected; none is `UNSUPPORTED_SUITE` | `Spec_3_2_HybridKeySelected`; native: `e2e-hybrid-kem-used` |
| 3.2 | exactly one suite per parsed config; a broken config anywhere rejects the whole body | `Spec_3_2_ExactlyOneSupportedSuite` |
| 3.2 | a truncated config is `INVALID_KEY_CONFIG` | native: `parse-config-mlkem768-x25519-truncated-pubkey`, `parse-config-truncated-pubkey` |
| 3.2 | the ML-KEM-768 key check of FIPS 203 7.2 (every coefficient below q), performed by the client itself | `Spec_3_2_MlKemKeyCheck` |
| 4.1 | `Ehbp-Encapsulated-Key` iff the body is encrypted, `Nenc` bytes of the selected KEM | `Spec_4_1_EncapsulatedKeyIffEncrypted` |
| 4.1 | strict hex in, lowercase hex out | `Spec_4_1_StrictHex` |
| 4.1 | wire framing: chunked or `Content-Length`, never both | native: `e2e-caller-framing-headers`, `e2e-echo-large` |
| 4.2 | `Ehbp-Response-Nonce` is exactly 32 bytes | `Spec_4_2_ResponseNonceIs32Bytes` |
| 4.2 | servers set the nonce on encrypted responses | `Spec_4_2_ServerSetsResponseNonce` |
| 4.2 | receivers accept chunked or `Content-Length` | native: `e2e-echo-roundtrip`, `e2e-empty-response` |
| 4.2 | a plaintext response carries no EHBP header | `Spec_4_2_PlaintextResponseHasNoEhbpHeaders` |
| 4.2 | an empty nonce is `INVALID_RESPONSE_NONCE` whatever the status | `Spec_4_2_EmptyNonceIsInvalid` |
| 4.2 | a repeated header is refused on either side | `Spec_4_2_RepeatedHeaderRefused` |
| 4.2 | a coalesced nonce value is `INVALID_RESPONSE_NONCE` | `Spec_4_2_CoalescedNonceIsInvalid`; native: `e2e-duplicate-nonce-coalesced` |
| 4.3 | chunk = big-endian length of the ciphertext, then the ciphertext | `Spec_4_3_FrameIsLengthPrefixedCiphertext` |
| 4.3 | one sealer/opener per direction, reused for every chunk | `Spec_4_4_1_NoncesNeverRepeat`, `Spec_4_4_1_NoncesNeverRepeatOnTheServer` |
| 4.3 | a zero-length chunk is skipped and does not advance the sequence | `Spec_4_3_ZeroLengthFrameSkipped` |
| 4.3 | sequence number `i` names the i-th non-empty chunk | `Spec_4_3_SequenceNumbersConsecutive` |
| 4.3 | end of message is the end of the body, no sentinel | `Spec_4_3_FramingRoundTrip` |
| 4.3 | a length above 64 MiB is `CHUNK_TOO_LARGE` before allocation | `Spec_4_3_ChunkTooLargeRejectedOnThePrefix` |
| 4.3 | senders stream, frames of at most 64 KiB plaintext | `Spec_4_3_SenderFramesBounded`; native (memory): `e2e-large-body-3gib` |
| 4.3 | receivers read a length, that many bytes, open in order | `Spec_4_3_FramingRoundTrip` |
| 4.3 | no plaintext after a failed chunk or framing violation | `Spec_4_3_NoPlaintextAfterFailure` |
| 4.3 | a complete frame shorter than the tag fails authentication | `Spec_4_3_FrameShorterThanTagFails` |
| 4.4.1 | step 1: `Export("ehbp response", 32)` | `Spec_4_4_1_ExportLabelAndLength` |
| 4.4.1 | step 2: a random 32-byte response nonce | `Spec_4_4_1_ResponseNonceIs32RandomBytes` |
| 4.4.1 | steps 3-4: `Extract(concat(enc, nonce), secret)`, `Expand "key"` 32, `Expand "nonce"` 12 | `Spec_4_4_1_ResponseKeyDerivation` |
| 4.4.1 | step 5: nonce for chunk `i` is `aead_nonce XOR i` | `Spec_4_4_1_NonceIsBaseXorSequence` |
| 4.4.1 | step 5: AES-256-GCM with empty AAD | native: `residue-selfcheck` |
| 4.4.1 | the sequence starts at zero | `Spec_4_4_1_SequenceStartsAtZero` |
| 4.4.1 | request and response keys come from different derivations | `Spec_4_4_1_DirectionsUseDistinctDerivations` |
| 4.4.1 | the KEM is bound into the key schedule and the export through `suite_id`; the X-Wing shared secret is used as is | `Spec_4_4_1_KemBoundIntoSchedule` |
| 4.4.1 | MLKEM768-X25519 encapsulation is X-Wing's: `ct_X`, `ss_X`, ML-KEM-768 to `pk_M`, then SHA3-256 over `ss_M`, `ss_X`, `ct_X`, `pk_X` and the label | `Spec_4_4_1_XWingEncapsulation`; test: `XWingMatchesDraftVector`; native: `residue-selfcheck` (the combiner on the draft's vector) |
| 4.4.1 | MLKEM768-X25519 decapsulation is X-Wing's | `Spec_4_4_1_XWingDecapsulation`; test: `ServerPicksTheKeyByEncapsulatedLength` |
| 4.4.2 | response keys bound to `enc`, the secret and the nonce | native: `decrypt-response-wrong-request-enc`, `decrypt-response-wrong-exported-secret`, `decrypt-response-wrong-nonce` |
| 5.1 | encrypt iff a non-empty body; otherwise no key header | `Spec_5_1_EncryptIffNonEmptyBody` |
| 5.1 | a committed sender aborts without plaintext | `Spec_5_1_CommitOnlyAfterPlaintext` |
| 5.1 | reserved headers are `INVALID_INPUT` | `Spec_5_1_ReservedHeadersRefused` |
| 5.1 | cross-origin URL or credentials are `INVALID_INPUT` | `Spec_5_1_CrossOriginAndCredentialsRefused` |
| 5.1 | `Content-Length` and `Transfer-Encoding` are dropped, others kept | `Spec_5_1_FramingHeadersDropped` |
| 5.1 | caller transport parameters are preserved | native: `e2e-request-meta-encrypted`, `e2e-request-meta-bodyless` |
| 5.1 | with a nonce, decrypt whatever the status except 3xx | `Spec_5_1_DecryptWhateverTheStatus` |
| 5.1 | an invalid nonce, or none on 1xx/2xx, fails | `Spec_5_1_InvalidOrMissingNonceFails` |
| 5.1 | a 4xx/5xx without a nonce passes through and consumes the token | `Spec_5_1_PassthroughConsumesToken` |
| 5.1 | the response to a bodyless request is plain | `Spec_5_1_BodylessResponseIsPlain` |
| 5.2 | no key header: the request passes through | `Spec_5_2_PassThroughWithoutKey` |
| 5.2 | a malformed key or failed decapsulation is rejected before the handler | `Spec_5_2_MalformedKeyRejectedBeforeDispatch`, `Spec_5_4_2_Status422` |
| 5.2 | the private key is selected by the encapsulated key's length; the two `Nenc` differ | `Spec_5_2_PrivateKeyByEncapsulatedLength` |
| 5.2 | plaintext is delivered as it authenticates, never whole-body buffered | native: `e2e-large-body-256mib` |
| 5.2 | a failure after dispatch stops delivery; status if not started, abort if started | `Spec_5_2_FailureAfterDispatch` |
| 5.2 | open frames until a plaintext byte; 400 if the body ends first | `Spec_5_2_PlaintextBeforeDispatch` |
| 5.2 | an empty response carries one frame; 204/205 become 200 | `Spec_5_2_EmptyResponseCarriesAFrame` |
| 5.2 | an aborted response is a transport failure on the wire | native: `server-middleware-trailing-tamper` |
| 5.3 | a 3xx fails closed, nonce or not, never followed | `Spec_5_3_RedirectFailsClosed` |
| 5.3 | pass-through only for 4xx/5xx without a nonce | `Spec_5_3_PassthroughOnlyOnErrors` |
| 5.3 | a 1xx/2xx with a nonce needs an authenticated frame; an empty one counts | `Spec_5_3_SuccessNeedsAnAuthenticatedFrame` |
| 5.3 | 204/205 fail; header validation comes first | `Spec_5_3_BodylessSuccessFails` |
| 5.4.1 | fail closed: nothing released after an authentication failure | `Spec_5_4_1_FailClosed` |
| 5.4.2 | 400: malformed key, framing violation, later-frame failure | `Spec_5_4_2_Status400` |
| 5.4.2 | 422: decapsulation or first-frame failure | `Spec_5_4_2_Status422` |
| 5.4.2 | a 422 only before any plaintext was released | `Spec_5_4_2_422OnlyBeforePlaintext` |
| 5.4.2 | the 422 problem document: media type, `type`, `title` | `Spec_5_4_2_ProblemDocument` |
| 5.4.2 | client detection: 422, media type, no nonce, `type`, size cap | `Spec_5_4_2_ProblemDetection` |
| 5.4.2 | a 422 with a nonce is decrypted like any response | `Spec_5_4_2_Encrypted422IsDecrypted` |
| 5.4.3 | recovery: refresh the config, recreate, resend | native: `e2e-keyconfig-422` |
| 5.4.4 | no fine-grained cryptographic cause in error responses | `Spec_5_4_4_StableProblemTitle` |
| 5.5 | one class per failure; distinct, append-only codes | `Spec_5_5_CodesAreDistinct` |
| 5.5 | typed classes and the `<CODE>: <detail>` message | native: the error field of every fixture (`docs/errors.md`), `residue-selfcheck` |
| 6 | the token is obtainable before the request is sent | `Spec_6_TokenPublishedBeforeSend` |
| 6.1 | token = (export secret, `enc`) | `Spec_6_1_TokenIsExportAndEnc` |
| 6.1 | `request_enc` is `Nenc` bytes of the request's KEM | `Spec_6_1_TokenEncIsNenc`; native: `token-roundtrip-mlkem768-x25519` |
| 6.1.1 | lowercase hex JSON fields, validated as 32 bytes | `Spec_6_1_1_TokenJsonIsLowercaseHex`; native: `token-roundtrip-vector` |
| 6.2 | decrypt from a token: the same derivation with the token's fields | `Spec_6_2_DecryptWithToken` |
| 6.2.1 | the original nonce; sequence from zero per non-empty frame | `Spec_6_2_1_SequenceFromZeroPerNonEmptyFrame` |
| 6.2.1 | buffer partial frames, emit after authentication, reject a partial frame at EOF | `Spec_6_2_1_PartialFrameRejectedAtEof` |
| 6.2.1 | a replayed response restarts at sequence zero | native: `decrypt-response-replayed-frame`, `decrypt-response-reordered-frames` |
| 6.3 | a token is consumed when the exchange ends, whatever the outcome | `Spec_6_3_TokenClearedExactlyOnceWhenExchangeEnds` |
| 6.3 | a new request supersedes the token | `Spec_6_3_NewRequestSupersedesToken` |
| 6.3 | tokens are scoped to one exchange | `Spec_6_3_TokenSetOncePerExchange` |
| 7.2 | a fresh HPKE setup per exchange | `Spec_7_2_FreshHpkePerExchange` |
| 7.3 | private keys protected, keys rotated, labels distinct across protocols | deployment: not checked |
| 7.3 | an out-of-band key binding covers every advertised config | deployment: not checked |
| 7.3 | the transition: X25519 advertised first, the hybrid second; hybrid clients select it and refuse a body without it | native: `e2e-hybrid-kem-used`, `parse-config-x25519-only`; deployment: when to drop X25519 |
| 7.4 | a bodyless request is sent plain and answered plain | `Spec_7_4_BodylessRequestIsPlain` |
| 7.4 | a server holding a key dispatches only after a plaintext byte | `Spec_7_4_ServerDispatchAfterAuth` |

Finding (5.4.4), fixed on this branch. The Go reference titled a 422 after a
failed decapsulation `failed to decrypt request`. After a first-frame
authentication failure it used `failed to read decrypted request body`. That
disclosed the cause. `EHBPServer.Answer` now uses one title for every 422.
`Spec_5_4_4_StableProblemTitle` proves the body and headers do not depend on
the failure.

Tests (`dafny test ehbp/tests.dfy`, the same `verify` job). All are in
`ehbp/tests.dfy`, so no bundle carries test code:

| Over | Tests |
| --- | --- |
| `ehbp/core.dfy` | `ConfigRoundTrip`, `HexAndMediaType`, `ClassifierPinsTheSpec` |
| the machines | `DeriveAndDecryptEntries`, `JsonStringsAreBoundedAndLinear`, `ReferencePrimitivesMatchKnownAnswers`, `HpkeMatchesRfc9180Vector`, `JsonParsesTheProtocolDocuments`, `DecoderSplitsAtAnyBoundary`, `DriverHappyPath`, `DriverBodylessAndGuards`, `SessionRulesPinTheSpec`, `DriverFailurePaths`, `LowOrderPointRefused`, `DriverUploadLaneAndDiscovery`, `ServerHappyPath`, `ServerRefusesBadKeys`, `ServerDecapsulationFailureIs422`, `ServerTruncatedRequests`, `ServerEmptyResponseCarriesAFrame` |

The RFC 9180 vector is driven through `HpkeStep`. Its reference HMAC and
X25519 are written in Dafny for the tests only. They run over the reference
SHA-256 of `shared/kit/tests.dfy` (`KitTests.Sha256`, the one copy).
`ehbp/tests.dfy` includes that file, so `dafny test ehbp/tests.dfy` runs the
kit's vectors as well.


## 4. JSON in the core

The core parses the two JSON documents itself: `ParseJson` in
`shared/kit/Json.dfy`, RFC 8259. The rules:

| Rule | Where |
| --- | --- |
| nesting depth | `MaxJsonDepth` = 64 |
| bodies | decoded by `Kit.Utf8.Decode`, an invalid byte becoming U+FFFD |
| member names | exact and case-sensitive; the last duplicate wins (`MemberFrom` searches from the end) |
| escapes | an invalid `\u` escape fails the document; a lone surrogate decodes to U+FFFD (`ParseString`) |
| string bound | decoded strings are kept to `MaxJsonStringChars` = 2,560 characters (`Keep`; a 1120-byte `requestEnc` is 2,240 hex characters) |

The protocol reads only a URN, a title and two hex fields. The bound keeps
parsing linear whatever a server sends (`JsonStringsAreBoundedAndLinear`).
`ParseProblem`, `ParseToken` and `FormatToken` (`ehbp/events.dfy`) are the
three functions over it. A port does no JSON work and keeps no JSON
dependency.
