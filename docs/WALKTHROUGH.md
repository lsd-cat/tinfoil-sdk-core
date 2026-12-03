# Reading EHBP top to bottom

This is the order a reviewer reads this repository. The protocol, the verified
core, its proofs, the pump and the native surface, the ports file by file, what
is generated, and how conformance is checked. Every claim below names the file
and, where it matters, the line. The same material is a static site, generated
from the tree: `python3 docs/site/build.py --serve` (`docs/site/README.md`).
`docs/surface.md` is new. It states the standard surface an SDK uses: entry
points, native traits, error codes and per-language spellings.

Three reading orders, by time:

| Time | Read |
| --- | --- |
| fifteen minutes | section 1, the two `Contract` predicates and the ten properties in section 3, the loop in section 4, the first table of section 5 |
| two hours | `ehbp/events.dfy` top to bottom with section 2's table beside it; then `ehbp/rules.dfy` against the rule table in [core.md](core.md); then one port's `http` native file next to another's |
| reviewing a change | section 8 |

## 1. What EHBP is

EHBP encrypts an HTTP message body and leaves everything else of the message
alone. Proxies route on method, URL and headers without reading the body.
A client sends one HPKE encapsulation per request (`Ehbp-Encapsulated-Key`).
The server answers under keys derived from that exchange and a fresh
`Ehbp-Response-Nonce`. Both bodies are length-prefixed AES-256-GCM frames.
Bodyless requests are plain. The specification is [`ehbp/SPEC.md`](../ehbp/SPEC.md).

| SPEC section | Topic |
| --- | --- |
| 3 | keys |
| 4 | messages |
| 5 | processing |
| 6 | recovery tokens |
| 7 | security |

[`errors.md`](errors.md) is the error code list every port exposes.

## 2. The core

Everything the protocol decides is six Dafny files under `ehbp/`. They sit over
the protocol-independent kit under `shared/kit/`. [core.md](core.md) has the file table.

| File | Role |
| --- | --- |
| [`kit/`](../shared/kit/README.md) | the kit, one module per concern: `Kit.Bytes` (big-endian integers, ASCII), `Kit.Hex`, `Kit.Utf8` (lenient, U+FFFD), `Kit.Json` (bounded parser, `Escape`), `Kit.Hkdf` (HKDF as a job over HMAC results); a second core includes them |
| [`ehbp/core.dfy`](../ehbp/core.dfy) | module `EHBP`: codes, constants, nonce, key configuration, token, framing, response classification, origin and request guards |
| [`ehbp/events.dfy`](../ehbp/events.dfy) | module `EHBPEvents`: the client as a pure state machine (`Step`), HPKE over the kit's HKDF, the two JSON documents, the frame decoder, the session rules, the self-check vectors, then the ghost proofs |
| [`ehbp/server.dfy`](../ehbp/server.dfy) | module `EHBPServer`: the server machine (`ServerStep`) over the same primitives, and its proofs; Go only |
| [`ehbp/rules.dfy`](../ehbp/rules.dfy) | one lemma per normative SPEC rule, `Spec_<section>_<slug>`; ghost, never translated |
| [`ehbp/tests.dfy`](../ehbp/tests.dfy) | the 20 `{:test}` drivers; never translated |
| [`ehbp/fixtures.dfy`](../ehbp/fixtures.dfy) | the non-crypto conformance fixtures as one program over the core |
| [`std/`](../shared/std/README.md) | the Dafny standard library modules the core includes (`Option`, `Result`, the fixed-width integers, `Seq.Repeat`, `Math.Min`), vendored and pruned to what the core reaches (`std/KEEP`) |

The event model below is verbatim from `ehbp/events.dfy`. The constructor
order is the wire tag of the C ABI.

| Declaration | Line |
| --- | --- |
| the event model | [`ehbp/events.dfy#L39`](../ehbp/events.dfy#L39) |
| `Stream` and `BodyEnd` | `#L24` |
| `Event` | [`#L47`](../ehbp/events.dfy#L48) |
| `Action` | [`#L70`](../ehbp/events.dfy#L71) |

```
datatype Stream  = RequestBody | ResponseBody
datatype BodyEnd = More | Last | Aborted(code: Code)

datatype Event =
  | Start(verb, url, scheme, host, port, hasPort, hasUserinfo, headers, hasBody)
  | DiscoverStart
  | SessionBegun(generation)
  | RandomResult(data) | X25519Result(point) | HmacResult(mac)
  | AeadSealResult(ciphertext) | AeadOpenResult(ok, plaintext)
  | ResponseHead(status, headers, redirected)
  | Chunk(stream, data, eof) | StreamFailed(stream)
  | CallerRead | CallerClose

datatype Action =
  | BeginSession | PublishToken(generation, exportedSecret, requestEnc) | ClearToken(generation)
  | RandomBytes(length) | X25519(scalar, point) | HmacSha256(key, data)
  | AeadSeal(key, nonce, plaintext) | AeadOpen(key, nonce, ciphertext)
  | Send(verb, url, headers, hasBody) | Write(data, end) | Read(stream) | Close(stream)
  | EmitPlaintext(data)
  | Passthrough(status, headers, prefix) | Done(status, headers) | Finished
  | Discovered(publicKey) | Fail(code, message)
```

A port feeds one `Event`. `Step` ([`#L727`](../ehbp/events.dfy#L825))
returns the next `State` and the `Action`s to perform. Every native result
comes back as the event of the same name. `Initial`
([`#L589`](../ehbp/events.dfy#L663)) is a client. `ResponseOnly`
([`#L597`](../ehbp/events.dfy#L671)) only decrypts from a recovery token.
The server is `ServerStep` ([`ehbp/server.dfy#L434`](../ehbp/server.dfy#L434))
over `SEvent` and `SAction`. Its crypto events and actions map one to one to
the client's. Every field is a tag, integer, boolean, byte sequence, string
or header list. That is what lets Swift drive the same `Step` over a C ABI.

Where each SPEC section lives:

| SPEC | Dafny |
| --- | --- |
| 3.1 Discovery | `EHBP.ClassifyDiscovery` ([`ehbp/core.dfy#L456`](../ehbp/core.dfy#L456)); the `DiscAwaitHead` / `DiscReading` phases of `Step` |
| 3.2 Key config | `EHBP.ParseConfig` ([`#L266`](../ehbp/core.dfy#L266)), `MarshalConfig` ([`#L311`](../ehbp/core.dfy#L312)), `CheckPublicKey` ([`#L26`](../ehbp/core.dfy#L26)) |
| 4.1 Request headers | `Kit.Hex.IsHex` / `DecodeHex` (`kit/Hex.dfy` [`#L25`](../shared/kit/Hex.dfy#L25)); `Step` emits `Send` with `Ehbp-Encapsulated-Key` when the export job completes |
| 4.2 Response headers | `EHBP.Classify` ([`#L419`](../ehbp/core.dfy#L419)) |
| 4.3 Framing | `EHBP.Frame` ([`#L361`](../ehbp/core.dfy#L361)); the decoder `EHBPEvents.Push` ([`ehbp/events.dfy#L581`](../ehbp/events.dfy#L581)) |
| 4.4.1 Key derivation | `HpkeStep` ([`#L359`](../ehbp/events.dfy#L368)), HKDF as `Kit.Hkdf.JobStep` (`kit/Hkdf.dfy` [`#L40`](../shared/kit/Hkdf.dfy#L40)), `EHBP.ComputeNonce` ([`ehbp/core.dfy#L235`](../ehbp/core.dfy#L235)) |
| 5.1 Client | `EHBP.MakeOrigin` ([`#L471`](../ehbp/core.dfy#L466)), `ValidateRequest` ([`#L494`](../ehbp/core.dfy#L491)), `Step` |
| 5.2 Server | `EHBPServer.ServerStep` ([`#L419`](../ehbp/server.dfy#L434)) |
| 5.3 Mode detection | `EHBP.Classify` |
| 5.4 Errors and recovery | `EHBP.Code` ([`#L33`](../ehbp/core.dfy#L33)), `EHBPEvents.ParseProblem` ([`#L421`](../ehbp/events.dfy#L494)), `EHBPServer.Answer` ([`#L297`](../ehbp/server.dfy#L297)) |
| 5.5 Error classes | `EHBP.Codes` ([`#L75`](../ehbp/core.dfy#L75)), rendered into every port's `errors` file |
| 6 Recovery tokens | `EHBP.Token` ([`#L338`](../ehbp/core.dfy#L338)), `ParseToken` ([`#L431`](../ehbp/events.dfy#L504)), `FormatToken` ([`#L440`](../ehbp/events.dfy#L513)), `SessionApply` ([`#L460`](../ehbp/events.dfy#L533)), `DecryptStart` / `DeriveStart` / `KeysOf` ([`#L607`](../ehbp/events.dfy#L694)) |
| 7.4 Bodyless requests | the `hasBody` branches of `Step` and the `PassRequest` action of `ServerStep` |

The JSON the protocol needs is parsed in the core too: key configurations,
422 problem documents, tokens. The parser is `Kit.Json.ParseJson`
(`kit/Json.dfy` [`#L325`](../shared/kit/Json.dfy#L325)). No port carries a
JSON dependency ([core.md](core.md) section 4).

## 3. The proofs

Every `Step` ensures `Contract`
([`ehbp/events.dfy#L628`](../ehbp/events.dfy#L724)):

```
predicate Contract(s: State, e: Event, r: (State, seq<Action>))
{
  && (Ends(r.1) ==> !r.0.published && (if s.published then ClearsOnce(r.1, s.generation) else NoClear(r.1)))
  && (!Ends(r.1) ==> NoClear(r.1))
  && EmitsOpened(s, e, r.1)
  && ChunksFromOpens(s, e, r.0)
}
```

Every `ServerStep` ensures its own
([`ehbp/server.dfy#L269`](../ehbp/server.dfy#L434)):

```
predicate Contract(s: SState, e: SEvent, r: (SState, seq<SAction>))
{
  && (forall i :: 0 <= i < |r.1| && r.1[i].EmitPlaintext? ==> e.AeadOpenResult? && e.ok && r.1[i].data == e.plaintext)
  && PayloadOnlyFromPlaintext(s, e, r.0)
  && (Dispatches(r.1) ==> r.0.phase.Running? && r.0.payload)
  && TerminalLast(r.1)
  && Inv(r.0)
}
```

The ten properties, in plain words. [core.md](core.md) section 3 has each
with its lemma names and line links.

1. Plaintext is released only by the step that consumed a successful AEAD
   open of a response frame. It releases only that open's plaintext, or a
   chunk an earlier successful open of the same body yielded. No other
   event, in no other phase, emits bytes.
2. The recovery token is cleared exactly once, only when the exchange ends,
   whatever the outcome. A non-terminal step never clears it.
3. Nonces never repeat under a key. Two seals (or two opens) in one run use
   different nonces. The client lemmas are `RequestNoncesDistinct`
   [`#L1615`](../ehbp/events.dfy#L1748) and `ResponseNoncesDistinct`
   [`#L1632`](../ehbp/events.dfy#L1765). The server lemma is at
   [`#L754`](../ehbp/server.dfy#L817).
4. The two directions use different key derivations.
5. Wrong-length or all-zero results are refused. A crypto result of the
   wrong length, or an all-zero X25519 output, ends the exchange without
   further crypto or plaintext (`MalformedResultRefused`).
6. The request context is created once per exchange by the HPKE setup. The
   published token is this exchange's `(exporterSecret, requestEnc)`.
   `PublishToken` precedes `Send` (`StepKeyFacts`).
7. Framing is lossless and bounded. Any chunking decodes to the frames in
   order. An oversized prefix is refused before allocation. EOF inside a
   frame is `FRAMING_TRUNCATED` (`FramingRoundTrip`
   [`#L1362`](../ehbp/events.dfy#L1446)).
8. The server dispatches the handler only after a plaintext byte
   authenticated (`Inv`, [`ehbp/server.dfy#L134`](../ehbp/server.dfy#L139)).
9. Error responses do not disclose the cause. A 422 body and headers do not
   depend on which step failed (`Spec_5_4_4_StableProblemTitle`). This was
   a finding against the Go reference, fixed on this branch.
10. Fail closed on the wire: any 3xx, a missing or invalid nonce, a repeated
    header, a bodyless success, a reserved header, a cross-origin target.

The rule table in [core.md](core.md) section 3 maps the 79 normative rules
of `ehbp/SPEC.md`. The 5.4.4 finding is recorded under its row.

| Rules | Mapped to |
| --- | --- |
| 67 | a lemma of `ehbp/rules.dfy` |
| 10 | a conformance fixture (behaviour of the native HTTP stack) |
| 1 | a Dafny test |
| 1 | deployment (SPEC 7.3, key handling) |

`conformance/tools/tests/test_spec_rules.py` fails when a row names
something that does not exist. It also fails when a `Spec_*` lemma is not
in the table.

Not proven, and therefore trusted: the Dafny backends and runtimes, the
runtime patches of `build/patch-runtime.py`, the native crypto, the HTTP
stacks and the hand-written native files. [core.md](core.md) section 1 states
the boundary. Section 7 below says how the trusted parts are cross-checked.

## 4. The pump and the native surface

Every port runs the same loop by hand ([ports.md](ports.md) section 2):

```
run(first):
    events = [first]
    loop:
        if events is empty: return
        actions = Step(state, events.pop())          # the core decides
        for action in actions:
            if action is terminal: record the outcome; return
            if action is Send with a body:
                lane = run on the remaining actions  # the upload, concurrently
            match Perform(crypto, http, session, action):   # the core dispatches
                Got(event) -> events.push(event)
                Quiet      -> nothing
                Stop       -> return
            if action is Send with a body: break
```

A port supplies three objects, one Dafny trait each
([`ehbp/events.dfy#L125`](../ehbp/events.dfy#L125)).

| Trait | Supplies |
| --- | --- |
| `Crypto` | five primitives, bytes in and bytes out: `X25519`, `HmacSha256`, `AeadSeal` (AES-256-GCM, empty AAD), `AeadOpen`, `RandomBytes` |
| `Http` | one HTTP transaction: `Send`, `Write`, `Read`, `Close`, and `EmitPlaintext` for its caller; the only block that holds native state |
| `Session` | a mutex around one `SessionStore` value: `BeginSession`, `PublishToken`, `ClearToken`; every decision is `SessionApply` |

`KindOf` ([`#L180`](../ehbp/events.dfy#L184)) matches every `Action`
constructor to the object that performs it. `Perform`
([`#L267`](../ehbp/events.dfy#L271)) composes `PerformCrypto`,
`PerformHttp` and `PerformSession`. Each calls the trait method of the same
name and wraps the result in the event of the same name. Go, Python and
Kotlin implement the three traits and call the generated `Perform`. So a
new action constructor fails to compile in a port rather than being ignored.
JavaScript, Rust and Swift await inside their HTTP bindings, which a Dafny
trait method cannot. They hand-write the four `Http` cases in `perform`.
Swift reaches the core over a C ABI that carries `Step` only, so it writes
every case. `check.py actions` holds all six to the action tag list.

| Port | `Perform` | Where |
| --- | --- | --- |
| Go | the generated `Perform` | `pump.go#L45` |
| Python | the generated `Perform` | `pump.py#L43` |
| Kotlin | the generated `Perform` | `Pump.kt#L41` |
| Rust | the four `Http` cases by hand; the rest to `PerformCrypto` and `PerformSession` | `pump.rs#L42` |
| JavaScript | the four `Http` cases by hand; the rest to `PerformSession` (WebCrypto is asynchronous too) | `pump.ts#L24` |
| Swift | every case by hand | – |

## 5. The ports, file by file

Each port is the same role files. Go adds the server. To compare two ports,
open the same `native` file in both. The four files (`crypto`, `http`,
`session`, `pump`) hold the same declarations in the same order. See
[ports.md](ports.md) section 1; `check.py layout` and `bindings` enforce it.
Line counts are at the time of writing. "gen" marks a file (or the named
region of it) rendered by `conformance/tools/gen.py`.

| Role | Go | Python | JavaScript | Rust | Kotlin (`ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/`) | Swift (`ports/swift/Sources/EHBP/`) |
| --- | --- | --- | --- | --- | --- | --- |
| native: crypto | `ports/go/internal/native/crypto.go` 105 | `ports/python/src/ehbp/native/crypto.py` 75 | `ports/js/src/native/crypto.ts` 49 | `ports/rust/src/native/crypto.rs` 73 | `native/Crypto.kt` 61 | `Native/Crypto.swift` 41 |
| native: http | `ports/go/internal/native/http.go` 152 | `ports/python/src/ehbp/native/http.py` 107 | `ports/js/src/native/http.ts` 132 | `ports/rust/src/native/http.rs` 145 | `native/Http.kt` 143 | `Native/Http.swift` 150 |
| native: session | `ports/go/internal/native/session.go` 52 | `ports/python/src/ehbp/native/session.py` 48 | `ports/js/src/native/session.ts` 37 | `ports/rust/src/native/session.rs` 72 | `native/Session.kt` 36 | `Native/Session.swift` 29 |
| native: pump | `ports/go/internal/native/pump.go` 204 | `ports/python/src/ehbp/native/pump.py` 135 (+ `__init__.py` 9) | `ports/js/src/native/pump.ts` 175 | `ports/rust/src/native/pump.rs` 253 (+ `mod.rs` 11) | `native/Pump.kt` 140 | `Native/Pump.swift` 163 |
| client (the shim) | `ports/go/client/client.go` 231 | `ports/python/src/ehbp/client.py` 192 | `ports/js/src/client.ts` 156 (+ `spool.ts` 148, `request-options.ts` 40) | `ports/rust/src/client.rs` 748 (tests inline) | `ports/go/client/Client.kt` 147 | `Client.swift` 152 |
| core (test accessor) | `ports/go/client/core.go` 181, `core` region gen | `ports/python/src/ehbp/core.py` 142, region gen | `ports/js/src/core.ts` 84, region gen | `ports/rust/src/core.rs` 300, region gen | `Core.kt` 111, region gen | `Core.swift` 523: `ffi` and `core` regions gen, `CoreState` and `CoreHelpers` by hand |
| errors | `ports/go/protocol/errors.go` 64 gen | `ports/python/src/ehbp/errors.py` 102 gen | `ports/js/src/errors.ts` 83 gen | `ports/rust/src/error.rs` 110 gen | `ports/go/protocol/Errors.kt` 38 gen | `Errors.swift` 49 (by hand: Swift has no Dafny bundle) |
| protocol | `ports/go/protocol/protocol.go` 11 gen | `ports/python/src/ehbp/protocol.py` 24 gen | `ports/js/src/protocol.ts` 16 gen | `ports/rust/src/protocol.rs` 22 gen | `ports/go/protocol/Protocol.kt` 9 gen | `Protocol.swift` 64 (by hand) |
| bundle (the Dafny output as the port sees it) | imports `ports/go/generated/*` | `ports/python/src/ehbp/_gen/__init__.py` 21 (path shim over `ports/python/generated`) | `ports/js/src/bundle.ts` 126, the typed view of `ports/js/generated/ehbp.js` | `ports/rust/generated` as crate `ehbp-core` (`ports/rust/src/lib.rs` 23) | `ports/kotlin/generated` as a `srcDir` | the `ffi` region of `Core.swift` over `ports/rust/ffi/src/lib.rs` 1212 (region gen) |
| server | `ports/go/identity/identity.go` 182, `ports/go/identity/middleware.go` 62, `ports/go/identity/crypt.go` 65, `ports/go/internal/native/server.go` 151 | – | – | – | – | – |
| other | – | – | `ports/js/src/index.ts` 37 | – | `identity/Identity.kt` 14: the public token type, package-bound | – |

What legitimately differs per language, and where it is:

| | Go | Python | JavaScript | Rust | Kotlin | Swift |
| --- | --- | --- | --- | --- | --- | --- |
| the HTTP transaction | `native/http.go` | `native/http.py` | `native/http.ts` | `native/http.rs` | `native/Http.kt` | `Native/Http.swift` |
| HTTP stack | net/http | `httpx` | `fetch` (WHATWG streams; Node and browsers) | `reqwest` on tokio | OkHttp | `URLSession` with a delegate |
| upload lane | a goroutine (`pump.go#L43`) feeding an `io.Pipe` (`http.go#L43`) | a thread | an unawaited promise feeding a `ReadableStream` | a tokio task (`pump.rs#L90`) feeding an `mpsc` channel (`http.rs#L62`) | a thread (`Pump.kt#L39`) feeding an okio `Pipe` (`Http.kt#L41`) | a `Task` (`Pump.swift#L64`), writes on a serial `DispatchQueue` (`Http.swift#L34`) |
| body to the caller | `io.Reader` | generator | `ReadableStream` | `Stream` of `Bytes` | `okio.Source` | `AsyncSequence` / `Data` |
| session mutex | `sync.Mutex` (`session.go#L15`) | `threading.Lock` (`session.py#L17`) | none: single-threaded (`session.ts#L6`) | `std::sync::Mutex` (`session.rs#L16`) | `@Synchronized` (`Session.kt#L12`) | `NSLock` (`Session.swift#L6`) |
| redirects refused | `CheckRedirect` returns `ErrUseLastResponse` (`client.go#L208`) | `follow_redirects=False` (`client.py#L61`) | `redirect: 'manual'`; an `opaqueredirect` is reported as redirected (`http.ts#L60`) | `redirect::Policy::none()` (`client.rs#L70`) | `followRedirects(false)` (`Client.kt#L118`) | `willPerformHTTPRedirection` answers nil (`Http.swift#L147`) |
| read chunk handed to the core | 128 KiB | 64 KiB | 64 KiB | the transport's | 64 KiB | the transport's |

The core sees none of this. A redirect reaches it as `ResponseHead(..,
redirected)` and is refused by `Classify`. Chunk sizes only change how many
`Chunk` events a body takes.

## 6. Generated code

`ports/<lang>/generated/` holds every Dafny translation and nothing else. It
is gitignored and never committed. CI generates it in the `generate` job and
every port job builds from that artifact. A reader generates it once after a
checkout: `./build/generate.sh && ./build/generate-events.sh`. Then each port
builds with one command ([generated.md](generated.md) section 2).

| Port | Build |
| --- | --- |
| Go | `cd ports/go && go build ./...` |
| JavaScript | `cd ports/js && npm ci && npm run build` |
| Python | `pip install -e ports/python` |
| Rust | `cd ports/rust && cargo build` |
| Kotlin | `cd ports/kotlin && ./gradlew -PnoAndroid assemble` |
| Swift | `./ports/swift/build-core.sh && swift build` |

| Directory | From | By |
| --- | --- | --- |
| `ports/go/generated/{EHBP,Kit_Bytes,Kit_Hex,Std_Wrappers,Std_BoundedInts,dafny,System_}` | `ehbp/core.dfy` and the Go runtime | `build/generate.sh` |
| `ports/go/generated/{EHBPEvents,EHBPServer,Kit_Utf8,Kit_Json,Kit_Hkdf,Std_Math,Std_Relations,Std_Collections_Seq}` | `ehbp/server.dfy` | `build/generate-events.sh` |
| `ports/js/generated`, `ports/python/generated`, `ports/rust/generated`, `ports/kotlin/generated` | `ehbp/events.dfy` (client only, no tests) | `build/generate-events.sh` |

Both scripts end in `build/patch-runtime.py`. It applies four runtime
patches. It also rewrites the printer of every secret-bearing constructor
(`SECRET_TYPES`) to `<redacted>`. Each patch anchors on verbatim runtime text
and fails if a Dafny upgrade moves it. In CI a missing anchor fails the
`generate` job.

| Patch | Runtime |
| --- | --- |
| `Seq` without argument spreading | JS |
| the Sigstore and Verifier methods that reach the `Crypto` trait made `async`, their call sites awaited (`asyncify`) | JS |
| byte sequences kept as `bytes` | Python |
| byte sequences unboxed | Go |

Everything else that is generated (`errors`, `protocol`, the `core` and
`ffi` regions) is rendered by `conformance/tools/gen.py` from the Dafny
declarations ([generated.md](generated.md) section 1). Those rendered files
are committed. The `generate` job of `.github/workflows/ci.yml` runs
`build/generate.sh --no-verify`, `build/generate-events.sh --no-verify` and
`conformance/tools/gen.py --check`. So the committed rendered regions are
the sources' output, and the Dafny output is always fresh. Reviewers do not
read `ports/<lang>/generated/`.

## 7. Conformance

[conformance.md](conformance.md) is the reference. The oracle is a Go server
(`ports/go/internal/conformance/oracle/main.go`) that writes exact bytes per
scenario. The Go adapter sits next to it in `ports/go/internal/conformance/`.
Both live inside the Go module because they import `ports/go/internal/native`. The
fixtures in `conformance/vectors/conformance/*.json` come in six families.

| Family | Sealed by |
| --- | --- |
| `config` | `ehbp/fixtures.dfy` |
| `crypto` | natively, `conformance/tools/gen_fixtures.py` |
| `e2e` | `ehbp/fixtures.dfy` |
| `shape` | `ehbp/fixtures.dfy` |
| `client-api` | `ehbp/fixtures.dfy` |
| `server-security` | `ehbp/fixtures.dfy` |

Every family but `crypto` is one Dafny program, `ehbp/fixtures.dfy`.
`conformance/tools/fixture_check.py` runs the fixture program on the Go and
the Python backend. It fails if they differ from each other or from the
committed files. That is the cross-check on the trusted backends.

The harness (`conformance/harness/run.py`) builds the adapters it is asked
for. It starts the oracle and runs every fixture through every adapter. It
fails on any divergence from the expectation or between runners. Each
adapter is the same hand-written program per language, one dispatch over
the operation name.

| Adapter | Where |
| --- | --- |
| `go` | `ports/go/internal/conformance/adapter` |
| `python`, `js`, `js-browser`, `rust`, `kotlin`, `swift` | `conformance/adapters/<lang>` |
| `js-chromium`, `js-firefox` | the JavaScript port in a Playwright page |

`conformance/tools/check.py` is the gate over the committed code.
`conformance/tools/bench.py` times the built adapters.

| `check.py` gate |
| --- |
| layout |
| bindings |
| budgets |
| actions |
| operations |
| api |
| generated |
| docs |
| rules |

## 8. How to review a change

- A protocol change: `ehbp/SPEC.md` first. Then the Dafny function the SPEC
  table in section 2 names. Then its lemma in `ehbp/rules.dfy` and the row of
  the rule table in [core.md](core.md) section 3 (`test_spec_rules.py` fails
  on a rule without a row). Then `ehbp/fixtures.dfy` if a fixture pins it.
  The ports do not change unless an `Action` or `Event` constructor does.
  Then the ports' native files and the C ABI coders regenerate or fail to
  compile.
- A port change: the role file of section 5, read against the same file in
  another port. `check.py` for the shape, the port's unit suite, the harness
  for its adapter.
- A generator change: `conformance/tools/gen/<target>.py`, the profile and
  template it uses. Then the rendered regions in every port (the diff is the
  review). `pytest conformance/tools/tests` renders everything into a
  temporary tree and compares.

The gates, as CI runs them. One workflow, `.github/workflows/ci.yml`, on
push and pull request. No secrets, no publishing. Every port job needs
`generate` and builds from its `generated` artifact.

| Job | Runs on | Does | Artifact |
| --- | --- | --- | --- |
| `verify` | ubuntu | dotnet 8 + dafny 4.11.0: `dafny verify --verification-time-limit 120` over `shared/kit/*.dfy`, `ehbp/*.dfy`, `sigstore/*.dfy`; `dafny test` of `ehbp/tests.dfy`, `shared/kit/tests.dfy`, `sigstore/tests.dfy` | – |
| `generate` | ubuntu | `build/generate.sh --no-verify`, `build/generate-events.sh --no-verify`, `conformance/tools/gen.py --check` | `generated` |
| `go` | ubuntu | `go build ./...`, `go vet`, `go test -race ./...`, harness `--adapter go` | `go-module` |
| `js` | ubuntu | `npm ci`, `npm test`, `npm run build:browser`, harness `--adapter js --adapter js-chromium` | `js-package` |
| `python` | ubuntu | pytest `ports/python/tests`, harness `--adapter python`, `python -m build --wheel` | `python-wheel` |
| `rust` | ubuntu | `cargo test` in `ports/rust` and `ports/rust/ffi`, `cargo build --release`, harness `--adapter rust` | `rust-crate` |
| `kotlin` | ubuntu | `./gradlew -PnoAndroid test assemble`, two clean builds compared byte for byte, the Android compile check, harness `--adapter kotlin` | `kotlin-jar` |
| `swift` | macos | `ports/swift/build-core.sh`, `swift build`, `swift test`, harness `--adapter swift` | `swift-xcframework` |
| `check` | macos | `conformance/tools/check.py`, `fixture_check.py`, `sigstore_run.py`, `sigstore_spec_check.py`, `verifier/spec_check.py`, `pytest conformance/tools/tests`, the harness cross-diff over all adapters | `conformance-report` |

The `check` job's cross-diff runs go, python, js, rust, swift, kotlin,
js-chromium and js-firefox. `pages.yml` builds `docs/site` and deploys it to
GitHub Pages. `zizmor.yml` lints the workflows. The same gates by hand:

```
dafny verify --verification-time-limit 120 shared/kit/*.dfy ehbp/*.dfy sigstore/*.dfy
dafny test ehbp/tests.dfy && dafny test shared/kit/tests.dfy && dafny test sigstore/tests.dfy
./build/generate.sh --no-verify && ./build/generate-events.sh --no-verify
python3 conformance/tools/gen.py --check
python3 conformance/tools/check.py
python3 conformance/tools/fixture_check.py
conformance/.venv/bin/python -m pytest conformance/tools/tests -q
(cd ports/go && go test -race ./...) ; (cd ports/js && npm test) ; pytest ports/python/tests ; (cd ports/rust && cargo test) ; (cd ports/rust/ffi && cargo test) ; (cd ports/kotlin && ./gradlew -PnoAndroid test) ; ./ports/swift/build-core.sh && swift test
python3 conformance/harness/run.py --adapter go --adapter python --adapter js --adapter rust --adapter swift --adapter kotlin --adapter js-chromium --adapter js-firefox
```
