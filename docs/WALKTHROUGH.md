# Reading the core top to bottom

This is the order a reviewer reads this repository. The three cores, their
proofs, the loop and the native surface, the ports file by file, what is
generated, and how conformance is checked. Every claim below names the file
and, where it matters, the line. The same material is a static site, generated
from the tree: `python3 docs/site/build.py --serve` (`docs/site/README.md`).
`docs/surface.md` states the standard surface an SDK uses: entry points,
native traits, error codes and per-language spellings.

Three reading orders, by time:

| Time | Read |
| --- | --- |
| fifteen minutes | section 1, the two EHBP `Contract` predicates and the ten properties in section 3 with the two `Proves` summaries after them, the loop in section 4, the first table of section 5 |
| two hours | `ehbp/events.dfy` top to bottom with section 2's table beside it; then `ehbp/rules.dfy` against the rule table in [core.md](core.md); then `sigstore/core.dfy` from `Verify` down with [sigstore.md](sigstore.md) section 2 beside it, and `verifier/core.dfy` the same way with [verifier.md](verifier.md); then one port's `http` native file next to another's |
| reviewing a change | section 8 |

## 1. What the core is

Three verified cores, one Dafny source each, over a shared kit and standard
library. Each core is a pure state machine or function. It decides; the
native glue of each language performs.

**EHBP** encrypts an HTTP message body and leaves everything else of the
message alone. Proxies route on method, URL and headers without reading the
body. A client sends one HPKE encapsulation per request
(`Ehbp-Encapsulated-Key`). The server answers under keys derived from that
exchange and a fresh `Ehbp-Response-Nonce`. Both bodies are length-prefixed
AES-256-GCM frames. Bodyless requests are plain. The HPKE KEM is
MLKEM768-X25519 (X-Wing), with DHKEM(X25519) kept for older clients
([PQ-TRANSITION.md](PQ-TRANSITION.md)). The specification is
[`ehbp/SPEC.md`](../ehbp/SPEC.md) (3 keys, 4 messages, 5 processing, 6
recovery tokens, 7 security). The core is a state machine: an `Event` in,
the next `State` and a list of `Action`s out ([core.md](core.md)).

**Sigstore** verifies a Sigstore bundle against a pinned trusted root. In:
the bundle and the root as exact JSON bytes, a policy (the identity, the
thresholds, the observer-time rule) and the artifact or its digest. Out: the
verified signer and times, or one code of
[`sigstore/SPEC.md`](../sigstore/SPEC.md) section 6. The core is one
function, `Verify` ([sigstore.md](sigstore.md)).

**The verifier** verifies a Tinfoil v3 attestation document: the envelope,
the provenance through the Sigstore core, the SEV-SNP or TDX quote, the
policy. In: the document bytes, the caller's nonce, the trust anchors, the
policy pin and the verification time. Out: the verified facts of
[`verifier/SPEC.md`](../verifier/SPEC.md) 5.8 (the measurements, the code
artifact, the channel keys, the expiry) or one code of its section 6. The
core is one function, `Verify` ([verifier.md](verifier.md)).

Under the cores, `shared/std/` is the Dafny standard library, vendored and
pruned to what the cores reach. `shared/kit/` is the protocol-independent
modules (bytes, hex, base64, UTF-8, JSON, JCS, DER, Merkle, time, patterns,
HKDF), one per concern; each core includes what it uses. Beside them, per
language, the native glue: crypto, one HTTP transaction and a session mutex,
plus one shim per core ([ports.md](ports.md)).
[`errors.md`](errors.md) is the EHBP error code list every port exposes; the
Sigstore and verifier codes are section 6 of their specifications.

## 2. The cores

Everything a core decides is Dafny under its directory. The three directories
hold the same role files: `SPEC.md`, `core`, `rules`, `tests`. Rules and
tests are never translated into a port; `shared/native.dfy` is the one
trait every port implements. The file
tables with every declaration are [core.md](core.md),
[sigstore.md](sigstore.md) and [verifier.md](verifier.md).

| File | Role |
| --- | --- |
| [`std/`](../shared/std/README.md) | the Dafny standard library modules the cores include (`Option`, `Result`, the fixed-width integers, `Seq.Repeat`, `Math.Min`), vendored and pruned to what they reach (`std/KEEP`) |
| [`kit/`](../shared/kit/README.md) | the kit, one module per concern: `Kit.Bytes` (big-endian integers, ASCII), `Kit.Hex`, `Kit.Utf8` (lenient, U+FFFD), `Kit.Json` (bounded parser, `Escape`), `Kit.Hkdf` (HKDF as a job over HMAC results) for EHBP; `Kit.Base64`, `Kit.Utf8Strict`, `Kit.Jcs`, `Kit.Der`, `Kit.Merkle`, `Kit.Time`, `Kit.Pattern` for Sigstore and the verifier |
| [`ehbp/core.dfy`](../ehbp/core.dfy) | module `EHBP`: codes, constants, nonce, key configuration, token, framing, response classification, origin and request guards |
| [`ehbp/events.dfy`](../ehbp/events.dfy) | module `EHBPEvents`: the client as a pure state machine (`Step`), HPKE over the kit's HKDF, the two JSON documents, the frame decoder, the session rules, the self-check vectors, then the ghost proofs |
| [`ehbp/server.dfy`](../ehbp/server.dfy) | module `EHBPServer`: the server machine (`ServerStep`) over the same primitives, and its proofs; Go only |
| [`ehbp/rules.dfy`](../ehbp/rules.dfy) | one lemma per normative SPEC rule, `Spec_<section>_<slug>`; ghost |
| [`ehbp/tests.dfy`](../ehbp/tests.dfy) | the 20 `{:test}` drivers |
| [`ehbp/fixtures.dfy`](../ehbp/fixtures.dfy) | the non-crypto conformance fixtures as one program over the core |
| [`sigstore/core.dfy`](../sigstore/core.dfy) | module `Sigstore`: the codes, the strict JSON reader, the bundle, policy and artifact, the trusted root, X.509 over `Kit.Der`, the Rekor bodies over `Kit.Jcs`, checkpoints and Merkle inclusion, timestamps and SCTs, DSSE and in-toto, the identity match, and `Verify` with its ghost postcondition `Proves` |
| [`sigstore/rules.dfy`](../sigstore/rules.dfy) | one lemma per normative SPEC rule, `Sig_<section>_<slug>`; ghost |
| [`sigstore/tests.dfy`](../sigstore/tests.dfy) | nine `{:test}` drivers on real fixture material |
| [`sigstore/refcrypto.dfy`](../sigstore/refcrypto.dfy) | the reference primitives of the Dafny tests (SHA-256, SHA-384, ECDSA P-256 and P-384 over Dafny's integers), shared with the verifier tests; the ports use the native ones |
| [`verifier/core.dfy`](../verifier/core.dfy) | module `Verifier`: the codes, the inputs and the document, the envelope, the provenance layer over `Sigstore.Verify`, the X.509 subset with CRLs and PEM, the SEV-SNP and TDX quote layers, the config profile, policy assembly and validation, the channel keys, and `Verify` with its ghost postcondition `Proves` |
| [`verifier/rules.dfy`](../verifier/rules.dfy) | one lemma per normative SPEC rule, `Ver_<section>_<slug>`; ghost |
| [`verifier/tests.dfy`](../verifier/tests.dfy) | nineteen `{:test}` drivers on real and synthetic material, with reference RSASSA-PSS over `sigstore/refcrypto.dfy` |
| [`shared/native.dfy`](../shared/native.dfy) | module `Native`: the one trait a port implements, extending the three cores' `Crypto` traits; its doc comment is the table of the fourteen methods ([surface.md](surface.md) section 3) |
| [`verifier/fixtures.py`](../verifier/fixtures.py) | materializes the `verifier` fixture family from the v3 stages of tinfoil-conformance and the embedded production roots |
| [`verifier/config_fixtures.py`](../verifier/config_fixtures.py) | generates the synthetic config-profile fixtures: a Tinfoil key, registry certificates, a TSA, approvals, a runtime manifest and a container build |

### EHBP's event model

EHBP is the core that drives I/O, so it alone has events and actions. The
event model below is verbatim from `ehbp/events.dfy`. The constructor order
is the wire tag of the C ABI.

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

A port feeds one `Event`. `Step` ([`#L727`](../ehbp/events.dfy#L945))
returns the next `State` and the `Action`s to perform. Every native result
comes back as the event of the same name. `Initial`
([`#L589`](../ehbp/events.dfy#L775)) is a client. `ResponseOnly`
([`#L597`](../ehbp/events.dfy#L782)) only decrypts from a recovery token.
The server is `ServerStep` ([`ehbp/server.dfy#L434`](../ehbp/server.dfy#L471))
over `SEvent` and `SAction`. Its crypto events and actions map one to one to
the client's. Every field is a tag, integer, boolean, byte sequence, string
or header list. That is what lets Swift drive the same `Step` over a C ABI.

Where each section of `ehbp/SPEC.md` lives (the Sigstore and verifier
counterparts are the rule tables of [sigstore.md](sigstore.md) and
[verifier.md](verifier.md) section 3):

| SPEC | Dafny |
| --- | --- |
| 3.1 Discovery | `EHBP.ClassifyDiscovery` ([`ehbp/core.dfy#L456`](../ehbp/core.dfy#L411)); the `DiscAwaitHead` / `DiscReading` phases of `Step` |
| 3.2 Key config | `EHBP.ParseConfig` ([`#L266`](../ehbp/core.dfy#L266)), `MarshalConfig` ([`#L311`](../ehbp/core.dfy#L312)), `CheckPublicKey` ([`#L26`](../ehbp/core.dfy#L26)), `MlKemKeyValid` |
| 4.1 Request headers | `Kit.Hex.IsHex` / `DecodeHex` (`kit/Hex.dfy` [`#L25`](../shared/kit/Hex.dfy#L25)); `Step` emits `Send` with `Ehbp-Encapsulated-Key` when the export job completes |
| 4.2 Response headers | `EHBP.Classify` ([`#L419`](../ehbp/core.dfy#L481)) |
| 4.3 Framing | `EHBP.Frame` ([`#L361`](../ehbp/core.dfy#L481)); the decoder `EHBPEvents.Push` ([`ehbp/events.dfy#L581`](../ehbp/events.dfy#L699)) |
| 4.4.1 Key derivation | `HpkeStep` ([`#L359`](../ehbp/events.dfy#L471)), HKDF as `Kit.Hkdf.JobStep` (`kit/Hkdf.dfy` [`#L40`](../shared/kit/Hkdf.dfy#L40)), `EHBP.ComputeNonce` ([`ehbp/core.dfy#L235`](../ehbp/core.dfy#L268)) |
| 5.1 Client | `EHBP.MakeOrigin` ([`#L471`](../ehbp/core.dfy#L585)), `ValidateRequest` ([`#L494`](../ehbp/core.dfy#L539)), `Step` |
| 5.2 Server | `EHBPServer.ServerStep` ([`#L419`](../ehbp/server.dfy#L471)) |
| 5.3 Mode detection | `EHBP.Classify` |
| 5.4 Errors and recovery | `EHBP.Code` ([`#L33`](../ehbp/core.dfy#L33)), `EHBPEvents.ParseProblem` ([`#L421`](../ehbp/events.dfy#L612)), `EHBPServer.Answer` ([`#L297`](../ehbp/server.dfy#L348)) |
| 5.5 Error classes | `EHBP.Codes` ([`#L75`](../ehbp/core.dfy#L75)), rendered into every port's `errors` file |
| 6 Recovery tokens | `EHBP.Token` ([`#L338`](../ehbp/core.dfy#L458)), `ParseToken` ([`#L431`](../ehbp/events.dfy#L622)), `FormatToken` ([`#L440`](../ehbp/events.dfy#L631)), `SessionApply` ([`#L460`](../ehbp/events.dfy#L651)), `DecryptStart` / `DeriveStart` / `KeysOf` ([`#L607`](../ehbp/events.dfy#L800)) |
| 7.4 Bodyless requests | the `hasBody` branches of `Step` and the `PassRequest` action of `ServerStep` |

The JSON EHBP needs is parsed in the core too: key configurations,
422 problem documents, tokens. The parser is `Kit.Json.ParseJson`
(`kit/Json.dfy` [`#L336`](../shared/kit/Json.dfy#L336)). No port carries a
JSON dependency ([core.md](core.md) section 4).

## 3. The proofs

EHBP first. Every `Step` ensures `Contract`
([`ehbp/events.dfy#L628`](../ehbp/events.dfy#L769)):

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
([`ehbp/server.dfy#L269`](../ehbp/server.dfy#L471)):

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

EHBP's ten properties, in plain words. [core.md](core.md) section 3 has each
with its lemma names and line links.

1. Plaintext is released only by the step that consumed a successful AEAD
   open of a response frame. It releases only that open's plaintext, or a
   chunk an earlier successful open of the same body yielded. No other
   event, in no other phase, emits bytes.
2. The recovery token is cleared exactly once, only when the exchange ends,
   whatever the outcome. A non-terminal step never clears it.
3. Nonces never repeat under a key. Two seals (or two opens) in one run use
   different nonces. The client lemmas are `RequestNoncesDistinct`
   [`#L1615`](../ehbp/events.dfy#L1912) and `ResponseNoncesDistinct`
   [`#L1632`](../ehbp/events.dfy#L1929). The server lemma is at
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
   [`#L1362`](../ehbp/events.dfy#L1610)).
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

### What Sigstore's `Verify` proves

`Verify(c, bundle, root, policy, artifact)` is total. On `Success` the ghost
predicate `Proves` (`sigstore/core.dfy`) holds, in plain words:

1. The signature verified under the signing key over the signed message:
   the leaf's key under a certificate identity, the trusted key the hint
   names, or the pinned certificate; the message is the artifact or the PAE.
2. Every observer time lies inside the chain's and the authority's validity
   windows.
3. The identity matched the policy: SAN, OIDC issuer, every extension.
4. The log and SCT thresholds were met, counted over distinct supported
   instances.
5. At least one observer time exists unless the policy waives it, each at or
   before `now`, each from a counted entry or a supported timestamp.
6. The artifact is bound: its digest, or a selected subject of the statement.

Unsupported entries of the root satisfy no witness, so a `Success` never
rests on them alone. [sigstore.md](sigstore.md) section 2 states each clause
with its predicate. Its section 3 maps every numbered rule of
`sigstore/SPEC.md` to a `Sig_*` lemma, a test or a fixture.

### What the verifier's `Verify` proves

`Verify(c, document, nonce, trust, policy, now)` is total. On `Success` the
ghost predicate `Proves` (`verifier/core.dfy`) holds, in plain words:

1. The envelope is bound: the section hashes equal the endorsed hashes, the
   challenge echoes the nonce, the expected REPORT_DATA derives from them.
2. Every endorsement passed the Sigstore core under its kind's policy, and
   the witness times lie inside the freshness window.
3. Then one of three cases. SEV-SNP: the report passed its checks, the VCEK
   chain verified against AMD's root at `now`, the CRL holds, the report
   signature verified, and the policy resolved and held (REPORT_DATA,
   MEASUREMENT, every floor). TDX: the quote parsed, the PCK chain and the
   PCS collateral verified against Intel's root at `now`, the QE and quote
   signatures verified, the TCB is up to date, and the five registers equal
   the expected ones. Config profile: the config approval and both freshness
   approvals passed under the key-set policies, the runtime manifest and
   every required container passed under their exact SANs, and the policy
   resolved with the config digest as HOST_DATA.
4. The result carries the registers, the code artifact, the channel keys the
   document endorsed and the expiry.

[verifier.md](verifier.md) section 2 states each clause with its predicate.
Its section 3 maps every numbered rule of `verifier/SPEC.md` to a `Ver_*`
lemma, a test or a fixture.

Not proven, and therefore trusted: the Dafny backends and runtimes, the
runtime patches of `build/patch-runtime.py`, the native crypto, the HTTP
stacks, the hand-written native files and the shims. [core.md](core.md)
section 1 states the boundary for EHBP; [sigstore.md](sigstore.md) and
[verifier.md](verifier.md) close their section 2 with theirs. Section 7
below says how the trusted parts are cross-checked.

## 4. The loop and the native surface

The loop is EHBP's: it is the core that drives I/O. Sigstore and the
verifier are functions. Their shims call `VerifyJson` once with the port's
`Native` object ([surface.md](surface.md) section 3) and return. That call is synchronous; in JavaScript it is
asynchronous, because the asyncify pass of `build/patch-runtime.py` makes
every member that reaches WebCrypto `async` ([generated.md](generated.md)
section 2). For EHBP the loop is `Run` in `ehbp/events.dfy`, verified with
the core; no port writes one ([ports.md](ports.md) section 2):

```
Run(c, h, s, state, first):                       # requires Inv(state), ensures Inv(final)
    events = [first]
    while events is not empty:
        actions = Step(state, events.pop())          # the core decides
        for action in actions:
            if action is terminal: return state, Some(action)
            match Perform(c, h, s, action):          # the core dispatches
                Got(event) -> events.push(event)
                Quiet      -> nothing
    return state, None                               # plaintext emitted, or the exchange closed
```

A port supplies three objects, one Dafny trait each
([`ehbp/events.dfy#L125`](../ehbp/events.dfy#L130)), and its `Http`'s
`feed` calls `Run` once per caller event (`Start`, `DiscoverStart`,
`CallerRead`, `CallerClose`) and hands the terminal action back.

| Trait | Supplies |
| --- | --- |
| `Crypto` | seven primitives, bytes in and bytes out: `X25519`, `MlKem768Encaps` (ML-KEM-768), `Sha3` (SHA3-256), `HmacSha256`, `AeadSeal` (AES-256-GCM, empty AAD), `AeadOpen`, `RandomBytes`; the Sigstore trait (`sigstore/core.dfy`) adds `Sha256`, `Sha384`, `VerifyEcdsa`, `VerifyEd25519`, `VerifyEcdsaSha256`, `VerifyEcdsaSha384`, the verifier's (`verifier/core.dfy`) `VerifyRsaPssSha384`; `Native` (`shared/native.dfy`) extends all three and is the one object in the native crypto file |
| `Http` | one HTTP transaction: `Send` (starts it, returns at once), `ReadHead` (waits for the response head), `Write` (returns once the chunk is accepted), `Read`, `Close`, and `EmitPlaintext` for its caller; the only block that holds native state, and where the concurrency lives: a goroutine, thread, task or unawaited promise pumps the upload to the HTTP client |
| `Session` | a mutex around one `SessionStore` value: `BeginSession`, `PublishToken`, `ClearToken`; every decision is `SessionApply` |

`KindOf` ([`#L190`](../ehbp/events.dfy#L190)) matches every `Action`
constructor to the object that performs it. `Perform`
([`#L278`](../ehbp/events.dfy#L284)) composes `PerformCrypto`,
`PerformHttp` and `PerformSession`. Each calls the trait method of the same
name and wraps the result in the event of the same name. So a new action
constructor fails to compile in a port rather than being ignored. In
JavaScript `Run`, the `Perform*` members and the trait calls are `async`
(the asyncify pass) and `Step` stays synchronous. Swift reaches `Run` over a
C ABI whose three trait objects are one C callback ([swift-ffi.md](swift-ffi.md)).
`check.py actions` holds all six ports to the action tag list.

## 5. The ports, file by file

Each port is the same role files. Go adds the server. JavaScript adds the
Sigstore and verifier shims. To compare two ports,
open the same `native` file in both. The three files (`crypto`, `http`,
`session`) hold the same declarations in the same order. See
[ports.md](ports.md) section 1; `check.py layout` and `bindings` enforce it.
Line counts are at the time of writing. "gen" marks a file (or the named
region of it) rendered by `conformance/tools/gen.py`.

| Role | Go | Python | JavaScript | Rust | Kotlin (`ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/`) | Swift (`ports/swift/Sources/EHBP/`) |
| --- | --- | --- | --- | --- | --- | --- |
| native: crypto | `ports/go/internal/native/crypto.go` 189 | `ports/python/src/ehbp/native/crypto.py` 184 | `ports/js/src/native/crypto.ts` 186 | `ports/rust/src/native/crypto.rs` 163 | `native/Crypto.kt` 138 | `Native/Crypto.swift` 146 |
| native: http (the trait, `feed` into `Run`, the bodies, the header conversions) | `ports/go/internal/native/http.go` 249 | `ports/python/src/ehbp/native/http.py` 169 | `ports/js/src/native/http.ts` 219 | `ports/rust/src/native/http.rs` 282 | `native/Http.kt` 221 | `Native/Http.swift` 292 (with the C callback that is the three traits) |
| native: session | `ports/go/internal/native/session.go` 52 | `ports/python/src/ehbp/native/session.py` 47 (+ `__init__.py` 8) | `ports/js/src/native/session.ts` 35 | `ports/rust/src/native/session.rs` 54 (+ `mod.rs` 10) | `native/Session.kt` 39 | `Native/Session.swift` 29 |
| client (the shim) | `ports/go/client/client.go` 238 | `ports/python/src/ehbp/client.py` 186 | `ports/js/src/client.ts` 167 (+ `spool.ts` 148, `request-options.ts` 40) | `ports/rust/src/client.rs` 282 (tests in `ports/rust/tests/client.rs`) | `client/Client.kt` 146 | `Client.swift` 154 |
| core (test accessor) | `ports/go/client/core.go` 188, `core` region gen | `ports/python/src/ehbp/core.py` 126, region gen | `ports/js/src/core.ts` 82, region gen | `ports/rust/src/core.rs` 353, region gen, the conversions at its top | `Core.kt` 114, region gen, the conversions at its top | `Core.swift` 528: `ffi` and `core` regions gen, `CoreState` and `CoreHelpers` by hand |
| errors | `ports/go/protocol/errors.go` 81 gen | `ports/python/src/ehbp/errors.py` 125 gen | `ports/js/src/errors.ts` 118 gen | `ports/rust/src/error.rs` 145 gen | `protocol/Errors.kt` 53 gen | `Errors.swift` 68 gen |
| protocol | `ports/go/protocol/protocol.go` 11 gen | `ports/python/src/ehbp/protocol.py` 24 gen | `ports/js/src/protocol.ts` 16 gen | `ports/rust/src/protocol.rs` 22 gen | `protocol/Protocol.kt` 9 gen | `Protocol.swift` 65 gen |
| bundle (the Dafny output as the port sees it) | imports `ports/go/generated/*` | `ports/python/src/ehbp/_gen/__init__.py` 28 (path shim over `ports/python/generated`) | `ports/js/src/bundle.ts` 435, the typed view of `ports/js/generated/ehbp.js`: `bundle` region gen, the runtime's shapes by hand | `ports/rust/generated` as crate `ehbp-core` (`ports/rust/src/lib.rs` 26) | `ports/kotlin/generated` as a `srcDir` | the `ffi` region of `Core.swift` over `ports/rust/ffi/src/lib.rs` 1375 (region gen) |
| server | `ports/go/identity/identity.go` 182, `ports/go/identity/middleware.go` 62, `ports/go/identity/crypt.go` 65, `ports/go/internal/native/server.go` 154 | – | – | – | – | – |
| other | `ports/go/sigstore/sigstore.go` and `ports/go/verifier/verifier.go`, the Sigstore and verifier shims | `ports/python/src/ehbp/sigstore.py` and `ports/python/src/ehbp/verifier.py`, the Sigstore and verifier shims | `ports/js/src/index.ts` 44; `ports/js/src/sigstore.ts` and `ports/js/src/verifier.ts`, the Sigstore and verifier shims | `ports/rust/src/sigstore.rs` and `ports/rust/src/verifier.rs`, the Sigstore and verifier shims | `identity/Identity.kt` 14: the public token type, package-bound; `Sigstore.kt` and `Verifier.kt`, the Sigstore and verifier shims | `Sigstore.swift` and `Verifier.swift`, the shims over the generated public outcome types |

What legitimately differs per language, and where it is:

| | Go | Python | JavaScript | Rust | Kotlin | Swift |
| --- | --- | --- | --- | --- | --- | --- |
| the HTTP transaction | `native/http.go` | `native/http.py` | `native/http.ts` | `native/http.rs` | `native/Http.kt` | `Native/Http.swift` |
| HTTP stack | net/http | `httpx` | `fetch` (WHATWG streams; Node and browsers) | `reqwest` on tokio | OkHttp | `URLSession` with a delegate |
| the transaction (`send` starts it, `readHead` waits for it) | a goroutine around `Do`, `Write` feeds an `io.Pipe` (`http.go`) | a thread around `httpx.send`, a bounded `queue.Queue` as the body (`http.py`) | an unawaited `fetch` promise, `write` feeds a `ReadableStream` (`http.ts`) | a tokio task around `reqwest`, `write` feeds an `mpsc` channel (`http.rs`); `Run` on `spawn_blocking` | a thread around `execute`, `write` feeds an okio `Pipe` (`Http.kt`) | a `URLSessionDataTask`, `write` feeds the bound `OutputStream` (`Http.swift`) |
| body to the caller | `io.Reader` | generator | `ReadableStream` | `Stream` of `Bytes` | `okio.Source` | `AsyncSequence` / `Data` |
| session mutex | `sync.Mutex` (`session.go#L15`) | `threading.Lock` (`session.py#L17`) | none: single-threaded (`session.ts#L6`) | `std::sync::Mutex` (`session.rs#L16`) | `@Synchronized` (`Session.kt#L12`) | `NSLock` (`Session.swift#L6`) |
| redirects refused | `CheckRedirect` returns `ErrUseLastResponse` (`client.go#L208`) | `follow_redirects=False` (`client.py#L61`) | `redirect: 'manual'`; an `opaqueredirect` is reported as redirected (`http.ts#L60`) | `redirect::Policy::none()` (`client.rs#L70`) | `followRedirects(false)` (`Client.kt#L118`) | `willPerformHTTPRedirection` answers nil (`Http.swift#L147`) |
| read chunk handed to the core | 128 KiB | 64 KiB | 64 KiB | the transport's | 64 KiB | the transport's |

The EHBP core sees none of this. A redirect reaches it as `ResponseHead(..,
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
| `ports/go/generated/{Sigstore,Verifier,Kit_Base64,Kit_Utf8Strict,Kit_Jcs,Kit_Der,Kit_Merkle,Kit_Time,Kit_Pattern}` | `verifier/core.dfy` (which includes `sigstore/core.dfy`) | `build/generate-events.sh` |
| `ports/js/generated`, `ports/python/generated`, `ports/kotlin/generated`, `ports/rust/generated` | `build/program.dfy`: `ehbp/events.dfy` (client only), `sigstore/core.dfy`, `verifier/core.dfy` | `build/generate-events.sh` |

Both scripts end in `build/patch-runtime.py`. It applies four runtime
patches. It also rewrites the printer of every secret-bearing constructor
(`SECRET_TYPES`) to `<redacted>`. Each patch anchors on verbatim runtime text
and fails if a Dafny upgrade moves it. In CI a missing anchor fails the
`generate` job.

| Patch | Runtime |
| --- | --- |
| `Seq` without argument spreading | JS |
| the Sigstore and Verifier methods that reach the `Crypto` trait made `async`, their call sites awaited (`asyncify`) | JS |
| byte sequences kept as `bytes`; an `int` index and a slice of a sequence on fast paths; a one-dimensional array as the list itself | Python |
| byte sequences unboxed | Go |

[constructs.md](constructs.md) measures what each construct costs per backend, stock and patched, and the style rules for hot paths that follow.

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
EHBP fixtures in `conformance/vectors/conformance/*.json` come in six
families.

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

The Sigstore fixtures in `conformance/vectors/sigstore` are written by
`conformance/tools/sigstore_fixtures.py`. The verifier fixtures in
`conformance/vectors/verifier` by `verifier/fixtures.py` and
`verifier/config_fixtures.py`. `conformance/tools/sigstore_run.py` and
`conformance/tools/verifier_run.py` run each core's Dafny fixture driver,
translated to Python, over every fixture and fail on a code that differs
from the pinned one. The harness runs the same fixtures through the
JavaScript shims.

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
`conformance/tools/bench_ports.py` runs one port's benchmarks (verifier,
Sigstore, EHBP) into `conformance/bench/<lang>.json`; CI runs it per port and
the site shows the numbers next to the hand-written SDKs of
[benchmarks.md](benchmarks.md).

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

- An EHBP change: `ehbp/SPEC.md` first. Then the Dafny function the SPEC
  table in section 2 names. Then its lemma in `ehbp/rules.dfy` and the row of
  the rule table in [core.md](core.md) section 3 (`test_spec_rules.py` fails
  on a rule without a row). Then `ehbp/fixtures.dfy` if a fixture pins it.
  The ports do not change unless an `Action` or `Event` constructor does.
  Then the ports' native files and the C ABI coders regenerate or fail to
  compile.
- A Sigstore or verifier change: the SPEC paragraph first. Then the function
  the rule table of [sigstore.md](sigstore.md) or [verifier.md](verifier.md)
  section 3 names, and its `Sig_*` or `Ver_*` lemma. Then the fixture runner
  (`sigstore_run.py`, `verifier_run.py`) and `spec_check.py`. The JavaScript,
  Python, Go, Kotlin, Rust and Swift shims change only if the inputs or the result do
  (Swift's types are generated from the core: `gen.py ffi core`).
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
| `verify` | ubuntu, six jobs | dotnet 8 + dafny 4.11.0: `dafny verify --cores 4 --verification-time-limit 120` per group (`shared/kit/*.dfy`; `ehbp/*.dfy`; `sigstore/*.dfy`; `verifier/core.dfy`; `verifier/rules.dfy`; `verifier/tests.dfy`; `shared/native.dfy`), then `dafny test --no-verify` of the group's test file; six hours each at most | – |
| `generate` | ubuntu | `build/generate.sh --no-verify`, `build/generate-events.sh --no-verify`, `conformance/tools/gen.py --check` | `generated` |
| `go` | ubuntu | `go build ./...`, `go vet`, `go test -race ./...`, harness `--adapter go` | `go-module` |
| `js` | ubuntu | `npm ci`, `npm test`, `npm run build:browser`, harness `--adapter js --adapter js-chromium` | `js-package` |
| `python` | ubuntu | pytest `ports/python/tests`, harness `--adapter python`, `python -m build --wheel` | `python-wheel` |
| `rust` | ubuntu | `cargo test` in `ports/rust` and `ports/rust/ffi`, `cargo build --release`, harness `--adapter rust` | `rust-crate` |
| `kotlin` | ubuntu | `./gradlew -PnoAndroid test assemble`, two clean builds compared byte for byte, the Android compile check, harness `--adapter kotlin` | `kotlin-jar` |
| `swift` | macos | `ports/swift/build-core.sh`, `swift build`, `swift test`, harness `--adapter swift` | `swift-xcframework` |
| `check` | macos | `conformance/tools/check.py`, `fixture_check.py`, `sigstore_run.py`, `sigstore_spec_check.py`, `verifier/spec_check.py`, `pytest conformance/tools/tests`, the harness cross-diff over all adapters | `conformance-report` |

The `check` job's cross-diff runs go, python, js, rust, swift, kotlin,
js-chromium and js-firefox. Every port job ends with
`bench_ports.py --lang <l>` and uploads `bench-<l>`. The `site` job collects
the six into `conformance/bench/`, builds `docs/site` and deploys it to
GitHub Pages on a push to `main`. `zizmor.yml` lints the workflows. The same
gates by hand:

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
