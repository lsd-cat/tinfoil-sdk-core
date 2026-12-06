# tinfoil-sdk-core

The verified core of the Tinfoil SDKs. One Dafny source per protocol, compiled into six languages.

| Core | What it does | Spec | Status |
| --- | --- | --- | --- |
| EHBP | encrypts HTTP bodies end to end; proxies route on the metadata | [ehbp/SPEC.md](ehbp/SPEC.md) | verified, six ports, 130 fixtures |
| Sigstore | verifies a Sigstore bundle against a pinned trusted root | [sigstore/SPEC.md](sigstore/SPEC.md) | verified, 133 fixtures; six ports |
| Verifier | verifies a Tinfoil attestation document: enclave quote, provenance, policy | [verifier/SPEC.md](verifier/SPEC.md) | verified for both profiles (SEV-SNP and TDX; release and config), 270 fixtures; six ports |

Each core is a pure state machine or function. Every native call goes through a small trait: crypto, one HTTP transaction, a mutex. The ports implement those traits and nothing else. [docs/surface.md](docs/surface.md) is the API an SDK calls.

Start with [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md). The same material is a site built from the tree, published by the `site` job of CI on every push to `main`.

## Layout

| Directory | Content |
| --- | --- |
| `shared/std/` | the Dafny standard library, vendored and pruned |
| `shared/kit/` | general-purpose modules: bytes, hex, base64, UTF-8, JSON, DER, Merkle, time, patterns, HKDF |
| `ehbp/`, `sigstore/`, `verifier/` | one directory per core: spec, core, rules, tests, fixtures |
| `ports/<lang>/` | Go, Python, JavaScript, Rust, Kotlin, Swift: `native/` and one shim per core |
| `conformance/` | oracle, harness, fixtures, checker, generators |
| `build/` | the generate scripts and the runtime patches |
| `docs/` | the walkthrough, the design documents, the site builder |

## The residue per language

Everything a port writes by hand sits in `ports/<lang>/native/` plus one shim
per core. The native files bind the three things a core cannot do itself:
crypto, HTTP and the session store; the HTTP object also makes the one call
into `Run`, the core's own loop. The core decides; the residue performs calls. The crypto file
is one object of the `Native` trait (`shared/native.dfy`) handed to every
core, and the Sigstore and verifier shims hand the cores JSON: the calling
conventions are [docs/surface.md](docs/surface.md) section 3. The entry points of the three
cores, spelled per language, are one table in [docs/surface.md](docs/surface.md)
section 4. [docs/benchmarks.md](docs/benchmarks.md) measures each port against
the hand-written SDK it replaces; CI refreshes the port numbers on every run.

| Port | EHBP crypto: X25519, ML-KEM-768, SHA3-256, HMAC-SHA-256, AES-256-GCM, random | Sigstore and verifier crypto: SHA-256/384, ECDSA P-256/P-384, Ed25519, RSA-PSS | HTTP | Native lines |
| --- | --- | --- | --- | --- |
| Go | `crypto/ecdh`, `crypto/mlkem`, `crypto/sha3`, `crypto/hmac`, `crypto/aes` with `crypto/cipher`, `crypto/rand` | `crypto/ecdsa` (over the digest and the message), `crypto/ed25519`, `crypto/rsa` PSS; `crypto/sha256`, `crypto/sha512`; `crypto/x509` for the SPKI | `net/http` | 490, plus 152 of server glue |
| JavaScript | `@noble/curves` X25519, `@noble/post-quantum` ML-KEM, `@noble/hashes` SHA3; WebCrypto HMAC, AES-GCM, `getRandomValues` | WebCrypto, asynchronous; `@noble/curves` only for the digest-form artifact signature and as the Ed25519 fallback | `fetch` | 440 |
| Python | `cryptography`: X25519, MLKEM768, HMAC, AESGCM; `hashlib` SHA3; `os.urandom` | `cryptography`: ECDSA (over the digest and the message), Ed25519, RSA-PSS; `hashlib` SHA-256/384; synchronous | `httpx` | 400 |
| Rust | `x25519-dalek`, `ml-kem`, `sha3`, `hmac` with `sha2`, `aes-gcm`, `rand` OsRng | `p256`/`p384` ECDSA (`verify_prehash` over the digest), `ed25519-dalek` strict, `rsa` PSS; `sha2` | `reqwest` | 499 |
| Kotlin | BouncyCastle X25519, ML-KEM, SHA3 and HMAC (Android API 21); JDK AES-GCM and `SecureRandom` | JDK `MessageDigest` SHA-256/384 and `Signature` ECDSA (over the digest and the message); BouncyCastle Ed25519 and RSA-PSS (the JDK's need Android 33 and 23) | OkHttp | 401 |
| Swift | CryptoKit `Curve25519`, `HMAC<SHA256>`, `AES.GCM`, `SystemRandomNumberGenerator`; ML-KEM and SHA3 from the Rust crate behind the C ABI (every Apple OS) | CryptoKit `SHA256`/`SHA384`, `P256`/`P384.Signing` (a `Digest` wrapper for the digest form), `Curve25519.Signing`; Security `SecKeyVerifySignature` RSA-PSS | `URLSession` | 460 |

The session file is a lock around one `SessionStore` value; every change
goes through the core's `SessionApply` (JavaScript needs no lock). The http
file also holds `feed`, the one call into the core's `Run`, and the bodies
handed to the caller; the conversions are the patched runtime's and the
error mapping is in the generated errors file. Swift reaches `Run` through
the C ABI of `ports/rust/ffi`, its three objects behind one C callback.

The natives validate nothing the core can check: an all-zero X25519 output,
a wrong key or nonce length and a malformed signature are refused by the core
or by the primitive itself, and a native failure is an empty result the core
rejects by length.

## Build

Generated code is not committed. CI generates it on every push. Locally:

```sh
./build/generate.sh && ./build/generate-events.sh
```

Then build any port with one command; see [docs/generated.md](docs/generated.md).
Every bundle carries the EHBP client, the Sigstore core and the verifier
core (Swift links the Rust bundle).

The hand-written SDKs disagreed in places; the decisions that changed what
an SDK accepts are listed in [docs/decisions.md](docs/decisions.md). The move to
the hybrid post-quantum KEM MLKEM768-X25519 is [docs/PQ-TRANSITION.md](docs/PQ-TRANSITION.md).

## Verify

```sh
dafny verify --verification-time-limit 120 shared/kit/*.dfy ehbp/*.dfy sigstore/*.dfy verifier/*.dfy shared/native.dfy
python3 conformance/tools/check.py
```

CI runs the proofs, the tests, every port and the harness: `.github/workflows/ci.yml`. Nothing is published; each job uploads its package as an artifact.

## Status of the proofs

| Core | Rules | Proved by a lemma | Checked by fixtures | Not yet proved |
| --- | --- | --- | --- | --- |
| EHBP | 79 | 67 | 10 | 0 |
| Sigstore | 166 | 130 | 12 | 0 |
| Verifier | 314 | 215 | 2 | 1 (the duplicate-id check of 3.4.1) |

The rule tables are in `docs/core.md`, `docs/sigstore.md` and `docs/verifier.md`.

## Security

See [SECURITY.md](SECURITY.md).
