# tinfoil-sdk-core

The verified core of the Tinfoil SDKs. One Dafny source per protocol, compiled into six languages.

| Core | What it does | Spec | Status |
| --- | --- | --- | --- |
| EHBP | encrypts HTTP bodies end to end; proxies route on the metadata | [ehbp/SPEC.md](ehbp/SPEC.md) | verified, six ports, 130 fixtures |
| Sigstore | verifies a Sigstore bundle against a pinned trusted root | [sigstore/SPEC.md](sigstore/SPEC.md) | verified, 133 fixtures; JavaScript port |
| Verifier | verifies a Tinfoil attestation document: enclave quote, provenance, policy | [verifier/SPEC.md](verifier/SPEC.md) | verified for the release profile (SEV-SNP and TDX), 192 fixtures; JavaScript port, the others next; config profile annex next |

Each core is a pure state machine or function. Every native call goes through a small trait: crypto, one HTTP transaction, a mutex. The ports implement those traits and nothing else. [docs/surface.md](docs/surface.md) is the API an SDK calls.

Start with [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md). The same material is a site built from the tree, published by Pages on every push to `main`.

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

## Build

Generated code is not committed. CI generates it on every push. Locally:

```sh
./build/generate.sh && ./build/generate-events.sh
```

Then build any port with one command; see [docs/generated.md](docs/generated.md).

## Verify

```sh
dafny verify --verification-time-limit 120 shared/kit/*.dfy ehbp/*.dfy sigstore/*.dfy verifier/*.dfy
python3 conformance/tools/check.py
```

CI runs the proofs, the tests, every port and the harness: `.github/workflows/ci.yml`. Nothing is published; each job uploads its package as an artifact.

## Status of the proofs

| Core | Rules | Proved by a lemma | Checked by fixtures | Not yet proved |
| --- | --- | --- | --- | --- |
| EHBP | 79 | 67 | 10 | 0 |
| Sigstore | 162 | 119 | 12 | 8 |
| Verifier | 311 | 174 | 2 | 49 (48 in the config profile annex) |

The rule tables are in `docs/core.md`, `docs/sigstore.md` and `docs/verifier.md`.

## Security

See [SECURITY.md](SECURITY.md).
