# AGENTS.md

Notes for AI agents and contributors working in this repository.

## Layout

Read [`docs/WALKTHROUGH.md`](docs/WALKTHROUGH.md) first. It is the reading order of the repository.

| Directory | What it holds |
| --- | --- |
| `shared/std/`, `shared/kit/` | the vendored Dafny standard library and the kit every core includes |
| `ehbp/` | the EHBP specification and its verified core |
| `sigstore/` | the Sigstore specification and its verified core |
| `verifier/` | the attestation verification specification; its core comes later |
| `build/` | the scripts that translate the cores and patch the runtimes |
| `shared/native.dfy` | the one trait every port implements (docs/surface.md section 3) |
| `ports/<lang>/` | one port per language: go, python, js, rust, kotlin, swift |
| `ports/<lang>/generated/` | the Dafny output, gitignored; CI generates it |
| `conformance/` | the adapters, the harness, the fixtures (`vectors/`), the generators and the gate (`tools/`) |
| `docs/` | the design documents and the site builder |

The Go oracle and the Go adapter live in `ports/go/internal/conformance/`. They need `internal/native`, which Go exposes only inside the module.

## Generated code

What is derived from a machine-readable source is generated. Everything else is committed code with a check.

`ports/<lang>/generated/` is never committed. Run `./build/generate.sh && ./build/generate-events.sh` after a checkout and after a `.dfy` change.
The error files, the `core` regions and the FFI coders are rendered by `python3 conformance/tools/gen.py [--check] [target ...]`.
Never edit a region between `:begin` and `:end` markers, or a file whose header says "do not edit".
Spellings live in `conformance/tools/gen/profiles/<lang>.py`, templates in `conformance/tools/gen/templates/<lang>/`.
`docs/generated.md` describes all of it, including how to add a language.

## Gates

Keep every one green after a change. CI runs them (`.github/workflows/ci.yml`).

```
dafny verify --verification-time-limit 120 shared/kit/*.dfy ehbp/*.dfy sigstore/*.dfy verifier/*.dfy shared/native.dfy
dafny test ehbp/tests.dfy && dafny test shared/kit/tests.dfy && dafny test sigstore/tests.dfy && dafny test verifier/tests.dfy
./build/generate.sh --no-verify && ./build/generate-events.sh --no-verify
python3 conformance/tools/check.py              # layout, bindings, budgets, actions, operations, api, generated, docs, rules, dead
python3 conformance/tools/fixture_check.py      # the fixture program on two backends against the committed vectors
conformance/.venv/bin/python conformance/tools/sigstore_run.py
conformance/.venv/bin/python -m pytest conformance/tools/tests -q
(cd ports/go && go test -race ./...) ; (cd ports/js && npm test) ; pytest ports/python/tests
(cd ports/rust && cargo test) ; (cd ports/rust/ffi && cargo test) ; (cd ports/kotlin && ./gradlew -PnoAndroid test)
./ports/swift/build-core.sh && swift test
python3 conformance/harness/run.py --adapter go --adapter python --adapter js --adapter rust --adapter swift --adapter kotlin --adapter js-chromium
```

`check.py docs` fails when a document under `docs/` names a file that does not exist.
`check.py rules` fails when the rule table of `docs/core.md` and `ehbp/rules.dfy` disagree.

## Updating the version

Four ports declare their version in-tree. Always bump with the helper script:

```sh
./scripts/bump-version.sh <new-version>    # e.g. ./scripts/bump-version.sh 0.2.1
```

| Client | Files updated |
| --- | --- |
| JavaScript | `ports/js/package.json`, `ports/js/package-lock.json` |
| Python | `ports/python/pyproject.toml`, `ports/python/src/ehbp/__init__.py` (`__version__`) |
| Rust | `ports/rust/Cargo.toml`, `ports/rust/Cargo.lock` |
| Kotlin | `ports/kotlin/build.gradle.kts`, `ports/kotlin/README.md` (install snippet) |

The JavaScript lockfile is updated through `npm`. Without `npm` the script bumps `package.json` and asks you to run `npm install --package-lock-only`.

Go and Swift are versioned by the git tag alone. Kotlin is served by JitPack from the same tag (`jitpack.yml` builds `ports/kotlin/`).

### Release steps

1. `./scripts/bump-version.sh <new-version>`
2. Review `git diff`: only version lines should change.
3. Commit: `chore: bump version to v<new-version>`
4. Tag and push: `git tag v<new-version> && git push origin v<new-version>`

Keep all client versions aligned with the git tag.
