# ehbp

The Encrypted HTTP Body Protocol: its specification and its verified core.

| File | Role |
| --- | --- |
| `SPEC.md` | the protocol |
| `core.dfy` | the pure module `EHBP`: keys, framing, tokens, error codes |
| `events.dfy` | the client state machine `EHBPEvents` |
| `server.dfy` | the server state machine `EHBPServer` |
| `rules.dfy` | the `Spec_*` lemmas, one per rule of `docs/core.md` |
| `tests.dfy` | the `{:test}` methods |
| `fixtures.dfy` | the program that prints the conformance fixtures |

Verify: `dafny verify ehbp/*.dfy`. Test: `dafny test ehbp/tests.dfy`.
Translate: `build/generate.sh` and `build/generate-events.sh` ([docs/generated.md](../docs/generated.md)).
