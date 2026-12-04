# verifier/

Tinfoil v3 attestation verification as a third verified core beside EHBP and Sigstore.

- `SPEC.md`: the normative specification (the v3 document, both collateral profiles, SEV-SNP reports under the AMD Genoa and Turin roots, TDX v4 quotes under the Intel SGX root with replayed PCS collateral, every endorsement through `sigstore/SPEC.md`, policy assembly and strict validation, channel keys, freshness); every rule numbered for a lemma or fixture.
- `NOTES.md`: sources, what each reference verifier does behind every choice, the divergences between the Go and TypeScript verifiers, open questions, the native primitives each port must add, the rule and code every one of the 192 tinfoil-conformance v3 fixtures reproduces, the fixture program and the revision self-check.
- `spec_check.py`: the numbering, code-table, one-code-per-rule, MUST-coverage and terminology self-check of `SPEC.md` (`python3 verifier/spec_check.py`).
- `FIXTURES.md`, `fixtures.py`, `config_fixtures.py`: the collected v3 fixtures under `conformance/vectors/verifier/` and their pinned codes from NOTES section 6; the synthetic config-profile fixtures (`config.json`).
- `core.dfy`, `rules.dfy`, `tests.dfy`, `fixtures.dfy`: the sans-IO core (stage 1: the release profile on SEV-SNP; stage 2: TDX; stage 3: the config profile under a project pin), its `Ver_*` lemmas, its tests and the fixture runner ([docs/verifier.md](../docs/verifier.md)); it calls the Sigstore core for bundles and for the approvals' inner timestamps. `conformance/tools/verifier_run.py` runs every fixture through the Python translation.
- Ports: a thin shim per language exposing `verify(document, nonce, trust, policy, now)` over the generated core and the port's `Crypto` glue. JavaScript first: `ports/js/src/verifier.ts` (`verifyAttestation`), the harness family `verifier` on Node and Chromium. The other languages are planned.

Status: specification draft 0.3 (2026-12-04), core stage 3 (SEV-SNP and TDX, release and config profiles; all 270 fixtures run), JavaScript port.
