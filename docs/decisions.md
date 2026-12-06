# Decisions where the SDKs disagreed

The hand-written Tinfoil verifiers did not all accept the same inputs. Writing
the specifications surfaced every such place; each one is now one rule, with a
lemma or a fixture, and every port follows it. This page lists the decisions
that change what an SDK accepts once it moves to the core. The evidence, with
file and line in each SDK, is in `sigstore/NOTES.md` section 3 and
`verifier/NOTES.md` section 3. Where the specification left a choice, the Go
verifier decided (`verifier/NOTES.md` section 1).

## Sigstore bundles

| Rule | Question | Go | TypeScript | Decided |
| --- | --- | --- | --- | --- |
| 5.2.7 | OIDC issuer when the v1 and v2 extensions disagree | the later extension wins | v2, and v1 must be GitHub | v2 by OID; one upstream fixture splits the two |
| 5.3.2 | a log entry from a log the root does not list | skipped, the rest counted | rejected on the keyed path | rejected |
| 5.7.4, 5.7.5 | SCT counting | verifying ones counted, duplicates merged | every SCT must verify | every SCT of a known log verifies; duplicates rejected |
| 5.4.1, 5.4.4 | RFC 3161 timestamps | verifying ones counted; policy OID ignored | all must verify; policy OID required | all must verify; no policy OID |
| 5.2.3 | leaf key usage | extended key usage enforced | not checked | enforced |
| 3.1.6, 3.1.7 | base64 and integer forms in the bundle | URL-safe, unpadded, exponents accepted | canonical only | canonical only |
| 3.2.2, 3.1.11 | media type and size | one path lax | v0.3 only, 4 MiB | v0.3 only, 4 MiB |
| 5.1.3 | DSSE `keyid` on key-signed bundles | empty or the hint | empty | empty or the hint |
| 5.3.9 | `integratedTime` on `hashedrekord 0.0.2` | must be 0 | must be absent | ignored |

## Attestation documents

| Rule | Question | Go | TypeScript | Decided |
| --- | --- | --- | --- | --- |
| 5.2.27 | config file syntax | JSON | YAML | JSON |
| 5.2.4 | collateral digest hex case | either | either | lowercase |
| 5.2.19 | witness log time | earliest over all entries | the first entry only | earliest over all entries |
| 5.2.21 | `integratedTime` on approvals | 0 | absent | both |
| 5.3.3 | SEV-SNP report version | any non-zero family | 2 to 5 | 3 to 5 |
| 5.3.4 | reserved bytes | canonical round trip | each range | every range listed |
| 5.3.14 | VCEK revocation | the ASK | the VCEK serial too | the ASK; the serial is always 0 |
| 5.5.17, 5.5.18 | committed firmware floors | ordering only | floors | floors |
| 5.3.5.2 | all-zero CHIP_ID | rejected at the quote | rejected at the policy | rejected at the quote |
| 5.4.7.2 | PCK certificate authority | platform or processor | platform | platform |
| 5.5.13.2 | guest policy | floors, then equality; DEBUG always refused | equality | equality on every bit, DEBUG included |
| 5.4.13.1 | TDX statement body members | exactly two | others ignored | exactly two |
| 3.2.5 | unknown `cpu_evidence.format` | at the quote step | at the quote step | at the envelope |
| 5.2.25 | certified approval's outer timestamp | no policy OID, no floor | policy OID and floor | no policy OID, no floor |

## Behaviours one SDK had alone

These disappear by adoption; they are listed so their owners know what changes.

- tinfoil-rs: never read the SAN; required exactly one log entry; checked the CA window against the leaf's start, not an observer time; skipped the checkpoint size; parsed a log key as PEM without decoding it; ignored the SCT's own algorithm bytes.
- sigstore-browser: never checked the timestamp response status; never checked the Rekor key window for promise-less entries; skipped the checkpoint signer name; signed P-384 artifacts with SHA-256.
- tinfoil-go: the duplicate-SCT check swallowed parse errors; the compatibility verifier accepted P-384 signatures over SHA-256.

## How to change a decision

Edit the rule in the specification, run `conformance/tools/sigstore_spec_check.py`
or `verifier/spec_check.py`, update the lemma or fixture the rule table names,
and every port follows. Nothing else is needed.
