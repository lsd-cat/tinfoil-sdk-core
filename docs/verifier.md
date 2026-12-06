# The verifier core

The Tinfoil v3 attestation verifier of `verifier/SPEC.md` is Dafny, in the
shape of the Sigstore core ([sigstore.md](sigstore.md)): `verifier/core.dfy`
(module `Verifier`) holds the datatypes, the parsers and the verification
machine over the Sigstore core (`Sigstore.Verify` for every endorsement
bundle, its DER and X.509 node helpers for the AMD material) and the kit;
`verifier/rules.dfy` (module `VerifierRules`) one lemma per rule the core
decides; `verifier/tests.dfy` the `{:test}` drivers;
`conformance/tools/verifier_run.py` translates the core to Python and runs
every fixture of `conformance/vectors/verifier` through `RunStage`. Rules
and tests are never translated. Every port carries the core in its
bundle (`build/program.dfy`; `verifier/core.dfy` for Go; Swift links the Rust
one through the C ABI); `ports/js/src/verifier.ts`,
`ports/python/src/ehbp/verifier.py`, `ports/go/verifier/verifier.go`,
`ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Verifier.kt`,
`ports/rust/src/verifier.rs` and `ports/swift/Sources/EHBP/Verifier.swift` are
the shims ([ports.md](ports.md) section 4) and the harness runs the same
fixtures through them ([conformance.md](conformance.md), the verifier family).

Stage 1 covers the release profile end to end for SEV-SNP; stage 2 adds the
TDX quote layer (SPEC 5.4, 5.5.25 to 5.5.32: `AuthenticateTdx`, `AssembleTdx`,
`ValidateTdx`) over the same X.509 subset, following tinfoil-go where the text
leaves a choice (NOTES section 2). Stage 3 adds the config profile (5.2.20 to
5.2.35 with 5.7.3: `AuthenticateConfig`): the config approval and the two
artifact freshness approvals through `Sigstore.Verify` under a key-set policy
(the Tinfoil signing key, or the registry signing certificate pinned), their
inner RFC 3161 timestamps through the Sigstore core's `VerifyTimestamp` over
the timestamp input, the registry certificates over the X.509 subset, the
runtime manifest and the container builds; the fixtures are synthetic
(`verifier/config_fixtures.py`).

| File | Role |
|---|---|
| `verifier/core.dfy` | Module `Verifier`: the 44 codes (`VerCode`, `CodeString`, `Codes`, `Layer`), `VerFault` with its nested Sigstore cause, the inputs (3.5 to 3.7: `Pin`, `Policy`, `Trust`), the document (3.2 to 3.4: `Doc`, `Entry`, `Item`), the envelope (5.1: `CheckEnvelope`, `EnvelopeBound`), the provenance layer over `Sigstore.Verify` (5.2: `VerifyBundle`, `AuthenticateCode`, `AuthenticatePlatform`, `VerifyWitness`, `AuthenticateProvenance`), the X.509 subset, CRLs and PEM (3.8.4 to 3.8.6: `XCert`, `Crl`, `VerifyChain`), the SEV-SNP quote layer (5.3: `CheckReport`, `ParseVcek`, `ReadVcekExts`, `AuthenticateSev`), the TDX quote layer (5.4: `ParseTdxQuote`, `PckChain`, `ReadPckExts`, `Collateral`, `Statements`, `CheckTdBody`, `CheckQeReport`, `AuthenticateTdx`), the config profile (5.2.20 to 5.2.35: `ApprovalLayout`, `TimestampInput`, `ParseConfigStatement`, `VerifyRegistryCerts`, `VerifyApprovalTime`, `VerifyConfigApproval`, `VerifyRuntime`, `VerifyContainers`, `VerifyConfigPlatform`, `VerifyFreshness`, `AuthenticateConfig`), policy assembly and validation (5.5: `AssembleSev`, `AssembleSevConfig`, `ValidateSev`, `AssembleTdx`, `AssembleTdxConfig`, `ValidateTdx`), the channel keys (5.6: `BindChannel`), `Verify` with its ghost postcondition `Proves`, the API of 3.9 (`ParsePolicyJson`, `ParseTrustJson`, `VerifyJson`, `OutcomeJson`; `LoadTrust` and `VerifyWithTrust` over a `LoadedTrust` derived once, 3.9.4 and 3.9.5) and the conformance stage runner `RunStage`. |
| `verifier/rules.dfy` | One lemma per SPEC rule the core decides, named `Ver_<section>_<slug>`, quoting the rule. |
| `verifier/tests.dfy` | Nineteen `{:test}` drivers on real fixture material: the real-frozen production document piece by piece under the production Genoa chain, the synthetic `sev-happy` and `tdx-happy` quote stages (the TDX quote layout, PCK extensions, collateral and TCB evaluation pinned with Python), `golden-happy` and `tdx-golden-happy` end to end with their policy mutations, `config-happy-key-signed` end to end; reference RSASSA-PSS written in Dafny for the tests only, over `sigstore/refcrypto.dfy`. |
| `verifier/config_fixtures.py` | The config-profile fixture generator: synthetic Tinfoil key, registry certificates, TSA, approvals, runtime manifest and container build over the golden SEV-SNP material of tinfoil-conformance, written to `conformance/vectors/verifier/config.json`. |

The gate: `dafny verify --verification-time-limit 120 verifier/*.dfy`,
`dafny test verifier/tests.dfy`, `python3 conformance/tools/verifier_run.py`
(all 270 fixtures match their pinned code and outputs), `python3
verifier/spec_check.py` and
`conformance/tools/check.py` (`rules` for the table below, `dead` for the
compiled declarations), and `python3 conformance/harness/run.py --family
verifier --adapter js --adapter js-chromium --adapter python --adapter go
--adapter kotlin --adapter rust --adapter swift` for the six ports.

## 1. The native surface

One trait, `Verifier.Crypto`, extending `Sigstore.Crypto`; the `Native`
trait of `shared/native.dfy` extends it in turn, so one object per port
serves every core ([surface.md](surface.md) section 3):

```
method Sha256(b: bytes) returns (h: bytes)
method Sha384(b: bytes) returns (h: bytes)
method VerifyEcdsa(spki: bytes, digest: bytes, sig: bytes) returns (ok: bool)
method VerifyEcdsaSha256(spki: bytes, msg: bytes, sig: bytes) returns (ok: bool)
method VerifyEcdsaSha384(spki: bytes, msg: bytes, sig: bytes) returns (ok: bool)
method VerifyEd25519(spki: bytes, msg: bytes, sig: bytes) returns (ok: bool)
method VerifyRsaPssSha384(spki: bytes, msg: bytes, sig: bytes) returns (ok: bool)
```

The first six are the Sigstore core's ([sigstore.md](sigstore.md) section 1).
`VerifyRsaPssSha384` verifies RSASSA-PSS with SHA-384, MGF1-SHA-384 and a
48-byte salt over the message under an SPKI key (`rsaEncryption`); the ghost
`RsaPssOk(spki, digest, sig)` it ensures is over the digest, so a port that
only has a prehashed call hashes first. The core holds every signed byte it
checks, so it calls the message forms only: the AMD VCEK, ASK and ARK links and the AMD CRL are
`VerifyRsaPssSha384`; the SEV-SNP report signature is `VerifyEcdsaSha384`
with a P-384 SPKI and the report's `r || s` re-encoded as a DER
`Ecdsa-Sig-Value` by the core (`EcdsaSigDer`); the Intel chains, CRLs,
statements, QE report and quote are `VerifyEcdsaSha256` or `Sha384`. The ghost
`RsaPssOk` is the model the proofs speak about; a port's object is trusted to
agree with it. NOTES section 5 names the native call per language.

## 2. What `Verify` proves

`Verify(c, document, nonce, trust, policy, now)` returns `Result<Outcome,
VerFault>` and is total; the ports call `VerifyJson`, the same over
`ParsePolicyJson` and `ParseTrustJson` (SPEC 3.9), which ensures `Proves`
for the parsed inputs and fails with the parser's fault otherwise; or
`LoadTrust` once (the trust JSON parsed, the Sigstore root loaded, the AMD
chains and the Intel root parsed, each result kept as the per-call code had
it, 3.9.4) and `VerifyWithTrust` per document (3.9.5), which ensures the
same `Proves` under `TrustLoaded`. The ASK-under-ARK link is still verified
per call with the VCEK chain (5.3.11): its window is judged at `now`. On
`Success`, the ghost predicate `Proves` (`verifier/core.dfy`) holds:

- the inputs are well formed (`CheckInputs`: a 32-byte nonce, a repository
  pin) and the document parsed strictly (`ParseDocument`: 3.2 to 3.4);
- the envelope is bound (`EnvelopeBound`): the section hashes are the native
  SHA-256 of the section bytes and equal the endorsed hashes, the challenge
  echoes the nonce, and the expected REPORT_DATA is `H(label || nonce ||
  hashes) || zeros(32)` and equals the challenge's (5.1.3 to 5.1.6);
- every endorsement passed the Sigstore core under its kind's policy
  (`ProvenancePassed`): the code bundle under `CertPolicy(CodeSan(pin.repo))`
  with the digest in force, the platform bundle under `CertPolicy(PlatformSan)`
  with the entry's digest, and both freshness witnesses under
  `CertPolicy(WitnessSan)` with the artifact digests, each a `Passed` that is
  `Sigstore.Proves` for the bundle's bytes, the root and that policy; both
  witness log times lie inside `[now - maxAge, now + skew]`;
- the SEV-SNP report passed its rules (`SevProven`): size, version, MBZ
  fields, signer, policy bits and product line (`CheckReport`); the VCEK
  parsed with AMD's subject and extensions (`ParseVcek`, `ReadVcekExts`); the
  chain `[VCEK, ASK, ARK]` verified against the product's ARK from `trust` at
  `now` (`ChainOk`: structure, every link under the native model, every
  window); the CRL verified under the ARK, holds `now` and does not revoke the
  ASK; and the report signature verified under the VCEK key over
  `H384(report[0 .. 0x2A0))`;
- the policy resolved and held (`AssembleSev`, `ValidateSev`): the machine is
  endorsed, its policy is `sev-snp`, and the report's REPORT_DATA equals the
  envelope's expected REPORT_DATA, its MEASUREMENT equals the release's launch
  measurement, and every floor and field of 5.5.12 to 5.5.23 held;
- or, for a TDX document (`TdxCase`), the quote passed its rules (`TdxProven`):
  the version-4 quote parsed at its offsets; the PCK chain `[leaf, CA, root]`
  verified against the Intel root from `trust` at `now` (`ChainOk`), the PCK
  extensions read and the identity the PPID's hex; the captured PCS collateral
  located by key, both CRLs verified under the root and the PCK CA, holding
  `now` and revoking neither CA nor leaf; the TCB info and QE identity
  statements parsed strictly, their signing chains verified against the root
  at `now`, unrevoked, their signatures verified over the members' exact bytes
  and `now` inside both windows; the QE report signature verified under the
  PCK leaf and its REPORTDATA binding the attestation key; the quote signature
  verified under that attestation key over `H(quote[0 .. 632))`; the TD body
  and the QE report accepted by the TCB info and the QE identity (`UpToDate`);
  and the policy resolved and held (`AssembleTdx`, `ValidateTdx`): the machine
  is endorsed with a `tdx` policy, a platform measurement of the code shape
  carries the quote's MRTD and RTMR0, REPORTDATA equals the envelope's expected
  REPORT_DATA, the five registers equal the expected ones (RTMR1 and RTMR2 the
  release's, RTMR3 zero), and every field, floor and fixed mask of 5.5.27 to
  5.5.32 held;
- or, for a config-profile document (`ConfigPassed`, under a project pin,
  3.6.2): the config approval passed the Sigstore core under a key-set policy
  at `now + 300 s` with the statement's digest (the config keys, or the
  registry signing certificate pinned after `RegistryCertsOk`: issuer a
  registry root and self-signed, leaf of the 5.2.25 shape, `[L, I]` verified
  at the signature time), its inner timestamp verified by the Sigstore core's
  `TimestampOk` over the timestamp input with the Tinfoil policy OID
  (`ApprovalTimeOk`), the pins held, the endorsement reference names the
  payload's PAE hash, the config bytes hash to the digest and pin the expected
  runtime; the runtime entry's manifest hashes to that digest and parsed to the
  runtime measurements, its bundle passed under the exact runtime SAN with the
  manifest subject named (`RuntimePassed`); every container the config
  requires passed under its exact SAN with the four Fulcio source extensions
  (`ContainersPassed`); the `platform` entry passed under the `/v2` format and
  names the platform artifact `PlatformName` (`ConfigPlatformPassed`); both artifact
  freshness approvals passed under the freshness keys with the artifacts'
  digests and their approval times lie in the window (`FreshnessPassed`); the
  policy then resolves with the runtime's launch (or the five TDX registers)
  as the code measurement and the config digest as HOST_DATA (or MRCONFIGID
  with zeros) (`AssembleSevConfig`, `AssembleTdxConfig`);
- the result carries the quote's registers as the enclave and expected
  measurement, the code measurement (its unfixed registers empty), the code
  artifact of the release (or the runtime artifact, with the config identity
  and the verified container digests, 5.8.3), the items as sent, the TLS key
  fingerprint and HPKE key the document's `crypto_material` endorsed
  (`TlsKey`, `HpkeKey`), and the expiry `min(freshness deadline, collateral
  deadline)`.

Not proven: the native primitives and the Dafny backends (as for EHBP and
Sigstore). The Sigstore core's own `Proves` is what `Passed` names; what it
covers is [sigstore.md](sigstore.md) section 2.

## 3. SPEC rule to lemma, test or fixture

Every numbered rule of `verifier/SPEC.md`. A lemma is in `verifier/rules.dfy`;
`test:` names a `{:test}` of `verifier/tests.dfy`; `native:` names fixtures of
`conformance/vectors/verifier` that the Python run decides through the real
primitives (the first three of NOTES section 6); `informative:` rows define
terms or state scope. `conformance/tools/check.py`
(`rules`) checks every name exists and every `Ver_*` lemma is listed.

| SPEC | Rule | Proof |
| --- | --- | --- |
| 1.1.1 | This document specifies how a verifier decides whether a Tinfoil v3 | informative: scope |
| 1.1.2 | Verification only. Fetching the document, generating the nonce | informative: verification only |
| 1.1.3 | In scope are both collateral profiles of the v3 document: the *release | informative: both profiles; the config profile is `AuthenticateConfig` |
| 1.1.4 | Out of scope, by choice: device evidence appraisal (NVIDIA GPU | informative: out of scope |
| 1.1.5 | Sigstore bundles inside the document are verified by sigstore/SPEC.md | informative: the delegation is `VerifyBundle` |
| 1.1.6 | The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as in | informative: BCP 14 |
| 1.1.7 | Where the two reference verifiers (tinfoil-go verify/, tinfoil-js | informative: choices in NOTES |
| 1.1.8 | Byte layouts, offsets and OIDs in sections 5.3 and 5.4 are normative | informative: offsets in `ReadReport`, `ReadTdBody`, `ReadQeReport` |
| 2.1.1 | *Document*: the v3 attestation document, a JSON object of format | informative: `Doc` |
| 2.1.2 | *Endorsed section*: crypto_material or device_evidence, each a | informative: `Doc.cmBytes`, `Doc.deBytes` |
| 2.1.3 | *Quote*: the CPU evidence of the document, decoded from | informative: `Doc.quote` |
| 2.1.4 | *Collateral entry*: an element of the document's collateral array | informative: `Entry` |
| 2.1.5 | *Profile*: the release profile or the config profile (1.1.3), selected | informative: `Doc.config` |
| 2.1.6 | *Pin*: the caller's statement of the workload it trusts: a GitHub | informative: `Pin` |
| 2.1.7 | *Platform identity*: the 64-byte CHIP_ID of an SEV-SNP report or the | informative: `Identity` |
| 2.1.8 | *Platform endorsements artifact*: the signed JSON of predicate type | informative: `Endorsements` |
| 2.1.9 | *Code measurement*: the registers the workload release fixes: for | informative: `CodeValues` |
| 2.1.10 | *Register*: a 48-byte measurement value; its text form is lowercase | informative: `Register` |
| 2.1.11 | *Expected measurement*: a register set with every register fixed, the | informative: `Expected` |
| 2.1.12 | *Observer time* and *statement*: as sigstore/SPEC.md 2.1.7 and | informative: `ConfigStmt`, `ApprovalTimeOk` |
| 2.1.13 | *Witness*: the freshness-witness bundle of the release profile, a | informative: `VerifyWitness` |
| 2.1.14 | *Verification time* now: the instant every window of 4.6 is judged | informative: `now` |
| 2.1.15 | *Instant*, *strict DER*, *canonical base64*, *hex*: as | informative: `IsLowerHex` |
| 2.1.16 | H(x) is SHA-256 of x; H384(x) is SHA-384; concatenation | informative: `LE`, `Zeros` |
| 2.1.17 | *Product line*: Genoa or Turin, the AMD processor family a report | informative: `Product`, `LayoutOf` |
| 2.1.18 | *Trusted root*: the Sigstore trusted root of 4.1. *AMD roots*: the | informative: `Trust` |
| 2.1.19 | *Window*: a closed interval of instants; an instant equal to either | informative: `ChainWindows`, `CrlWindow` |
| 2.1.20 | *Layer*: one of envelope, provenance, quote, policy, the stage | informative: `Layer` |
| 2.1.21 | *Channel keys*: the TLS key fingerprint and the HPKE public key of | informative: `Outcome.tlsKey`, `Outcome.hpkeKey` |
| 2.1.22 | *VCEK TCB*: the TCB_VERSION composed from the VCEK's extension levels | informative: `Quote.vcekTcb`, `Quote.hwid` |
| 3.1.1 | The document, each endorsed section, each collateral entry's data | `Ver_3_1_1_StrictReaderUnderTheRulesCode` |
| 3.1.2 | Unknown members. In the document (3.2), its endorsed sections (3.3), a | `Ver_3_1_2_UnknownMembersRejected` |
| 3.1.3 | Base64 members are canonical base64 (2.1.15). Hex members are | `Ver_3_1_3_HexMembersLowercase` |
| 3.1.4 | Unless a rule says otherwise, a string member listed as required MUST | `Ver_3_1_4_RequiredStringsNonEmpty` |
| 3.1.6 | Where a rule says a string "equals" another the comparison is | informative: strings are Dafny strings of code points, compared as such |
| 3.2.1 | The document is a JSON object with exactly the members format | `Ver_3_2_1_DocumentShape`; native: `e1`, `e2`, `e3` |
| 3.2.2 | format MUST equal https://tinfoil.sh/predicate/attestation/v3 | `Ver_3_2_2_FormatV3` |
| 3.2.3 | challenge | informative: sub-rules |
| 3.2.3.1 | challenge is "nonce": hex(32), "report_data": hex(64), "report_data_algorithm": st... | `Ver_3_2_3_1_ChallengeShape`; native: `e5` |
| 3.2.3.2 | report_data_algorithm MUST equal https://tinfoil.sh/report-data/v1 | `Ver_3_2_3_2_ReportDataAlgorithm`; native: `e8` |
| 3.2.4 | cpu_evidence is "format": string, "report_base64": base64, "endorsed": "crypto_m... | `Ver_3_2_4_CpuEvidenceShape`; native: `e9` |
| 3.2.5 | cpu_evidence.format MUST be https://tinfoil.sh/format/sev-snp-report/v1 | `Ver_3_2_5_EvidenceFormat` |
| 3.2.6 | crypto_material and device_evidence are required, non-empty | `Ver_3_2_6_SectionsNonEmptyBase64`; test: `RealFrozenEnvelope`; native: `e4` |
| 3.2.7 | collateral, when present, is an array, possibly empty, of entry | `Ver_3_2_7_CollateralAbsentIsEmpty` |
| 3.2.8 | collateral_format, when present and non-empty, MUST equal | `Ver_3_2_8_CollateralFormat` |
| 3.2.9 | The *profile* is the config profile when collateral_format equals the | `Ver_3_2_9_ProfileSelection` |
| 3.2.10 | A document with no bytes after its top-level value and valid UTF-8 | `Ver_3_2_10_ExactEncoding`; native: `e6` |
| 3.3.1 | The crypto_material section bytes parse as | `Ver_3_3_1_CryptoSectionShape` |
| 3.3.2 | The section format MUST equal https://tinfoil.sh/crypto-material/v1 | `Ver_3_3_2_CryptoSectionFormat`; native: `e11` |
| 3.3.3 | Every item has non-empty id and format; two items with the same | `Ver_3_3_3_ItemIdsDistinct`; native: `e10` |
| 3.3.4 | An item of format https://tinfoil.sh/key/spki-fp-sha256/v1 or | `Ver_3_3_4_ItemData` |
| 3.3.7 | The device_evidence section | informative: sub-rules |
| 3.3.7.1 | The section bytes parse as | `Ver_3_3_7_1_DeviceSectionShape`; native: `e12` |
| 3.3.7.2 | The section format MUST equal https://tinfoil.sh/device-evidence/v1 | `Ver_3_3_7_2_DeviceSectionFormat` |
| 3.3.8 | The *crypto material hash* is H(crypto_material section bytes) and | `Ver_3_3_8_SectionHashes` |
| 3.4.1 | An entry is a JSON object with exactly the members id (string | `Ver_3_4_1_EntryShape` (the entry shape; that two entries never share an id is the document parser's own check, not yet proved: unfolding it times out); native: `e13` |
| 3.4.2 | role MUST be endorsement or reference-values | `Ver_3_4_2_RoleAndSubjects` |
| 3.4.3 | Every entry's data is parsed under 3.1 whether or not its format is | `Ver_3_4_3_UnknownPairsIgnored` |
| 3.4.4 | Entries of a known (role, format) are decoded at the envelope step as | `Ver_3_4_4_KnownPairShape` |
| 3.4.5 | Reserved ids. An entry with id tinfoil-config, or of any | `Ver_3_4_5_ReservedIds` |
| 3.4.6 | Profile rules. Under the config profile a sigstore-code/v1 entry is | `Ver_3_4_6_ProfileRules` |
| 3.4.7 | Selection. For each purpose the verifier reads *the first* entry in | `Ver_3_4_7_FirstEntryServes` |
| 3.4.9 | A missing entry that a step of section 5 requires is reported by that | informative: `ProvenanceCollateralMissing`, `QuoteCollateralMissing` |
| 3.5.1 | The caller supplies the 32-byte nonce it sent with its request. A nonce | `Ver_3_5_1_NonceLength` |
| 3.6.1 | The *pin* (2.1.6) is exactly one of: a *repository reference* matching | `Ver_3_6_1_PinSyntax` |
| 3.6.2 | The pin kind MUST agree with the profile: a repo pin with the config | `Ver_3_6_2_PinKindMatchesProfile` |
| 3.6.3 | *Pinned registers* (optional): an expected measurement for one | `Ver_3_6_3_PinnedRegisters` |
| 3.6.4 | *Freshness maximum age* maxAge: a non-negative duration; 0 or absent | `Ver_3_6_4_MaxAgeAndSkew` |
| 3.6.5 | *Registry ids* (config profile, optional): a non-empty list of distinct | `Ver_3_6_5_RegistryIds` |
| 3.6.6 | *Trusted keys*. The *config keys*, *freshness keys* and *registry | `Ver_3_6_6_TrustedKeys` |
| 3.6.7 | Every policy input is validated before the document is read (5.0.1) | informative: `VerifyChk` checks the inputs first |
| 3.7.1 | The caller supplies the verification time now, an instant. The | informative: `Verify` takes `now` |
| 3.7.2 | now is the instant every certificate validity period, CRL window | `Ver_3_7_2_WindowsJudgedAtNow` |
| 3.8.1 | Digests: SHA-256 and SHA-384. Signatures: ECDSA P-256 over SHA-256 | informative: `XAlg` |
| 3.8.2 | X.509 AlgorithmIdentifiers accepted: ecdsa-with-SHA256 | `Ver_3_8_2_AlgorithmIdentifiers` |
| 3.8.3 | An ECDSA signature in DER form is a SEQUENCE of two positive | `Ver_3_8_3_SignatureForms` |
| 3.8.4 | X.509 certificates of sections 4 and 5.3 to 5.4 are parsed by this | `Ver_3_8_4_CertificateSubset`, `Ver_3_8_4_ChainVerification` |
| 3.8.5 | A CRL is a strict DER CertificateList of version 2 (INTEGER 1) or | `Ver_3_8_5_CrlSubset` |
| 3.8.6 | PEM: a CERTIFICATE block is -----BEGIN CERTIFICATE-----, base64 | `Ver_3_8_6_PemBlocks` |
| 3.9.1 | A port's entry point MAY take the policy as one JSON object | `Ver_API_PolicyMembers`; test: `ApiJsonPinsTheShape` |
| 3.9.2 | The trust material MAY likewise be one JSON object | `Ver_API_TrustMembers`, `Ver_API_TrustKeys`; test: `ApiJsonPinsTheShape` |
| 3.9.3 | The outcome of 5.8 MAY be rendered as one JSON object | informative: `OutcomeJson` |
| 3.9.4 | The trust material of 3.9.2 MAY be read and derived once for many | informative: `LoadTrust` ensures `TrustLoaded`; `DeriveTrust` keeps each anchor's result, failures included |
| 3.9.5 | A port's entry point MAY take the loaded trust of 3.9.4 in place of the | informative: `VerifyWithTrust` ensures the `Proves` of `VerifyJson`; `conformance/tools/verifier_run.py` holds both paths equal on every fixture |
| 4.1.1 | The verifier embeds the Sigstore public-good trusted_root.json | informative: `Trust.sigstoreRoot`, loaded by the Sigstore core once per `LoadTrust` (or per `VerifyJson`) |
| 4.1.2 | Conformance builds MAY replace the root with a supplied one | informative: `Trust` is an input; a port embeds the production roots |
| 4.1.3 | The root MUST list at least one tlog instance (the approval bundles | `Ver_4_1_3_RootListsATlog` |
| 4.2.1 | The verifier embeds, per product line, the AMD KDS cert_chain | `Ver_4_2_1_AmdChainShape` |
| 4.2.2 | The embedded chains are those of Genoa (ASK serial 020002, ARK | `Ver_4_2_2_ArkIsTheAnchor` |
| 4.2.3 | Conformance builds MAY replace a product line's chain with a supplied | informative: `Trust.amdChains` |
| 4.3.1 | The verifier embeds the Intel SGX Provisioning Certification Root CA | `Ver_4_3_1_IntelRootIsTheAnchor` (the root is the trust material of the port, compared byte for byte); test: `TdxHappyQuote` |
| 4.3.2 | Conformance builds MAY replace it (intel_sgx_root_pem); a production | informative: `Trust.intelRootPem` |
| 4.4.1 | The *signing key* is the ECDSA P-256 public key whose PEM is | `Ver_4_4_1_SigningKey` (the length and the key-set entry); test: `ConfigHappyVerify` (a P-256 SPKI whose hint is the PEM's) |
| 4.4.2 | By default the key is the only config key, the only freshness key and | `Ver_4_4_2_DefaultKeys` |
| 4.5.1 | Every certificate-signed bundle of 5.2 is verified under the Sigstore | `Ver_4_5_1_EndorsementIdentity` |
| 4.5.2 | Code release (release profile), for the pinned repository R | `Ver_4_5_2_CodeSan` |
| 4.5.3 | Platform endorsements (both profiles): the exact repository | `Ver_4_5_3_PlatformSan` |
| 4.5.4 | Freshness witness (release profile): the exact value | `Ver_4_5_4_WitnessSan` |
| 4.5.5 | Runtime release (config profile), for the canonical runtime tag T | `Ver_4_5_5_RuntimeSan` |
| 4.5.6 | Container build (config profile), for the config's requirement | `Ver_4_5_6_ContainerSan` |
| 4.5.7 | Repository ids: a bundle from tinfoilsh/cvmimage MUST carry Fulcio | `Ver_4_5_7_RepositoryIds` |
| 4.6.1 | Judged at now: the VCEK, pinned ASK and ARK validity periods and the | `Ver_4_6_1_WindowsAtNow`, `Ver_4_6_1_TdxWindowsAtNow` |
| 4.6.2 | Judged by the Sigstore core at the bundle's observer times, not at | informative: the Sigstore core's |
| 4.6.3 | The *collateral deadline* is the earliest of: the VCEK, pinned ASK and | `Ver_4_6_3_CollateralDeadline`, `Ver_4_6_3_TdxCollateralDeadline` (with the PCK CRL chain, as Go) |
| 5.0.1 | The steps run in this order: policy inputs (3.5 to 3.7, usage errors) | informative: `VerifyChk` |
| 5.0.2 | Verification succeeds only when every applicable rule holds. The result | informative: `Proves` |
| 5.0.3 | Every code of section 6 belongs to one layer; a rejection reports the | informative: `VerFault`, `Layer` |
| 5.0.4 | A failure inside a step that is not a rule of this document (a bug, an | informative: `VerifyChk` returns `Internal` for a platform it does not know (none today) |
| 5.1.1 | Parse the document under 3.1 and 3.2 (3.2.1 to 3.2.10 in order), then | test: `RealFrozenEnvelope` |
| 5.1.3 | challenge.nonce MUST equal the lowercase hex of the caller's nonce | `Ver_5_1_3_NonceEcho`; native: `e14`, `fr1-nonce-stale` |
| 5.1.4 | cpu_evidence.endorsed.crypto_material_hash MUST equal the crypto | `Ver_5_1_4_HashesBound`; native: `e15`, `e16` |
| 5.1.5 | The *expected REPORT_DATA* is the 64 bytes | `Ver_5_1_5_ExpectedReportData` |
| 5.1.6 | challenge.report_data MUST equal the expected REPORT_DATA | `Ver_5_1_6_ChallengeReportData`; native: `e17` |
| 5.2.1 | A *certificate-signed bundle* is verified by calling the Sigstore core | `Ver_5_2_1_CertificateBundlePolicy`; native: `embedded-sigstore-rejects-synthetic`, `p-no-subject`, `p10` |
| 5.2.2 | A *key-signed approval* is verified by calling the Sigstore core with | `Ver_5_2_2_KeySignedApprovalPolicy` |
| 5.2.3 | A *certificate-signed approval* (the certified config approval | `Ver_5_2_3_CertifiedApprovalPolicy` |
| 5.2.4 | Every digest D handed to the core comes from the document (a | `Ver_5_2_4_DigestsLowercase` |
| 5.2.5 | On success of 5.2.1 the *authenticated artifact* of a bundle is read | informative: sub-rules |
| 5.2.5.1 | A Fulcio extension a rule of this document reads MUST be present in | `Ver_5_2_5_1_FulcioExtensions`; native: `p-code-bad-commit`, `p-code-ref-not-tag`, `p13-missing-shape` |
| 5.2.5.2 | subjectName = subject[0].name, which MUST be present and | `Ver_5_2_5_2_SubjectName` |
| 5.2.6 | The statement bytes of a successful 5.2.1 are parsed again here under | `Ver_5_2_6_PredicatePresent` |
| 5.2.7 | Under the release profile the document MUST carry a sigstore-code/v1 | `Ver_5_2_7_CodeEntryAndInputs`; native: `p1` |
| 5.2.8 | Verify the code bundle under 5.2.1 with the SAN pattern of 4.5.2 for | `Ver_5_2_8_CodeBundleUnderCodePolicy` |
| 5.2.9 | Post-checks on the signer identity: the authenticated artifact (5.2.5) | `Ver_5_2_9_CodePostChecks`; native: `p-code-tag-mismatch` |
| 5.2.10 | The code statement's predicateType MUST equal | `Ver_5_2_10_CodePredicate` |
| 5.2.11 | The *code measurement* of the release profile is launch for | informative: `CodeValues` |
| 5.2.12 | The platform bundle | informative: sub-rules |
| 5.2.12.1 | The document MUST carry a sigstore-platform/v1 entry | `Ver_5_2_12_1_PlatformEntry`; native: `p2` |
| 5.2.12.2 | The entry's repo MUST equal tinfoilsh/cvmimage | `Ver_5_2_12_2_PlatformRepo`; native: `i-plat-wrong-repo`, `real-sev-inference-tinfoil` |
| 5.2.12.3 | Verify it under 5.2.1 with the SAN pattern of 4.5.3, D = the | `Ver_5_2_12_3_PlatformIdentity` |
| 5.2.13 | The platform statement | informative: sub-rules |
| 5.2.13.1 | Its predicateType MUST equal the *artifact format* of the | `Ver_5_2_13_1_PlatformPredicateType` |
| 5.2.13.2 | The signed predicate bytes (5.2.6) are the *platform endorsements | `Ver_5_2_13_2_ArtifactFormat`; native: `pl-bad-format` |
| 5.2.14 | The artifact is an object with exactly the members format | `Ver_5_2_14_ArtifactShape`; native: `i-unknown-policy`, `pl-block-mismatch`, `pl-measurement-no-shape` |
| 5.2.15 | An sev_snp block has exactly the members, all required unless | `Ver_5_2_15_SevBlock`; native: `pl-bad-launch-tcb`, `pl-bad-tcb`, `pl-missing-required` |
| 5.2.16 | A tdx block has exactly the members qe_vendor_id (lowercase hex | `Ver_5_2_16_TdxBlockAndMachines`; native: `i-not-hex`, `i-sev-len`, `i-tdx-len` |
| 5.2.17 | Freshness witnesses (release profile). The document MUST carry | `Ver_5_2_17_WitnessEntries`; native: `fr2-missing-code-freshness`, `fr2-missing-platform-freshness` |
| 5.2.18 | The witness statement (5.2.6) | informative: sub-rules |
| 5.2.18.1 | It MUST have predicateType | `Ver_5_2_18_1_WitnessStatementShape`; native: `fr2-witness-wrong-predicate` |
| 5.2.18.2 | format MUST equal the predicate type; subject[0].name MUST | `Ver_5_2_18_2_WitnessEndorses`; native: `fr2-mismatched-endorsement`, `fr2-witness-subject-mismatch` |
| 5.2.19 | The witness's *log time* is the earliest Rekor v1 integrated time | `Ver_5_2_19_WitnessLogTime`, `Ver_5_2_19_LogTimesAreCounted` |
| 5.2.20 | An approval statement's *canonical core* is the statement with the | `Ver_5_2_20_TimestampInput` |
| 5.2.21 | Approval bundle layout, checked before 5.2.2 or 5.2.3 | `Ver_5_2_21_ApprovalLayout` |
| 5.2.22 | Inner timestamp verification. The inner timestamp MUST be a granted | `Ver_5_2_22_InnerTimestamp` |
| 5.2.23 | The approval time MUST satisfy 5.7.3 | `Ver_5_2_23_ApprovalTimeFresh` |
| 5.2.24 | The config entry. The rules of this subsection run in the order | informative: `VerifyConfigApproval`, `AuthenticateConfig` run the sub-rules in this order |
| 5.2.24.1 | Under the config profile the document MUST carry the | `Ver_5_2_24_1_ConfigEntry` |
| 5.2.24.2 | C MUST be at most 1 MiB (PROVENANCE_APPROVAL). A config/v1 | `Ver_5_2_24_2_ConfigEntryRules` |
| 5.2.25 | Certified path. Decode the issuer_certificate_der (I) and the | `Ver_5_2_25_RegistryCertificates` |
| 5.2.26 | The config statement (5.2.6, parsed from the bundle payload before | informative: sub-rules |
| 5.2.26.1 | It MUST have predicateType | `Ver_5_2_26_1_ConfigStatement` |
| 5.2.26.2 | identity MUST equal pins.identity when set, revision | `Ver_5_2_26_2_ConfigPins` |
| 5.2.26.3 | When C is absent the predicate MUST be /v2; when present H(C) | `Ver_5_2_26_3_ConfigDigest` |
| 5.2.27 | Config runtime pin. When C is present it MUST parse under 3.1 as a | `Ver_5_2_27_ConfigRuntime` |
| 5.2.28 | A runtime reference is valid when repo equals tinfoilsh/cvmimage | `Ver_5_2_28_RuntimeReference` |
| 5.2.29 | Registry id and signing key, after 5.2.2 or 5.2.3 | informative: sub-rules |
| 5.2.29.1 | The approval's *registry id* is: the certificate's registry id | `Ver_5_2_29_1_RegistryId` |
| 5.2.29.2 | Then 5.2.22 and 5.2.23 apply to the inner timestamp; on the | `Ver_5_2_29_2_CertifiedApprovalTime` |
| 5.2.29.3 | The entry's endorsement_ref MUST equal | `Ver_5_2_29_3_EndorsementRef` |
| 5.2.30 | Runtime | informative: sub-rules |
| 5.2.30.1 | The document MUST carry the runtime entry | `Ver_5_2_30_1_RuntimeEntry` |
| 5.2.30.2 | Its repo, tag, digest MUST equal the expected runtime | `Ver_5_2_30_2_RuntimeManifest` |
| 5.2.31 | The runtime bundle | informative: sub-rules |
| 5.2.31.1 | Verify it under 5.2.1 with the exact SAN of 4.5.5 for | `Ver_5_2_31_1_RuntimeBundle` |
| 5.2.31.2 | Then 5.2.5 with tag = T and 4.5.7 (PROVENANCE_IDENTITY); the | `Ver_5_2_31_2_RuntimeIdentity` |
| 5.2.32 | Container builds, when C is present | informative: sub-rules |
| 5.2.32.1 | C's containers member, when present, MUST be an array of | `Ver_5_2_32_1_ContainerRequirements` |
| 5.2.32.2 | For each such requirement the document MUST carry a | `Ver_5_2_32_2_ContainerEntry` |
| 5.2.32.3 | Verify it under 5.2.1 with the exact SAN of 4.5.6 and D = | `Ver_5_2_32_3_ContainerBundle` |
| 5.2.32.4 | Fulcio extensions .1.12 (source repository URI) MUST equal | `Ver_5_2_32_4_ContainerIdentity` |
| 5.2.33 | Platform endorsements (config profile) | informative: sub-rules |
| 5.2.33.1 | The entry with id platform MUST exist | `Ver_5_2_33_1_PlatformEntry` |
| 5.2.33.2 | The authenticated artifact's subjectName MUST equal | `Ver_5_2_33_2_PlatformArtifactName` |
| 5.2.34 | Artifact freshness approvals (config profile), for kind runtime | informative: sub-rules |
| 5.2.34.1 | The entry MUST exist (PROVENANCE_COLLATERAL_MISSING) | `Ver_5_2_34_1_FreshnessEntry` |
| 5.2.34.2 | The statement (5.2.6) MUST have predicateType | `Ver_5_2_34_2_FreshnessStatement` |
| 5.2.34.3 | kind, repo, tag, subject[0].name, subject[0].digest.sha256 | `Ver_5_2_34_3_FreshnessApproval` |
| 5.2.35 | Freshness expiry. Let W be the set of witnessed times (release | `Ver_5_2_35_FreshnessDeadline`, `Ver_5_2_35_ConfigWitnessedTimes` |
| 5.2.36 | On passing 5.2 the *reference values* are: the platform endorsements | informative: `Prov` |
| 5.3.1 | This step applies when cpu_evidence.format is the SEV-SNP format | informative: sub-rules |
| 5.3.1.1 | The document MUST carry an amd-vcek/v1 entry and an amd-crl/v1 | `Ver_5_3_1_1_SevCollateralPresent`; native: `struct-no-crl`, `struct-no-vcek` |
| 5.3.1.2 | The VCEK DER (vcek_der_base64) and the CRL DER (crl_der_base64) | `Ver_5_3_1_2_SevCollateralNonEmpty`; native: `struct-empty-crl`, `struct-empty-vcek` |
| 5.3.2 | The report MUST be exactly 1184 (0x4A0) bytes (QUOTE_INVALID). It is | `Ver_5_3_2_ReportLayout` |
| 5.3.3 | VERSION MUST be 3, 4 or 5 (QUOTE_UNSUPPORTED). Choice: version 2 | `Ver_5_3_3_ReportVersion`; native: `s1-report-version` |
| 5.3.4 | Every range and bit marked MBZ for the report's version MUST be zero | `Ver_5_3_4_ReservedBitsZero` |
| 5.3.5 | SIGNATURE_ALGO and SIGNER_INFO | informative: sub-rules |
| 5.3.5.1 | SIGNATURE_ALGO MUST be 1 (ECDSA P-384 with SHA-384) | `Ver_5_3_5_1_SignatureAlgoAndSigner`; native: `s12-signer-key` |
| 5.3.5.2 | Bit 1 (MASK_CHIP_KEY) MUST be clear and CHIP_ID MUST NOT be all zeros | `Ver_5_3_5_2_ChipKeyUnmasked` |
| 5.3.6 | POLICY: bit 17 MUST be 1 and bits 63:26 MUST be zero (QUOTE_INVALID) | `Ver_5_3_6_PolicyBits` |
| 5.3.7 | Product line. Let eax be CPUID_FAM_ID, CPUID_MOD_ID | `Ver_5_3_7_ProductLine`; native: `s20-product` |
| 5.3.8 | The AMD roots of the product line are the pinned ASK and ARK (4.2) | `Ver_5_3_8_ProductRoots` |
| 5.3.9 | cert_chain_pem of the amd-vcek entry MUST contain exactly two | `Ver_5_3_9_CertChainPemShape`; native: `struct-bad-chain` |
| 5.3.10 | The VCEK DER MUST parse as a certificate (3.8.4) with | `Ver_5_3_10_VcekRules` |
| 5.3.11 | Chain verification (3.8.4) of [VCEK, ASK, ARK] against the ARK at | informative: sub-rules |
| 5.3.11.1 | It MUST succeed (QUOTE_CHAIN_INVALID), except as 5.3.11.2 says | `Ver_5_3_11_1_ChainVerified`; native: `embedded-sev-rejects-synthetic`, `s26-wrong-root` |
| 5.3.11.2 | When the only failing condition is a validity period the code is | test: `RealFrozenQuoteLayer` |
| 5.3.12 | VCEK extensions ([AMD-KDS] section 3). Every extension other than | `Ver_5_3_12_VcekExtensions` |
| 5.3.13 | The CRL | informative: sub-rules |
| 5.3.13.1 | The CRL DER MUST parse under 3.8.5 and verify against the ARK at | `Ver_5_3_13_1_CrlVerifies` |
| 5.3.13.2 | now MUST lie inside [thisUpdate, nextUpdate] | `Ver_5_3_13_2_CrlWindow`; native: `neg-frozen-time-outside-crl-window`, `struct-crl-expired`, `struct-crl-not-yet-valid` |
| 5.3.14 | The ASK serial MUST NOT be revoked by the CRL (QUOTE_REVOKED) | `Ver_5_3_14_AskNotRevoked`; native: `s26-revoked-ask` |
| 5.3.15 | The report signature MUST verify under the VCEK key as ECDSA P-384 | `Ver_5_3_15_ReportSignature`; native: `s8-s25-signature` |
| 5.3.16 | The report's *platform identity* is the lowercase hex of CHIP_ID (128 | `Ver_5_3_16_PlatformIdentity` |
| 5.3.17 | TCB_VERSION layouts ([AMD-ABI] section 2.2, Turin addendum). A | `Ver_5_3_17_TcbLayouts` |
| 5.3.18 | On passing 5.3 the quote is *authenticated*: its platform is | informative: `Quote` |
| 5.4.1 | This step applies when cpu_evidence.format is the TDX format. The | `Ver_5_4_1_PcsEntry`; native: `t24-missing-pcs` |
| 5.4.2 | Quote layout ([TDX-DCAP] Appendix A.3, version 4). The quote MUST be at | `Ver_5_4_2_QuoteLayout`; test: `TdxHappyQuoteLayout` |
| 5.4.3 | Header | informative: sub-rules |
| 5.4.3.1 | version MUST be 4, attestation key type 2 (ECDSA P-256) and | `Ver_5_4_3_1_HeaderVersion`; native: `t1-quote-version` |
| 5.4.3.2 | Bytes 8..11 MUST be zero and every extra byte MUST be zero | `Ver_5_4_3_2_ReservedAndExtraZero`; native: `t3-extra-bytes`, `t3-reserved-bytes` |
| 5.4.4 | TD report body, at offset 48 + the offsets below | `Ver_5_4_4_BodyOffsets` |
| 5.4.5 | Signature data (n bytes at 636; a declared length past the end of | `Ver_5_4_5_SignatureData`; test: `TdxHappyQuoteLayout` |
| 5.4.6 | QE report ([TDX-DCAP] A.4, the SGX REPORT body), read at its own | `Ver_5_4_6_QeReportOffsets` |
| 5.4.7 | The PCK chain | informative: sub-rules |
| 5.4.7.1 | The PCK chain bytes, after dropping one trailing NUL byte if | `Ver_5_4_7_1_ThreeBlocks` |
| 5.4.7.2 | Each MUST parse (3.8.4) with signatureAlgorithm | `Ver_5_4_7_2_IntelCertificates` (the Processor CA accepted as Go does, NOTES 2) |
| 5.4.8 | Chain verification (3.8.4) of [leaf, PCK CA, root] against the | informative: sub-rules |
| 5.4.8.1 | It MUST succeed (QUOTE_CHAIN_INVALID), except as 5.4.8.2 says | `Ver_5_4_8_1_ChainVerified`; native: `embedded-tdx-rejects-synthetic`, `t25-wrong-root` |
| 5.4.8.2 | When the only failing condition is a validity period the code is | `Ver_5_4_8_2_ExpiredChain`; test: `TdxHappyQuote` |
| 5.4.8.3 | The leaf's keyUsage, when present, MUST include digitalSignature | `Ver_5_4_8_3_LeafKeyUsage` |
| 5.4.9 | PCK extensions ([PCK] section 3). The leaf's SGX extension | `Ver_5_4_9_PckExtensions`; test: `TdxHappyQuoteLayout` |
| 5.4.10 | PCS collateral lookup. The *collateral key* of a URL is the URL with | `Ver_5_4_10_CollateralKey`; test: `TdxHappyCollateral` |
| 5.4.11 | Issuer chains. The TCB info response MUST carry exactly one header | `Ver_5_4_11_IssuerChains`; test: `TdxHappyCollateral` |
| 5.4.12 | The CRLs | informative: sub-rules |
| 5.4.12.1 | Both CRL bodies MUST parse under 3.8.5; the root CA CRL MUST verify | `Ver_5_4_12_1_CrlsVerify` |
| 5.4.12.2 | now MUST lie inside each CRL's [thisUpdate, nextUpdate] | `Ver_5_4_12_2_CrlWindows`; native: `t24-crl-expired`, `t24-crl-not-yet-valid` |
| 5.4.12.3 | The PCK CA's serial MUST NOT be revoked by the root CA CRL and the | `Ver_5_4_12_3_NotRevoked` |
| 5.4.13 | Statement signatures | informative: sub-rules |
| 5.4.13.1 | A statement response body MUST parse under 3.1 as an object with | `Ver_5_4_13_1_StatementBody` |
| 5.4.13.2 | For each statement, chain verification (3.8.4) of [signing, root] | `Ver_5_4_13_2_StatementChains` |
| 5.4.13.3 | When the only failing condition of 5.4.13.2's chain verification is | `Ver_5_4_13_3_ExpiredStatementChain` |
| 5.4.13.4 | The signing certificate's serial MUST NOT be revoked by the root CA | `Ver_5_4_13_4_SigningNotRevoked` |
| 5.4.13.5 | The signature, as raw r then s, MUST verify under the signing | `Ver_5_4_13_5_StatementSignatures` |
| 5.4.14 | TCB info ([PCS] TCB info v3): members read from tcbInfo, unlisted | `Ver_5_4_14_TcbInfo`; test: `TdxHappyCollateral` |
| 5.4.15 | QE identity ([PCS] enclave identity v2): members read from | `Ver_5_4_15_QeIdentity`; test: `TdxHappyCollateral` |
| 5.4.17 | For each statement now MUST lie inside [issueDate, nextUpdate] | `Ver_5_4_17_StatementWindows`; native: `t24-qe-identity-issued-later`, `t24-tcb-info-issued-later` |
| 5.4.18 | The QE report signature (5.4.5), as raw r then s, MUST verify under | `Ver_5_4_18_Signatures`; native: `t21-signature` |
| 5.4.19 | TD body against the TCB info: the PCK FMSPC bytes MUST equal the | `Ver_5_4_19_BodyAgainstTcbInfo` (FMSPC and PCEID as lowercase hex against the text, NOTES 2); native: `t8-mr-signer-seam`, `t9-seam-attributes` |
| 5.4.20 | TCB level. Let cpu be the sixteen PCK TCB components (5.4.9) | `Ver_5_4_20_TcbLevel` (module identity by id and isvsvn alone, NOTES 2); test: `TdxHappyCollateral`; native: `t22-pcesvn` |
| 5.4.21 | The platform level's tcbStatus MUST equal UpToDate, and so MUST | `Ver_5_4_21_UpToDate` |
| 5.4.22 | QE report against the QE identity: MISCSELECT AND miscselectMask | `Ver_5_4_22_QeReport`; native: `t21-qe-mrsigner` |
| 5.4.23 | The quote's *evaluation number* is | `Ver_5_4_23_EvaluationNumber` |
| 5.4.24 | On passing 5.4 the quote is authenticated: platform tdx, identity | `Ver_5_4_24_Authenticated` |
| 5.5.1 | Assembly resolves every value the quote must attest before any | informative: `AssembleSev` resolves everything before `ValidateSev` |
| 5.5.2 | Machine lookup | informative: sub-rules |
| 5.5.2.1 | The platform identity (5.3.16 or 5.4.9) MUST be a key of the | `Ver_5_5_2_1_MachineLookup`, `Ver_5_5_2_1_TdxMachineLookup`; native: `i5-not-endorsed` |
| 5.5.2.2 | The named policy's platform MUST equal the quote's platform | `Ver_5_5_2_2_PlatformMatches`, `Ver_5_5_2_2_TdxPlatformMatches` |
| 5.5.3 | SEV-SNP product rules. For a Genoa quote the policy MUST have no | `Ver_5_5_3_ProductRules`; native: `pl-iommu-required` |
| 5.5.5 | Code measurement. Release profile: 5.2.11 (SEV-SNP: launch; TDX | `Ver_5_5_5_CodeMeasurement`, `Ver_5_5_5_TdxCodeMeasurement`, `Ver_5_5_5_ConfigCodeMeasurement` |
| 5.5.6 | Pins. When pinned registers (3.6.3) are given their platform MUST equal | `Ver_5_5_6_Pins`, `Ver_5_5_6_TdxPins` (TDX pinned registers are not an input yet: a launch pin under a TDX quote conflicts); test: `TdxGoldenVerify` |
| 5.5.7 | Release-profile TDX platform registers. Let shape be the code | `Ver_5_5_7_PlatformRegisters`; test: `TdxGoldenPolicyCases`; native: `st1-shape-filter`, `t14-mrtd`, `t17-rtmr0` |
| 5.5.8 | HOST_DATA and MRCONFIGID. Release profile: the SEV-SNP expected | `Ver_5_5_8_HostData`, `Ver_5_5_8_TdxMrConfigId`, `Ver_5_5_8_ConfigHostDataAndMrConfigId` |
| 5.5.9 | Completeness. Every register of the platform (SEV-SNP: launch; TDX | `Ver_5_5_9_Completeness`, `Ver_5_5_9_TdxCompleteness` |
| 5.5.10 | The *expected REPORT_DATA* is 5.1.5. Assembly uses the quote | `Ver_5_5_10_ExpectedReportData`, `Ver_5_5_10_TdxExpectedReportData` |
| 5.5.11 | The rules 5.5.12 to 5.5.24 apply to an SEV-SNP quote, in this order | informative: `ValidateSev` |
| 5.5.12 | GUEST_SVN MUST be >= minimum_guest_svn (POLICY_FLOOR) | `Ver_5_5_12_GuestSvn`; native: `s2-guest-svn` |
| 5.5.13 | Guest policy | informative: sub-rules |
| 5.5.13.1 | (ABI_MAJOR << 8) OR ABI_MINOR of POLICY MUST be at least the same of minimum_abi_version | `Ver_5_5_13_1_AbiVersion` |
| 5.5.13.2 | The bits SMT, MIGRATE_MA, DEBUG, SINGLE_SOCKET, CXL_ALLOW | `Ver_5_5_13_2_GuestPolicyBits`; native: `s3-guest-policy`, `s4-migrate-ma`, `s4-single-socket` |
| 5.5.14 | REPORT_DATA MUST equal the expected REPORT_DATA | `Ver_5_5_14_ReportData`; native: `s13-report-data` |
| 5.5.15 | HOST_DATA, FAMILY_ID and IMAGE_ID MUST equal the expected HOST_DATA | `Ver_5_5_15_HostDataAndIds`; native: `s15-host-data`, `s5-family-id`, `s6-image-id` |
| 5.5.16 | MEASUREMENT MUST equal the expected launch | `Ver_5_5_16_Measurement`; native: `s14-measurement` |
| 5.5.17 | TCB. With REPORTED_TCB, CURRENT_TCB, COMMITTED_TCB and LAUNCH_TCB | `Ver_5_5_17_TcbFloors`; native: `s19-tcb-floor`, `s19-vcek-cert-tcb`, `s22-committed-tcb` |
| 5.5.18 | Versions (POLICY_FLOOR): CURRENT_BUILD >= minimum_build | `Ver_5_5_18_Versions` |
| 5.5.19 | PLATFORM_INFO bits 0..7 (5.3.6) MUST each equal the corresponding | `Ver_5_5_19_PlatformInfo`; native: `s10-platform-info`, `s11-ciphertext`, `s11-ecc` |
| 5.5.20 | Mitigation vectors: LAUNCH_MIT_VECTOR AND minimum_launch_mitigation_vector | `Ver_5_5_20_MitigationVectors`; native: `s24-mitigation` |
| 5.5.21 | VMPL MUST equal vmpl (POLICY_FIELD_MISMATCH) | `Ver_5_5_21_Vmpl`; native: `s7-vmpl` |
| 5.5.22 | CHIP_ID MUST equal the VCEK HWID when it is 64 bytes, or its first 8 | `Ver_5_5_22_Hwid` |
| 5.5.23 | Signer: AUTHOR_KEY_EN MUST be 0, ID_KEY_DIGEST and AUTHOR_KEY_DIGEST | `Ver_5_5_23_Signer`; native: `s16-id-key-digest` |
| 5.5.24 | REPORT_ID and REPORT_ID_MA are not compared (7.2.4) | informative: not compared: `ValidateSev` never reads REPORT_ID |
| 5.5.25 | The rules 5.5.27 to 5.5.32 apply to a TDX quote, in this order | `Ver_5_5_25_TdxOrder` |
| 5.5.27 | The quote's QE vendor id MUST equal qe_vendor_id; MRSEAM | `Ver_5_5_27_TdxFields` (DEBUG refused whatever the policy says, NOTES 2); native: `t10-td-attributes`, `t11-td-debug`, `t12-xfam` |
| 5.5.28 | MRTD, RTMR0, RTMR1, RTMR2 and RTMR3 MUST equal the expected | `Ver_5_5_28_TdxMeasurement`; native: `t18-rtmr1`, `t18-rtmr2`, `t19-rtmr3` |
| 5.5.29 | REPORTDATA MUST equal the expected REPORT_DATA | `Ver_5_5_29_TdxReportData`; native: `t20-report-data` |
| 5.5.30 | Every byte i of TEE_TCB_SVN MUST be >= byte i of | `Ver_5_5_30_TeeTcbSvnFloor`; native: `t6-tee-tcb-svn` |
| 5.5.31 | Fixed masks, with XFAM and TDATTRIBUTES read as LE64: XFAM MUST have | `Ver_5_5_31_FixedMasks`; test: `TdxGoldenPolicyCases` |
| 5.5.32 | The evaluation number (5.4.23) MUST be >= | `Ver_5_5_32_EvaluationFloor`; native: `t23-tcb-eval` |
| 5.6.1 | There MUST be a crypto_material item with id tls and format | `Ver_5_6_1_TlsKey`; native: `e-missing-tls-key` |
| 5.6.2 | There MUST be an item with id hpke and format | `Ver_5_6_2_HpkeKey`; native: `e-hpke-wrong-format` |
| 5.6.3 | Both are bound to the hardware only through 5.1.4, 5.1.5 and 5.5.14 or | informative: no other binding exists in the core |
| 5.6.4 | Every other crypto_material item is reported as sent and never | `Ver_5_6_4_ItemsAsSent` |
| 5.7.1 | Let maxAge be 3.6.4 and skew 300 s | `Ver_5_7_1_Constants` |
| 5.7.2 | A witness log time t (5.2.19) | informative: sub-rules |
| 5.7.2.1 | t MUST satisfy t <= now + skew (FRESHNESS_FUTURE) | `Ver_5_7_2_1_WitnessNotFuture`; native: `fr2-future-skew` |
| 5.7.2.2 | t MUST satisfy now - t <= maxAge (FRESHNESS_STALE). A time | `Ver_5_7_2_2_WitnessNotStale`; native: `fr2-stale` |
| 5.7.3 | An approval time t (5.2.22) | informative: sub-rules |
| 5.7.3.1 | t MUST satisfy t <= now + skew (FRESHNESS_FUTURE) | `Ver_5_7_3_1_ApprovalNotFuture` |
| 5.7.3.2 | t MUST satisfy t >= now - maxAge (FRESHNESS_STALE) | `Ver_5_7_3_2_ApprovalNotStale` |
| 5.7.4 | The freshness deadline is 5.2.35; it is derived from authenticated | `Ver_5_7_4_DeadlineFromWitnessedTimes` |
| 5.7.5 | The *expiry* reported in 5.8.2 is min(freshness deadline, collateral deadline) | `Ver_5_7_5_Expiry` |
| 5.7.6 | The document's nonce binding (5.1.3, 5.5.14, 5.5.29) is what proves | informative: `EnvelopeBound`, `Ver_5_5_14_ReportData` |
| 5.8.1 | A successful verification returns: the platform (sev-snp or tdx) | `Ver_5_8_1_Outputs` |
| 5.8.2 | The expiry is an instant; a caller MUST stop authorizing new requests | informative: caller obligation |
| 5.8.3 | The identities: release profile: the code artifact repo, tag, commit, subjectName, d... | `Ver_5_8_3_Identities` |
| 5.8.4 | Nothing in a result is derived from the document's unverified members | informative: `Outcome` is built from parsed and verified values only |
| 6.1.1 | Every failure of a rule in sections 3 to 5 is assigned exactly one of | `Ver_6_1_1_EveryCodeHasAName` |
| 6.1.2 | The list is append-only once published: codes are never renamed or | `Ver_6_1_2_FortyFourCodesInOrder` |
| 6.1.3 | Sigstore nesting. Choice: a failure of the Sigstore core is | `Ver_6_1_3_SigstoreNesting` |
| 6.1.4 | The layer of a code is given in the third column; the second column | `Ver_6_1_4_Layers` |
| 6.1.5 | Codes are distinct strings; a Dafny lemma | `Ver_6_1_5_CodesAreDistinct` |
| 6.1.6 | Conformance mapping. The tinfoil-conformance v3 adapters report one | `Ver_6_1_6_ConformanceMapping` |
| 7.1.1 | What a successful verification proves: a report or quote signed by a | informative: `Proves` (section 2) |
| 7.1.2 | Fail-closed costs. A reserved bit set, an unknown policy member, a | informative: fail-closed by construction |
| 7.1.3 | Trust anchors are embedded and a production build exposes no input | informative: `Trust` is the port's |
| 7.2.1 | Not verified: revocation beyond the included lists. The AMD CRL and | informative: not checked |
| 7.2.2 | Not verified: trust-material freshness. The Sigstore root, the AMD | informative: not checked |
| 7.2.3 | Not verified: Intel advisories. advisoryIDs of a TCB level are not | informative: not checked |
| 7.2.4 | Not verified: REPORT_ID, REPORT_ID_MA (random per guest; MIGRATE_MA is | informative: not checked |
| 7.2.5 | Not verified: device evidence. NVIDIA GPU evidence items and | informative: `ParseDeviceSection` reads shape only |
| 7.2.6 | Not supported: caller-embedded reference values (an embedded config | informative: not supported |
| 7.2.7 | Rollback. Several platform measurements, and several policies over | informative: not checked |
| 7.2.8 | The verification time is the caller's. An earlier now accepts | informative: caller obligation |
| 8.1.1 | As docs/core.md section 3 does for EHBP, every numbered rule that | informative: this table |
| 8.1.2 | Rules decided entirely inside the Sigstore core (PROVENANCE_BUNDLE | informative: the Sigstore table |
| 8.1.3 | The tinfoil-conformance v3 groups map onto this document as follows | informative: `conformance/tools/verifier_run.py` |
| 8.1.4 | The fixture program: verifier/FIXTURES.md and verifier/fixtures.py | informative: `verifier/FIXTURES.md` |
