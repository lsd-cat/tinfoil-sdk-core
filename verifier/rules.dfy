// The normative rules of verifier/SPEC.md that the core decides on pure
// functions, one lemma each, named Ver_<section>_<slug> and documented by the
// rule it pins. The table in docs/verifier.md maps every rule to its lemma, to
// a Dafny test of verifier/tests.dfy or to a fixture the Python run decides
// natively; conformance/tools/check.py (`rules`) keeps the two in step. Rules
// about Verify's run are properties of the ghost predicates its postcondition
// names (Proves, EnvelopeBound, ProvenancePassed, SevProven, TdxProven). Ghost
// only:
// this file is verified, never translated.
include "core.dfy"

module VerifierRules {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Kit.Bytes
  import opened Kit.Hex
  import opened Kit.Json
  import Utf8Strict = Kit.Utf8Strict
  import Der = Kit.Der
  import Sigstore
  import opened Verifier

  // ---------------------------------------------------------------------------
  // 3.1 JSON documents

  /** 3.1.1 "parsed with the strict JSON reader of sigstore/SPEC.md 3.1.1 ... fails the rule that parses it, with that rule's code" */
  lemma Ver_3_1_1_StrictReaderUnderTheRulesCode(b: bytes, code: VerCode, what: string)
    ensures ParseObj(b, code, what).Ok? ==> Sigstore.ParseObject(b, Sigstore.InvalidBundle, what).Ok?
    ensures ParseObj(b, code, what).Err? ==> ParseObj(b, code, what).fault.code == code
  {}

  /** 3.1.2 "a member this document does not list is invalid, case-sensitively" */
  lemma Ver_3_1_2_UnknownMembersRejected(ms: Members, allowed: seq<string>, what: string, code: VerCode)
    ensures Closed(ms, allowed, what, code).Ok? <==> forall i :: 0 <= i < |ms| ==> ms[i].0 in allowed
  {}

  /** 3.1.3 "Hex members are lowercase hex of the stated byte length" */
  lemma Ver_3_1_3_HexMembersLowercase(ms: Members, name: string, n: nat, code: VerCode)
    ensures HexN(ms, name, n, code).Ok? ==> Str(ms, name, code).Ok? && LowerHex(Str(ms, name, code).value) == Some(HexN(ms, name, n, code).value) && |HexN(ms, name, n, code).value| == n
  {}

  /** 3.1.4 "a string member listed as required MUST be present and non-empty" */
  lemma Ver_3_1_4_RequiredStringsNonEmpty(ms: Members, name: string, code: VerCode)
    ensures NonEmptyStr(ms, name, code).Ok? ==> Str(ms, name, code) == Ok(NonEmptyStr(ms, name, code).value) && |NonEmptyStr(ms, name, code).value| > 0
  {}

  // ---------------------------------------------------------------------------
  // 3.2 The document

  /** 3.2.1 "a JSON object with exactly the members format, challenge, cpu_evidence, crypto_material, device_evidence and, optionally, collateral and collateral_format" */
  lemma Ver_3_2_1_DocumentShape(raw: bytes)
    ensures ParseDocument(raw).Ok? ==> ParseObj(raw, EnvelopeInvalid, "document").Ok?
                                       && OnlyMembers(ParseObj(raw, EnvelopeInvalid, "document").value, ["format", "challenge", "cpu_evidence", "crypto_material", "device_evidence", "collateral", "collateral_format"])
    ensures ParseDocument(raw).Err? ==> Layer(ParseDocument(raw).fault.code) == "envelope"
  {}

  /** 3.2.2 "format MUST equal https://tinfoil.sh/predicate/attestation/v3" */
  lemma Ver_3_2_2_FormatV3(raw: bytes)
    ensures ParseDocument(raw).Ok? ==> Str(ParseObj(raw, EnvelopeInvalid, "document").value, "format", EnvelopeInvalid) == Ok(DocFormat)
  {}

  /** 3.2.3.1 "challenge is { nonce: hex(32), report_data: hex(64), report_data_algorithm: string }, all required" */
  lemma Ver_3_2_3_1_ChallengeShape(ms: Members)
    ensures ParseChallenge(ms).Ok? ==> OnlyMembers(ms, ["nonce", "report_data", "report_data_algorithm"]) && HexN(ms, "nonce", 32, EnvelopeInvalid).Ok? && HexN(ms, "report_data", 64, EnvelopeInvalid).Ok?
                                       && |ParseChallenge(ms).value.0| == 64 && |ParseChallenge(ms).value.1| == 128
  {}

  /** 3.2.3.2 "report_data_algorithm MUST equal https://tinfoil.sh/report-data/v1" */
  lemma Ver_3_2_3_2_ReportDataAlgorithm(ms: Members)
    ensures ParseChallenge(ms).Ok? ==> Str(ms, "report_data_algorithm", EnvelopeInvalid) == Ok(ReportDataAlg)
  {}

  /** 3.2.4 "cpu_evidence is { format, report_base64, endorsed: { crypto_material_hash, device_evidence_hash } }, all required and non-empty" */
  lemma Ver_3_2_4_CpuEvidenceShape(ms: Members)
    ensures ParseCpuEvidence(ms).Ok? ==> OnlyMembers(ms, ["format", "report_base64", "endorsed"]) && |ParseCpuEvidence(ms).value.1| > 0
                                         && |ParseCpuEvidence(ms).value.2| == 32 && |ParseCpuEvidence(ms).value.3| == 32
  {}

  /** 3.2.5 "cpu_evidence.format MUST be the SEV-SNP or the TDX format ... checked at the envelope step" */
  lemma Ver_3_2_5_EvidenceFormat(ms: Members)
    ensures ParseCpuEvidence(ms).Ok? ==> ParseCpuEvidence(ms).value.0 in [SevFormat, TdxFormat]
  {}

  /** 3.2.6 "crypto_material and device_evidence are required, non-empty base64" */
  lemma Ver_3_2_6_SectionsNonEmptyBase64(raw: bytes)
    ensures ParseDocument(raw).Ok? ==> |ParseDocument(raw).value.cmBytes| > 0 && |ParseDocument(raw).value.deBytes| > 0
  {}

  /** 3.2.7 "collateral, when present, is an array, possibly empty ... absent reads as empty" */
  lemma Ver_3_2_7_CollateralAbsentIsEmpty(ms: Members, code: VerCode)
    ensures Member(ms, "collateral").None? ==> Arr(ms, "collateral", code) == Ok([])
    ensures Arr(ms, "collateral", code).Ok? ==> Member(ms, "collateral").None? || Member(ms, "collateral").value.JArray?
  {}

  /** 3.2.8 "collateral_format, when present and non-empty, MUST equal the /v2 or the /v3 value" */
  lemma Ver_3_2_8_CollateralFormat(raw: bytes)
    ensures ParseDocument(raw).Ok? ==> var cf := OptStr(ParseObj(raw, EnvelopeInvalid, "document").value, "collateral_format", EnvelopeInvalid);
                                       cf.Ok? && (cf.value.Some? ==> cf.value.value in ["", CollateralV2, CollateralV3])
  {}

  /** 3.2.9 "The profile is the config profile when collateral_format equals the /v3 value and the release profile otherwise" */
  lemma Ver_3_2_9_ProfileSelection(raw: bytes)
    ensures ParseDocument(raw).Ok? ==> (ParseDocument(raw).value.config <==> OptStr(ParseObj(raw, EnvelopeInvalid, "document").value, "collateral_format", EnvelopeInvalid) == Ok(Some(CollateralV3)))
  {}

  /** 3.2.10 "A document with no bytes after its top-level value and valid UTF-8 throughout is the only accepted input encoding" */
  lemma Ver_3_2_10_ExactEncoding(b: bytes, code: VerCode, what: string)
    ensures ParseObj(b, code, what).Ok? ==> Utf8Strict.IsValidUtf8(b) && Sigstore.ParseDoc(Utf8Strict.DecodeStrict(b).value).Some?
  {}

  // ---------------------------------------------------------------------------
  // 3.3 The endorsed sections

  /** 3.3.1 "The crypto_material section bytes parse as { format, items: [ { id, format, data } ] } with exactly those members at each level" */
  lemma Ver_3_3_1_CryptoSectionShape(b: bytes)
    ensures ParseCryptoSection(b).Ok? ==> ParseObj(b, EnvelopeInvalid, "crypto_material").Ok? && OnlyMembers(ParseObj(b, EnvelopeInvalid, "crypto_material").value, ["format", "items"])
                                          && ReqArr(ParseObj(b, EnvelopeInvalid, "crypto_material").value, "items", EnvelopeInvalid).Ok?
  {}

  /** 3.3.2 "The section format MUST equal https://tinfoil.sh/crypto-material/v1" */
  lemma Ver_3_3_2_CryptoSectionFormat(b: bytes)
    ensures ParseCryptoSection(b).Ok? ==> Str(ParseObj(b, EnvelopeInvalid, "crypto_material").value, "format", EnvelopeInvalid) == Ok(CryptoFormat)
  {}

  /** 3.3.3 "Every item has non-empty id and format; two items with the same id are invalid" */
  lemma Ver_3_3_3_ItemIdsDistinct(b: bytes)
    ensures ParseCryptoSection(b).Ok? ==> DistinctItemIds(ParseCryptoSection(b).value) && forall i <- ParseCryptoSection(b).value :: |i.id| > 0 && |i.format| > 0
  {
    if ParseCryptoSection(b).Ok? {
      var items := ReqArr(ParseObj(b, EnvelopeInvalid, "crypto_material").value, "items", EnvelopeInvalid).value;
      var each := seq(|items|, i requires 0 <= i < |items| => ParseItem(items[i]));
      assert Collect(each).Ok?;
      forall i | 0 <= i < |items| ensures |Collect(each).value[i].id| > 0 && |Collect(each).value[i].format| > 0 {
        assert each[i] == Ok(Collect(each).value[i]);
      }
    }
  }

  /** 3.3.4 "An item of the TLS or HPKE format has data of lowercase hex of exactly 32 bytes; any other format non-empty, even-length lowercase hex" */
  lemma Ver_3_3_4_ItemData(v: Value)
    ensures ParseItem(v).Ok? ==> var it := ParseItem(v).value; IsLowerHex(it.data) && |it.data| > 0 && ((it.format == TlsFormat || it.format == HpkeFormat) ==> |it.data| == 64)
  {}

  /** 3.3.7.1 "The section bytes parse as { format, items: [ { id, kind?, vendor?, format?, evidence? } ] } with no other members ... no two items with the same id" */
  lemma Ver_3_3_7_1_DeviceSectionShape(b: bytes)
    ensures ParseDeviceSection(b).Ok? ==> ParseObj(b, EnvelopeInvalid, "device_evidence").Ok? && OnlyMembers(ParseObj(b, EnvelopeInvalid, "device_evidence").value, ["format", "items"])
  {}

  /** 3.3.7.2 "The section format MUST equal https://tinfoil.sh/device-evidence/v1" */
  lemma Ver_3_3_7_2_DeviceSectionFormat(b: bytes)
    ensures ParseDeviceSection(b).Ok? ==> Str(ParseObj(b, EnvelopeInvalid, "device_evidence").value, "format", EnvelopeInvalid) == Ok(DeviceFormat)
  {}

  /** 3.3.8 "The crypto material hash is H(crypto_material section bytes) and the device evidence hash is H(device_evidence section bytes)" */
  lemma Ver_3_3_8_SectionHashes(c: Crypto, doc: Doc, nonce: Option<bytes>, env: Env)
    ensures EnvelopeBound(c, doc, nonce, env) ==> env.cmHash == c.Sha256Of(doc.cmBytes) && env.deHash == c.Sha256Of(doc.deBytes)
  {}

  // ---------------------------------------------------------------------------
  // 3.4 Collateral entries

  /** 3.4.1 "An entry is a JSON object with exactly the members id, role, format, subjects and data ... Two entries with the same id are COLLATERAL_INVALID" */
  lemma Ver_3_4_1_EntryShape(v: Value, config: bool)
    ensures ParseEntry(v, config).Ok? ==> v.JObject? && OnlyMembers(v.members, ["id", "role", "format", "subjects", "data"]) && |ParseEntry(v, config).value.id| > 0 && |ParseEntry(v, config).value.format| > 0
  {}

  /** 3.4.2 "role MUST be endorsement or reference-values. An endorsement entry serves the CPU when subjects contains the string cpu" */
  lemma Ver_3_4_2_RoleAndSubjects(v: Value, config: bool, es: seq<Entry>, role: string, suffix: string)
    ensures ParseEntry(v, config).Ok? ==> ParseEntry(v, config).value.role in ["endorsement", "reference-values"]
    ensures FindEntry(es, role, suffix, true).Some? ==> "cpu" in FindEntry(es, role, suffix, true).value.subjects
  {}

  /** 3.4.3 "An entry whose (role, format) pair has no row in 3.4.4 is shape-checked and otherwise ignored" */
  lemma Ver_3_4_3_UnknownPairsIgnored(role: string, format: string, data: Members)
    ensures role == "endorsement" && !(Suffix(format) in ["amd-vcek/v1", "amd-crl/v1", "intel-pcs/v1"]) ==> CheckEntryData(role, format, data) == Ok(())
    ensures role == "reference-values" && !(Suffix(format) in ["sigstore-code/v1", "sigstore-platform/v1", "sigstore-freshness/v1", "artifact-freshness/v1", "config-endorsement/v1", "config-endorsement/v2", "config/v1", "igvm-runtime/v1", "container-provenance/v1"]) ==> CheckEntryData(role, format, data) == Ok(())
  {}

  /** 3.4.4 "every listed member is optional here, a present member MUST have the listed type ... and no other member is allowed" */
  lemma Ver_3_4_4_KnownPairShape(data: Members)
    ensures CheckEntryData("endorsement", CollateralPrefix + "amd-vcek/v1", data).Ok? ==> OnlyMembers(data, ["vcek_der_base64", "cert_chain_pem"]) && OptB64(data, "vcek_der_base64", CollateralInvalid).Ok?
    ensures CheckEntryData("endorsement", CollateralPrefix + "amd-crl/v1", data).Ok? ==> OnlyMembers(data, ["crl_der_base64"]) && OptB64(data, "crl_der_base64", CollateralInvalid).Ok?
    ensures CheckEntryData("reference-values", CollateralPrefix + "sigstore-code/v1", data).Ok? ==> OnlyMembers(data, ["repo", "tag", "digest", "sigstore_bundle"])
    ensures CheckEntryData("reference-values", CollateralPrefix + "sigstore-freshness/v1", data).Ok? ==> OnlyMembers(data, ["sigstore_bundle"])
  {}

  /** 3.4.5 "An entry with id platform MUST have format sigstore-platform/v1 and role reference-values" */
  lemma Ver_3_4_5_ReservedIds(e: Entry, config: bool)
    ensures CheckEntryRules(e, config).Ok? && e.id == "platform" ==> Suffix(e.format) == "sigstore-platform/v1" && e.role == "reference-values"
    ensures CheckEntryRules(e, config).Ok? && (e.id == "runtime" || Suffix(e.format) == "igvm-runtime/v1") ==> e.id == "runtime" && Suffix(e.format) == "igvm-runtime/v1" && e.role == "reference-values"
    ensures CheckEntryRules(e, config).Ok? && (e.id == "tinfoil-config" || Suffix(e.format) in ["config-endorsement/v1", "config-endorsement/v2", "config/v1"]) ==> e.id == "tinfoil-config" && e.role == "reference-values"
  {}

  /** 3.4.6 "under the release profile a tinfoil-config or runtime entry is COLLATERAL_CONFLICT. A freshness entry MUST be of format sigstore-freshness/v1 under the release profile" */
  lemma Ver_3_4_6_ProfileRules(e: Entry)
    ensures CheckEntryRules(e, false).Ok? ==> e.id != "tinfoil-config" && e.id != "runtime" && Suffix(e.format) != "artifact-freshness/v1"
    ensures CheckEntryRules(e, true).Ok? ==> Suffix(e.format) != "sigstore-code/v1" && Suffix(e.format) != "sigstore-freshness/v1"
  {}

  /** 3.4.7 "For each purpose the verifier reads the first entry in array order that serves it" */
  lemma Ver_3_4_7_FirstEntryServes(es: seq<Entry>, role: string, suffix: string, cpu: bool)
    ensures FindEntry(es, role, suffix, cpu).Some? ==> var e := FindEntry(es, role, suffix, cpu).value; e in es && e.role == role && Suffix(e.format) == suffix && (cpu ==> "cpu" in e.subjects)
    ensures FindEntry(es, role, suffix, cpu).None? ==> forall e <- es :: !(e.role == role && Suffix(e.format) == suffix && (!cpu || "cpu" in e.subjects))
  {
    if |es| > 0 { Ver_3_4_7_FirstEntryServes(es[1..], role, suffix, cpu); }
  }

  // ---------------------------------------------------------------------------
  // 3.5 to 3.7 The caller's inputs

  /** 3.5.1 "The caller supplies the 32-byte nonce it sent with its request. A nonce of any other length is a caller error" */
  lemma Ver_3_5_1_NonceLength(nonce: Option<bytes>, policy: Policy, trust: Trust)
    ensures CheckInputs(nonce, policy, trust).Ok? && nonce.Some? ==> |nonce.value| == 32
    ensures nonce.Some? && |nonce.value| != 32 ==> CheckInputs(nonce, policy, trust).Err? && CheckInputs(nonce, policy, trust).fault.code == InvalidInput
  {}

  /** 3.6.1 "a repository reference owner/name[@tag][@sha256:digest] ... A pin that matches neither is INVALID_INPUT" */
  lemma Ver_3_6_1_PinSyntax(s: string)
    ensures ParsePin(s).Ok? ==> IsRepoRef(ParsePin(s).value.repo) && (ParsePin(s).value.tag.Some? ==> TagText(ParsePin(s).value.tag.value)) && (ParsePin(s).value.digest.Some? ==> |ParsePin(s).value.digest.value| == 32)
    ensures ParsePin(s).Err? ==> ParsePin(s).fault.code == InvalidInput
  {}

  /** 3.6.2 "a repo pin with the config profile ... is PROVENANCE_PIN_MISMATCH" */
  lemma Ver_3_6_2_PinKindMatchesProfile(c: Crypto, doc: Doc, policy: Policy, trust: Trust, now: int, p: Prov)
    ensures ProvenancePassed(c, doc, policy, trust, now, p) ==> (doc.config <==> policy.pin.project) && (p.Release? ==> !doc.config) && (p.ConfigProv? ==> doc.config)
  {}

  /** 3.6.3 "Pinned registers: an expected measurement for one platform with any subset of registers set: { launch? } for SEV-SNP or { mrtd?, rtmr0?, rtmr1?, rtmr2?, rtmr3? } for TDX, each a register. Malformed pins are INVALID_INPUT" */
  lemma Ver_3_6_3_PinnedRegisters(nonce: Option<bytes>, policy: Policy, trust: Trust)
    ensures CheckInputs(nonce, policy, trust).Ok? && policy.pinnedLaunch.Some? ==> |policy.pinnedLaunch.value| == 48
    ensures CheckInputs(nonce, policy, trust).Ok? ==> |policy.pinnedTdx| == 5 && forall i :: 0 <= i < 5 && policy.pinnedTdx[i].Some? ==> |policy.pinnedTdx[i].value| == 48
    ensures CheckInputs(nonce, policy, trust).Ok? ==> !(policy.pinnedLaunch.Some? && AnyPin(policy.pinnedTdx))
    ensures (policy.pinnedLaunch.Some? && |policy.pinnedLaunch.value| != 48) || |policy.pinnedTdx| != 5 || (policy.pinnedLaunch.Some? && AnyPin(policy.pinnedTdx))
            ==> CheckInputs(nonce, policy, trust).Err? && CheckInputs(nonce, policy, trust).fault.code == InvalidInput
  {}

  /** 3.6.4 "0 or absent selects 7 days (604800 s). Future skew is fixed at 5 minutes (300 s)" */
  lemma Ver_3_6_4_MaxAgeAndSkew(policy: Policy)
    ensures policy.maxAge == 0 ==> MaxAgeOf(policy) == 604800
    ensures policy.maxAge > 0 ==> MaxAgeOf(policy) == policy.maxAge
    ensures Skew == 300
  {}

  /** 3.6.5 "Registry ids (config profile, optional): a non-empty list of distinct registry ids, each .../scopes/public or .../scopes/ followed by 32 lowercase hex characters (INVALID_INPUT otherwise). Absent means [ public ]" */
  lemma Ver_3_6_5_RegistryIds(nonce: Option<bytes>, policy: Policy, trust: Trust, hex32: string)
    ensures CheckInputs(nonce, policy, trust).Ok? ==> Distinct(policy.registryIds) && forall i :: 0 <= i < |policy.registryIds| ==> IsRegistryId(policy.registryIds[i])
    ensures |policy.registryIds| == 0 ==> RegistryIdsOf(policy) == [PublicRegistryId]
    ensures |policy.registryIds| > 0 ==> RegistryIdsOf(policy) == policy.registryIds
    ensures IsRegistryId(PublicRegistryId) && PublicRegistryId == "https://registry.tinfoil.sh/scopes/public"
    ensures |hex32| == 32 && IsLowerHex(hex32) ==> IsRegistryId(RegistryIdPrefix + hex32)
    ensures !Distinct(policy.registryIds) || !(forall i :: 0 <= i < |policy.registryIds| ==> IsRegistryId(policy.registryIds[i])) ==> CheckInputs(nonce, policy, trust).Err? && CheckInputs(nonce, policy, trust).fault.code == InvalidInput
  {
    if |hex32| == 32 && IsLowerHex(hex32) { assert (RegistryIdPrefix + hex32)[|RegistryIdPrefix|..] == hex32; }
  }

  /** 3.6.6 "The config keys, freshness keys and registry roots are each a non-empty set of ECDSA P-256 SPKIs ... (INVALID_INPUT for an empty set or a key that is not P-256); when the config keys are replaced, the registry roots are empty" */
  lemma Ver_3_6_6_TrustedKeys(nonce: Option<bytes>, policy: Policy, trust: Trust)
    ensures CheckInputs(nonce, policy, trust).Ok? ==> |trust.configKeys| > 0 && |trust.freshnessKeys| > 0
                                                      && (forall i :: 0 <= i < |trust.configKeys| ==> IsP256Spki(trust.configKeys[i]))
                                                      && (forall i :: 0 <= i < |trust.freshnessKeys| ==> IsP256Spki(trust.freshnessKeys[i]))
                                                      && (forall i :: 0 <= i < |trust.registryRoots| ==> IsP256Spki(trust.registryRoots[i]))
    ensures KeysReplaced(trust) <==> |trust.registryRoots| == 0
    ensures CheckKeys(trust.configKeys, "config keys", false).Err? ==> CheckInputs(nonce, policy, trust).Err? && CheckInputs(nonce, policy, trust).fault.code == InvalidInput
  {}

  /** 3.7.2 "now is the instant every certificate validity period, CRL window ... of 4.6 is judged at" */
  lemma Ver_3_7_2_WindowsJudgedAtNow(c: Crypto, chain: seq<XCert>, anchor: XCert, t: int, crl: Crl)
    ensures ChainOk(c, chain, anchor, t) ==> ChainWindows(chain, t)
    ensures CrlWindow(crl, t) <==> crl.thisUpdate <= t <= crl.nextUpdate
  {}

  // ---------------------------------------------------------------------------
  // 3.8 Algorithms

  /** 3.8.2 "id-RSASSA-PSS with parameters exactly hashAlgorithm SHA-384, maskGenAlgorithm MGF1 with SHA-384, saltLength 48 and trailerField 1 or absent" */
  lemma Ver_3_8_2_AlgorithmIdentifiers(b: bytes, n: Der.Node, code: VerCode)
    requires Der.Valid(b, n)
    ensures XAlgOf(b, n, code) == Ok(XRsaPss) ==> AlgId(b, n, code).Ok? && AlgId(b, n, code).value.0 == OidRsaPss && PssParamsOk(b, AlgId(b, n, code).value.1)
    ensures XAlgOf(b, n, code) == Ok(XEcdsa256) ==> AlgId(b, n, code).Ok? && AlgId(b, n, code).value.0 == Sigstore.OidEcdsaSha256 && |AlgId(b, n, code).value.1| == 0
    ensures XAlgOf(b, n, code) == Ok(XEcdsa384) ==> AlgId(b, n, code).Ok? && AlgId(b, n, code).value.0 == Sigstore.OidEcdsaSha384 && |AlgId(b, n, code).value.1| == 0
  {}

  /** 3.8.3 "An ECDSA signature in DER form is a SEQUENCE of two positive INTEGERs each below the curve order" */
  lemma Ver_3_8_3_SignatureForms(r: nat, s: nat, c: Crypto, doc: Doc, trust: Trust, now: int, q: Quote)
    requires r > 0 && s > 0
    ensures EcdsaSigDer(r, s) == Sigstore.Tlv(Der.Sequence, DerUint(r) + DerUint(s))
    ensures SevProven(c, doc, trust, now, q) ==> 0 < q.report.r < P384Order && 0 < q.report.s < P384Order
  {}

  /** 3.8.4 "strict DER version 3; serialNumber any INTEGER of at most 20 content bytes, zero accepted; signatureAlgorithm equal to tbsCertificate.signature" */
  lemma Ver_3_8_4_CertificateSubset(der: bytes, code: VerCode)
    ensures ParseCert(der, code).Ok? ==> var x := ParseCert(der, code).value; x.der == der && 0 < |x.serial| <= 20 && Sigstore.NoDuplicateOids(x.exts)
    ensures ParseCert(der, code).Err? ==> ParseCert(der, code).fault.code == code
  {}

  /** 3.8.4 "Chain verification of a list c[0] .. c[n] against a trust anchor at instant t means: c[n] byte-equals the anchor; every c[i] is valid at t; ... c[i].issuer byte-equals c[i+1].subject and c[i].signature verifies under c[i+1]'s key" */
  lemma Ver_3_8_4_ChainVerification(c: Crypto, chain: seq<XCert>, anchor: XCert, t: int)
    ensures ChainOk(c, chain, anchor, t) ==> ChainShape(chain, anchor, QuoteChainInvalid).Ok? && ChainLinked(c, chain) && ChainWindows(chain, t)
    ensures ChainShape(chain, anchor, QuoteChainInvalid).Ok? ==> |chain| > 0 && chain[|chain| - 1].der == anchor.der && (forall i :: 0 <= i < |chain| ==> CriticalKnown(chain[i]))
                                                                 && forall i :: 0 <= i < |chain| - 1 ==> chain[i].issuer == chain[i + 1].subject
  {}

  /** 3.8.5 "a strict DER CertificateList ... with nextUpdate present, thisUpdate <= nextUpdate ... A serial is revoked by a CRL when it equals the userCertificate of some entry" */
  lemma Ver_3_8_5_CrlSubset(der: bytes, code: VerCode, crl: Crl, issuer: XCert, serial: bytes)
    ensures ParseCrl(der, code).Ok? ==> ParseCrl(der, code).value.thisUpdate <= ParseCrl(der, code).value.nextUpdate && ParseCrl(der, code).value.der == der
    ensures CrlIssuerOk(crl, issuer, code).Ok? ==> crl.issuer == issuer.subject
    ensures Revoked(crl, serial) <==> serial in crl.revoked
  {}

  /** 3.8.6 "a CERTIFICATE block is -----BEGIN CERTIFICATE-----, base64 lines, -----END CERTIFICATE-----; ... any text outside the blocks other than whitespace ... is a violation" */
  lemma Ver_3_8_6_PemBlocks(text: bytes)
    ensures PemBlocks(text).Some? ==> Der.AsciiString(text).Some? && PemBlocks(text) == Blocks(Sigstore.Lines(Der.AsciiString(text).value), false, "", [])
    ensures Blocks([], true, "", []) == None && Blocks([], false, "", []) == Some([])
  {}

  // ---------------------------------------------------------------------------
  // 3.9 API inputs

  /** 3.9.1 "the policy as one JSON object ... repo or project (exactly one ...); tag and digest ...; max_age ...; pinned_launch ...; registry_ids ... A member outside this list, a required member missing, or a member of another type is INVALID_INPUT with the member named" */
  lemma Ver_API_PolicyMembers(json: bytes)
    ensures ParsePolicyJson(json).Err? ==> ParsePolicyJson(json).fault.code == InvalidInput
    ensures ParsePolicyJson(json).Ok? ==> var ms := ParseObj(json, InvalidInput, "policy").value; var p := ParsePolicyJson(json).value;
              && OnlyMembers(ms, PolicyMembers) && PinMembers(ms) && p.pin.project == Has(ms, "project") && ParsePinOf(PinText(ms), Has(ms, "project")) == Ok(p.pin)
              && p.maxAge == (if Has(ms, "max_age") then OptIntIn(ms, "max_age", 0, MaxInt64, InvalidInput).value.value else 0)
              && (p.pinnedLaunch.Some? <==> Has(ms, "pinned_launch"))
              && |p.pinnedTdx| == 5 && (forall i :: 0 <= i < 5 ==> (p.pinnedTdx[i].Some? <==> Has(ms, TdxPinMembers[i])))
              && (p.pinnedLaunch.Some? && AnyPin(p.pinnedTdx) ==> CheckInputs(None, p, Trust([], [], [], DefaultKeys, DefaultKeys, DefaultKeys)).Err?)
              && |Arr(ms, "registry_ids", InvalidInput).value| == |p.registryIds| && forall i :: 0 <= i < |p.registryIds| ==> Arr(ms, "registry_ids", InvalidInput).value[i] == JString(p.registryIds[i])
    ensures forall ms, allowed, what :: Closed(ms, allowed, what, InvalidInput).Err? ==> !OnlyMembers(ms, allowed) && Closed(ms, allowed, what, InvalidInput).fault.message == what + ": unknown member " + Sigstore.Unknown(ms, allowed)
  {}

  /** 3.9.2 "the trust member of the fixture schema with every anchor inline: amd ...; intel ...; sigstore ...; tinfoil ... An absent anchor is empty; tinfoil absent is the signing key of 4.4.1 for each set" */
  lemma Ver_API_TrustMembers(json: bytes)
    ensures ParseTrustJson(json).Err? ==> ParseTrustJson(json).fault.code == InvalidInput
    ensures ParseTrustJson(json).Ok? ==> var ms := ParseObj(json, InvalidInput, "trust").value; var t := ParseTrustJson(json).value;
              && OnlyMembers(ms, TrustMembers)
              && |Arr(ms, "amd", InvalidInput).value| == |t.amdChains| && (forall i :: 0 <= i < |t.amdChains| ==> ChainOf(Arr(ms, "amd", InvalidInput).value[i]) == Ok(t.amdChains[i]))
              && (!Has(ms, "intel") ==> t.intelRootPem == []) && (!Has(ms, "sigstore") ==> t.sigstoreRoot == [])
              && (Has(ms, "sigstore") ==> Member(ms, "sigstore").value.JObject? && B64(Member(ms, "sigstore").value.members, "trusted_root_json", InvalidInput) == Ok(t.sigstoreRoot))
              && (!Has(ms, "tinfoil") ==> t.configKeys == DefaultKeys && t.freshnessKeys == DefaultKeys && t.registryRoots == DefaultKeys)
              && (Has(ms, "tinfoil") ==> Member(ms, "tinfoil").value.JObject? && TinfoilKeysOf(Member(ms, "tinfoil").value.members) == Ok((t.configKeys, t.freshnessKeys, t.registryRoots)))
  {}

  /** 3.9.2 "tinfoil, { config_keys_pem, freshness_keys_pem, registry_roots_pem } (3.6.6, each a list of PUBLIC KEY PEM blocks read as their SPKI DER)" */
  lemma Ver_API_TrustKeys(ms: Members, v: Value, what: string)
    ensures TinfoilKeysOf(ms).Ok? ==> OnlyMembers(ms, TinfoilMembers) && PemKeys(ms, "config_keys_pem") == Ok(TinfoilKeysOf(ms).value.0) && PemKeys(ms, "freshness_keys_pem") == Ok(TinfoilKeysOf(ms).value.1) && PemKeys(ms, "registry_roots_pem") == Ok(TinfoilKeysOf(ms).value.2)
    ensures PemKeyOf(v, what).Ok? ==> v.JString? && PemKey(v.s) == Some(PemKeyOf(v, what).value)
    ensures PemKeyOf(v, what).Err? ==> PemKeyOf(v, what).fault.code == InvalidInput
  {}

  // ---------------------------------------------------------------------------
  // 4 Trusted material

  /** 4.2.1 "the AMD KDS cert_chain: exactly two PEM CERTIFICATE blocks, the ASK (subject CN SEV-<product>) then the ARK" */
  lemma Ver_4_2_1_AmdChainShape(chains: seq<bytes>, p: Product)
    ensures AmdChainFrom(chains, p).Ok? ==> var (ask, ark) := AmdChainFrom(chains, p).value;
                                            exists pem <- chains :: PemBlocks(pem).Some? && |PemBlocks(pem).value| == 2 && ParseCert(PemBlocks(pem).value[0], InvalidInput) == Ok(ask) && ParseCert(PemBlocks(pem).value[1], InvalidInput) == Ok(ark)
                                                                    && NameAttrs(ask.subject, InvalidInput).Ok? && AttrValue(NameAttrs(ask.subject, InvalidInput).value, OidCn) == Some("SEV-" + ProductName(p))
    decreases |chains|
  {
    if |chains| > 0 && AmdChainFrom(chains, p).Ok? && !(PemBlocks(chains[0]).Some? && |PemBlocks(chains[0]).value| == 2 && ParseCert(PemBlocks(chains[0]).value[0], InvalidInput).Ok? && ParseCert(PemBlocks(chains[0]).value[1], InvalidInput).Ok?
                                                        && NameAttrs(ParseCert(PemBlocks(chains[0]).value[0], InvalidInput).value.subject, InvalidInput).Ok?
                                                        && AttrValue(NameAttrs(ParseCert(PemBlocks(chains[0]).value[0], InvalidInput).value.subject, InvalidInput).value, OidCn) == Some("SEV-" + ProductName(p))) {
      Ver_4_2_1_AmdChainShape(chains[1..], p);
    }
  }

  /** 4.2.2 "the ARK is the trust anchor and the pinned ASK the issuing certificate; the document's own cert_chain_pem is never used for verification" */
  lemma Ver_4_2_2_ArkIsTheAnchor(c: Crypto, doc: Doc, trust: Trust, now: int, q: Quote)
    ensures SevProven(c, doc, trust, now, q) ==> var (ask, ark) := AmdChain(trust, q.product).value; var vcek := ParseVcek(SevInputs(doc).value.0).value;
                                                                                                     ChainOk(c, [vcek, ask, ark], ark, now)
  {}

  /** 4.5.1 "sanType URI; issuer https://token.actions.githubusercontent.com; extensions [ (1.3.6.1.4.1.57264.1.11, github-hosted) ]; and a san per bundle kind" */
  lemma Ver_4_5_1_EndorsementIdentity(san: Sigstore.SanSpec)
    ensures CertPolicy(san).kind == Sigstore.CertIdentity(Sigstore.Identity(san, Sigstore.URI, GithubIssuer, [("1.3.6.1.4.1.57264.1.11", "github-hosted")]))
  {}

  /** 4.5.2 "Code release, for the pinned repository R: the workflows of https://github.com/R at a tag" */
  lemma Ver_4_5_2_CodeSan(repo: string)
    ensures PolicyOf(CodeKind, repo) == CertPolicy(Sigstore.Pat("https://github.com/" + repo + "/.github/workflows/*@refs/tags/**"))
  {}

  /** 4.5.3 "Platform endorsements: the exact repository tinfoilsh/cvmimage and the pattern .../platform-release.yml@refs/tags/platform-v**" */
  lemma Ver_4_5_3_PlatformSan(repo: string)
    ensures PolicyOf(PlatformKind, repo) == CertPolicy(PlatformSan) && PlatformSan == Sigstore.Pat(PlatformSanPrefix + "**")
    ensures PlatformSanPrefix == "https://github.com/tinfoilsh/cvmimage/.github/workflows/platform-release.yml@refs/tags/platform-v"
  {}

  /** 4.5.4 "Freshness witness: the exact value https://github.com/tinfoilsh/freshness-witness/.github/workflows/freshness.yml@refs/heads/main" */
  lemma Ver_4_5_4_WitnessSan(repo: string)
    ensures PolicyOf(WitnessKind, repo) == CertPolicy(Sigstore.Exact("https://github.com/tinfoilsh/freshness-witness/.github/workflows/freshness.yml@refs/heads/main"))
  {}

  /** 4.5.7 "a bundle from tinfoilsh/cvmimage MUST carry Fulcio extension .1.15 equal to 902195777 and .1.17 equal to 168487856" */
  lemma Ver_4_5_7_RepositoryIds(fulcio: seq<(string, string)>, a: Artifact, tag: string, san: string, entryTag: string)
    ensures CvmimageIds(fulcio) <==> Sigstore.Lookup(fulcio, Fulcio + "15") == Some("902195777") && Sigstore.Lookup(fulcio, Fulcio + "17") == Some("168487856")
    ensures CheckCodeIdentity(a, tag, fulcio).Ok? && a.repo == CvmimageRepo ==> CvmimageIds(fulcio)
    ensures CheckPlatformIdentity(san, a, entryTag, fulcio).Ok? ==> CvmimageIds(fulcio)
  {}

  /** 4.1.3 "The root MUST list at least one tlog instance (the approval bundles require Rekor inclusion, 5.2.21); a root without one is INVALID_INPUT" */
  lemma Ver_4_1_3_RootListsATlog(c: Crypto, doc: Doc, trust: Trust, policy: Policy, now: int, p: Prov)
    requires p.ConfigProv?
    ensures ConfigPassed(c, doc, trust, policy, now, p) ==> Sigstore.ParseRoot(trust.sigstoreRoot).Ok? && |Sigstore.ParseRoot(trust.sigstoreRoot).value.tlogs| > 0
  {}

  /** 4.4.1 "The signing key is the ECDSA P-256 public key whose PEM is ... Its hint is base64(H(spki DER))" */
  lemma Ver_4_4_1_SigningKey()
    ensures |TinfoilSigningKey| == 91
    ensures KeysOf([TinfoilSigningKey]) == [Sigstore.TrustedKey(TinfoilSigningKey, Sigstore.KdP256, None, None)]
  {}

  /** 4.4.2 "By default the key is the only config key, the only freshness key and the only registry root (3.6.6). It never expires (the Sigstore key set is given without validFor)" */
  lemma Ver_4_4_2_DefaultKeys(spkis: seq<bytes>, i: nat)
    requires i < |spkis|
    ensures DefaultKeys == [TinfoilSigningKey]
    ensures KeysOf(spkis)[i] == Sigstore.TrustedKey(spkis[i], Sigstore.KdP256, None, None) && KeysOf(spkis)[i].validFor.None?
  {}

  /** 4.5.5 "Runtime release (config profile), for the canonical runtime tag T: the exact value https://github.com/tinfoilsh/cvmimage/.github/workflows/release.yml@refs/tags/T" */
  lemma Ver_4_5_5_RuntimeSan(tag: string)
    ensures RuntimeSanPrefix == "https://github.com/tinfoilsh/cvmimage/.github/workflows/release.yml@refs/tags/"
    ensures RuntimePolicy(tag).kind == Sigstore.CertIdentity(Sigstore.Identity(Sigstore.Exact(RuntimeSanPrefix + Canonical(tag)), Sigstore.URI, GithubIssuer, [RunnerExt]))
    ensures RuntimePolicy(tag).selector == Sigstore.Named(ManifestName(tag)) && RuntimePolicy(tag).tlogThreshold == 1 && RuntimePolicy(tag).sctThreshold == 1 && RuntimePolicy(tag).requireObserverTime && RuntimePolicy(tag).now.None?
  {}

  /** 4.5.6 "Container build (config profile), for the config's requirement (repository, workflow, ref): the exact value https://github.com/<repository>/.github/workflows/<workflow>@<ref>" */
  lemma Ver_4_5_6_ContainerSan(q: ContainerReq)
    ensures ContainerSan(q) == "https://github.com/" + q.repository + "/.github/workflows/" + q.workflow + "@" + q.ref
    ensures ContainerPolicy(q) == CertPolicy(Sigstore.Exact(ContainerSan(q)))
  {}

  /** 4.6.1 "Judged at now: the VCEK, pinned ASK and ARK validity periods and the AMD CRL window" */
  lemma Ver_4_6_1_WindowsAtNow(c: Crypto, doc: Doc, trust: Trust, now: int, q: Quote)
    ensures SevProven(c, doc, trust, now, q) ==> var (ask, ark) := AmdChain(trust, q.product).value; var vcek := ParseVcek(SevInputs(doc).value.0).value;
                                                                                                     ChainWindows([vcek, ask, ark], now) && CrlWindow(ParseCrl(SevInputs(doc).value.2, QuoteCollateralInvalid).value, now)
  {}

  /** 4.6.3 "The collateral deadline is the earliest of: the VCEK, pinned ASK and ARK notAfter and the AMD CRL nextUpdate" */
  lemma Ver_4_6_3_CollateralDeadline(c: Crypto, doc: Doc, trust: Trust, now: int, q: Quote)
    ensures SevProven(c, doc, trust, now, q) ==> var (ask, ark) := AmdChain(trust, q.product).value; var vcek := ParseVcek(SevInputs(doc).value.0).value;
                                                                                                     q.deadline == Min(Min(vcek.notAfter, ask.notAfter), Min(ark.notAfter, ParseCrl(SevInputs(doc).value.2, QuoteCollateralInvalid).value.nextUpdate))
  {}

  /** 4.3.1 "The verifier embeds the Intel SGX Provisioning Certification Root CA" (as the trust material; the chain's root block must equal it byte for byte) */
  lemma Ver_4_3_1_IntelRootIsTheAnchor(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures TdxProven(c, doc, trust, now, t) ==> IntelRoot(trust).Ok? && PckChain(t.quote.pckChain).value.2.der == IntelRoot(trust).value.der
  {
    if TdxProven(c, doc, trust, now, t) {
      var anchor := IntelRoot(trust).value;
      var (leaf, ca, root) := PckChain(t.quote.pckChain).value;
      assert ChainShape([leaf, ca, root], anchor, QuoteChainInvalid).Ok?;
    }
  }

  /** 4.6.1 (TDX) "the PCK chain validity, the Intel CRL windows, the TCB info and QE identity issueDate .. nextUpdate windows and the statement issuer-chain validity" are judged at now */
  lemma Ver_4_6_1_TdxWindowsAtNow(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures TdxProven(c, doc, trust, now, t) ==> var (leaf, ca, root) := PckChain(t.quote.pckChain).value; var anchor := IntelRoot(trust).value;
                                                                                                           var coll := Collateral(TdxInputs(doc).value, ReadPckExts(leaf).value.fmspc, CaName(ca), Cdps(anchor)).value; var st := Statements(coll).value;
                                                                                                                                                                                                                        ChainWindows([leaf, ca, root], now) && CrlWindow(coll.rootCrl, now) && CrlWindow(coll.pckCrl, now)
                                                                                                                                                                                                                        && ChainWindows([coll.tcbChain.0, coll.tcbChain.1], now) && ChainWindows([coll.qeChain.0, coll.qeChain.1], now)
                                                                                                                                                                                                                        && StatementWindow(st.tcb.issue, st.tcb.next, now) && StatementWindow(st.qe.issue, st.qe.next, now)
  {}

  /** 4.6.3 (TDX) "the earliest of every PCK chain and statement issuer-chain certificate notAfter, the Intel CRL nextUpdates and the TCB info and QE identity nextUpdates" (with the PCK CRL chain, as Go) */
  lemma Ver_4_6_3_TdxCollateralDeadline(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures TdxProven(c, doc, trust, now, t) ==> var (leaf, ca, root) := PckChain(t.quote.pckChain).value; var anchor := IntelRoot(trust).value;
                                                                                                           var coll := Collateral(TdxInputs(doc).value, ReadPckExts(leaf).value.fmspc, CaName(ca), Cdps(anchor)).value; var st := Statements(coll).value;
                                                                                                                                                                                                                        t.deadline == TdxDeadline(leaf, ca, root, coll, st)
  {}

  // ---------------------------------------------------------------------------
  // 5.1 Document envelope

  /** 5.1.3 "challenge.nonce MUST equal the lowercase hex of the caller's nonce" */
  lemma Ver_5_1_3_NonceEcho(c: Crypto, doc: Doc, nonce: bytes, env: Env)
    ensures EnvelopeBound(c, doc, Some(nonce), env) ==> doc.nonceHex == EncodeHex(nonce)
  {}

  /** 5.1.4 "cpu_evidence.endorsed.crypto_material_hash MUST equal the crypto material hash and device_evidence_hash the device evidence hash" */
  lemma Ver_5_1_4_HashesBound(c: Crypto, doc: Doc, nonce: bytes, env: Env)
    ensures EnvelopeBound(c, doc, Some(nonce), env) ==> doc.cmHash == c.Sha256Of(doc.cmBytes) && doc.deHash == c.Sha256Of(doc.deBytes)
  {}

  /** 5.1.5 "The expected REPORT_DATA is the 64 bytes H(label || nonce || crypto_material_hash || device_evidence_hash) || zeros(32) where the label is its 33 ASCII bytes" */
  lemma Ver_5_1_5_ExpectedReportData(c: Crypto, doc: Doc, nonce: bytes, env: Env)
    ensures |ReportDataLabel| == 33 && ReportDataLabel == AsciiBytes("https://tinfoil.sh/report-data/v1")
    ensures EnvelopeBound(c, doc, Some(nonce), env) ==> env.reportData == Some(c.Sha256Of(ReportDataLabel + nonce + env.cmHash + env.deHash) + Zeros(32))
  {}

  /** 5.1.6 "challenge.report_data MUST equal the expected REPORT_DATA" */
  lemma Ver_5_1_6_ChallengeReportData(c: Crypto, doc: Doc, nonce: bytes, env: Env)
    ensures EnvelopeBound(c, doc, Some(nonce), env) ==> env.reportData.Some? && doc.reportDataHex == EncodeHex(env.reportData.value)
  {}

  // ---------------------------------------------------------------------------
  // 5.2 Provenance

  /** 5.2.1 "verified by calling the Sigstore core with: the bundle's serialized JSON bytes; the trusted root; the policy: the certificate identity of 4.5.1 with the san of the bundle's kind, tlogThreshold 1, sctThreshold 1, requireObserverTime true, subject selector first; the artifact digest D; no now" */
  lemma Ver_5_2_1_CertificateBundlePolicy(c: Crypto, bundle: bytes, root: bytes, policy: Sigstore.Policy, digest: bytes, v: Sigstore.Verified, san: Sigstore.SanSpec)
    ensures Passed(c, bundle, root, policy, digest, v) ==> exists keys :: Sigstore.Proves(c, bundle, root, policy, Sigstore.ArtifactInput(None, Some(digest)), keys, digest, v)
    ensures CertPolicy(san).tlogThreshold == 1 && CertPolicy(san).sctThreshold == 1 && CertPolicy(san).requireObserverTime && CertPolicy(san).selector.First? && CertPolicy(san).now.None?
  {}

  /** 5.2.2 "A key-signed approval is verified by calling the Sigstore core with ... the key set of the approval's kind, each key with its default hint and no validFor, tlogThreshold 1, sctThreshold 0, requireObserverTime false, subject selector first; the artifact digest D; now + 300 s" */
  lemma Ver_5_2_2_KeySignedApprovalPolicy(keys: seq<Sigstore.TrustedKey>, now: int, c: Crypto, doc: Doc, id: string, a: Artifact, trust: Trust, maxAge: nat, t: int)
    ensures KeySetPolicy(keys, now) == Sigstore.Policy(Sigstore.KeySet(keys), 1, 0, Sigstore.First, false, Some(Sigstore.Secs(now + 300)))
    ensures FreshnessPassed(c, doc, id, a, trust, now, maxAge, t) ==> exists v :: Passed(c, BundleBytes(FreshnessEntry(doc, id).value), trust.sigstoreRoot, KeySetPolicy(KeysOf(trust.freshnessKeys), now), a.digest, v)
  {}

  /** 5.2.3 "A certificate-signed approval ... is verified by calling the Sigstore core as in 5.2.2 with the key set { the registry signing certificate's SPKI, marked pinned-certificate }" */
  lemma Ver_5_2_3_CertifiedApprovalPolicy(leafDer: bytes, now: int, c: Crypto, doc: Doc, trust: Trust, policy: Policy, out: ConfigOut)
    ensures PinnedPolicy(leafDer, now) == KeySetPolicy([Sigstore.PinnedCert(leafDer, None, None)], now)
    ensures ConfigApprovalPassed(c, doc, trust, policy, now, out) && ConfigInputs(doc, trust).value.certified ==>
              var cin := ConfigInputs(doc, trust).value;
              var b := ConfigStatementOf(cin, trust, PinsOf(policy)).value.0;
              exists v :: Passed(c, BundleBytes(cin.entry), trust.sigstoreRoot, PinnedPolicy(b.material.raw, now), out.id.digest, v)
  {
    if ConfigApprovalPassed(c, doc, trust, policy, now, out) && ConfigInputs(doc, trust).value.certified {
      var cin := ConfigInputs(doc, trust).value;
      var (b, s) := ConfigStatementOf(cin, trust, PinsOf(policy)).value;
      var keys, v :| Passed(c, BundleBytes(cin.entry), trust.sigstoreRoot, KeySetPolicy(keys, now), s.digest, v) && keys == [Sigstore.PinnedCert(b.material.raw, None, None)];
      assert Passed(c, BundleBytes(cin.entry), trust.sigstoreRoot, PinnedPolicy(b.material.raw, now), out.id.digest, v);
    }
  }

  /** 5.2.4 "Every digest D handed to the core ... MUST be lowercase hex of 32 bytes" */
  lemma Ver_5_2_4_DigestsLowercase(s: string)
    ensures DigestOf(s).Ok? ==> IsLowerHex(s) && |DigestOf(s).value| == 32 && LowerHex(s) == Some(DigestOf(s).value)
    ensures DigestOf(s).Err? ==> DigestOf(s).fault.code == ProvenanceStatement
  {}

  /** 5.2.5.1 "ref = extension .1.14, which MUST begin with refs/tags/; tag = ref without that prefix, non-empty; commit = extension .1.13, which MUST match ^[0-9a-f]{40}$" */
  lemma Ver_5_2_5_1_FulcioExtensions(v: Sigstore.Verified, st: Statement, repo: string, digest: bytes)
    ensures ReadArtifact(v, st, repo, digest).Ok? ==> var a := ReadArtifact(v, st, repo, digest).value; var ref := Sigstore.Lookup(FulcioOf(v), Fulcio + "14");
                                                                                                        ref.Some? && StartsWith(ref.value, "refs/tags/") && a.tag == ref.value[10..] && |a.tag| > 0
                                                                                                        && Sigstore.Lookup(FulcioOf(v), Fulcio + "13") == Some(a.commit) && IsCommit(a.commit)
  {}

  /** 5.2.5.2 "subjectName = subject[0].name, which MUST be present and non-empty; digest = D as lowercase hex" */
  lemma Ver_5_2_5_2_SubjectName(v: Sigstore.Verified, st: Statement, repo: string, digest: bytes)
    ensures ReadArtifact(v, st, repo, digest).Ok? ==> var a := ReadArtifact(v, st, repo, digest).value;
                                                      |st.subjects| > 0 && st.subjects[0].JObject? && Member(st.subjects[0].members, "name") == Some(JString(a.subjectName)) && |a.subjectName| > 0 && a.digest == digest
  {}

  /** 5.2.6 "The predicate member MUST be present" */
  lemma Ver_5_2_6_PredicatePresent(payload: Option<bytes>)
    ensures ParseStatement(payload).Ok? ==> payload.Some? && ParseObj(payload.value, ProvenanceStatement, "statement").Ok?
                                            && Member(ParseObj(payload.value, ProvenanceStatement, "statement").value, "predicate") == Some(ParseStatement(payload).value.pred)
  {}

  /** 5.2.7 "the document MUST carry a sigstore-code/v1 entry. tag = pin.tag if set, else the entry's tag; D = pin.digest if set, else the entry's digest" */
  lemma Ver_5_2_7_CodeEntryAndInputs(doc: Doc, pin: Pin)
    ensures CodeInputs(doc, pin).Ok? ==> var (e, tag, digest) := CodeInputs(doc, pin).value;
                                         FindEntry(doc.entries, "reference-values", "sigstore-code/v1", false) == Some(e)
                                         && tag == (if pin.tag.Some? then pin.tag.value else Hint(e, "tag"))
                                         && (pin.digest.Some? ==> digest == pin.digest.value) && (pin.digest.None? ==> DigestOf(Hint(e, "digest")) == Ok(digest))
    ensures FindEntry(doc.entries, "reference-values", "sigstore-code/v1", false).None? ==> CodeInputs(doc, pin).Err? && CodeInputs(doc, pin).fault.code == ProvenanceCollateralMissing
  {}

  /** 5.2.8 "Verify the code bundle under 5.2.1 with the SAN pattern of 4.5.2 for repo and selector first" */
  lemma Ver_5_2_8_CodeBundleUnderCodePolicy(c: Crypto, doc: Doc, pin: Pin, root: bytes, out: CodeOut)
    ensures CodePassed(c, doc, pin, root, out) ==> var (e, tag, digest) := CodeInputs(doc, pin).value;
                                                   exists v :: Passed(c, BundleBytes(e), root, CertPolicy(CodeSan(pin.repo)), digest, v)
  {}

  /** 5.2.9 "the authenticated artifact with tag MUST equal the pinned or hinted tag when one is non-empty; and when repo equals tinfoilsh/cvmimage the ids of 4.5.7 MUST hold" */
  lemma Ver_5_2_9_CodePostChecks(a: Artifact, tag: string, fulcio: seq<(string, string)>)
    ensures CheckCodeIdentity(a, tag, fulcio).Ok? ==> (|tag| > 0 ==> a.tag == tag) && (a.repo == CvmimageRepo ==> CvmimageIds(fulcio))
    ensures CheckCodeIdentity(a, tag, fulcio).Err? ==> CheckCodeIdentity(a, tag, fulcio).fault.code == ProvenanceIdentity
  {}

  /** 5.2.10 "predicateType MUST equal .../snp-tdx-multiplatform/v1. Its predicate MUST be an object with members snp_measurement, tdx_measurement (rtmr1, rtmr2) and vm_shape (cpus, memory_mb, gpus, disks)" */
  lemma Ver_5_2_10_CodePredicate(st: Statement)
    ensures ParseCodePredicate(st).Ok? ==> st.predicateType == MultiplatformType && st.pred.JObject? && |ParseCodePredicate(st).value.launch| == 48
                                           && |ParseCodePredicate(st).value.rtmr1| == 48 && |ParseCodePredicate(st).value.rtmr2| == 48
                                           && Obj(st.pred.members, "vm_shape", ProvenanceStatement).Ok?
    ensures ParseCodePredicate(st).Err? ==> ParseCodePredicate(st).fault.code == ProvenanceStatement
  {}

  /** 5.2.12.1 "The document MUST carry a sigstore-platform/v1 entry" */
  lemma Ver_5_2_12_1_PlatformEntry(doc: Doc)
    ensures PlatformInputs(doc).Ok? ==> FindEntry(doc.entries, "reference-values", "sigstore-platform/v1", false) == Some(PlatformInputs(doc).value.0)
    ensures FindEntry(doc.entries, "reference-values", "sigstore-platform/v1", false).None? ==> PlatformInputs(doc).Err? && PlatformInputs(doc).fault.code == ProvenanceCollateralMissing
  {}

  /** 5.2.12.2 "The entry's repo MUST equal tinfoilsh/cvmimage" */
  lemma Ver_5_2_12_2_PlatformRepo(doc: Doc)
    ensures PlatformInputs(doc).Ok? ==> Hint(PlatformInputs(doc).value.0, "repo") == CvmimageRepo && DigestOf(Hint(PlatformInputs(doc).value.0, "digest")) == Ok(PlatformInputs(doc).value.1)
  {}

  /** 5.2.12.3 "the SAN's text after refs/tags/platform-v MUST begin with a decimal digit and contain no @; then 5.2.5 and 4.5.7; the entry's tag, when non-empty, MUST equal the authenticated tag" */
  lemma Ver_5_2_12_3_PlatformIdentity(san: string, a: Artifact, entryTag: string, fulcio: seq<(string, string)>, c: Crypto, doc: Doc, root: bytes, out: PlatformOut)
    ensures CheckPlatformIdentity(san, a, entryTag, fulcio).Ok? ==> StartsWith(san, PlatformSanPrefix) && |san| > |PlatformSanPrefix| && IsDigit(san[|PlatformSanPrefix|])
                                                                    && IndexOf(san[|PlatformSanPrefix|..], '@').None? && CvmimageIds(fulcio) && (|entryTag| > 0 ==> entryTag == a.tag)
    ensures PlatformPassed(c, doc, root, out) ==> exists v :: Passed(c, BundleBytes(PlatformInputs(doc).value.0), root, CertPolicy(PlatformSan), PlatformInputs(doc).value.1, v)
  {}

  /** 5.2.13.1 "Its predicateType MUST equal the artifact format of the profile: .../platform-endorsements/v1 (release)" */
  lemma Ver_5_2_13_1_PlatformPredicateType(st: Statement, v2: bool)
    ensures CheckPlatformStatement(st, v2).Ok? ==> st.predicateType == FormatOf(v2) && FormatOf(false) == EndorsementsV1 && FormatOf(true) == EndorsementsV2
  {}

  /** 5.2.13.2 "The signed predicate bytes are the platform endorsements artifact ... its format MUST equal the same value" */
  lemma Ver_5_2_13_2_ArtifactFormat(pv: Value, v2: bool)
    ensures ParseEndorsements(pv, v2).Ok? ==> pv.JObject? && Str(pv.members, "format", PolicyArtifactInvalid) == Ok(FormatOf(v2))
    ensures ParseEndorsements(pv, v2).Err? ==> ParseEndorsements(pv, v2).fault.code == PolicyArtifactInvalid
  {}

  /** 5.2.14 "an object with exactly the members format, measurements (optional), machines, policies ... Each policies value is { platform, sev_snp?, tdx? } with exactly the block its platform names present" */
  lemma Ver_5_2_14_ArtifactShape(pv: Value, name: string, v: Value, v2: bool)
    ensures ParseEndorsements(pv, v2).Ok? ==> OnlyMembers(pv.members, ["format", "measurements", "machines", "policies"]) && Obj(pv.members, "machines", PolicyArtifactInvalid).Ok? && Obj(pv.members, "policies", PolicyArtifactInvalid).Ok?
                                              && (v2 ==> ParseEndorsements(pv, v2).value.measurements == [])
    ensures ParsePolicyBlock(name, v, v2).Ok? ==> v.JObject? && OnlyMembers(v.members, ["platform", "sev_snp", "tdx"])
                                                  && (ParsePolicyBlock(name, v, v2).value.1.SevBlock? ==> Str(v.members, "platform", PolicyArtifactInvalid) == Ok("sev-snp") && !Has(v.members, "tdx") && Has(v.members, "sev_snp"))
                                                  && (ParsePolicyBlock(name, v, v2).value.1.TdxBlock? ==> Str(v.members, "platform", PolicyArtifactInvalid) == Ok("tdx") && !Has(v.members, "sev_snp") && Has(v.members, "tdx"))
    ensures ParseMeasurement(name, v).Ok? ==> v.JObject? && OnlyMembers(v.members, ["mrtd", "rtmr0", "shape", "stack"]) && |ParseMeasurement(name, v).value.1.mrtd| == 48 && |ParseMeasurement(name, v).value.1.rtmr0| == 48
                                              && ParseMeasurement(name, v).value.1.shape.cpus >= 1 && ParseMeasurement(name, v).value.1.shape.memoryMb >= 1 && ParseMeasurement(name, v).value.1.shape.disks >= 1
  {}

  /** 5.2.15 "An sev_snp block has exactly the members, all required unless marked ... vmpl (integer 0..3), host_data (lowercase hex of 32 bytes) ... require_author_key and require_id_block (booleans, optional, MUST be false)" */
  lemma {:isolate_assertions} Ver_5_2_15_SevBlock(ms: Members, v2: bool)
    ensures ParseSevPolicy(ms, v2).Ok? ==> var p := ParseSevPolicy(ms, v2).value;
                                           OnlyMembers(ms, SevPolicyMembers) && |SevPolicyMembers| == 17
                                           && p.vmpl <= 3 && p.minBuild <= 255 && p.minGuestSvn <= 0xFFFF_FFFF && |p.hostData| == (if v2 then 0 else 32) && |p.imageId| == 16 && |p.familyId| == 16
                                           && OptBool(ms, "require_author_key", PolicyArtifactInvalid) == Ok(false) && OptBool(ms, "require_id_block", PolicyArtifactInvalid) == Ok(false)
                                           && (!v2 ==> HexN(ms, "host_data", 32, PolicyArtifactInvalid) == Ok(p.hostData))
                                           && (v2 ==> OptStr(ms, "host_data", PolicyArtifactInvalid).value in [None, Some("")])
    ensures ParseSevPolicy(ms, v2).Err? ==> ParseSevPolicy(ms, v2).fault.code == PolicyArtifactInvalid
  {}

  /** 5.2.16 "A tdx block has exactly the members ... platform_measurements (required and non-empty under /v1), every element naming a key of measurements. A machines key MUST be lowercase hex, not all zeros, of 128 characters when its policy is sev-snp and 32 when tdx" */
  lemma {:isolate_assertions} Ver_5_2_16_TdxBlockAndMachines(ms: Members, v2: bool, key: string, policyName: string, policies: seq<(string, PolicyBlock)>, p: PolicyBlock, measurements: seq<(string, Measurement)>)
    ensures ParseTdxPolicy(ms, v2).Ok? ==> OnlyMembers(ms, TdxPolicyMembers) && |TdxPolicyMembers| == 7
                                           && (|ParseTdxPolicy(ms, v2).value.platformMeasurements| > 0 <==> !v2) && |ParseTdxPolicy(ms, v2).value.qeVendorId| == 16 && |ParseTdxPolicy(ms, v2).value.mrSeam| == 48
    ensures CheckMachine(key, policyName, policies).Ok? ==> Assoc(policies, policyName).Some? && NonZeroHexKey(key) && |key| == (if Assoc(policies, policyName).value.SevBlock? then 128 else 32)
    ensures CheckPlatformMeasurements(p, measurements).Ok? && p.TdxBlock? ==> forall n <- p.tdx.platformMeasurements :: Assoc(measurements, n).Some?
  {}

  /** 5.2.17 "The document MUST carry freshness entries with ids code-freshness and platform-freshness, each of format sigstore-freshness/v1 ... verify the witness bundle under 5.2.1 with the exact SAN of 4.5.4, D = A.digest" */
  lemma Ver_5_2_17_WitnessEntries(c: Crypto, doc: Doc, policy: Policy, root: bytes, now: int, p: Prov, id: string)
    requires p.Release?
    ensures WitnessEntry(doc, id).Ok? ==> FindId(doc.entries, id) == Some(WitnessEntry(doc, id).value) && Suffix(WitnessEntry(doc, id).value.format) == "sigstore-freshness/v1"
    ensures ReleasePassed(c, doc, policy, root, now, p) ==> WitnessEntry(doc, "code-freshness").Ok? && WitnessEntry(doc, "platform-freshness").Ok?
                                                            && (exists v :: Passed(c, BundleBytes(WitnessEntry(doc, "code-freshness").value), root, CertPolicy(WitnessSan), p.code.artifact.digest, v))
                                                            && (exists v :: Passed(c, BundleBytes(WitnessEntry(doc, "platform-freshness").value), root, CertPolicy(WitnessSan), p.platform.artifact.digest, v))
  {}

  /** 5.2.18.1 "It MUST have predicateType .../freshness-witness/v1; exactly one subject with members name and digest ({ sha256 }); a predicate with exactly the members format and endorses ({ repo, tag, commit, subject: { name, digest } })" */
  lemma Ver_5_2_18_1_WitnessStatementShape(st: Statement, a: Artifact)
    ensures CheckWitnessStatement(st, a).Ok? ==> st.predicateType == FreshnessType && |st.subjects| == 1 && st.subjects[0].JObject? && OnlyMembers(st.subjects[0].members, ["name", "digest"])
                                                 && st.pred.JObject? && OnlyMembers(st.pred.members, ["format", "endorses"]) && Obj(st.pred.members, "endorses", ProvenanceStatement).Ok?
                                                 && OnlyMembers(Obj(st.pred.members, "endorses", ProvenanceStatement).value, ["repo", "tag", "commit", "subject"])
  {}

  /** 5.2.18.2 "format MUST equal the predicate type; subject[0].name MUST equal A.subjectName and subject[0].digest.sha256 A.digest; endorses.repo MUST equal A.repo, endorses.tag A.tag, endorses.commit A.commit" */
  lemma Ver_5_2_18_2_WitnessEndorses(st: Statement, a: Artifact)
    ensures CheckWitnessStatement(st, a).Ok? ==> var en := Obj(st.pred.members, "endorses", ProvenanceStatement).value;
                                                 Str(st.pred.members, "format", ProvenanceStatement) == Ok(FreshnessType)
                                                 && Str(st.subjects[0].members, "name", ProvenanceStatement) == Ok(a.subjectName)
                                                 && Str(en, "repo", ProvenanceStatement) == Ok(a.repo) && Str(en, "tag", ProvenanceStatement) == Ok(a.tag) && Str(en, "commit", ProvenanceStatement) == Ok(a.commit)
                                                 && Str(Obj(en, "subject", ProvenanceStatement).value, "digest", ProvenanceStatement) == Ok("sha256:" + EncodeHex(a.digest))
  {}

  /** 5.2.19 "The witness's log time is the earliest Rekor v1 integrated time among the bundle's verified signed entry timestamps; there MUST be one" */
  lemma Ver_5_2_19_WitnessLogTime(bundle: bytes, v: Sigstore.Verified)
    ensures WitnessLogTime(bundle, v).Ok? ==> var ts := LogTimes(Sigstore.ParseBundle(bundle).value.entries, v.observerTimes);
                                              |ts| > 0 && WitnessLogTime(bundle, v).value in ts && forall t <- ts :: WitnessLogTime(bundle, v).value <= t
    ensures WitnessLogTime(bundle, v).Err? ==> WitnessLogTime(bundle, v).fault.code == FreshnessMissing
  {}

  /** 5.2.19 "among the bundle's verified signed entry timestamps": a log time comes from an entry with a promise whose time the core counted. */
  lemma Ver_5_2_19_LogTimesAreCounted(entries: seq<Sigstore.Entry>, times: seq<Sigstore.Instant>, t: int)
    requires t in LogTimes(entries, times)
    ensures exists e <- entries :: e.promise.Some? && e.integratedTime == t && Sigstore.Secs(t) in times
  {
    if |entries| > 0 && !(entries[0].promise.Some? && Sigstore.Secs(entries[0].integratedTime) in times && entries[0].integratedTime == t) {
      Ver_5_2_19_LogTimesAreCounted(entries[1..], times, t);
    }
  }

  /** 5.2.35 "The freshness deadline is min(W) + maxAge" */
  lemma Ver_5_2_35_FreshnessDeadline(p: Prov, maxAge: nat)
    requires |p.witnessed| > 0
    ensures FreshnessDeadline(p, maxAge) == MinOf(p.witnessed) + maxAge && forall t <- p.witnessed :: FreshnessDeadline(p, maxAge) <= t + maxAge
  {}

  // ---------------------------------------------------------------------------
  // 5.2.20 to 5.2.35: approvals and the config profile

  /** Without drops every member of the name. */
  lemma WithoutDrops(ms: Members, name: string)
    ensures forall i :: 0 <= i < |Without(ms, name)| ==> Without(ms, name)[i].0 != name
  {
    if |ms| > 0 { WithoutDrops(ms[1..], name); }
  }

  /** 5.2.20 "An approval statement's canonical core is the statement with the predicate.freshness member removed, serialized with RFC 8785 (JCS). Its timestamp input is domain || core where domain is tinfoil-config-freshness/v1 || 0x00 ..., /v2 ..., tinfoil-artifact-freshness/v1 || 0x00" */
  lemma Ver_5_2_20_TimestampInput(domain: bytes, payload: bytes, pm: Members)
    ensures TimestampInput(domain, payload).Ok? ==> var ms := ParseObj(payload, ProvenanceStatement, "statement").value;
                                                    TimestampInput(domain, payload).value == domain + Utf8Strict.Encode(Jcs.Serialize(JObject(CoreMembers(ms))).value)
    ensures forall i :: 0 <= i < |Without(pm, "freshness")| ==> Without(pm, "freshness")[i].0 != "freshness"
    ensures ConfigDomainV1 == AsciiBytes("tinfoil-config-freshness/v1") + [0] && ConfigDomainV2 == AsciiBytes("tinfoil-config-freshness/v2") + [0] && ArtifactDomain == AsciiBytes("tinfoil-artifact-freshness/v1") + [0]
  {
    WithoutDrops(pm, "freshness");
  }

  /** 5.2.21 "Approval bundle layout ... a dsseEnvelope with payloadType application/vnd.in-toto+json and exactly one signature; ... between 1 and 8 tlogEntries, each of kind version hashedrekord 0.0.2, each with an inclusionProof, no inclusionPromise and integratedTime absent or 0; for a key-signed approval exactly a publicKey hint and no rfc3161Timestamps; for a certificate-signed approval exactly a certificate and exactly one rfc3161Timestamps element" */
  lemma Ver_5_2_21_ApprovalLayout(b: Sigstore.Bundle, certified: bool, bundle: bytes, e: Sigstore.Entry)
    ensures ApprovalLayout(b, certified).Ok? ==> b.content.Dsse? && b.content.payloadType == Sigstore.InTotoPayloadType && 1 <= |b.entries| <= 8
                                                 && (forall i :: 0 <= i < |b.entries| ==> Sigstore.IsV2(b.entries[i]) && b.entries[i].promise.None? && b.entries[i].integratedTime == 0)
                                                 && (certified ==> b.material.CertMat? && |b.timestamps| == 1) && (!certified ==> b.material.KeyMat? && |b.timestamps| == 0)
    ensures ApprovalLayout(b, certified).Err? ==> ApprovalLayout(b, certified).fault.code == ProvenanceApproval
    ensures CheckApproval(bundle, certified).Ok? ==> Sigstore.ParseBundle(bundle).Ok? && ApprovalLayout(Sigstore.ParseBundle(bundle).value, certified).Ok?
    ensures ApprovalEntry(e) <==> e.kind == "hashedrekord" && e.version == "0.0.2" && e.promise.None? && e.integratedTime == 0
  {}

  /** 5.2.22 "The inner timestamp MUST be a granted TimeStampResp whose TSTInfo.messageImprint is SHA-256 of the timestamp input, whose TSTInfo.policy equals 1.3.6.1.4.1.57264.2, and which verifies under a timestamp authority of the trusted root by sigstore/SPEC.md 5.4.2 to 5.4.9 with the signature bytes replaced by the timestamp input (PROVENANCE_TIMESTAMP). Its genTime is the approval time" */
  lemma Ver_5_2_22_InnerTimestamp(c: Crypto, rt: Sigstore.Root, tsr: bytes, input: bytes, now: int, maxAge: nat, t: int)
    ensures TsaPolicyOid == "1.3.6.1.4.1.57264.2"
    ensures ApprovalTimeOk(c, rt, tsr, input, now, maxAge, t) ==> Sigstore.ParseToken(tsr).Ok?
                                                                  && (exists i :: 0 <= i < |rt.tsas| && Sigstore.TimestampOk(c, rt.tsas[i], tsr, input))
                                                                  && TstPolicy(Sigstore.ParseToken(tsr).value.tstInfo) == Ok(TsaPolicyOid)
                                                                  && Sigstore.ParseToken(tsr).value.imprintAlg == Sigstore.Sha256H
                                                                  && t == Sigstore.ParseToken(tsr).value.genTime.sec
  {}

  /** 5.2.23 "The approval time MUST satisfy 5.7.3" */
  lemma Ver_5_2_23_ApprovalTimeFresh(c: Crypto, rt: Sigstore.Root, tsr: bytes, input: bytes, now: int, maxAge: nat, t: int)
    ensures ApprovalTimeOk(c, rt, tsr, input, now, maxAge, t) ==> CheckApprovalTime(t, now, maxAge).Ok?
  {}

  /** 5.2.24.1 "Under the config profile the document MUST carry the tinfoil-config entry (PROVENANCE_COLLATERAL_MISSING). Let pins be the project reference: identity = "/" || pin.repo, revision = pin.tag, digest = pin.digest, each empty when unset; registryIDs = 3.6.5" */
  lemma Ver_5_2_24_1_ConfigEntry(doc: Doc, trust: Trust, policy: Policy)
    ensures ConfigInputs(doc, trust).Ok? ==> FindId(doc.entries, "tinfoil-config") == Some(ConfigInputs(doc, trust).value.entry)
    ensures FindId(doc.entries, "tinfoil-config").None? ==> ConfigInputs(doc, trust).Err? && ConfigInputs(doc, trust).fault.code == ProvenanceCollateralMissing
    ensures PinsOf(policy) == Pins("/" + policy.pin.repo, if policy.pin.tag.Some? then policy.pin.tag.value else "", policy.pin.digest, RegistryIdsOf(policy))
  {}

  /** 5.2.24.2 "C MUST be at most 1 MiB (PROVENANCE_APPROVAL). A config/v1 entry (no bundle) is PROVENANCE_APPROVAL ... when the config keys were replaced an issuer_certificate_der is ignored ... otherwise an issuer certificate selects the certified path and a /v2 predicate without one ... is PROVENANCE_APPROVAL. An endorsement_ref MUST be sha256: followed by lowercase hex of 32 bytes" */
  lemma Ver_5_2_24_2_ConfigEntryRules(doc: Doc, trust: Trust, pins: Pins)
    ensures ConfigInputs(doc, trust).Ok? ==> var cin := ConfigInputs(doc, trust).value;
                                             (cin.config.Some? ==> 0 < |cin.config.value| <= 1024 * 1024) && DigestSuffix(cin.endorsementRef).Some? && Suffix(cin.entry.format) != "config/v1"
                                             && (cin.certified <==> cin.issuer.Some? && !KeysReplaced(trust))
    ensures ConfigInputs(doc, trust).Err? ==> ConfigInputs(doc, trust).fault.code in [ProvenanceCollateralMissing, ProvenanceApproval]
    ensures ConfigInputs(doc, trust).Ok? && ConfigStatementOf(ConfigInputs(doc, trust).value, trust, pins).Ok? ==>
              var cin := ConfigInputs(doc, trust).value;
              var s := ConfigStatementOf(cin, trust, pins).value.1;
              (cin.config.None? ==> s.v2) && (s.v2 && !cin.certified ==> KeysReplaced(trust))
  {}

  /** 5.2.25 "Decode the issuer_certificate_der (I) and the bundle's certificate (L) as certificates. H(I.spki)'s hint MUST be a registry root; I MUST be self-signed; I MUST have basicConstraints cA TRUE ... L MUST: have basicConstraints present with cA FALSE; keyUsage exactly digitalSignature; extKeyUsage exactly id-kp-codeSigning; be signed ecdsa-with-SHA256; have notAfter - notBefore <= 600 s; lie inside I's validity; have an empty subject; carry neither Fulcio issuer extension; carry a critical subjectAltName with exactly one URI ... the registry id of L; have no other critical extension; and have an SPKI whose hint is not a registry root. Chain verification of [L, I] against I at the signature time MUST succeed" */
  lemma Ver_5_2_25_RegistryCertificates(c: Crypto, issuerDer: bytes, leafDer: bytes, roots: seq<bytes>, t: int, id: string, l: XCert, i: XCert)
    ensures RegistryCertsOk(c, issuerDer, leafDer, roots, t, id) ==>
              var i := ParseCert(issuerDer, ProvenanceRegistryCertificate).value;
              var l := ParseCert(leafDer, ProvenanceRegistryCertificate).value;
              i.spki.der in roots && i.issuer == i.subject && XLinkOk(c, i, i) && ChainOk(c, [l, i], i, t) && CheckLeafShape(l, i, roots) == Ok(id)
    ensures CheckLeafShape(l, i, roots).Ok? ==> IsRegistryId(CheckLeafShape(l, i, roots).value) && l.alg == XEcdsa256 && l.notAfter - l.notBefore <= 600
                                                && i.notBefore <= l.notBefore && l.notAfter <= i.notAfter && l.subject == [0x30, 0x00] && !(l.spki.der in roots) && CriticalKnown(l)
                                                && Sigstore.FindExt(l.exts, Fulcio + "1").None? && Sigstore.FindExt(l.exts, Fulcio + "8").None?
    ensures CheckLeafShape(l, i, roots).Err? ==> CheckLeafShape(l, i, roots).fault.code == ProvenanceRegistryCertificate
  {}

  /** 5.2.26.1 "It MUST have predicateType .../config-endorsement/v1 or /v2; exactly one subject with exactly the members name and digest, digest an object with exactly one member sha256 of lowercase hex of 32 bytes; name of the form <identity>/<revision> ...; a predicate with members from scope, runtime and freshness ... Under /v2 scope MUST be a registry id and runtime present and valid under 5.2.28; under /v1 both MUST be absent" */
  lemma Ver_5_2_26_1_ConfigStatement(st: Statement)
    ensures ParseConfigStatement(st).Ok? ==> var s := ParseConfigStatement(st).value;
                                             st.predicateType == (if s.v2 then ConfigTypeV2 else ConfigTypeV1) && |st.subjects| == 1 && |s.digest| == 32 && IsIdentity(s.identity) && IsRevision(s.revision) && s.name == s.identity + "/" + s.revision
                                             && st.pred.JObject? && OnlyMembers(st.pred.members, ["scope", "runtime", "freshness"]) && |s.tsr| > 0
                                             && (s.v2 ==> s.scope.Some? && IsRegistryId(s.scope.value) && s.runtime.Some? && IsRuntimeRef(s.runtime.value)) && (!s.v2 ==> s.scope.None? && s.runtime.None?)
    ensures ParseConfigStatement(st).Err? ==> ParseConfigStatement(st).fault.code == ProvenanceStatement
  {}

  /** 5.2.26.2 "identity MUST equal pins.identity when set, revision pins.revision when set, and the subject digest pins.digest when set (PROVENANCE_PIN_MISMATCH)" */
  lemma Ver_5_2_26_2_ConfigPins(s: ConfigStmt, pins: Pins)
    ensures CheckConfigPins(s, pins).Ok? <==> (pins.identity == "/" || s.identity == pins.identity) && (pins.revision == "" || s.revision == pins.revision) && (pins.digest.None? || s.digest == pins.digest.value)
    ensures CheckConfigPins(s, pins).Err? ==> CheckConfigPins(s, pins).fault.code == ProvenancePinMismatch
  {}

  /** 5.2.26.3 "When C is absent the predicate MUST be /v2; when present H(C) MUST equal the subject digest (PROVENANCE_APPROVAL)" */
  lemma Ver_5_2_26_3_ConfigDigest(c: Crypto, doc: Doc, trust: Trust, policy: Policy, now: int, out: ConfigOut)
    ensures ConfigApprovalPassed(c, doc, trust, policy, now, out) ==> var cin := ConfigInputs(doc, trust).value;
                                                                      (cin.config.None? ==> ConfigStatementOf(cin, trust, PinsOf(policy)).value.1.v2) && (cin.config.Some? ==> c.Sha256Of(cin.config.value) == out.id.digest)
  {}

  /** 5.2.27 "When C is present it MUST parse under 3.1 as a JSON object whose cvm-version member, a string, is <version>@sha256:<hex64>; the config runtime is { repo: tinfoilsh/cvmimage, tag: v || version without a leading v, digest } and MUST be valid under 5.2.28. When the predicate carries runtime and C is present the two MUST be equal. The expected runtime is the predicate's runtime when present, else the config runtime" */
  lemma Ver_5_2_27_ConfigRuntime(config: Option<bytes>, stmtRuntime: Option<RuntimeRef>, pin: string, cfg: bytes)
    requires config.Some? || stmtRuntime.Some?
    ensures ExpectedRuntime(config, stmtRuntime).Ok? ==> (config.Some? ==> ConfigRuntime(config.value) == Ok(ExpectedRuntime(config, stmtRuntime).value))
                                                         && (stmtRuntime.Some? ==> ExpectedRuntime(config, stmtRuntime).value == stmtRuntime.value)
    ensures ExpectedRuntime(config, stmtRuntime).Err? ==> ExpectedRuntime(config, stmtRuntime).fault.code == ProvenanceApproval
    ensures RuntimeFromPin(pin).Ok? ==> RuntimeFromPin(pin).value.repo == CvmimageRepo && IsRuntimeRef(RuntimeFromPin(pin).value)
    ensures ConfigRuntime(cfg).Ok? ==> ParseObj(cfg, ProvenanceApproval, "config").Ok? && Str(ParseObj(cfg, ProvenanceApproval, "config").value, "cvm-version", ProvenanceApproval).Ok?
                                       && RuntimeFromPin(Str(ParseObj(cfg, ProvenanceApproval, "config").value, "cvm-version", ProvenanceApproval).value) == ConfigRuntime(cfg)
  {}

  /** 5.2.28 "A runtime reference is valid when repo equals tinfoilsh/cvmimage, tag is a canonical semver tag v<major>.<minor>.<patch>[-pre][+build] ... and canonical(tag) || build(tag) == tag, and digest is lowercase hex of 32 bytes" */
  lemma {:isolate_assertions} Ver_5_2_28_RuntimeReference(r: RuntimeRef, tag: string)
    ensures IsRuntimeRef(r) <==> r.repo == CvmimageRepo && IsCanonicalTag(r.tag) && |r.digest| == 32
    ensures IsCanonicalTag(tag) ==> |tag| > 1 && tag[0] == 'v' && (IndexOf(tag, '+').Some? ==> Canonical(tag) == tag[..IndexOf(tag, '+').value]) && (IndexOf(tag, '+').None? ==> Canonical(tag) == tag)
  {}

  /** 5.2.29.1 "The approval's registry id is: the certificate's registry id (certified path), which MUST equal the predicate's scope; https://registry.tinfoil.sh/scopes/public for a key-signed approval under the default registry roots; the empty string under replaced config keys. The registry id MUST be in pins.registryIDs when that list applies" */
  lemma Ver_5_2_29_1_RegistryId(registryId: string, certified: bool, replaced: bool, scope: Option<string>, pins: Pins, c: Crypto, doc: Doc, trust: Trust, policy: Policy, now: int, out: ConfigOut)
    ensures CheckRegistryId(registryId, certified, replaced, scope, pins).Ok? ==> (certified ==> scope == Some(registryId)) && (!replaced ==> registryId in pins.registryIds)
    ensures CheckRegistryId(registryId, certified, replaced, scope, pins).Err? ==> CheckRegistryId(registryId, certified, replaced, scope, pins).fault.code == ProvenanceApproval
    ensures ConfigApprovalPassed(c, doc, trust, policy, now, out) && !ConfigInputs(doc, trust).value.certified ==> out.id.registryId == (if KeysReplaced(trust) then "" else PublicRegistryId)
    ensures ConfigApprovalPassed(c, doc, trust, policy, now, out) && !KeysReplaced(trust) ==> out.id.registryId in RegistryIdsOf(policy)
  {}

  /** 5.2.29.2 "Then 5.2.22 and 5.2.23 apply to the inner timestamp; on the certified path the approval time MUST be at most the signature time plus 60 s (PROVENANCE_TIMESTAMP)" */
  lemma Ver_5_2_29_2_CertifiedApprovalTime(c: Crypto, doc: Doc, trust: Trust, policy: Policy, now: int, out: ConfigOut)
    ensures CertifiedSkew == 60
    ensures ConfigApprovalPassed(c, doc, trust, policy, now, out) ==> out.id.approvalTime <= now + Skew && out.id.approvalTime >= now - MaxAgeOf(policy)
    ensures ConfigApprovalPassed(c, doc, trust, policy, now, out) && ConfigInputs(doc, trust).value.certified ==>
              exists tSig :: RegistryCertsOk(c, ConfigInputs(doc, trust).value.issuer.value, ConfigStatementOf(ConfigInputs(doc, trust).value, trust, PinsOf(policy)).value.0.material.raw, trust.registryRoots, tSig, out.id.registryId)
                             && out.id.approvalTime <= tSig + 60
  {}

  /** 5.2.29.3 "The entry's endorsement_ref MUST equal "sha256:" || hex(H(PAE("application/vnd.in-toto+json", payload))) (PROVENANCE_ARTIFACT_MISMATCH)" */
  lemma Ver_5_2_29_3_EndorsementRef(ref: string, h: bytes, c: Crypto, doc: Doc, trust: Trust, policy: Policy, now: int, out: ConfigOut)
    ensures CheckEndorsementRef(ref, h).Ok? <==> ref == "sha256:" + EncodeHex(h)
    ensures CheckEndorsementRef(ref, h).Err? ==> CheckEndorsementRef(ref, h).fault.code == ProvenanceArtifactMismatch
    ensures ConfigApprovalPassed(c, doc, trust, policy, now, out) ==> var cin := ConfigInputs(doc, trust).value;
                                                                      out.id.endorsementRef == cin.endorsementRef && cin.endorsementRef == "sha256:" + EncodeHex(c.Sha256Of(Sigstore.Pae(Sigstore.InTotoPayloadType, ConfigStatementOf(cin, trust, PinsOf(policy)).value.0.content.payload)))
  {}

  /** 5.2.30.1 "The document MUST carry the runtime entry (PROVENANCE_COLLATERAL_MISSING)" */
  lemma Ver_5_2_30_1_RuntimeEntry(doc: Doc, expected: RuntimeRef)
    ensures RuntimeEntry(doc, expected).Ok? ==> FindId(doc.entries, "runtime") == Some(RuntimeEntry(doc, expected).value.0)
    ensures FindId(doc.entries, "runtime").None? ==> RuntimeEntry(doc, expected).Err? && RuntimeEntry(doc, expected).fault.code == ProvenanceCollateralMissing
  {}

  /** 5.2.30.2 "Its repo, tag, digest MUST equal the expected runtime. The decoded manifest_base64 M MUST be non-empty, at most 1 MiB and satisfy H(M) = digest, then parse ... as an object with version (string equal to the expected tag) and igvm ({ format_version: 1, snp_launch: { measurement: hex(48) }, tdx_launch: { mrtd: hex(48), rtmr0 .. rtmr3 } } with rtmr0 to rtmr3 each exactly 96 0 characters)" */
  lemma {:isolate_assertions} Ver_5_2_30_2_RuntimeManifest(doc: Doc, expected: RuntimeRef, m: bytes, tag: string, c: Crypto, root: bytes, out: RuntimeOut)
    ensures RuntimeEntry(doc, expected).Ok? ==> var e := RuntimeEntry(doc, expected).value.0;
                                                Hint(e, "repo") == expected.repo && Hint(e, "tag") == expected.tag && Hint(e, "digest") == EncodeHex(expected.digest) && 0 < |RuntimeEntry(doc, expected).value.1| <= 1024 * 1024
    ensures ParseManifest(m, tag).Ok? ==> |ParseManifest(m, tag).value.0| == 48 && |ParseManifest(m, tag).value.1| == 5 && ParseManifest(m, tag).value.1[1..] == [Zeros(48), Zeros(48), Zeros(48), Zeros(48)]
    ensures ParseManifest(m, tag).Err? ==> ParseManifest(m, tag).fault.code == ProvenanceArtifactMismatch
    ensures RuntimePassed(c, doc, root, expected, out) ==> c.Sha256Of(RuntimeEntry(doc, expected).value.1) == expected.digest && ParseManifest(RuntimeEntry(doc, expected).value.1, expected.tag) == Ok((out.launch, out.tdx))
  {}

  /** 5.2.31.1 "Verify it under 5.2.1 with the exact SAN of 4.5.5 for T = canonical(tag), D = digest, and subject selector the name tinfoil-inference-<tag>-manifest.json ... The statement's predicateType MUST equal https://slsa.dev/provenance/v1 and its predicate be an object" */
  lemma Ver_5_2_31_1_RuntimeBundle(c: Crypto, doc: Doc, root: bytes, expected: RuntimeRef, out: RuntimeOut, st: Statement, a: Artifact, tag: string, fulcio: seq<(string, string)>)
    ensures RuntimePassed(c, doc, root, expected, out) ==> exists v :: Passed(c, BundleBytes(RuntimeEntry(doc, expected).value.0), root, RuntimePolicy(expected.tag), expected.digest, v)
    ensures ManifestName(tag) == "tinfoil-inference-" + tag + "-manifest.json"
    ensures CheckRuntimeArtifact(st, a, tag, fulcio).Ok? ==> st.predicateType == SlsaType && st.pred.JObject? && SlsaType == "https://slsa.dev/provenance/v1"
  {}

  /** 5.2.31.2 "Then 5.2.5 with tag = T and 4.5.7 (PROVENANCE_IDENTITY); the authenticated artifact's subjectName is set to the selector name" */
  lemma Ver_5_2_31_2_RuntimeIdentity(st: Statement, a: Artifact, tag: string, fulcio: seq<(string, string)>, c: Crypto, doc: Doc, root: bytes, expected: RuntimeRef, out: RuntimeOut)
    ensures CheckRuntimeArtifact(st, a, tag, fulcio).Ok? ==> a.tag == Canonical(tag) && CvmimageIds(fulcio) && CheckRuntimeArtifact(st, a, tag, fulcio).value == a.(subjectName := ManifestName(tag))
    ensures CheckRuntimeArtifact(st, a, tag, fulcio).Err? ==> CheckRuntimeArtifact(st, a, tag, fulcio).fault.code in [ProvenanceStatement, ProvenanceIdentity]
    ensures RuntimePassed(c, doc, root, expected, out) ==> out.artifact.repo == CvmimageRepo && out.artifact.tag == Canonical(expected.tag) && out.artifact.subjectName == ManifestName(expected.tag) && out.artifact.digest == expected.digest
  {}

  /** 5.2.32.1 "C's containers member, when present, MUST be an array of objects; for each element whose provenance member is present, provenance MUST be exactly { github: { repository, repository_id, workflow, ref, commit } } with string values, repository matching owner/name, repository_id digits, commit a commit, workflow and ref non-empty, and image MUST be a string ending in @sha256: plus lowercase hex of 32 bytes (PROVENANCE_APPROVAL). Elements without provenance need no entry" */
  lemma Ver_5_2_32_1_ContainerRequirements(ms: Members, config: bytes)
    ensures ContainerReqOf(ms).Ok? ==> (ContainerReqOf(ms).value.Some? <==> Has(ms, "provenance"))
    ensures ContainerReqOf(ms).Ok? && ContainerReqOf(ms).value.Some? ==> var q := ContainerReqOf(ms).value.value;
                                                                         |q.digest| == 32 && IsRepoRef(q.repository) && IsDigits(q.repositoryId) && IsCommit(q.commit) && |q.workflow| > 0 && |q.ref| > 0
                                                                         && Obj(ms, "provenance", ProvenanceApproval).Ok? && OnlyMembers(Obj(ms, "provenance", ProvenanceApproval).value, ["github"])
    ensures ContainerReqOf(ms).Err? ==> ContainerReqOf(ms).fault.code == ProvenanceApproval
    ensures ContainerReqs(config).Ok? ==> var ms := ParseObj(config, ProvenanceApproval, "config").value; Member(ms, "containers").None? ==> ContainerReqs(config).value == []
    ensures ContainerReqs(config).Err? ==> ContainerReqs(config).fault.code == ProvenanceApproval
  {}

  /** 5.2.32.2 "For each such requirement the document MUST carry a container-provenance/v1 entry whose digest equals the image digest (PROVENANCE_COLLATERAL_MISSING)" */
  lemma Ver_5_2_32_2_ContainerEntry(es: seq<Entry>, digest: bytes)
    ensures ContainerEntry(es, digest).Ok? ==> var e := ContainerEntry(es, digest).value; e in es && e.role == "reference-values" && Suffix(e.format) == "container-provenance/v1" && Hint(e, "digest") == EncodeHex(digest)
    ensures ContainerEntry(es, digest).Err? ==> ContainerEntry(es, digest).fault.code == ProvenanceCollateralMissing
  {}

  /** 5.2.32.3 "Verify it under 5.2.1 with the exact SAN of 4.5.6 and D = digest; the statement's predicateType MUST equal https://slsa.dev/provenance/v1 (PROVENANCE_STATEMENT)" */
  lemma Ver_5_2_32_3_ContainerBundle(c: Crypto, doc: Doc, root: bytes, q: ContainerReq, config: bytes, digests: seq<bytes>, st: Statement, fulcio: seq<(string, string)>)
    ensures ContainerPassed(c, doc, root, q) ==> exists v :: Passed(c, BundleBytes(ContainerEntry(doc.entries, q.digest).value), root, ContainerPolicy(q), q.digest, v)
    ensures ContainersPassed(c, doc, root, config, digests) ==> ContainerReqs(config).Ok? && |digests| == |ContainerReqs(config).value|
                                                                && forall i :: 0 <= i < |digests| ==> digests[i] == ContainerReqs(config).value[i].digest && ContainerPassed(c, doc, root, ContainerReqs(config).value[i])
    ensures CheckContainerIdentity(st, q, fulcio).Ok? ==> st.predicateType == SlsaType
    ensures CheckContainerIdentity(st, q, fulcio).Err? ==> CheckContainerIdentity(st, q, fulcio).fault.code in [ProvenanceStatement, ProvenanceIdentity]
  {}

  /** 5.2.32.4 "Fulcio extensions .1.12 (source repository URI) MUST equal "https://github.com/" || repository, .1.15 MUST equal repository_id, .1.14 ref and .1.13 commit (PROVENANCE_IDENTITY; absent extensions fail by 5.2.5.1)" */
  lemma Ver_5_2_32_4_ContainerIdentity(st: Statement, q: ContainerReq, fulcio: seq<(string, string)>)
    ensures CheckContainerIdentity(st, q, fulcio).Ok? ==> Sigstore.Lookup(fulcio, Fulcio + "12") == Some("https://github.com/" + q.repository) && Sigstore.Lookup(fulcio, Fulcio + "15") == Some(q.repositoryId)
                                                          && Sigstore.Lookup(fulcio, Fulcio + "14") == Some(q.ref) && Sigstore.Lookup(fulcio, Fulcio + "13") == Some(q.commit)
    ensures Sigstore.Lookup(fulcio, Fulcio + "12").None? && st.predicateType == SlsaType ==> CheckContainerIdentity(st, q, fulcio).Err? && CheckContainerIdentity(st, q, fulcio).fault.code == ProvenanceIdentity
  {}

  /** 5.2.33.1 "The entry with id platform MUST exist (PROVENANCE_COLLATERAL_MISSING); it is verified by 5.2.12.2, 5.2.12.3 and 5.2.13 with the /v2 artifact format" */
  lemma Ver_5_2_33_1_PlatformEntry(doc: Doc, c: Crypto, root: bytes, out: PlatformOut)
    ensures PlatformEntryOf(doc).Ok? ==> FindId(doc.entries, "platform") == Some(PlatformEntryOf(doc).value) && PlatformCount(doc.entries) == 1
    ensures PlatformEntryOf(doc).Err? ==> PlatformEntryOf(doc).fault.code == ProvenanceCollateralMissing
    ensures ConfigPlatformPassed(c, doc, root, out) ==> PlatformEntryPassed(c, PlatformEntryOf(doc).value, root, true, out) && out.endorsements.measurements == []
  {}

  /** 5.2.33.2 "The authenticated artifact's subjectName MUST equal platform-endorsements.json (PROVENANCE_ARTIFACT_MISMATCH)" */
  lemma Ver_5_2_33_2_PlatformArtifactName(c: Crypto, doc: Doc, root: bytes, out: PlatformOut)
    ensures PlatformName == "platform-endorsements.json"
    ensures ConfigPlatformPassed(c, doc, root, out) ==> out.artifact.subjectName == PlatformName
  {}

  /** 5.2.34.1 "The entry MUST exist (PROVENANCE_COLLATERAL_MISSING)" */
  lemma Ver_5_2_34_1_FreshnessEntry(doc: Doc, id: string)
    ensures FreshnessEntry(doc, id).Ok? ==> FindId(doc.entries, id) == Some(FreshnessEntry(doc, id).value) && Suffix(FreshnessEntry(doc, id).value.format) == "artifact-freshness/v1"
    ensures FreshnessEntry(doc, id).Err? ==> FreshnessEntry(doc, id).fault.code == ProvenanceCollateralMissing
  {}

  /** 5.2.34.2 "The statement MUST have predicateType .../artifact-freshness/v1; exactly one subject as in 5.2.26.1; a predicate with exactly the members kind, repo, tag and freshness. For platform, tag MUST be platform-<v> with <v> a canonical semver tag without build metadata; for runtime, subject[0].name MUST be tinfoil-inference-<tag>-manifest.json where <tag> is a canonical semver tag (PROVENANCE_STATEMENT)" */
  lemma {:isolate_assertions} Ver_5_2_34_2_FreshnessStatement(st: Statement, kind: string, a: Artifact)
    ensures CheckFreshnessStatement(st, kind, a).Ok? ==> st.predicateType == ArtifactFreshnessType && ApprovalSubject(st).Ok? && st.pred.JObject? && OnlyMembers(st.pred.members, ["kind", "repo", "tag", "freshness"])
                                                         && (kind == "platform" ==> IsPlatformTag(a.tag)) && (kind == "runtime" ==> IsRuntimeName(a.subjectName))
  {}

  /** 5.2.34.3 "{ kind, repo, tag, subject[0].name, subject[0].digest.sha256 } MUST equal { kind, A.repo, A.tag, A.subjectName, A.digest } with A.repo = tinfoilsh/cvmimage (PROVENANCE_ARTIFACT_MISMATCH). Verify the bundle under 5.2.2 with the freshness keys and D = A.digest; then 5.2.22 and 5.2.23. The approval time is the artifact's witnessed time" */
  lemma Ver_5_2_34_3_FreshnessApproval(st: Statement, kind: string, a: Artifact, c: Crypto, doc: Doc, id: string, trust: Trust, now: int, maxAge: nat, t: int)
    ensures CheckFreshnessStatement(st, kind, a).Ok? ==> ApprovalSubject(st) == Ok((a.subjectName, a.digest)) && a.repo == CvmimageRepo
                                                         && Str(st.pred.members, "kind", ProvenanceStatement) == Ok(kind) && Str(st.pred.members, "repo", ProvenanceStatement) == Ok(CvmimageRepo) && Str(st.pred.members, "tag", ProvenanceStatement) == Ok(a.tag)
    ensures FreshnessPassed(c, doc, id, a, trust, now, maxAge, t) ==> FreshnessEntry(doc, id).Ok? && t <= now + Skew && t >= now - maxAge
                                                                      && exists v :: Passed(c, BundleBytes(FreshnessEntry(doc, id).value), trust.sigstoreRoot, KeySetPolicy(KeysOf(trust.freshnessKeys), now), a.digest, v)
  {}

  /** 5.2.35 "Let W be the set of witnessed times (release profile: code and platform; config profile: config approval time, platform and runtime witnessed times). The freshness deadline is min(W) + maxAge" */
  lemma Ver_5_2_35_ConfigWitnessedTimes(c: Crypto, doc: Doc, trust: Trust, policy: Policy, now: int, p: Prov)
    requires p.ConfigProv?
    ensures ConfigPassed(c, doc, trust, policy, now, p) ==> |p.witnessed| == 3 && p.witnessed[0] == p.config.id.approvalTime
                                                            && FreshnessPassed(c, doc, "runtime-freshness", p.runtime.artifact, trust, now, MaxAgeOf(policy), p.witnessed[1])
                                                            && FreshnessPassed(c, doc, "platform-freshness", p.platform.artifact, trust, now, MaxAgeOf(policy), p.witnessed[2])
                                                            && FreshnessDeadline(p, MaxAgeOf(policy)) == MinOf(p.witnessed) + MaxAgeOf(policy)
  {}

  // ---------------------------------------------------------------------------
  // 5.3 SEV-SNP quote

  /** 5.3.1.1 "The document MUST carry an amd-vcek/v1 entry and an amd-crl/v1 entry serving the CPU" */
  lemma Ver_5_3_1_1_SevCollateralPresent(doc: Doc)
    ensures SevInputs(doc).Ok? ==> FindEntry(doc.entries, "endorsement", "amd-vcek/v1", true).Some? && FindEntry(doc.entries, "endorsement", "amd-crl/v1", true).Some?
    ensures FindEntry(doc.entries, "endorsement", "amd-vcek/v1", true).None? || FindEntry(doc.entries, "endorsement", "amd-crl/v1", true).None? ==> SevInputs(doc).Err? && SevInputs(doc).fault.code == QuoteCollateralMissing
  {}

  /** 5.3.1.2 "The VCEK DER and the CRL DER MUST be present and non-empty" */
  lemma Ver_5_3_1_2_SevCollateralNonEmpty(doc: Doc)
    ensures SevInputs(doc).Ok? ==> |SevInputs(doc).value.0| > 0 && |SevInputs(doc).value.2| > 0
                                   && OptB64(FindEntry(doc.entries, "endorsement", "amd-vcek/v1", true).value.data, "vcek_der_base64", QuoteCollateralInvalid) == Ok(Some(SevInputs(doc).value.0))
  {}

  /** 5.3.2 "The report MUST be exactly 1184 (0x4A0) bytes. It is read little-endian at these offsets" */
  lemma Ver_5_3_2_ReportLayout(b: bytes)
    ensures CheckReport(b).Ok? ==> |b| == 1184 && CheckReport(b).value.0 == ReadReport(b)
    ensures |b| == 1184 ==> ReadReport(b).version == LE(b, 0x000, 4) && ReadReport(b).policy == LE(b, 0x008, 8) && ReadReport(b).reportData == b[0x050 .. 0x090] && ReadReport(b).measurement == b[0x090 .. 0x0C0]
                            && ReadReport(b).chipId == b[0x1A0 .. 0x1E0] && ReadReport(b).reportedTcb == LE(b, 0x180, 8) && ReadReport(b).r == LE(b, 0x2A0, 72) && ReadReport(b).s == LE(b, 0x2E8, 72)
    ensures |b| != 1184 ==> CheckReport(b).Err? && CheckReport(b).fault.code == QuoteInvalid
  {}

  /** 5.3.3 "VERSION MUST be 3, 4 or 5" */
  lemma Ver_5_3_3_ReportVersion(b: bytes)
    ensures CheckReport(b).Ok? ==> 3 <= CheckReport(b).value.0.version <= 5
  {}

  /** 5.3.4 "Every range and bit marked MBZ for the report's version MUST be zero ... the high nibble of CPUID_STEP is MBZ" */
  lemma Ver_5_3_4_ReservedBitsZero(b: bytes)
    ensures CheckReport(b).Ok? ==> MbzOk(b, CheckReport(b).value.0.version) && IsZero(b, 0x04C, 0x050) && IsZero(b, 0x208, 0x2A0) && IsZero(b, 0x330, 0x4A0) && b[0x18A] < 16
                                   && (CheckReport(b).value.0.version < 5 ==> IsZero(b, 0x1F8, 0x208))
  {}

  /** 5.3.5.1 "SIGNATURE_ALGO MUST be 1. SIGNER_INFO: bits 31:5 MUST be zero; bits 4:2 (SIGNING_KEY) MUST be 0 (VCEK)" */
  lemma Ver_5_3_5_1_SignatureAlgoAndSigner(b: bytes)
    ensures CheckReport(b).Ok? ==> CheckReport(b).value.0.sigAlgo == 1 && CheckReport(b).value.0.signerInfo < 32 && Bits(CheckReport(b).value.0.signerInfo, 2, 4) == 0
  {}

  /** 5.3.5.2 "Bit 1 (MASK_CHIP_KEY) MUST be clear and CHIP_ID MUST NOT be all zeros" */
  lemma Ver_5_3_5_2_ChipKeyUnmasked(b: bytes)
    ensures CheckReport(b).Ok? ==> !Bit(CheckReport(b).value.0.signerInfo, 1) && CheckReport(b).value.0.chipId != Zeros(64)
  {}

  /** 5.3.6 "POLICY: bit 17 MUST be 1 and bits 63:26 MUST be zero" */
  lemma Ver_5_3_6_PolicyBits(b: bytes)
    ensures CheckReport(b).Ok? ==> Bit(CheckReport(b).value.0.policy, 17) && CheckReport(b).value.0.policy / Pow2(26) == 0
  {}

  /** 5.3.7 "eax MUST be non-zero. The product line is Genoa when family is 0x19 and CPUID_MOD_ID is 0x11, Turin when family is 0x1A and CPUID_MOD_ID is 0x02, and QUOTE_UNSUPPORTED otherwise" */
  lemma Ver_5_3_7_ProductLine(b: bytes, rp: Report)
    ensures ProductOf(rp).Some? ==> CpuidEax(rp) != 0
    ensures ProductOf(rp) == Some(Genoa) <==> CpuidEax(rp) != 0 && rp.famId == 0x19 && rp.modId == 0x11
    ensures ProductOf(rp) == Some(Turin) <==> CpuidEax(rp) != 0 && rp.famId == 0x1A && rp.modId == 0x02
    ensures CheckReport(b).Ok? ==> ProductOf(CheckReport(b).value.0) == Some(CheckReport(b).value.1)
  {}

  /** 5.3.8 "The AMD roots of the product line are the pinned ASK and ARK" */
  lemma Ver_5_3_8_ProductRoots(c: Crypto, doc: Doc, trust: Trust, now: int, q: Quote)
    ensures SevProven(c, doc, trust, now, q) ==> AmdChain(trust, q.product).Ok?
  {}

  /** 5.3.9 "cert_chain_pem of the amd-vcek entry MUST contain exactly two CERTIFICATE blocks and nothing else. Its contents are not used" */
  lemma Ver_5_3_9_CertChainPemShape(c: Crypto, doc: Doc, trust: Trust, now: int, q: Quote)
    ensures SevProven(c, doc, trust, now, q) ==> PemBlocks(AsciiBytes(SevInputs(doc).value.1)).Some? && |PemBlocks(AsciiBytes(SevInputs(doc).value.1)).value| == 2
  {}

  /** 5.3.10 "The VCEK DER MUST parse as a certificate with: signatureAlgorithm RSASSA-PSS; SPKI id-ecPublicKey with secp384r1; subject attributes exactly one each of C=US, ST=CA, L=Santa Clara, O=Advanced Micro Devices, OU=Engineering, CN=SEV-VCEK" */
  lemma Ver_5_3_10_VcekRules(der: bytes)
    ensures ParseVcek(der).Ok? ==> ParseCert(der, QuoteCollateralInvalid) == Ok(ParseVcek(der).value) && ParseVcek(der).value.alg == XRsaPss && ParseVcek(der).value.spki.kind == Sigstore.P384 && CheckVcekSubject(ParseVcek(der).value).Ok?
    ensures ParseVcek(der).Err? ==> ParseVcek(der).fault.code == QuoteCollateralInvalid
  {}

  /** 5.3.11.1 "Chain verification (3.8.4) of [VCEK, ASK, ARK] against the ARK at now MUST succeed" */
  lemma Ver_5_3_11_1_ChainVerified(c: Crypto, doc: Doc, trust: Trust, now: int, q: Quote)
    ensures SevProven(c, doc, trust, now, q) ==> var (ask, ark) := AmdChain(trust, q.product).value; var vcek := ParseVcek(SevInputs(doc).value.0).value;
                                                                                                     ChainLinked(c, [vcek, ask, ark]) && XLinkOk(c, vcek, ask) && XLinkOk(c, ask, ark)
  {
    if SevProven(c, doc, trust, now, q) {
      var (ask, ark) := AmdChain(trust, q.product).value;
      var vcek := ParseVcek(SevInputs(doc).value.0).value;
      var chain := [vcek, ask, ark];
      assert ChainLinked(c, chain);
      assert XLinkOk(c, chain[0], chain[1]) && XLinkOk(c, chain[1], chain[2]);
    }
  }

  /** 5.3.12 "Every extension other than authorityKeyIdentifier MUST have an OID under 1.3.6.1.4.1.3704.1 from the table ... structVersion MUST equal the product line's layout ... .5 MUST be absent" */
  lemma Ver_5_3_12_VcekExtensions(exts: seq<Sigstore.Ext>, p: Product)
    ensures ReadVcekExts(exts, p).Ok? ==> (forall i :: 0 <= i < |exts| ==> exts[i].oid == OidAki || exts[i].oid in AmdOids)
                                          && Sigstore.FindExt(exts, AmdArc + "5").None? && ReqIntExt(exts, "1") == Ok(LayoutOf(p))
                                          && ReqIntExt(exts, "3.1").Ok? && ReqIntExt(exts, "3.2").Ok? && ReqIntExt(exts, "3.3").Ok? && ReqIntExt(exts, "3.8").Ok?
                                          && (p == Genoa ==> IntExt(exts, "3.4").Ok? && IntExt(exts, "3.4").value.Some? && IntExt(exts, "3.9") == Ok(None))
                                          && (p == Turin ==> IntExt(exts, "3.9").Ok? && IntExt(exts, "3.9").value.Some? && IntExt(exts, "3.4") == Ok(None))
                                          && |ReadVcekExts(exts, p).value.1| == (if p == Genoa then 64 else 8)
    ensures ReadVcekExts(exts, p).Err? ==> ReadVcekExts(exts, p).fault.code == QuoteCollateralInvalid
  {}

  /** 5.3.13.1 "The CRL DER MUST parse under 3.8.5 and verify against the ARK at now in every condition of 3.8.5 other than the window" */
  lemma Ver_5_3_13_1_CrlVerifies(c: Crypto, doc: Doc, trust: Trust, now: int, q: Quote)
    ensures SevProven(c, doc, trust, now, q) ==> var (ask, ark) := AmdChain(trust, q.product).value; var crl := ParseCrl(SevInputs(doc).value.2, QuoteCollateralInvalid).value;
                                                                                                     ParseCrl(SevInputs(doc).value.2, QuoteCollateralInvalid).Ok? && CrlIssuerOk(crl, ark, QuoteCollateralInvalid).Ok? && CrlSigned(c, crl, ark)
  {}

  /** 5.3.13.2 "now MUST lie inside [thisUpdate, nextUpdate]" */
  lemma Ver_5_3_13_2_CrlWindow(c: Crypto, doc: Doc, trust: Trust, now: int, q: Quote)
    ensures SevProven(c, doc, trust, now, q) ==> CrlWindow(ParseCrl(SevInputs(doc).value.2, QuoteCollateralInvalid).value, now)
  {}

  /** 5.3.14 "The ASK serial MUST NOT be revoked by the CRL" */
  lemma Ver_5_3_14_AskNotRevoked(c: Crypto, doc: Doc, trust: Trust, now: int, q: Quote)
    ensures SevProven(c, doc, trust, now, q) ==> !Revoked(ParseCrl(SevInputs(doc).value.2, QuoteCollateralInvalid).value, AmdChain(trust, q.product).value.0.serial)
  {}

  /** 5.3.15 "The report signature MUST verify under the VCEK key as ECDSA P-384 over H384(report[0x000 .. 0x2A0)) with r and s read as 72-byte little-endian integers, each non-zero and below the curve order" */
  lemma Ver_5_3_15_ReportSignature(c: Crypto, doc: Doc, trust: Trust, now: int, q: Quote)
    ensures SevProven(c, doc, trust, now, q) ==> var vcek := ParseVcek(SevInputs(doc).value.0).value;
                                                 0 < q.report.r < P384Order && 0 < q.report.s < P384Order && q.report.r == LE(doc.quote, 0x2A0, 72) && q.report.s == LE(doc.quote, 0x2E8, 72)
                                                 && c.EcdsaOk(vcek.spki.der, c.Sha384Of(doc.quote[.. 0x2A0]), EcdsaSigDer(q.report.r, q.report.s))
  {}

  /** 5.3.16 "The report's platform identity is the lowercase hex of CHIP_ID (128 characters); its measurement is MEASUREMENT" */
  lemma Ver_5_3_16_PlatformIdentity(q: Quote)
    requires |q.report.chipId| == 64
    ensures Identity(q) == EncodeHex(q.report.chipId) && |Identity(q)| == 128
  {}

  /** 5.3.17 "A 64-bit TCB value t decomposes, under layout 0, as blSPL = t[7:0], teeSPL = t[15:8], spl4 .. spl7, snpSPL = t[55:48], ucodeSPL = t[63:56]; under layout 1 as fmcSPL = t[7:0], blSPL, teeSPL, snpSPL = t[31:24], reserved t[55:32] which MUST be zero, ucodeSPL" */
  lemma Ver_5_3_17_TcbLayouts(t: nat, b: bytes)
    ensures Decompose(t, Genoa) == Some(Tcb(0, TcbByte(t, 0), TcbByte(t, 1), TcbByte(t, 6), TcbByte(t, 2), TcbByte(t, 3), TcbByte(t, 4), TcbByte(t, 5), TcbByte(t, 7)))
    ensures Decompose(t, Turin).Some? <==> TcbByte(t, 4) == 0 && TcbByte(t, 5) == 0 && TcbByte(t, 6) == 0
    ensures Decompose(t, Turin).Some? ==> Decompose(t, Turin).value == Tcb(TcbByte(t, 0), TcbByte(t, 1), TcbByte(t, 2), TcbByte(t, 3), 0, 0, 0, 0, TcbByte(t, 7))
    ensures CheckReport(b).Ok? ==> DecomposeAll(CheckReport(b).value.0, CheckReport(b).value.1) == Some(CheckReport(b).value.2)
  {}

  // ---------------------------------------------------------------------------
  // 5.4 TDX quote (the choices follow tinfoil-go, NOTES section 2)

  /** 5.4.1 "The document MUST carry an intel-pcs/v1 entry serving the CPU" */
  lemma Ver_5_4_1_PcsEntry(doc: Doc)
    ensures TdxInputs(doc).Ok? ==> FindEntry(doc.entries, "endorsement", "intel-pcs/v1", true).Some?
    ensures FindEntry(doc.entries, "endorsement", "intel-pcs/v1", true).None? ==> TdxInputs(doc).Err? && TdxInputs(doc).fault.code == QuoteCollateralMissing
  {}

  /** 5.4.2 "The quote MUST be at least 1020 (0x3FC) bytes. It is read little-endian" at the table's offsets */
  lemma Ver_5_4_2_QuoteLayout(b: bytes)
    ensures ParseTdxQuote(b).Ok? ==> |b| >= 0x3FC && ParseTdxQuote(b).value.qeVendorId == b[12 .. 28] && ParseTdxQuote(b).value.body == ReadTdBody(b)
                                     && var n := LE(b, 632, 4); n <= |b| - 636 && ParseTdxQuote(b).value.signature == b[636 .. 636 + n][0 .. 64]
    ensures |b| < 0x3FC ==> ParseTdxQuote(b).Err? && ParseTdxQuote(b).fault.code == QuoteInvalid
  {}

  /** 5.4.3.1 "version MUST be 4, attestation key type 2 (ECDSA P-256) and TEE type 0x00000081" */
  lemma Ver_5_4_3_1_HeaderVersion(b: bytes)
    ensures ParseTdxQuote(b).Ok? ==> LE(b, 0, 2) == 4 && LE(b, 2, 2) == 2 && LE(b, 4, 4) == 0x81
    ensures |b| >= 0x3FC && (LE(b, 0, 2) != 4 || LE(b, 2, 2) != 2 || LE(b, 4, 4) != 0x81) ==> ParseTdxQuote(b).Err? && ParseTdxQuote(b).fault.code == QuoteUnsupported
  {}

  /** 5.4.3.2 "Bytes 8..11 MUST be zero and every extra byte MUST be zero" */
  lemma Ver_5_4_3_2_ReservedAndExtraZero(b: bytes)
    ensures ParseTdxQuote(b).Ok? ==> IsZero(b, 8, 12) && IsZero(b, 636 + LE(b, 632, 4), |b|)
  {}

  /** 5.4.4 "TD report body, at offset 48 + the offsets below" */
  lemma Ver_5_4_4_BodyOffsets(b: bytes)
    requires |b| >= 632
    ensures ReadTdBody(b).teeTcbSvn == b[48 .. 64] && ReadTdBody(b).mrSeam == b[0x40 .. 0x70] && ReadTdBody(b).mrSignerSeam == b[0x70 .. 0xA0] && ReadTdBody(b).seamAttributes == b[0xA0 .. 0xA8]
            && ReadTdBody(b).tdAttributes == b[0xA8 .. 0xB0] && ReadTdBody(b).xfam == b[0xB0 .. 0xB8] && ReadTdBody(b).mrTd == b[0xB8 .. 0xE8] && ReadTdBody(b).mrConfigId == b[0xE8 .. 0x118]
            && ReadTdBody(b).mrOwner == b[0x118 .. 0x148] && ReadTdBody(b).mrOwnerConfig == b[0x148 .. 0x178]
            && ReadTdBody(b).rtmrs == [b[0x178 .. 0x1A8], b[0x1A8 .. 0x1D8], b[0x1D8 .. 0x208], b[0x208 .. 0x238]] && ReadTdBody(b).reportData == b[0x238 .. 0x278]
  {}

  /** 5.4.5 "64 bytes quote signature; 64 bytes attestation key; certification data type 6; size equal to the remaining length; 384 bytes QE report; 64 bytes QE report signature; authentication data size a; a bytes; type 5; size equal to the remaining length; the PCK chain bytes" */
  lemma Ver_5_4_5_SignatureData(b: bytes)
    ensures ParseTdxQuote(b).Ok? ==> var n := LE(b, 632, 4); var s := b[636 .. 636 + n]; var q := ParseTdxQuote(b).value;
                                                                                         |s| >= 584 && LE(s, 128, 2) == 6 && LE(s, 130, 4) == |s| - 134
                                                                                         && q.signature == s[0 .. 64] && q.attestationKey == s[64 .. 128] && q.qeReportBytes == s[134 .. 518] && q.qeReportSignature == s[518 .. 582]
                                                                                         && var a := LE(s, 582, 2); |s| >= 584 + a + 6 && q.qeAuthData == s[584 .. 584 + a] && LE(s, 584 + a, 2) == 5 && LE(s, 584 + a + 2, 4) == |s| - (584 + a + 6) && q.pckChain == s[584 + a + 6 ..]
  {}

  /** 5.4.6 "QE report: CPUSVN 16 at 0x000; MISCSELECT LE32 at 0x010; ATTRIBUTES 16 at 0x030; MRENCLAVE 32 at 0x040; MRSIGNER 32 at 0x080; ISVPRODID LE16 at 0x100; ISVSVN LE16 at 0x102; REPORTDATA 64 at 0x140" */
  lemma Ver_5_4_6_QeReportOffsets(b: bytes)
    requires |b| == 384
    ensures ReadQeReport(b) == QeReport(b[0 .. 16], b[0x10 .. 0x14], b[0x30 .. 0x40], b[0x40 .. 0x60], b[0x80 .. 0xA0], LE(b, 0x100, 2), LE(b, 0x102, 2), b[0x140 .. 0x180])
  {}

  /** 5.4.7.1 "The PCK chain bytes, after dropping one trailing NUL byte if present, MUST contain exactly three CERTIFICATE blocks" */
  lemma Ver_5_4_7_1_ThreeBlocks(chain: bytes)
    ensures PckChain(chain).Ok? ==> PemBlocks(TrimNul(chain)).Some? && |PemBlocks(TrimNul(chain)).value| == 3
    ensures PemBlocks(TrimNul(chain)).None? || |PemBlocks(TrimNul(chain)).value| != 3 ==> PckChain(chain).Err? && PckChain(chain).fault.code == QuoteInvalid
  {}

  /** 5.4.7.2 "Each MUST parse (3.8.4) with signatureAlgorithm ecdsa-with-SHA256 and subject CN respectively Intel SGX PCK Certificate, Intel SGX PCK Platform CA, Intel SGX Root CA" (or the Processor CA, as Go) */
  lemma Ver_5_4_7_2_IntelCertificates(chain: bytes)
    ensures PckChain(chain).Ok? ==> var (leaf, ca, root) := PckChain(chain).value;
                                    leaf.alg == XEcdsa256 && ca.alg == XEcdsa256 && root.alg == XEcdsa256
                                    && SubjectCn(leaf) == CnPck && (SubjectCn(ca) == CnPlatformCa || SubjectCn(ca) == CnProcessorCa) && SubjectCn(root) == CnIntelRoot
  {}

  /** 5.4.8.1 "Chain verification (3.8.4) of [leaf, PCK CA, root] against the Intel root (4.3) at now MUST succeed" */
  lemma Ver_5_4_8_1_ChainVerified(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures TdxProven(c, doc, trust, now, t) ==> var (leaf, ca, root) := PckChain(t.quote.pckChain).value;
                                                 ChainOk(c, [leaf, ca, root], IntelRoot(trust).value, now) && XLinkOk(c, leaf, ca) && XLinkOk(c, ca, root)
  {
    if TdxProven(c, doc, trust, now, t) {
      var (leaf, ca, root) := PckChain(t.quote.pckChain).value;
      var chain := [leaf, ca, root];
      assert ChainLinked(c, chain);
      assert XLinkOk(c, chain[0], chain[1]) && XLinkOk(c, chain[1], chain[2]);
    }
  }

  /** 5.4.8.2 "When the only failing condition is a validity period the code is QUOTE_COLLATERAL_EXPIRED" */
  lemma Ver_5_4_8_2_ExpiredChain(c: Crypto, chain: seq<XCert>, anchor: XCert, t: int)
    ensures ChainShape(chain, anchor, QuoteChainInvalid).Ok? && ChainLinked(c, chain) && !ChainWindows(chain, t) ==> !ChainOk(c, chain, anchor, t)
  {}

  /** 5.4.8.3 "The leaf's keyUsage, when present, MUST include digitalSignature or nonRepudiation" */
  lemma Ver_5_4_8_3_LeafKeyUsage(leaf: XCert, code: VerCode)
    ensures SigningUsage(leaf, code).Ok? ==> KeyUsageByte(leaf.exts, code).Ok? && (KeyUsageByte(leaf.exts, code).value.Some? ==> KeyUsageByte(leaf.exts, code).value.value / 64 % 4 != 0)
    ensures SigningUsage(leaf, code).Err? ==> SigningUsage(leaf, code).fault.code == code
  {}

  /** 5.4.9 "PPID is an OCTET STRING of 16 bytes; PCEID 2 bytes; FMSPC 6 bytes; TCB a SEQUENCE of exactly 18 pairs with no repeats: sixteen components 0..255, PCESVN 0..65535, CPUSVN 16 bytes; the platform identity is the lowercase hex of PPID" */
  lemma Ver_5_4_9_PckExtensions(leaf: XCert, c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures ReadPckExts(leaf).Ok? ==> var e := ReadPckExts(leaf).value; |e.ppid| == 16 && |e.pceid| == 2 && |e.fmspc| == 6 && |e.cpu| == 16 && e.pcesvn <= 65535 && |e.cpusvn| == 16 && Sigstore.FindExt(leaf.exts, SgxArc).Some?
    ensures ReadPckExts(leaf).Err? ==> ReadPckExts(leaf).fault.code == QuoteCollateralInvalid
    ensures TdxProven(c, doc, trust, now, t) ==> t.identity == EncodeHex(ReadPckExts(PckChain(t.quote.pckChain).value.0).value.ppid) && |t.identity| == 32
  {}

  /** 5.4.10 "The collateral key of a URL is the URL with the query parameter tcbEvaluationDataNumber removed, the remaining parameters sorted by name, and the whole string lowercased; a later response for the same key replacing an earlier one" */
  lemma Ver_5_4_10_CollateralKey(rs: seq<Response>, url: string)
    ensures IndexOf(url, '?').None? ==> CollateralKey(url) == (Sigstore.Lower(url), multiset{})
    ensures KeptParams(["tcbEvaluationDataNumber=18"]) == []
    ensures Lookup(rs, url).Some? ==> CollateralKey(Lookup(rs, url).value.url) == CollateralKey(url) && Lookup(rs, url).value in rs
    ensures |rs| > 0 && CollateralKey(rs[|rs| - 1].url) == CollateralKey(url) ==> Lookup(rs, url) == Some(rs[|rs| - 1])
  {
    if |rs| > 0 && CollateralKey(rs[|rs| - 1].url) != CollateralKey(url) { Ver_5_4_10_CollateralKey(rs[..|rs| - 1], url); }
  }

  /** 5.4.11 "exactly one header named ... (names compared case-insensitively; a name present more than once, more than one value, or an empty value is a violation), whose value is URL-percent-decoded PEM text of exactly two CERTIFICATE blocks" */
  lemma Ver_5_4_11_IssuerChains(resp: Response, name: string, cn: Option<string>)
    ensures HeaderValue(resp.headers, name).Ok? ==> |HeaderValues(resp.headers, name)| == 1 && |HeaderValues(resp.headers, name)[0]| == 1 && HeaderValues(resp.headers, name)[0][0] != ""
    ensures IssuerChain(resp, name, cn).Ok? ==> HeaderValue(resp.headers, name).Ok? && PercentDecode(HeaderValue(resp.headers, name).value).Ok?
                                                && var blocks := PemBlocks(PercentDecode(HeaderValue(resp.headers, name).value).value); blocks.Some? && |blocks.value| == 2
                                                                                                                                        && (cn.Some? ==> SubjectCn(IssuerChain(resp, name, cn).value.0) == cn.value && SubjectCn(IssuerChain(resp, name, cn).value.1) == CnIntelRoot)
    ensures IssuerChain(resp, name, cn).Err? ==> IssuerChain(resp, name, cn).fault.code == QuoteCollateralInvalid
  {}

  /** 5.4.12.1 "Both CRL bodies MUST parse under 3.8.5; the root CA CRL MUST verify against the Intel root and the PCK CRL against the PCK CA in every condition of 3.8.5 other than the window" */
  lemma Ver_5_4_12_1_CrlsVerify(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures TdxProven(c, doc, trust, now, t) ==> var (leaf, ca, root) := PckChain(t.quote.pckChain).value; var anchor := IntelRoot(trust).value;
                                                                                                           var coll := Collateral(TdxInputs(doc).value, ReadPckExts(leaf).value.fmspc, CaName(ca), Cdps(anchor)).value;
                                                                                                           CrlIssuerOk(coll.rootCrl, anchor, QuoteCollateralInvalid).Ok? && CrlSigned(c, coll.rootCrl, anchor) && CrlIssuerOk(coll.pckCrl, ca, QuoteCollateralInvalid).Ok? && CrlSigned(c, coll.pckCrl, ca)
  {}

  /** 5.4.12.2 "now MUST lie inside each CRL's [thisUpdate, nextUpdate]" */
  lemma Ver_5_4_12_2_CrlWindows(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures TdxProven(c, doc, trust, now, t) ==> var (leaf, ca, root) := PckChain(t.quote.pckChain).value; var anchor := IntelRoot(trust).value;
                                                                                                           var coll := Collateral(TdxInputs(doc).value, ReadPckExts(leaf).value.fmspc, CaName(ca), Cdps(anchor)).value;
                                                                                                           CrlWindow(coll.rootCrl, now) && CrlWindow(coll.pckCrl, now)
  {}

  /** 5.4.12.3 "The PCK CA's serial MUST NOT be revoked by the root CA CRL and the leaf's serial MUST NOT be revoked by the PCK CRL" */
  lemma Ver_5_4_12_3_NotRevoked(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures TdxProven(c, doc, trust, now, t) ==> var (leaf, ca, root) := PckChain(t.quote.pckChain).value; var anchor := IntelRoot(trust).value;
                                                                                                           var coll := Collateral(TdxInputs(doc).value, ReadPckExts(leaf).value.fmspc, CaName(ca), Cdps(anchor)).value;
                                                                                                           !Revoked(coll.rootCrl, ca.serial) && !Revoked(coll.pckCrl, leaf.serial)
  {}

  /** 5.4.13.1 "A statement response body MUST parse under 3.1 as an object with exactly two members, tcbInfo or enclaveIdentity and signature, the latter hex of either case of 64 bytes. The signed bytes are the exact bytes of the statement member's value" */
  lemma Ver_5_4_13_1_StatementBody(body: bytes, member: string)
    ensures StatementParts(body, member).Ok? ==> var ms := ParseObj(body, QuoteCollateralInvalid, member + " response").value; |ms| == 2 && Has(ms, member) && Has(ms, "signature") && |StatementParts(body, member).value.2| == 64
                                                                                                                               && Der.AsciiString(body).Some? && MemberSpan(Der.AsciiString(body).value, member).Some?
                                                                                                                               && var (i, j) := MemberSpan(Der.AsciiString(body).value, member).value; StatementParts(body, member).value.1 == AsciiBytes(Der.AsciiString(body).value[i .. j])
    ensures StatementParts(body, member).Err? ==> StatementParts(body, member).fault.code == QuoteCollateralInvalid
  {}

  /** 5.4.13.2 "For each statement, chain verification (3.8.4) of [signing, root] against the Intel root at now MUST succeed; the signing certificate's keyUsage, when present, MUST include digitalSignature or nonRepudiation" */
  lemma Ver_5_4_13_2_StatementChains(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures TdxProven(c, doc, trust, now, t) ==> var (leaf, ca, root) := PckChain(t.quote.pckChain).value; var anchor := IntelRoot(trust).value;
                                                                                                           var coll := Collateral(TdxInputs(doc).value, ReadPckExts(leaf).value.fmspc, CaName(ca), Cdps(anchor)).value;
                                                                                                           ChainOk(c, [coll.tcbChain.0, coll.tcbChain.1], anchor, now) && ChainOk(c, [coll.qeChain.0, coll.qeChain.1], anchor, now)
                                                                                                           && coll.tcbChain.1.der == anchor.der && coll.qeChain.1.der == anchor.der
  {
    if TdxProven(c, doc, trust, now, t) {
      var (leaf, ca, root) := PckChain(t.quote.pckChain).value;
      var anchor := IntelRoot(trust).value;
      var coll := Collateral(TdxInputs(doc).value, ReadPckExts(leaf).value.fmspc, CaName(ca), Cdps(anchor)).value;
      assert ChainShape([coll.tcbChain.0, coll.tcbChain.1], anchor, QuoteChainInvalid).Ok?;
      assert ChainShape([coll.qeChain.0, coll.qeChain.1], anchor, QuoteChainInvalid).Ok?;
    }
  }

  /** 5.4.13.3 "When the only failing condition of 5.4.13.2's chain verification is a validity period the code is QUOTE_COLLATERAL_EXPIRED" */
  lemma Ver_5_4_13_3_ExpiredStatementChain(c: Crypto, chain: seq<XCert>, anchor: XCert, t: int)
    ensures ChainShape(chain, anchor, QuoteChainInvalid).Ok? && ChainLinked(c, chain) && !ChainWindows(chain, t) ==> !ChainOk(c, chain, anchor, t)
  {}

  /** 5.4.13.4 "The signing certificate's serial MUST NOT be revoked by the root CA CRL" */
  lemma Ver_5_4_13_4_SigningNotRevoked(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures TdxProven(c, doc, trust, now, t) ==> var (leaf, ca, root) := PckChain(t.quote.pckChain).value; var anchor := IntelRoot(trust).value;
                                                                                                           var coll := Collateral(TdxInputs(doc).value, ReadPckExts(leaf).value.fmspc, CaName(ca), Cdps(anchor)).value;
                                                                                                           !Revoked(coll.rootCrl, coll.tcbChain.0.serial) && !Revoked(coll.rootCrl, coll.qeChain.0.serial)
  {}

  /** 5.4.13.5 "The signature, as raw r || s, MUST verify under the signing certificate's key as ECDSA P-256 over H(signed bytes)" */
  lemma Ver_5_4_13_5_StatementSignatures(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures TdxProven(c, doc, trust, now, t) ==> var (leaf, ca, root) := PckChain(t.quote.pckChain).value; var anchor := IntelRoot(trust).value;
                                                                                                           var coll := Collateral(TdxInputs(doc).value, ReadPckExts(leaf).value.fmspc, CaName(ca), Cdps(anchor)).value; var st := Statements(coll).value;
                                                                                                                                                                                                                        RawSig(st.tcbSig).Some? && c.EcdsaOk(coll.tcbChain.0.spki.der, c.Sha256Of(st.tcbSigned), RawSig(st.tcbSig).value)
                                                                                                                                                                                                                        && RawSig(st.qeSig).Some? && c.EcdsaOk(coll.qeChain.0.spki.der, c.Sha256Of(st.qeSigned), RawSig(st.qeSig).value)
  {}

  /** 5.4.14 "id MUST equal TDX; version 3; issueDate and nextUpdate RFC 3339 instants; fmspc and pceId hex of 6 and 2 bytes; tcbType MUST be 0 when present; tdxModule mrsigner hex(48), attributes and attributesMask hex(8); tcbLevels a non-empty array; every tcbStatus one of the seven" */
  lemma Ver_5_4_14_TcbInfo(ms: Members)
    ensures ParseTcbInfo(ms).Ok? ==> var info := ParseTcbInfo(ms).value;
                                     Str(ms, "id", QuoteCollateralInvalid) == Ok("TDX") && IntIn(ms, "version", 3, 3, QuoteCollateralInvalid).Ok?
                                     && HexAny(info.fmspc, 6, "fmspc").Ok? && HexAny(info.pceId, 2, "pceId").Ok? && OptIntIn(ms, "tcbType", 0, 0, QuoteCollateralInvalid).Ok?
                                     && |info.moduleMrsigner| == 48 && |info.moduleAttributes| == 8 && |info.moduleMask| == 8 && |info.levels| > 0
                                     && (forall i :: 0 <= i < |info.levels| ==> info.levels[i].status in TcbStatuses)
    ensures ParseTcbInfo(ms).Err? ==> ParseTcbInfo(ms).fault.code == QuoteCollateralInvalid
  {
    if ParseTcbInfo(ms).Ok? {
      var lvls := ReqArr(ms, "tcbLevels", QuoteCollateralInvalid).value;
      var each := seq(|lvls|, i requires 0 <= i < |lvls| => ParseTcbLevel(lvls[i]));
      var levels := Collect(each).value;
      forall i | 0 <= i < |levels| ensures levels[i].status in TcbStatuses { assert each[i] == Ok(levels[i]); }
    }
  }

  /** 5.4.15 "id MUST equal TD_QE; version 2; miscselect and miscselectMask hex of 4 bytes; attributes and attributesMask hex of 16 bytes; mrsigner hex of 32 bytes; isvprodid 0..65535; tcbLevels a non-empty array with tcbStatus as 5.4.14" */
  lemma Ver_5_4_15_QeIdentity(ms: Members)
    ensures ParseQeIdentity(ms).Ok? ==> var id := ParseQeIdentity(ms).value;
                                        Str(ms, "id", QuoteCollateralInvalid) == Ok("TD_QE") && IntIn(ms, "version", 2, 2, QuoteCollateralInvalid).Ok?
                                        && |id.miscselect| == 4 && |id.miscselectMask| == 4 && |id.attributes| == 16 && |id.attributesMask| == 16 && |id.mrsigner| == 32 && id.isvprodid <= 65535 && |id.levels| > 0
                                        && (forall i :: 0 <= i < |id.levels| ==> id.levels[i].status in TcbStatuses)
    ensures ParseQeIdentity(ms).Err? ==> ParseQeIdentity(ms).fault.code == QuoteCollateralInvalid
  {
    if ParseQeIdentity(ms).Ok? {
      var lvls := ReqArr(ms, "tcbLevels", QuoteCollateralInvalid).value;
      var each := seq(|lvls|, i requires 0 <= i < |lvls| => ParseIsvLevel(lvls[i]));
      var levels := Collect(each).value;
      forall i | 0 <= i < |levels| ensures levels[i].status in TcbStatuses { assert each[i] == Ok(levels[i]); }
    }
  }

  /** 5.4.17 "For each statement now MUST lie inside [issueDate, nextUpdate]" */
  lemma Ver_5_4_17_StatementWindows(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures TdxProven(c, doc, trust, now, t) ==> var (leaf, ca, root) := PckChain(t.quote.pckChain).value; var anchor := IntelRoot(trust).value;
                                                                                                           var st := Statements(Collateral(TdxInputs(doc).value, ReadPckExts(leaf).value.fmspc, CaName(ca), Cdps(anchor)).value).value;
                                                                                                           st.tcb.issue.sec <= now <= st.tcb.next.sec && st.qe.issue.sec <= now <= st.qe.next.sec
  {}

  /** 5.4.18 "The QE report signature MUST verify under the PCK leaf's key over H(QE report bytes). The QE report's REPORTDATA MUST equal H(attestation key || QE authentication data) || zeros(32). The quote signature MUST verify under the attestation key over H(quote[0 .. 632))" */
  lemma Ver_5_4_18_Signatures(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures TdxProven(c, doc, trust, now, t) ==> var leaf := PckChain(t.quote.pckChain).value.0;
                                                 RawSig(t.quote.qeReportSignature).Some? && c.EcdsaOk(leaf.spki.der, c.Sha256Of(t.quote.qeReportBytes), RawSig(t.quote.qeReportSignature).value)
                                                 && t.quote.qeReport.reportData == c.Sha256Of(t.quote.attestationKey + t.quote.qeAuthData) + Zeros(32)
                                                 && RawSig(t.quote.signature).Some? && c.EcdsaOk(P256Spki(t.quote.attestationKey), c.Sha256Of(doc.quote[.. 632]), RawSig(t.quote.signature).value)
    ensures RawSig(t.quote.signature).Some? ==> 0 < Der.BE(t.quote.signature, 0, 32) < P256Order && 0 < Der.BE(t.quote.signature, 32, 32) < P256Order
  {}

  /** 5.4.19 "the PCK FMSPC bytes MUST equal the decoded tcbInfo.fmspc and PCEID likewise pceId; MRSIGNERSEAM MUST equal tdxModule.mrsigner and SEAMATTRIBUTES AND attributesMask MUST equal tdxModule.attributes" (FMSPC and PCEID as lowercase hex against the text, Go) */
  lemma Ver_5_4_19_BodyAgainstTcbInfo(body: TdBody, ext: PckExt, info: TcbInfo)
    ensures CheckTdBody(body, ext, info).Ok? ==> EncodeHex(ext.fmspc) == info.fmspc && EncodeHex(ext.pceid) == info.pceId && body.mrSignerSeam == info.moduleMrsigner
                                                 && |body.seamAttributes| == |info.moduleMask| && AndBytes(body.seamAttributes, info.moduleMask) == info.moduleAttributes
    ensures CheckTdBody(body, ext, info).Err? ==> CheckTdBody(body, ext, info).fault.code == QuoteTcbStatus
  {}

  /** 5.4.20 "A level matches when sgxtcbcomponents has 16 elements and cpu[i] >= svn[i]; pce >= pcesvn; tdxtcbcomponents has 16 elements and tee[i] >= svn[i] for every i >= from, from 2 when tee[1] > 0 and 0 otherwise. The platform level is the first matching element; when tee[1] > 0 the module identity ... MUST exist; the module level is the first of its tcbLevels with isvsvn <= tee[0]" (matched by id and isvsvn alone, Go) */
  lemma Ver_5_4_20_TcbLevel(l: TcbLevel, cpu: seq<nat>, pce: nat, tee: bytes, levels: seq<TcbLevel>, info: TcbInfo)
    ensures LevelMatches(l, cpu, pce, tee) <==> |cpu| == 16 && |tee| == 16 && |l.sgx| == 16 && |l.tdx| == 16 && (forall i :: 0 <= i < 16 ==> cpu[i] >= l.sgx[i]) && pce >= l.pcesvn
                                                && (forall i :: (if tee[1] > 0 then 2 else 0) <= i < 16 ==> tee[i] as nat >= l.tdx[i])
    ensures PlatformLevel(levels, cpu, pce, tee).Some? ==> LevelMatches(PlatformLevel(levels, cpu, pce, tee).value, cpu, pce, tee)
    ensures |levels| > 0 && LevelMatches(levels[0], cpu, pce, tee) ==> PlatformLevel(levels, cpu, pce, tee) == Some(levels[0])
    ensures |tee| == 16 && tee[1] > 0 && CheckModule(info, tee).Ok? ==> ModuleOf(info.modules, "TDX_" + EncodeHex([tee[1]])).Some? && IsvLevelOf(ModuleOf(info.modules, "TDX_" + EncodeHex([tee[1]])).value.levels, tee[0] as nat).Some?
    ensures |tee| == 16 && tee[1] == 0 ==> CheckModule(info, tee).Ok?
  {
    if |levels| > 0 && !LevelMatches(levels[0], cpu, pce, tee) { Ver_5_4_20_TcbLevel(l, cpu, pce, tee, levels[1..], info); }
  }

  /** 5.4.21 "The platform level's tcbStatus MUST equal UpToDate, and so MUST the module level's when one applies" */
  lemma Ver_5_4_21_UpToDate(body: TdBody, ext: PckExt, info: TcbInfo)
    ensures CheckTdBody(body, ext, info).Ok? ==> PlatformLevel(info.levels, ext.cpu, ext.pcesvn, body.teeTcbSvn).Some? && PlatformLevel(info.levels, ext.cpu, ext.pcesvn, body.teeTcbSvn).value.status == "UpToDate"
                                                 && (body.teeTcbSvn[1] > 0 ==> var m := ModuleOf(info.modules, ModuleId(body.teeTcbSvn)); m.Some? && IsvLevelOf(m.value.levels, body.teeTcbSvn[0] as nat).Some? && IsvLevelOf(m.value.levels, body.teeTcbSvn[0] as nat).value.status == "UpToDate")
  {}

  /** 5.4.22 "MISCSELECT AND miscselectMask MUST equal miscselect; ATTRIBUTES AND attributesMask MUST equal attributes; MRSIGNER MUST equal mrsigner; ISVPRODID MUST equal isvprodid; the QE level is the first element of tcbLevels with isvsvn <= ISVSVN, which MUST exist and whose tcbStatus MUST equal UpToDate" */
  lemma Ver_5_4_22_QeReport(qe: QeReport, id: QeIdentity)
    ensures CheckQeReport(qe, id).Ok? ==> |qe.miscSelect| == |id.miscselectMask| && AndBytes(qe.miscSelect, id.miscselectMask) == id.miscselect
                                          && |qe.attributes| == |id.attributesMask| && AndBytes(qe.attributes, id.attributesMask) == id.attributes
                                          && qe.mrSigner == id.mrsigner && qe.isvProdId == id.isvprodid
                                          && IsvLevelOf(id.levels, qe.isvSvn).Some? && IsvLevelOf(id.levels, qe.isvSvn).value.status == "UpToDate"
    ensures CheckQeReport(qe, id).Err? ==> CheckQeReport(qe, id).fault.code == QuoteTcbStatus
  {}

  /** 5.4.23 "The quote's evaluation number is min(tcbInfo.tcbEvaluationDataNumber, enclaveIdentity.tcbEvaluationDataNumber)" */
  lemma Ver_5_4_23_EvaluationNumber(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures TdxProven(c, doc, trust, now, t) ==> var (leaf, ca, root) := PckChain(t.quote.pckChain).value; var anchor := IntelRoot(trust).value;
                                                                                                           var st := Statements(Collateral(TdxInputs(doc).value, ReadPckExts(leaf).value.fmspc, CaName(ca), Cdps(anchor)).value).value;
                                                                                                           t.evalNumber == Min(st.tcb.evalNumber, st.qe.evalNumber)
  {}

  /** 5.4.24 "On passing 5.4 the quote is authenticated: platform tdx, identity 5.4.9, measurement { MRTD, RTMR0, RTMR1, RTMR2, RTMR3 }" */
  lemma Ver_5_4_24_Authenticated(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    ensures TdxProven(c, doc, trust, now, t) ==> doc.cpuFormat == TdxFormat && Registers(t.quote) == [t.quote.body.mrTd] + t.quote.body.rtmrs && |Registers(t.quote)| == 5
  {}

  // ---------------------------------------------------------------------------
  // 5.5 Policy assembly and validation

  /** 5.5.2.1 "The platform identity MUST be a key of the artifact's machines" */
  lemma Ver_5_5_2_1_MachineLookup(e: Endorsements, q: Quote, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes)
    ensures AssembleSev(e, q, code, pinned, pinnedTdx, rd).Ok? ==> Assoc(e.machines, Identity(q)).Some?
    ensures Assoc(e.machines, Identity(q)).None? ==> AssembleSev(e, q, code, pinned, pinnedTdx, rd).Err? && AssembleSev(e, q, code, pinned, pinnedTdx, rd).fault.code == PolicyNotEndorsed
  {}

  /** 5.5.2.2 "The named policy's platform MUST equal the quote's platform. The policy is that entry's sev_snp or tdx block" */
  lemma Ver_5_5_2_2_PlatformMatches(e: Endorsements, q: Quote, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes)
    ensures AssembleSev(e, q, code, pinned, pinnedTdx, rd).Ok? ==> Assoc(e.policies, Assoc(e.machines, Identity(q)).value) == Some(SevBlock(AssembleSev(e, q, code, pinned, pinnedTdx, rd).value.sev))
  {}

  /** 5.5.3 "For a Genoa quote the policy MUST have no fmc_spl in either TCB and iommu_write_safe false; for a Turin quote both fmc_spl MUST be present and iommu_write_safe MUST be true; in both TCBs every level other than ucode_spl MUST be at most 127" */
  lemma Ver_5_5_3_ProductRules(sev: SevPolicy, p: Product)
    ensures CheckProductRules(sev, p).Ok? && p == Genoa ==> sev.minTcb.fmc.None? && sev.minLaunchTcb.fmc.None? && !sev.platformInfo.iommuWriteSafe
    ensures CheckProductRules(sev, p).Ok? && p == Turin ==> sev.minTcb.fmc.Some? && sev.minLaunchTcb.fmc.Some? && sev.platformInfo.iommuWriteSafe
    ensures CheckProductRules(sev, p).Ok? ==> TcbSpecBounded(sev.minTcb) && TcbSpecBounded(sev.minLaunchTcb)
    ensures CheckProductRules(sev, p).Err? ==> CheckProductRules(sev, p).fault.code == PolicyUnresolved
  {}

  /** 5.5.5 "Code measurement. Release profile: 5.2.11 (SEV-SNP: launch) ... Each register string decodes to 48 bytes" */
  lemma Ver_5_5_5_CodeMeasurement(e: Endorsements, q: Quote, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes, st: Statement)
    ensures AssembleSev(e, q, code, pinned, pinnedTdx, rd).Ok? ==> AssembleSev(e, q, code, pinned, pinnedTdx, rd).value.launch == code.launch
    ensures ParseCodePredicate(st).Ok? ==> |ParseCodePredicate(st).value.launch| == 48
  {}

  /** 5.5.6 "When pinned registers are given their platform MUST equal the quote's (POLICY_PIN_CONFLICT); for each pinned register: when the code measurement fixes it the two MUST be equal (POLICY_PIN_CONFLICT)" */
  lemma Ver_5_5_6_Pins(e: Endorsements, q: Quote, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes)
    ensures AssembleSev(e, q, code, pinned, pinnedTdx, rd).Ok? && pinned.Some? ==> pinned.value == code.launch
    ensures AssembleSev(e, q, code, pinned, pinnedTdx, rd).Ok? ==> !AnyPin(pinnedTdx)
    ensures SevPolicyOf(e, q).Ok? && AnyPin(pinnedTdx) ==> AssembleSev(e, q, code, pinned, pinnedTdx, rd).Err? && AssembleSev(e, q, code, pinned, pinnedTdx, rd).fault.code == PolicyPinConflict
    ensures SevPolicyOf(e, q).Ok? && !AnyPin(pinnedTdx) && pinned.Some? && pinned.value != code.launch ==> AssembleSev(e, q, code, pinned, pinnedTdx, rd).Err? && AssembleSev(e, q, code, pinned, pinnedTdx, rd).fault.code == PolicyPinConflict
  {}

  /** 5.5.6 (config profile) "when the code measurement fixes it the two MUST be equal": the runtime fixes every register */
  lemma Ver_5_5_6_ConfigPins(e: Endorsements, q: Quote, launch: bytes, digest: bytes, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes, t: TdxAuth, regs: seq<bytes>)
    requires |regs| == 5
    ensures AssembleSevConfig(e, q, launch, digest, pinned, pinnedTdx, rd).Ok? ==> (pinned.Some? ==> pinned.value == launch) && !AnyPin(pinnedTdx)
    ensures AssembleTdxConfig(e, t, regs, digest, pinned, pinnedTdx, rd).Ok? ==> pinned.None? && forall i :: 0 <= i < 5 ==> PinAgrees(pinnedTdx, i, regs[i])
    ensures TdxPolicyOf(e, t, pinned).Ok? && !(forall i :: 0 <= i < 5 ==> PinAgrees(pinnedTdx, i, regs[i]))
            ==> AssembleTdxConfig(e, t, regs, digest, pinned, pinnedTdx, rd).Err? && AssembleTdxConfig(e, t, regs, digest, pinned, pinnedTdx, rd).fault.code == PolicyPinConflict
  {}

  /** 5.5.8 "Release profile: the SEV-SNP expected HOST_DATA is the policy's host_data" */
  lemma Ver_5_5_8_HostData(e: Endorsements, q: Quote, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes)
    ensures AssembleSev(e, q, code, pinned, pinnedTdx, rd).Ok? ==> AssembleSev(e, q, code, pinned, pinnedTdx, rd).value.hostData == AssembleSev(e, q, code, pinned, pinnedTdx, rd).value.sev.hostData
  {}

  /** 5.5.9 "Every register of the platform (SEV-SNP: launch) MUST now be fixed; the result is the expected measurement" */
  lemma Ver_5_5_9_Completeness(e: Endorsements, q: Quote, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes)
    requires |code.launch| == 48
    ensures AssembleSev(e, q, code, pinned, pinnedTdx, rd).Ok? ==> |AssembleSev(e, q, code, pinned, pinnedTdx, rd).value.launch| == 48
  {}

  /** 5.5.10 "The expected REPORT_DATA is 5.1.5. Assembly uses the quote authenticated from this document's own cpu_evidence" */
  lemma Ver_5_5_10_ExpectedReportData(e: Endorsements, q: Quote, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes)
    ensures AssembleSev(e, q, code, pinned, pinnedTdx, rd).Ok? ==> AssembleSev(e, q, code, pinned, pinnedTdx, rd).value.reportData == rd
  {}

  /** 5.5.12 "GUEST_SVN MUST be >= minimum_guest_svn" */
  lemma Ver_5_5_12_GuestSvn(q: Quote, e: Expected)
    ensures ValidateSev(q, e).Ok? ==> q.report.guestSvn >= e.sev.minGuestSvn
  {}

  /** 5.5.13.1 "(ABI_MAJOR << 8) | ABI_MINOR of POLICY MUST be >= the same of minimum_abi_version" */
  lemma Ver_5_5_13_1_AbiVersion(q: Quote, e: Expected)
    ensures ValidateSev(q, e).Ok? ==> Bits(q.report.policy, 0, 15) >= e.sev.minAbi
  {}

  /** 5.5.13.2 "The bits SMT, MIGRATE_MA, DEBUG, SINGLE_SOCKET, CXL_ALLOW, MEM_AES_256_XTS, RAPL_DIS, CIPHERTEXT_HIDING_DRAM, PAGE_SWAP_DISABLE MUST each equal the corresponding guest_policy member" */
  lemma Ver_5_5_13_2_GuestPolicyBits(q: Quote, e: Expected)
    ensures ValidateSev(q, e).Ok? ==> GuestPolicyOf(q.report.policy) == e.sev.guestPolicy
    ensures forall p: nat :: GuestPolicyOf(p) == GuestPolicy(Bit(p, 19), Bit(p, 16), Bit(p, 18), Bit(p, 20), Bit(p, 21), Bit(p, 22), Bit(p, 23), Bit(p, 24), Bit(p, 25))
  {}

  /** 5.5.14 "REPORT_DATA MUST equal the expected REPORT_DATA" */
  lemma Ver_5_5_14_ReportData(q: Quote, e: Expected)
    ensures ValidateSev(q, e).Ok? ==> q.report.reportData == e.reportData
  {}

  /** 5.5.15 "HOST_DATA, FAMILY_ID and IMAGE_ID MUST equal the expected HOST_DATA, family_id and image_id" */
  lemma Ver_5_5_15_HostDataAndIds(q: Quote, e: Expected)
    ensures ValidateSev(q, e).Ok? ==> q.report.hostData == e.hostData && q.report.familyId == e.sev.familyId && q.report.imageId == e.sev.imageId
  {}

  /** 5.5.16 "MEASUREMENT MUST equal the expected launch" */
  lemma Ver_5_5_16_Measurement(q: Quote, e: Expected)
    ensures ValidateSev(q, e).Ok? ==> q.report.measurement == e.launch
  {}

  /** 5.5.17 "if permit_provisional_firmware is false, COMMITTED_TCB == CURRENT_TCB; otherwise COMMITTED_TCB <= CURRENT_TCB and minimum_tcb <= COMMITTED_TCB; minimum_launch_tcb <= LAUNCH_TCB; REPORTED_TCB == cert; cert <= CURRENT_TCB; minimum_tcb <= REPORTED_TCB" */
  lemma Ver_5_5_17_TcbFloors(sev: SevPolicy, t: Tcbs, cert: Tcb, rp: Report, q: Quote, e: Expected)
    ensures CheckTcb(sev, t, cert, rp).Ok? ==> (!sev.permitProvisional ==> rp.committedTcb == rp.currentTcb)
                                               && (sev.permitProvisional ==> TcbLeq(t.committed, t.current) && TcbLeq(SpecTcb(sev.minTcb), t.committed))
                                               && TcbLeq(SpecTcb(sev.minLaunchTcb), t.launch) && t.reported == cert && TcbLeq(cert, t.current) && TcbLeq(SpecTcb(sev.minTcb), t.reported)
    ensures ValidateSev(q, e).Ok? ==> CheckTcb(e.sev, q.tcbs, q.vcekTcb, q.report).Ok?
  {}

  /** 5.5.18 "CURRENT_BUILD >= minimum_build; (CURRENT_MAJOR << 8) | CURRENT_MINOR >= the same of minimum_api_version. If permit_provisional_firmware is false: COMMITTED_BUILD == CURRENT_BUILD and the committed version equals the current" */
  lemma Ver_5_5_18_Versions(sev: SevPolicy, rp: Report, q: Quote, e: Expected)
    ensures CheckVersions(sev, rp).Ok? ==> rp.currentBuild >= sev.minBuild && rp.currentMajor * 256 + rp.currentMinor >= sev.minApi
                                           && (!sev.permitProvisional ==> rp.committedBuild == rp.currentBuild && rp.committedMajor * 256 + rp.committedMinor == rp.currentMajor * 256 + rp.currentMinor)
                                           && (sev.permitProvisional ==> rp.committedBuild <= rp.currentBuild && rp.committedBuild >= sev.minBuild && rp.committedMajor * 256 + rp.committedMinor >= sev.minApi)
    ensures ValidateSev(q, e).Ok? ==> CheckVersions(e.sev, q.report).Ok?
  {}

  /** 5.5.19 "PLATFORM_INFO bits 0..7 MUST each equal the corresponding platform_info member, and bits 63:8 MUST be zero" */
  lemma Ver_5_5_19_PlatformInfo(q: Quote, e: Expected)
    ensures ValidateSev(q, e).Ok? ==> CheckPlatformInfo(e.sev, q.report).Ok? && PlatformInfoOf(q.report.platformInfo) == e.sev.platformInfo && q.report.platformInfo < 256
  {}

  /** 5.5.20 "LAUNCH_MIT_VECTOR AND minimum_launch_mitigation_vector MUST equal minimum_launch_mitigation_vector, and likewise for CURRENT_MIT_VECTOR" */
  lemma Ver_5_5_20_MitigationVectors(q: Quote, e: Expected, sev: SevPolicy, rp: Report)
    ensures ValidateSev(q, e).Ok? ==> CheckMitigation(e.sev, q.report).Ok?
    ensures CheckMitigation(sev, rp).Ok? <==> Covers(rp.launchMit, sev.minLaunchMit) && Covers(rp.currentMit, sev.minCurrentMit)
  {}

  /** 5.5.21 "VMPL MUST equal vmpl" */
  lemma Ver_5_5_21_Vmpl(q: Quote, e: Expected)
    ensures ValidateSev(q, e).Ok? ==> CheckSigner(e.sev, q).Ok? && q.report.vmpl == e.sev.vmpl
  {}

  /** 5.5.22 "CHIP_ID MUST equal the VCEK HWID when it is 64 bytes, or its first 8 bytes MUST equal the HWID when it is 8 bytes" */
  lemma Ver_5_5_22_Hwid(q: Quote, e: Expected)
    ensures ValidateSev(q, e).Ok? ==> CheckSigner(e.sev, q).Ok? && ((|q.hwid| == 64 && q.report.chipId == q.hwid) || (|q.hwid| == 8 && |q.report.chipId| >= 8 && q.report.chipId[..8] == q.hwid))
  {}

  /** 5.5.23 "AUTHOR_KEY_EN MUST be 0, ID_KEY_DIGEST and AUTHOR_KEY_DIGEST MUST be all zeros" */
  lemma Ver_5_5_23_Signer(q: Quote, e: Expected)
    ensures ValidateSev(q, e).Ok? ==> CheckSigner(e.sev, q).Ok? && !Bit(q.report.signerInfo, 0) && q.report.idKeyDigest == Zeros(48) && q.report.authorKeyDigest == Zeros(48)
  {}

  /** 5.5.2.1 (TDX) "The platform identity (5.4.9) MUST be a key of the artifact's machines" */
  lemma Ver_5_5_2_1_TdxMachineLookup(e: Endorsements, t: TdxAuth, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes)
    ensures AssembleTdx(e, t, code, pinned, pinnedTdx, rd).Ok? ==> Assoc(e.machines, t.identity).Some?
    ensures Assoc(e.machines, t.identity).None? ==> AssembleTdx(e, t, code, pinned, pinnedTdx, rd).Err? && AssembleTdx(e, t, code, pinned, pinnedTdx, rd).fault.code == PolicyNotEndorsed
  {}

  /** 5.5.2.2 (TDX) "The named policy's platform MUST equal the quote's platform. The policy is that entry's tdx block" */
  lemma Ver_5_5_2_2_TdxPlatformMatches(e: Endorsements, t: TdxAuth, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes)
    ensures AssembleTdx(e, t, code, pinned, pinnedTdx, rd).Ok? ==> Assoc(e.policies, Assoc(e.machines, t.identity).value) == Some(TdxBlock(AssembleTdx(e, t, code, pinned, pinnedTdx, rd).value.tdx))
  {}

  /** 5.5.5 (TDX) "Release profile: 5.2.11 (TDX: rtmr1, rtmr2)" */
  lemma Ver_5_5_5_TdxCodeMeasurement(e: Endorsements, t: TdxAuth, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes)
    ensures AssembleTdx(e, t, code, pinned, pinnedTdx, rd).Ok? ==> AssembleTdx(e, t, code, pinned, pinnedTdx, rd).value.registers[2] == code.rtmr1 && AssembleTdx(e, t, code, pinned, pinnedTdx, rd).value.registers[3] == code.rtmr2
  {}

  /** 5.5.6 (TDX) "their platform MUST equal the quote's (POLICY_PIN_CONFLICT); for each pinned register: when the code measurement fixes it the two MUST be equal (POLICY_PIN_CONFLICT), otherwise the pin fixes it" */
  lemma Ver_5_5_6_TdxPins(e: Endorsements, t: TdxAuth, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes)
    ensures AssembleTdx(e, t, code, pinned, pinnedTdx, rd).Ok? ==> pinned.None? && PinAgrees(pinnedTdx, 2, code.rtmr1) && PinAgrees(pinnedTdx, 3, code.rtmr2)
    ensures AssembleTdx(e, t, code, pinned, pinnedTdx, rd).Ok? ==> var r := AssembleTdx(e, t, code, pinned, pinnedTdx, rd).value.registers;
                                                                     r[0] == Pinned(pinnedTdx, 0, t.quote.body.mrTd) && r[1] == Pinned(pinnedTdx, 1, t.quote.body.rtmrs[0]) && r[4] == Pinned(pinnedTdx, 4, Zeros(48))
    ensures TdxPolicyOf(e, t, pinned).Ok? && !(PinAgrees(pinnedTdx, 2, code.rtmr1) && PinAgrees(pinnedTdx, 3, code.rtmr2))
            ==> AssembleTdx(e, t, code, pinned, pinnedTdx, rd).Err? && AssembleTdx(e, t, code, pinned, pinnedTdx, rd).fault.code == PolicyPinConflict
  {}

  /** 5.5.7 "a measurement m is a candidate when m.shape satisfies shape ... There MUST be at least one candidate. The resolved measurement is the first candidate with m.mrtd == mrtd and m.rtmr0 == rtmr0; none is POLICY_UNRESOLVED. Then MRTD = m.mrtd and RTMR0 = m.rtmr0 ... and RTMR3 = zeros(48)" */
  lemma Ver_5_5_7_PlatformRegisters(p: TdxPolicy, ms: seq<(string, Measurement)>, shape: Shape, mrtd: bytes, rtmr0: bytes, e: Endorsements, t: TdxAuth, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes, m: MShape)
    ensures ShapeMatches(m, shape) <==> m.cpus == shape.cpus && m.memoryMb == shape.memoryMb && m.disks == shape.disks && (m.gpus.Some? ==> m.gpus.value == shape.gpus)
    ensures ResolvePlatform(p, ms, shape, mrtd, rtmr0).Ok? ==> ResolvePlatform(p, ms, shape, mrtd, rtmr0).value in Candidates(Named(p.platformMeasurements, ms), shape)
                                                               && ResolvePlatform(p, ms, shape, mrtd, rtmr0).value.mrtd == mrtd && ResolvePlatform(p, ms, shape, mrtd, rtmr0).value.rtmr0 == rtmr0
    ensures |Candidates(Named(p.platformMeasurements, ms), shape)| == 0 ==> ResolvePlatform(p, ms, shape, mrtd, rtmr0).Err? && ResolvePlatform(p, ms, shape, mrtd, rtmr0).fault.code == PolicyUnresolved
    ensures AssembleTdx(e, t, code, pinned, pinnedTdx, rd).Ok? ==> var r := AssembleTdx(e, t, code, pinned, pinnedTdx, rd).value.registers;
                                                                     r[0] == Pinned(pinnedTdx, 0, t.quote.body.mrTd) && r[1] == Pinned(pinnedTdx, 1, t.quote.body.rtmrs[0]) && r[4] == Pinned(pinnedTdx, 4, Zeros(48))
    ensures !AnyPin(pinnedTdx) && AssembleTdx(e, t, code, pinned, pinnedTdx, rd).Ok? ==> var r := AssembleTdx(e, t, code, pinned, pinnedTdx, rd).value.registers; r[0] == t.quote.body.mrTd && r[1] == t.quote.body.rtmrs[0] && r[4] == Zeros(48)
  {}

  /** 5.5.8 (TDX) "Release profile: the TDX expected MRCONFIGID is zeros(48)" */
  lemma Ver_5_5_8_TdxMrConfigId(e: Endorsements, t: TdxAuth, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes)
    ensures AssembleTdx(e, t, code, pinned, pinnedTdx, rd).Ok? ==> AssembleTdx(e, t, code, pinned, pinnedTdx, rd).value.mrConfigId == Zeros(48)
  {}

  /** 5.5.5 "Config profile: SEV-SNP launch = snp_launch.measurement; TDX all five registers of tdx_launch (5.2.30)" */
  lemma Ver_5_5_5_ConfigCodeMeasurement(e: Endorsements, q: Quote, launch: bytes, digest: bytes, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes, t: TdxAuth, regs: seq<bytes>, p: Prov)
    requires |regs| == 5
    ensures AssembleSevConfig(e, q, launch, digest, pinned, pinnedTdx, rd).Ok? ==> AssembleSevConfig(e, q, launch, digest, pinned, pinnedTdx, rd).value.launch == launch
    ensures AssembleTdxConfig(e, t, regs, digest, pinned, pinnedTdx, rd).Ok? ==> AssembleTdxConfig(e, t, regs, digest, pinned, pinnedTdx, rd).value.registers == regs
    ensures p.ConfigProv? ==> CodeRegsSev(p) == [p.runtime.launch] && CodeRegsTdx(p) == p.runtime.tdx
  {}

  /** 5.5.8 "Config profile: the SEV-SNP expected HOST_DATA is the config digest (5.2.36) and the TDX expected MRCONFIGID is the config digest followed by zeros(16)" */
  lemma Ver_5_5_8_ConfigHostDataAndMrConfigId(e: Endorsements, q: Quote, launch: bytes, digest: bytes, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes, t: TdxAuth, regs: seq<bytes>)
    requires |regs| == 5
    ensures AssembleSevConfig(e, q, launch, digest, pinned, pinnedTdx, rd).Ok? ==> AssembleSevConfig(e, q, launch, digest, pinned, pinnedTdx, rd).value.hostData == digest
    ensures AssembleTdxConfig(e, t, regs, digest, pinned, pinnedTdx, rd).Ok? ==> AssembleTdxConfig(e, t, regs, digest, pinned, pinnedTdx, rd).value.mrConfigId == digest + Zeros(16)
  {}

  /** 5.5.9 (TDX) "Every register of the platform (TDX: MRTD, RTMR0, RTMR1, RTMR2, RTMR3) MUST now be fixed" */
  lemma Ver_5_5_9_TdxCompleteness(e: Endorsements, t: TdxAuth, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes)
    ensures AssembleTdx(e, t, code, pinned, pinnedTdx, rd).Ok? ==> |AssembleTdx(e, t, code, pinned, pinnedTdx, rd).value.registers| == 5
  {}

  /** 5.5.10 (TDX) "The expected REPORT_DATA is 5.1.5" */
  lemma Ver_5_5_10_TdxExpectedReportData(e: Endorsements, t: TdxAuth, code: CodeValues, pinned: Option<bytes>, pinnedTdx: seq<Option<bytes>>, rd: bytes)
    ensures AssembleTdx(e, t, code, pinned, pinnedTdx, rd).Ok? ==> AssembleTdx(e, t, code, pinned, pinnedTdx, rd).value.reportData == rd
  {}

  /** 5.5.25 "The rules 5.5.27 to 5.5.32 apply to a TDX quote, in this order" */
  lemma Ver_5_5_25_TdxOrder(t: TdxAuth, e: ExpectedTdx)
    ensures ValidateTdx(t, e).Err? ==> Layer(ValidateTdx(t, e).fault.code) == "policy"
  {}

  /** 5.5.27 "The quote's QE vendor id MUST equal qe_vendor_id; MRSEAM mr_seam; TDATTRIBUTES td_attributes; XFAM xfam; MRCONFIGID the expected MRCONFIGID; MROWNER and MROWNERCONFIG zeros(48)" (and no DEBUG bit, as tinfoil-go) */
  lemma Ver_5_5_27_TdxFields(t: TdxAuth, e: ExpectedTdx)
    ensures ValidateTdx(t, e).Ok? ==> var b := t.quote.body; t.quote.qeVendorId == e.tdx.qeVendorId && b.mrSeam == e.tdx.mrSeam && b.tdAttributes == e.tdx.tdAttributes && b.xfam == e.tdx.xfam
                                                             && b.mrConfigId == e.mrConfigId && b.mrOwner == Zeros(48) && b.mrOwnerConfig == Zeros(48) && !Bit(LE(b.tdAttributes, 0, 8), 0)
  {}

  /** 5.5.28 "MRTD, RTMR0, RTMR1, RTMR2 and RTMR3 MUST equal the expected measurement" */
  lemma Ver_5_5_28_TdxMeasurement(t: TdxAuth, e: ExpectedTdx)
    ensures ValidateTdx(t, e).Ok? ==> Registers(t.quote) == e.registers
  {}

  /** 5.5.29 "REPORTDATA MUST equal the expected REPORT_DATA" */
  lemma Ver_5_5_29_TdxReportData(t: TdxAuth, e: ExpectedTdx)
    ensures ValidateTdx(t, e).Ok? ==> t.quote.body.reportData == e.reportData
  {}

  /** 5.5.30 "Every byte i of TEE_TCB_SVN MUST be >= byte i of minimum_tee_tcb_svn" */
  lemma Ver_5_5_30_TeeTcbSvnFloor(t: TdxAuth, e: ExpectedTdx)
    ensures ValidateTdx(t, e).Ok? ==> SvnAtLeast(t.quote.body.teeTcbSvn, e.tdx.minTeeTcbSvn) && forall i :: 0 <= i < |t.quote.body.teeTcbSvn| ==> t.quote.body.teeTcbSvn[i] >= e.tdx.minTeeTcbSvn[i]
  {}

  /** 5.5.31 "XFAM MUST have bits 0 and 1 set and no bit outside 0x0006DBE7; TDATTRIBUTES MUST have no bit outside { 0, 28, 30, 63 }" */
  lemma Ver_5_5_31_FixedMasks(t: TdxAuth, e: ExpectedTdx)
    ensures ValidateTdx(t, e).Ok? ==> Covers(LE(t.quote.body.xfam, 0, 8), 3) && Within(LE(t.quote.body.xfam, 0, 8), 0x0006DBE7) && Within(LE(t.quote.body.tdAttributes, 0, 8), 0x8000_0000_5000_0001)
  {}

  /** 5.5.32 "The evaluation number (5.4.23) MUST be >= minimum_tcb_evaluation_data_number" */
  lemma Ver_5_5_32_EvaluationFloor(t: TdxAuth, e: ExpectedTdx)
    ensures ValidateTdx(t, e).Ok? ==> t.evalNumber >= e.tdx.minTcbEval
  {}

  // ---------------------------------------------------------------------------
  // 5.6 to 5.8 Channel binding, freshness, outputs

  /** 5.6.1 "There MUST be a crypto_material item with id tls and format .../spki-fp-sha256/v1. Its data is the TLS key fingerprint" */
  lemma Ver_5_6_1_TlsKey(items: seq<Item>)
    ensures BindChannel(items).Ok? ==> ItemOf(items, "tls").Some? && ItemOf(items, "tls").value.format == TlsFormat && LowerHex(ItemOf(items, "tls").value.data) == Some(BindChannel(items).value.0)
    ensures TlsKey(items).None? ==> BindChannel(items).Err? && BindChannel(items).fault.code == EnvelopeKeyMissing
  {}

  /** 5.6.2 "There MUST be an item with id hpke and format .../x25519-hpke/v1. Its data is the HPKE public key: 32 bytes" */
  lemma Ver_5_6_2_HpkeKey(items: seq<Item>)
    ensures BindChannel(items).Ok? ==> ItemOf(items, "hpke").Some? && ItemOf(items, "hpke").value.format == HpkeFormat && LowerHex(ItemOf(items, "hpke").value.data) == Some(BindChannel(items).value.1)
    ensures TlsKey(items).Some? && HpkeKey(items).None? ==> BindChannel(items).Err? && BindChannel(items).fault.code == EnvelopeKeyInvalid
  {}

  /** 5.6.4 "Every other crypto_material item is reported as sent and never interpreted" */
  lemma Ver_5_6_4_ItemsAsSent(c: Crypto, document: bytes, nonce: bytes, trust: Trust, policy: Policy, now: int, out: Outcome)
    ensures Proves(c, document, nonce, trust, policy, now, out) ==> out.items == ParseDocument(document).value.items
  {}

  /** 5.7.1 "Let maxAge be 3.6.4 and skew 300 s" */
  lemma Ver_5_7_1_Constants()
    ensures Skew == 300 && DefaultMaxAge == 604800
  {}

  /** 5.7.2.1 "t MUST satisfy t <= now + skew" */
  lemma Ver_5_7_2_1_WitnessNotFuture(t: int, now: int, maxAge: nat)
    ensures CheckWitnessTime(t, now, maxAge).Ok? ==> t <= now + Skew
    ensures t > now + Skew ==> CheckWitnessTime(t, now, maxAge).Err? && CheckWitnessTime(t, now, maxAge).fault.code == FreshnessFuture
  {}

  /** 5.7.2.2 "t MUST satisfy now - t <= maxAge. A time exactly maxAge old is accepted" */
  lemma Ver_5_7_2_2_WitnessNotStale(t: int, now: int, maxAge: nat)
    ensures CheckWitnessTime(t, now, maxAge).Ok? ==> now - t <= maxAge
    ensures t <= now + Skew && now - t > maxAge ==> CheckWitnessTime(t, now, maxAge).Err? && CheckWitnessTime(t, now, maxAge).fault.code == FreshnessStale
    ensures t == now - maxAge ==> CheckWitnessTime(t, now, maxAge).Ok?
  {}

  /** 5.7.3.1 "t MUST satisfy t <= now + skew (FRESHNESS_FUTURE)" */
  lemma Ver_5_7_3_1_ApprovalNotFuture(t: int, now: int, maxAge: nat)
    ensures CheckApprovalTime(t, now, maxAge).Ok? ==> t <= now + Skew
    ensures t > now + Skew ==> CheckApprovalTime(t, now, maxAge).Err? && CheckApprovalTime(t, now, maxAge).fault.code == FreshnessFuture
  {}

  /** 5.7.3.2 "t MUST satisfy t >= now - maxAge (FRESHNESS_STALE)" */
  lemma Ver_5_7_3_2_ApprovalNotStale(t: int, now: int, maxAge: nat)
    ensures CheckApprovalTime(t, now, maxAge).Ok? ==> t >= now - maxAge
    ensures t <= now + Skew && t < now - maxAge ==> CheckApprovalTime(t, now, maxAge).Err? && CheckApprovalTime(t, now, maxAge).fault.code == FreshnessStale
    ensures t == now - maxAge ==> CheckApprovalTime(t, now, maxAge).Ok?
  {}

  /** 5.7.4 "The freshness deadline is 5.2.35; it is derived from authenticated times only and never from now" */
  lemma Ver_5_7_4_DeadlineFromWitnessedTimes(p: Prov, maxAge: nat)
    requires |p.witnessed| > 0
    ensures FreshnessDeadline(p, maxAge) == MinOf(p.witnessed) + maxAge
  {}

  /** 5.7.5 "The expiry reported in 5.8.2 is min(freshness deadline, collateral deadline)" */
  lemma Ver_5_7_5_Expiry(c: Crypto, document: bytes, nonce: bytes, trust: Trust, policy: Policy, now: int, out: Outcome)
    ensures Proves(c, document, nonce, trust, policy, now, out) ==> exists prov :: ProvenancePassed(c, ParseDocument(document).value, policy, trust, now, prov)
                                                                                   && ((exists q :: SevProven(c, ParseDocument(document).value, trust, now, q) && out.expiry == Min(FreshnessDeadline(prov, MaxAgeOf(policy)), q.deadline))
                                                                                       || (exists t :: TdxProven(c, ParseDocument(document).value, trust, now, t) && out.expiry == Min(FreshnessDeadline(prov, MaxAgeOf(policy)), t.deadline)))
  {}

  /** 5.8.1 "A successful verification returns: the platform; the enclave measurement; the expected measurement and the code measurement; the crypto_material items as sent, with the TLS key fingerprint and the HPKE public key; the expiry and now" */
  lemma Ver_5_8_1_Outputs(c: Crypto, document: bytes, nonce: bytes, trust: Trust, policy: Policy, now: int, out: Outcome)
    ensures Proves(c, document, nonce, trust, policy, now, out) ==> (out.platform == "sev-snp" || out.platform == "tdx") && out.now == now
                                                                    && out.enclaveMeasurement == out.expectedMeasurement
                                                                    && (out.platform == "sev-snp" ==> |out.enclaveMeasurement| == 1 && out.expectedMeasurement == out.codeMeasurement)
                                                                    && (out.platform == "tdx" ==> |out.enclaveMeasurement| == 5 && |out.codeMeasurement| == 5 && out.codeMeasurement[2] == out.expectedMeasurement[2] && out.codeMeasurement[3] == out.expectedMeasurement[3])
                                                                    && TlsKey(ParseDocument(document).value.items) == Some(out.tlsKey) && HpkeKey(ParseDocument(document).value.items) == Some(out.hpkeKey)
  {}

  /** 5.8.3 "release profile: the code artifact { repo, tag, commit, subjectName, digest }; config profile: the config { name, digest, endorsement reference, signing key hint, registry id, approval time } and the runtime artifact" */
  lemma Ver_5_8_3_Identities(c: Crypto, document: bytes, nonce: bytes, trust: Trust, policy: Policy, now: int, out: Outcome)
    ensures Proves(c, document, nonce, trust, policy, now, out) ==> exists prov :: ProvenancePassed(c, ParseDocument(document).value, policy, trust, now, prov) && out.code == ArtifactOf(prov) && out.config == ConfigOf(prov)
                                                                                   && out.platformArtifact == prov.platform.artifact
    ensures Proves(c, document, nonce, trust, policy, now, out) && !policy.pin.project ==> out.code.repo == policy.pin.repo && out.config.None?
    ensures Proves(c, document, nonce, trust, policy, now, out) && policy.pin.project ==> out.code.repo == CvmimageRepo && out.config.Some?
  {}

  /** 5.8.5 "the partial facts: what each layer before the failing one established, each fact present once its layer passed and absent otherwise ... Every partial fact equals what its layer returned" */
  lemma Ver_5_8_5_PartialFacts(c: Crypto, document: bytes, nonce: bytes, trust: Trust, policy: Policy, now: int, p: Partial)
    ensures PartialSound(c, document, nonce, trust, policy, now, NoFacts)
    ensures PartialSound(c, document, nonce, trust, policy, now, p) && p.cpuFormat.Some? ==> p.cpuFormat.value == ParseDocument(document).value.cpuFormat
    ensures PartialSound(c, document, nonce, trust, policy, now, p) && p.tlsKey.Some? ==> TlsKey(ParseDocument(document).value.items) == p.tlsKey
    ensures PartialSound(c, document, nonce, trust, policy, now, p) && p.hpkeKeyFp.Some? ==> p.hpkeKeyFp.value == c.Sha256Of(HpkeKey(ParseDocument(document).value.items).value)
    ensures PartialSound(c, document, nonce, trust, policy, now, p) && p.code.Some? ==> exists prov :: ProvenancePassed(c, ParseDocument(document).value, policy, trust, now, prov) && p.code.value == ArtifactOf(prov)
                                                                                           && p.config == ConfigOf(prov) && p.platformArtifact == Some(prov.platform.artifact) && p.codeMeasurement == Some(CodeRegsOf(ParseDocument(document).value, prov))
    ensures PartialSound(c, document, nonce, trust, policy, now, p) && p.enclaveMeasurement.Some? ==> (exists q :: SevProven(c, ParseDocument(document).value, trust, now, q) && p.enclaveMeasurement.value == [q.report.measurement])
                                                                                                        || (exists t :: TdxProven(c, ParseDocument(document).value, trust, now, t) && p.enclaveMeasurement.value == Registers(t.quote))
  {}

  // ---------------------------------------------------------------------------
  // 6 Error classes

  /** 6.1.1 "Every failure ... is assigned exactly one of the following codes ... format the message as <CODE>: <detail>" */
  lemma Ver_6_1_1_EveryCodeHasAName(c: VerCode, f: VerFault)
    ensures c in Codes
    ensures f.cause.None? ==> FaultString(f) == CodeString(f.code) + ": " + f.message
  {}

  /** 6.1.2 "The list is append-only once published ... INVALID_INPUT and INTERNAL are not verification results and carry no layer" */
  lemma Ver_6_1_2_FortyFourCodesInOrder()
    ensures |Codes| == 44 && Codes[0] == EnvelopeInvalid && Codes[43] == Internal
    ensures Layer(InvalidInput) == "" && Layer(Internal) == ""
  {}

  /** 6.1.3 "a failure of the Sigstore core is PROVENANCE_BUNDLE, one code, whose message is PROVENANCE_BUNDLE: <bundle kind>: <SIGSTORE_CODE>: <detail>" */
  lemma Ver_6_1_3_SigstoreNesting(kind: Kind, sc: Sigstore.SigCode, detail: string)
    ensures FaultString(VerFault(ProvenanceBundle, KindName(kind) + ": " + detail, Some(sc))) == "PROVENANCE_BUNDLE: " + Sigstore.CodeString(sc) + ": " + KindName(kind) + ": " + detail
  {}

  /** 6.1.4 "The layer of a code is given in the third column" */
  lemma Ver_6_1_4_Layers(c: VerCode)
    ensures Layer(c) in ["envelope", "provenance", "quote", "policy", ""]
    ensures Layer(c) == "" <==> c == InvalidInput || c == Internal
    ensures Layer(EnvelopeKeyMissing) == "envelope" && Layer(FreshnessStale) == "provenance" && Layer(QuoteTcbStatus) == "quote" && Layer(PolicySigner) == "policy"
  {}

  /** 6.1.5 "Codes are distinct strings; a Dafny lemma pins the list" */
  lemma Ver_6_1_5_CodesAreDistinct()
    ensures forall i, j :: 0 <= i < j < |Codes| ==> Codes[i] != Codes[j] && CodeString(Codes[i]) != CodeString(Codes[j])
  {}

  /** 6.1.6 "a port's adapter maps every code of this list to the coarse code of its layer" */
  lemma Ver_6_1_6_ConformanceMapping(c: VerCode)
    ensures Layer(c) != "" ==> CoarseCode(Layer(c)) in ["ENVELOPE_REJECTED", "PROVENANCE_REJECTED", "QUOTE_REJECTED", "POLICY_REJECTED"]
  {}

  /** The tinfoil-conformance coarse code of a layer (6.1.6). */
  function CoarseCode(layer: string): string
  {
    if layer == "envelope" then "ENVELOPE_REJECTED" else if layer == "provenance" then "PROVENANCE_REJECTED" else if layer == "quote" then "QUOTE_REJECTED" else if layer == "policy" then "POLICY_REJECTED" else ""
  }
}
