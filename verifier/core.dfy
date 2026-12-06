// Tinfoil v3 attestation verification core: verifier/SPEC.md as Dafny, in the
// shape of the Sigstore core (sigstore/core.dfy). Stage 1 covers the release
// profile end to end for SEV-SNP: the envelope (3.2 to 3.4, 5.1), the
// provenance layer over Sigstore.Verify (5.2.1 to 5.2.19 with 5.7), the SEV-SNP
// quote layer (5.3) with its own X.509 subset (3.8.4 to 3.8.6) over Kit.Der,
// policy assembly and validation (5.5), the channel keys (5.6) and the outputs
// (5.8). Stage 2 adds the TDX quote layer (5.4, 5.5.25 to 5.5.32) over the same
// X.509 subset, following tinfoil-go where the text leaves a choice. Stage 3 adds
// the config profile annex (5.2.20 to 5.2.35 with 5.7.3): the approvals under a
// key-set policy of the Sigstore core, their inner RFC 3161 timestamps through
// its TSA verification, the registry certificates, the runtime manifest and the
// container builds. The native surface is Crypto, the Sigstore trait plus
// RSASSA-PSS.
// Verify is the entry point; its postcondition Proves states what a Success
// proves. verifier/rules.dfy pins the rules, verifier/tests.dfy drives the
// fixtures; neither is translated.
include "../sigstore/core.dfy"

module Verifier {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Kit.Bytes
  import opened Kit.Hex
  import opened Kit.Json
  import Jcs = Kit.Jcs
  import Base64 = Kit.Base64
  import Utf8Strict = Kit.Utf8Strict
  import Der = Kit.Der
  import Sigstore

  /** JSON members, as the kit parses them. */
  type Members = Sigstore.Members

  // ---------------------------------------------------------------------------
  // SPEC 6: the error classes, in the order of the 6.1.4 table.

  /** One code per failing rule (6.1.4), in table order. */
  datatype VerCode =
    | EnvelopeInvalid | EnvelopeUnsupportedFormat | EnvelopeNonceMismatch | EnvelopeHashMismatch | EnvelopeReportDataMismatch
    | EnvelopeKeyMissing | EnvelopeKeyInvalid | CollateralInvalid | CollateralConflict
    | ProvenanceCollateralMissing | ProvenancePinMismatch | ProvenanceBundle | ProvenanceIdentity | ProvenanceSubject | ProvenanceStatement
    | PolicyArtifactInvalid | ProvenanceArtifactMismatch | ProvenanceApproval | ProvenanceTimestamp | ProvenanceRegistryCertificate
    | FreshnessMissing | FreshnessFuture | FreshnessStale
    | QuoteCollateralMissing | QuoteInvalid | QuoteUnsupported | QuoteCollateralInvalid | QuoteChainInvalid | QuoteCollateralExpired
    | QuoteRevoked | QuoteSignatureInvalid | QuoteIdentityInvalid | QuoteTcbStatus
    | PolicyNotEndorsed | PolicyPlatformMismatch | PolicyUnresolved | PolicyPinConflict | PolicyReportDataMismatch | PolicyMeasurementMismatch
    | PolicyFieldMismatch | PolicyFloor | PolicySigner
    | InvalidInput | Internal

  /** The wire name of a code (6.1.1). */
  function CodeString(c: VerCode): string
  {
    match c
    case EnvelopeInvalid => "ENVELOPE_INVALID"
    case EnvelopeUnsupportedFormat => "ENVELOPE_UNSUPPORTED_FORMAT"
    case EnvelopeNonceMismatch => "ENVELOPE_NONCE_MISMATCH"
    case EnvelopeHashMismatch => "ENVELOPE_HASH_MISMATCH"
    case EnvelopeReportDataMismatch => "ENVELOPE_REPORT_DATA_MISMATCH"
    case EnvelopeKeyMissing => "ENVELOPE_KEY_MISSING"
    case EnvelopeKeyInvalid => "ENVELOPE_KEY_INVALID"
    case CollateralInvalid => "COLLATERAL_INVALID"
    case CollateralConflict => "COLLATERAL_CONFLICT"
    case ProvenanceCollateralMissing => "PROVENANCE_COLLATERAL_MISSING"
    case ProvenancePinMismatch => "PROVENANCE_PIN_MISMATCH"
    case ProvenanceBundle => "PROVENANCE_BUNDLE"
    case ProvenanceIdentity => "PROVENANCE_IDENTITY"
    case ProvenanceSubject => "PROVENANCE_SUBJECT"
    case ProvenanceStatement => "PROVENANCE_STATEMENT"
    case PolicyArtifactInvalid => "POLICY_ARTIFACT_INVALID"
    case ProvenanceArtifactMismatch => "PROVENANCE_ARTIFACT_MISMATCH"
    case ProvenanceApproval => "PROVENANCE_APPROVAL"
    case ProvenanceTimestamp => "PROVENANCE_TIMESTAMP"
    case ProvenanceRegistryCertificate => "PROVENANCE_REGISTRY_CERTIFICATE"
    case FreshnessMissing => "FRESHNESS_MISSING"
    case FreshnessFuture => "FRESHNESS_FUTURE"
    case FreshnessStale => "FRESHNESS_STALE"
    case QuoteCollateralMissing => "QUOTE_COLLATERAL_MISSING"
    case QuoteInvalid => "QUOTE_INVALID"
    case QuoteUnsupported => "QUOTE_UNSUPPORTED"
    case QuoteCollateralInvalid => "QUOTE_COLLATERAL_INVALID"
    case QuoteChainInvalid => "QUOTE_CHAIN_INVALID"
    case QuoteCollateralExpired => "QUOTE_COLLATERAL_EXPIRED"
    case QuoteRevoked => "QUOTE_REVOKED"
    case QuoteSignatureInvalid => "QUOTE_SIGNATURE_INVALID"
    case QuoteIdentityInvalid => "QUOTE_IDENTITY_INVALID"
    case QuoteTcbStatus => "QUOTE_TCB_STATUS"
    case PolicyNotEndorsed => "POLICY_NOT_ENDORSED"
    case PolicyPlatformMismatch => "POLICY_PLATFORM_MISMATCH"
    case PolicyUnresolved => "POLICY_UNRESOLVED"
    case PolicyPinConflict => "POLICY_PIN_CONFLICT"
    case PolicyReportDataMismatch => "POLICY_REPORT_DATA_MISMATCH"
    case PolicyMeasurementMismatch => "POLICY_MEASUREMENT_MISMATCH"
    case PolicyFieldMismatch => "POLICY_FIELD_MISMATCH"
    case PolicyFloor => "POLICY_FLOOR"
    case PolicySigner => "POLICY_SIGNER"
    case InvalidInput => "INVALID_INPUT"
    case Internal => "INTERNAL"
  }

  /** Every code, in 6.1.4 order. */
  const Codes: seq<VerCode> := [EnvelopeInvalid, EnvelopeUnsupportedFormat, EnvelopeNonceMismatch, EnvelopeHashMismatch, EnvelopeReportDataMismatch,
                                EnvelopeKeyMissing, EnvelopeKeyInvalid, CollateralInvalid, CollateralConflict,
                                ProvenanceCollateralMissing, ProvenancePinMismatch, ProvenanceBundle, ProvenanceIdentity, ProvenanceSubject, ProvenanceStatement,
                                PolicyArtifactInvalid, ProvenanceArtifactMismatch, ProvenanceApproval, ProvenanceTimestamp, ProvenanceRegistryCertificate,
                                FreshnessMissing, FreshnessFuture, FreshnessStale,
                                QuoteCollateralMissing, QuoteInvalid, QuoteUnsupported, QuoteCollateralInvalid, QuoteChainInvalid, QuoteCollateralExpired,
                                QuoteRevoked, QuoteSignatureInvalid, QuoteIdentityInvalid, QuoteTcbStatus,
                                PolicyNotEndorsed, PolicyPlatformMismatch, PolicyUnresolved, PolicyPinConflict, PolicyReportDataMismatch, PolicyMeasurementMismatch,
                                PolicyFieldMismatch, PolicyFloor, PolicySigner, InvalidInput, Internal]

  /** The layer of a code (2.1.20, 6.1.4): "envelope", "provenance", "quote", "policy" or "" for a usage error. */
  function Layer(c: VerCode): string
  {
    match c
    case EnvelopeInvalid => "envelope" case EnvelopeUnsupportedFormat => "envelope" case EnvelopeNonceMismatch => "envelope"
    case EnvelopeHashMismatch => "envelope" case EnvelopeReportDataMismatch => "envelope" case EnvelopeKeyMissing => "envelope"
    case EnvelopeKeyInvalid => "envelope" case CollateralInvalid => "envelope" case CollateralConflict => "envelope"
    case ProvenanceCollateralMissing => "provenance" case ProvenancePinMismatch => "provenance" case ProvenanceBundle => "provenance"
    case ProvenanceIdentity => "provenance" case ProvenanceSubject => "provenance" case ProvenanceStatement => "provenance"
    case PolicyArtifactInvalid => "provenance" case ProvenanceArtifactMismatch => "provenance" case ProvenanceApproval => "provenance"
    case ProvenanceTimestamp => "provenance" case ProvenanceRegistryCertificate => "provenance"
    case FreshnessMissing => "provenance" case FreshnessFuture => "provenance" case FreshnessStale => "provenance"
    case QuoteCollateralMissing => "quote" case QuoteInvalid => "quote" case QuoteUnsupported => "quote" case QuoteCollateralInvalid => "quote"
    case QuoteChainInvalid => "quote" case QuoteCollateralExpired => "quote" case QuoteRevoked => "quote" case QuoteSignatureInvalid => "quote"
    case QuoteIdentityInvalid => "quote" case QuoteTcbStatus => "quote"
    case PolicyNotEndorsed => "policy" case PolicyPlatformMismatch => "policy" case PolicyUnresolved => "policy" case PolicyPinConflict => "policy"
    case PolicyReportDataMismatch => "policy" case PolicyMeasurementMismatch => "policy" case PolicyFieldMismatch => "policy"
    case PolicyFloor => "policy" case PolicySigner => "policy"
    case InvalidInput => "" case Internal => ""
  }

  /** A rejection: the code, a diagnostic detail and, under PROVENANCE_BUNDLE, the nested Sigstore code (6.1.3). */
  datatype VerFault = VerFault(code: VerCode, message: string, cause: Option<Sigstore.SigCode>)

  /** The failure-compatible result the core threads with `:-`. */
  datatype Chk<+T> = Ok(value: T) | Err(fault: VerFault) {
    predicate IsFailure() { Err? }
    function PropagateFailure<U>(): Chk<U> requires Err? { Err(fault) }
    function Extract(): T requires Ok? { value }
  }

  /** A failure with no nested cause. */
  function Fail<T>(code: VerCode, message: string): Chk<T> { Err(VerFault(code, message, None)) }

  /** A Sigstore result re-coded under this specification's code, the detail kept. */
  function Lift<T>(r: Sigstore.Chk<T>, code: VerCode): (out: Chk<T>)
    ensures out.Ok? <==> r.Ok?
    ensures out.Ok? ==> out.value == r.value
  {
    if r.Ok? then Ok(r.value) else Fail(code, r.fault.message)
  }

  /** The message of a fault as `<CODE>: <detail>`, the Sigstore cause nested (6.1.1, 6.1.3). */
  function FaultString(f: VerFault): string
  {
    CodeString(f.code) + ": " + (if f.cause.Some? then Sigstore.CodeString(f.cause.value) + ": " else "") + f.message
  }

  // ---------------------------------------------------------------------------
  // Small helpers: lowercase hex (2.1.15), little-endian integers (2.1.16), JSON members under a code.

  /** Holds for a lowercase hex digit. */
  predicate IsLowerHexChar(c: char) { ('0' <= c <= '9') || ('a' <= c <= 'f') }

  /** Holds for lowercase hex of even length (3.1.3). */
  predicate IsLowerHex(s: string) { |s| % 2 == 0 && forall i :: 0 <= i < |s| ==> IsLowerHexChar(s[i]) }
  by method {
    // One loop over the code points (an input of 4 GiB or more takes the quantifier).
    if |s| % 2 != 0 { return false; }
    if |s| >= 0x1_0000_0000 { return forall i :: 0 <= i < |s| ==> IsLowerHexChar(s[i]); }
    var m: uint32 := |s| as uint32;
    var i: uint32 := 0;
    while i < m
      invariant i <= m && forall k :: 0 <= k < i as nat ==> IsLowerHexChar(s[k])
    {
      var x: uint32 := s[i] as uint32;
      if !(0x30 <= x <= 0x39 || 0x61 <= x <= 0x66) { return false; }
      i := i + 1;
    }
    return true;
  }

  /** The bytes of lowercase hex, when it is one. */
  function LowerHex(s: string): Option<bytes>
    ensures LowerHex(s).Some? ==> IsLowerHex(s) && |LowerHex(s).value| == |s| / 2 && EncodeHex(LowerHex(s).value) == s
  {
    if IsLowerHex(s) then (HexRoundTrip(s); DecodeHex(s)) else None
  }

  /** Proof helper: decoding lowercase hex and re-encoding gives the text back. */
  lemma {:isolate_assertions} HexRoundTrip(s: string)
    requires IsLowerHex(s)
    ensures DecodeHex(s).Some? && |DecodeHex(s).value| == |s| / 2 && EncodeHex(DecodeHex(s).value) == s
  {
    assert IsHex(s);
    var b := DecodeHex(s).value;
    assert forall i :: 0 <= i < |b| ==> b[i] == HexDigitValue(s[2 * i]).value * 16 + HexDigitValue(s[2 * i + 1]).value;
    assert |EncodeHex(b)| == |s|;
    forall i | 0 <= i < |s| ensures EncodeHex(b)[i] == s[i] {
      var v := b[i / 2] as nat;
      var d := if i % 2 == 0 then v / 16 else v % 16;
      assert s[i] == HexDigits[d] by { LowerDigit(s[i], d); }
    }
  }

  /** Proof helper: a lowercase hex digit whose value is d is HexDigits[d]. */
  lemma LowerDigit(c: char, d: nat)
    requires IsLowerHexChar(c) && d < 16 && HexDigitValue(c) == Some(d as uint8)
    ensures c == HexDigits[d]
  {}

  /** The little-endian unsigned integer of b[i .. i + n] (2.1.16). */
  function LE(b: bytes, i: nat, n: nat): nat
    requires i + n <= |b|
    decreases n
  {
    if n == 0 then 0 else b[i] as nat + 256 * LE(b, i + 1, n - 1)
  }

  /** Holds when b[i .. j] is all zero. */
  predicate IsZero(b: bytes, i: nat, j: nat)
    requires i <= j <= |b|
  {
    forall k :: i <= k < j ==> b[k] == 0
  }

  /** 256 to the k. */
  function Pow256(k: nat): nat ensures Pow256(k) > 0 { if k == 0 then 1 else 256 * Pow256(k - 1) }

  /** 2 to the k. */
  function Pow2(k: nat): nat ensures Pow2(k) > 0 { if k == 0 then 1 else 2 * Pow2(k - 1) }

  /** Bit k of v. */
  function Bit(v: nat, k: nat): bool { (v / Pow2(k)) % 2 == 1 }

  /** Bits lo .. hi of v, inclusive. */
  function Bits(v: nat, lo: nat, hi: nat): nat requires lo <= hi { (v / Pow2(lo)) % Pow2(hi - lo + 1) }

  /** n zero bytes (2.1.16). */
  function Zeros(n: nat): bytes { seq(n, _ => 0 as uint8) }

  /** The strict JSON object of a document's bytes (3.1.1), under the parsing rule's code. */
  function ParseObj(b: bytes, code: VerCode, what: string): (r: Chk<Members>)
    ensures r.Err? ==> r.fault.code == code
  {
    Lift(Sigstore.ParseObject(b, Sigstore.InvalidBundle, what), code)
  }

  /** A required string member (3.1.4), possibly empty. */
  function Str(ms: Members, name: string, code: VerCode): (r: Chk<string>)
    ensures r.Err? ==> r.fault.code == code
  {
    Lift(Sigstore.Str(ms, name, Sigstore.InvalidBundle), code)
  }

  /** A required non-empty string member (3.1.4). */
  function NonEmptyStr(ms: Members, name: string, code: VerCode): (r: Chk<string>)
    ensures r.Err? ==> r.fault.code == code
  {
    var s :- Str(ms, name, code);
    if |s| == 0 then Fail(code, name + ": empty") else Ok(s)
  }

  /** An optional string member. */
  function OptStr(ms: Members, name: string, code: VerCode): (r: Chk<Option<string>>)
    ensures r.Err? ==> r.fault.code == code
  {
    Lift(Sigstore.OptStr(ms, name, Sigstore.InvalidBundle), code)
  }

  /** A required object member (3.1.4). */
  function Obj(ms: Members, name: string, code: VerCode): (r: Chk<Members>)
    ensures r.Err? ==> r.fault.code == code
  {
    Lift(Sigstore.Obj(ms, name, Sigstore.InvalidBundle), code)
  }

  /** An optional object member. */
  function OptObj(ms: Members, name: string, code: VerCode): (r: Chk<Option<Members>>)
    ensures r.Err? ==> r.fault.code == code
  {
    Lift(Sigstore.OptObj(ms, name, Sigstore.InvalidBundle), code)
  }

  /** A required array member. */
  function ReqArr(ms: Members, name: string, code: VerCode): (r: Chk<seq<Value>>)
    ensures r.Err? ==> r.fault.code == code
  {
    Lift(Sigstore.ReqArr(ms, name, Sigstore.InvalidBundle), code)
  }

  /** An optional array member; absent reads as empty. */
  function Arr(ms: Members, name: string, code: VerCode): (r: Chk<seq<Value>>)
    ensures r.Err? ==> r.fault.code == code
  {
    Lift(Sigstore.Arr(ms, name, Sigstore.InvalidBundle), code)
  }

  /** A required canonical base64 member (3.1.3), possibly empty. */
  function B64(ms: Members, name: string, code: VerCode): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == code
  {
    Lift(Sigstore.BytesOf(ms, name, Sigstore.InvalidBundle), code)
  }

  /** An optional canonical base64 member. */
  function OptB64(ms: Members, name: string, code: VerCode): (r: Chk<Option<bytes>>)
    ensures r.Err? ==> r.fault.code == code
  {
    if Has(ms, name) then (var b :- B64(ms, name, code); Ok(Some(b))) else Ok(None)
  }

  /** A required lowercase hex member of exactly n bytes (3.1.3). */
  function HexN(ms: Members, name: string, n: nat, code: VerCode): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == code
    ensures r.Ok? ==> |r.value| == n
  {
    var s :- Str(ms, name, code);
    match LowerHex(s) { case Some(b) => if |b| == n then Ok(b) else Fail(code, name + ": not " + Der.NatString(n) + " bytes") case None => Fail(code, name + ": not lowercase hex") }
  }

  /** A required integer member (JSON number or string) within lo .. hi. */
  function IntIn(ms: Members, name: string, lo: int, hi: int, code: VerCode): (r: Chk<int>)
    ensures r.Err? ==> r.fault.code == code
    ensures r.Ok? ==> lo <= r.value <= hi
  {
    var v :- Lift(Sigstore.ReqInt64(ms, name, Sigstore.InvalidBundle), code);
    if lo <= v <= hi then Ok(v) else Fail(code, name + ": out of range")
  }

  /** An optional integer member within lo .. hi. */
  function OptIntIn(ms: Members, name: string, lo: int, hi: int, code: VerCode): (r: Chk<Option<int>>)
    ensures r.Err? ==> r.fault.code == code
    ensures r.Ok? && r.value.Some? ==> lo <= r.value.value <= hi
  {
    if Has(ms, name) then (var v :- IntIn(ms, name, lo, hi, code); Ok(Some(v))) else Ok(None)
  }

  /** A required boolean member. */
  function Bool(ms: Members, name: string, code: VerCode): (r: Chk<bool>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Member(ms, name) { case Some(JBool(b)) => Ok(b) case Some(_) => Fail(code, name + ": not a boolean") case None => Fail(code, name + ": missing") }
  }

  /** An optional boolean member; absent reads as false. */
  function OptBool(ms: Members, name: string, code: VerCode): (r: Chk<bool>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Member(ms, name) { case Some(JBool(b)) => Ok(b) case Some(_) => Fail(code, name + ": not a boolean") case None => Ok(false) }
  }

  /** Holds when ms has a member of that name. */
  predicate Has(ms: Members, name: string) { Member(ms, name).Some? }

  /** Holds when every member name of ms is listed (3.1.2). */
  predicate OnlyMembers(ms: Members, allowed: seq<string>) { Sigstore.OnlyMembers(ms, allowed) }

  /** Fails under code when ms has a member outside allowed (3.1.2). */
  function Closed(ms: Members, allowed: seq<string>, what: string, code: VerCode): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == code
    ensures r.Ok? <==> OnlyMembers(ms, allowed)
  {
    if OnlyMembers(ms, allowed) then Ok(()) else Fail(code, what + ": unknown member " + Sigstore.Unknown(ms, allowed))
  }

  /** The first error of a sequence of results, or every value. */
  function Collect<T>(each: seq<Chk<T>>): (r: Chk<seq<T>>)
    ensures r.Ok? ==> |r.value| == |each| && forall i :: 0 <= i < |each| ==> each[i] == Ok(r.value[i])
    ensures r.Err? ==> exists i :: 0 <= i < |each| && each[i] == Err(r.fault)
  {
    if |each| == 0 then Ok([])
    else if each[0].Err? then Err(each[0].fault)
    else var rest :- Collect(each[1..]); Ok([each[0].value] + rest)
  }

  /** The index of the first c in s. */
  function IndexOf(s: string, c: char): Option<nat>
    ensures IndexOf(s, c).Some? ==> IndexOf(s, c).value < |s| && s[IndexOf(s, c).value] == c
  {
    if |s| == 0 then None else if s[0] == c then Some(0) else match IndexOf(s[1..], c) { case Some(i) => Some(i + 1) case None => None }
  } by method {
    // uint32 indices compile to numbers; an input of 4 GiB or more takes the recursive form.
    if |s| >= 0x1_0000_0000 { return if |s| == 0 then None else if s[0] == c then Some(0) else match IndexOf(s[1..], c) { case Some(i) => Some(i + 1) case None => None }; }
    var x: uint32 := c as uint32;
    var m: uint32 := |s| as uint32;
    var i: uint32 := 0;
    while i < m
      invariant i <= m && IndexOf(s, c) == match IndexOf(s[i..], c) { case Some(j) => Some(i as nat + j) case None => None }
    {
      if s[i] as uint32 == x { return Some(i as nat); }
      assert s[i..][1..] == s[i + 1..];
      i := i + 1;
    }
    return None;
  }

  /** Holds when s starts with p. */
  predicate StartsWith(s: string, p: string) { |p| <= |s| && s[..|p|] == p }

  /** The ASCII bytes of a string whose characters are all below U+0080 ('?' otherwise). */
  function AsciiBytes(s: string): bytes { Sigstore.AsciiBytes(s) }

  // ---------------------------------------------------------------------------
  // SPEC 3.5 to 3.7: the caller's inputs.

  /** The pin (2.1.6, 3.6.1): `owner/name[@tag][@sha256:digest]`; `project` marks a project reference (`org/project[@revision][@sha256:digest]`). */
  datatype Pin = Pin(repo: string, tag: Option<string>, digest: Option<bytes>, project: bool)

  /** The policy inputs (3.6): the pin, the freshness maximum age in seconds (0 selects 7 days), the pinned SEV-SNP launch register, the pinned TDX registers (MRTD, RTMR0 to RTMR3, each optional; 3.6.3) and the registry ids (3.6.5; empty selects the public registry). */
  datatype Policy = Policy(pin: Pin, maxAge: nat, pinnedLaunch: Option<bytes>, pinnedTdx: seq<Option<bytes>>, registryIds: seq<string>)

  /** No TDX register pinned. */
  const NoTdxPins: seq<Option<bytes>> := [None, None, None, None, None]

  /** Holds when some register is pinned. */
  predicate AnyPin(ps: seq<Option<bytes>>) { exists i :: 0 <= i < |ps| && ps[i].Some? }

  /** The pin of register i, none past the end. */
  function PinAt(ps: seq<Option<bytes>>, i: nat): Option<bytes> { if i < |ps| then ps[i] else None }

  /** 5.5.6: register i as the pin fixes it, else v. */
  function Pinned(ps: seq<Option<bytes>>, i: nat, v: bytes): bytes { match PinAt(ps, i) case Some(x) => x case None => v }

  /** 5.5.6: a pin of a register the code fixes to v agrees with it. */
  predicate PinAgrees(ps: seq<Option<bytes>>, i: nat, v: bytes) { PinAt(ps, i).None? || PinAt(ps, i).value == v }

  /** The trust material (section 4): the Sigstore trusted root bytes, the AMD KDS cert_chain PEM per product (ASK then ARK), the Intel root PEM and the Tinfoil key sets of 3.6.6 as SPKI DER (registry roots empty when the config keys are replaced). */
  datatype Trust = Trust(sigstoreRoot: bytes, amdChains: seq<bytes>, intelRootPem: bytes, configKeys: seq<bytes>, freshnessKeys: seq<bytes>, registryRoots: seq<bytes>)

  /** 4.4.1: the Tinfoil signing key, the SPKI DER of the PEM the rule prints. */
  const TinfoilSigningKey: bytes := [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    0x71, 0xA7, 0x51, 0x3C, 0x17, 0x66, 0x35, 0xFD, 0x4B, 0x3D, 0x66, 0x1C, 0x63, 0xD0, 0x19, 0xD8, 0x2A, 0xEB, 0xAB, 0x1B, 0x32, 0x9E, 0xAC, 0xCB, 0x13, 0xB9, 0x37, 0x91, 0xA8, 0x63, 0x3F, 0x12,
    0x0C, 0xE3, 0x66, 0xE0, 0x65, 0xBC, 0xDE, 0xD0, 0x69, 0xD3, 0xFC, 0x49, 0x86, 0xA9, 0xED, 0x70, 0xE9, 0x2A, 0x39, 0x02, 0x19, 0x97, 0x72, 0x2F, 0x01, 0xCB, 0xC0, 0x33, 0xB7, 0xC8, 0x00, 0x87]

  /** 4.4.2: by default each key set of 3.6.6 is the signing key alone. */
  const DefaultKeys: seq<bytes> := [TinfoilSigningKey]

  /** 3.6.4: the default maximum age, 7 days. */
  const DefaultMaxAge: nat := 604800

  /** 3.6.4: the future skew, 5 minutes. */
  const Skew: nat := 300

  /** The maximum age in force: the policy's, or 7 days when 0. */
  function MaxAgeOf(p: Policy): nat { if p.maxAge == 0 then DefaultMaxAge else p.maxAge }

  /** Holds for a character of a repository component (3.6.1). */
  predicate RepoChar(c: char) { ('A' <= c <= 'Z') || ('a' <= c <= 'z') || ('0' <= c <= '9') || c == '_' || c == '.' || c == '-' }

  /** Holds for a non-empty run of repository characters. */
  predicate RepoPart(s: string) { |s| > 0 && forall i :: 0 <= i < |s| ==> RepoChar(s[i]) }

  /** Holds for a character the tag group of 3.6.1 admits. */
  predicate TagChar(c: char) { !(c in "@ \t\n\r~^:?*[\\") }

  /** Holds for a non-empty tag. */
  predicate TagText(s: string) { |s| > 0 && forall i :: 0 <= i < |s| ==> TagChar(s[i]) }

  /** Holds for `owner/name` with both parts repository components (3.6.1). */
  predicate IsRepoRef(repo: string) { match IndexOf(repo, '/') case Some(j) => RepoPart(repo[..j]) && RepoPart(repo[j + 1..]) case None => false }

  /** Holds for a lowercase alphanumeric character. */
  predicate SlugChar(c: char) { ('a' <= c <= 'z') || ('0' <= c <= '9') }

  /** 3.6.1: a slug `^[a-z0-9]+(?:-[a-z0-9]+)*$` of at most 63 characters. */
  predicate IsSlug(s: string)
  {
    && 0 < |s| <= 63 && SlugChar(s[0]) && SlugChar(s[|s| - 1])
    && (forall i :: 0 <= i < |s| ==> SlugChar(s[i]) || s[i] == '-')
    && (forall i :: 1 <= i < |s| ==> s[i] != '-' || s[i - 1] != '-')
  }

  /** 3.6.1: `org/project`, both slugs. */
  predicate IsProjectRef(repo: string) { match IndexOf(repo, '/') case Some(j) => IsSlug(repo[..j]) && IsSlug(repo[j + 1..]) case None => false }

  /** 3.6.1: a revision `^[A-Za-z0-9][A-Za-z0-9._-]*$` of at most 128 characters. */
  predicate IsRevision(s: string)
  {
    0 < |s| <= 128 && (('A' <= s[0] <= 'Z') || ('a' <= s[0] <= 'z') || ('0' <= s[0] <= '9')) && forall i :: 0 <= i < |s| ==> RepoChar(s[i])
  }

  /** 5.2.24.1, 5.2.26.1: a config identity `/org/project`. */
  predicate IsIdentity(s: string) { |s| > 0 && s[0] == '/' && IsProjectRef(s[1..]) }

  /** 3.6.5: the registry id prefix. */
  const RegistryIdPrefix := "https://registry.tinfoil.sh/scopes/"
  /** 3.6.5: the public registry id. */
  const PublicRegistryId := RegistryIdPrefix + "public"

  /** 3.6.5: a registry id, the public one or the prefix and 32 lowercase hex characters. */
  predicate IsRegistryId(s: string) { s == PublicRegistryId || (StartsWith(s, RegistryIdPrefix) && |s| == |RegistryIdPrefix| + 32 && IsLowerHex(s[|RegistryIdPrefix|..])) }

  /** 3.6.5: the registry ids in force, the public registry when none were given. */
  function RegistryIdsOf(p: Policy): seq<string> { if |p.registryIds| == 0 then [PublicRegistryId] else p.registryIds }

  /** The digest of a `sha256:<hex64>` suffix. */
  function DigestSuffix(s: string): Option<bytes>
  {
    if StartsWith(s, "sha256:") && |s| == 71 then LowerHex(s[7..]) else None
  }

  /** 3.6.1: the repository reference a pin text denotes, when it matches. */
  function ParsePin(s: string): (r: Chk<Pin>)
    ensures r.Err? ==> r.fault.code == InvalidInput
    ensures r.Ok? ==> !r.value.project && IsRepoRef(r.value.repo) && (r.value.tag.Some? ==> TagText(r.value.tag.value)) && (r.value.digest.Some? ==> |r.value.digest.value| == 32)
  {
    var (repo, rest) := match IndexOf(s, '@') { case Some(i) => (s[..i], s[i + 1..]) case None => (s, "") };
    if !IsRepoRef(repo) then Fail(InvalidInput, "pin: not owner/name")
    else if IndexOf(s, '@').None? then Ok(Pin(repo, None, None, false))
    else match DigestSuffix(rest) {
      case Some(d) => Ok(Pin(repo, None, Some(d), false))
      case None =>
        var (tag, tail) := match IndexOf(rest, '@') { case Some(i) => (rest[..i], rest[i + 1..]) case None => (rest, "") };
        if !TagText(tag) then Fail(InvalidInput, "pin: malformed tag")
        else if IndexOf(rest, '@').None? then Ok(Pin(repo, Some(tag), None, false))
        else match DigestSuffix(tail) { case Some(d) => Ok(Pin(repo, Some(tag), Some(d), false)) case None => Fail(InvalidInput, "pin: malformed digest") }
    }
  }

  /** 3.6.1: the pin text of a kind: a project reference is a repository reference whose parts are slugs and whose tag is a revision. */
  function ParsePinOf(s: string, project: bool): (r: Chk<Pin>)
    ensures r.Err? ==> r.fault.code == InvalidInput
    ensures r.Ok? ==> r.value.project == project && ParsePin(s) == Ok(r.value.(project := false))
  {
    var p :- ParsePin(s);
    if project && !IsProjectRef(p.repo) then Fail(InvalidInput, "pin: not org/project")
    else if project && p.tag.Some? && !IsRevision(p.tag.value) then Fail(InvalidInput, "pin: malformed revision")
    else Ok(p.(project := project))
  }

  /** Holds for a P-256 SPKI (3.6.6). */
  predicate IsP256Spki(k: bytes) { Sigstore.ParseSpki(k).Ok? && Sigstore.ParseSpki(k).value.kind == Sigstore.P256 }

  /** 3.6.6: a key set of P-256 SPKIs, non-empty unless allowed. */
  function CheckKeys(keys: seq<bytes>, what: string, mayBeEmpty: bool): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == InvalidInput
    ensures r.Ok? <==> (mayBeEmpty || |keys| > 0) && forall i :: 0 <= i < |keys| ==> IsP256Spki(keys[i])
  {
    if |keys| == 0 && !mayBeEmpty then Fail(InvalidInput, what + ": empty key set")
    else if !(forall i :: 0 <= i < |keys| ==> IsP256Spki(keys[i])) then Fail(InvalidInput, what + ": a key is not a P-256 SPKI")
    else Ok(())
  }

  /** 3.6.1: the pin's parts match its kind. */
  function CheckPin(pin: Pin): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == InvalidInput
    ensures r.Ok? ==> ParsePin(pin.repo).Ok? && (pin.project ==> IsProjectRef(pin.repo)) && (pin.tag.Some? ==> TagText(pin.tag.value) && (pin.project ==> IsRevision(pin.tag.value)))
                      && (pin.digest.Some? ==> |pin.digest.value| == 32)
  {
    if ParsePin(pin.repo).Err? then Fail(InvalidInput, "pin: malformed repository")
    else if pin.project && !IsProjectRef(pin.repo) then Fail(InvalidInput, "pin: not org/project")
    else if pin.tag.Some? && !TagText(pin.tag.value) then Fail(InvalidInput, "pin: malformed tag")
    else if pin.project && pin.tag.Some? && !IsRevision(pin.tag.value) then Fail(InvalidInput, "pin: malformed revision")
    else if pin.digest.Some? && |pin.digest.value| != 32 then Fail(InvalidInput, "pin: digest not 32 bytes")
    else Ok(())
  }

  /** 3.5.1, 3.6: the caller's inputs are well formed. */
  function CheckInputs(nonce: Option<bytes>, policy: Policy, trust: Trust): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == InvalidInput
    ensures r.Ok? ==> (nonce.Some? ==> |nonce.value| == 32) && (policy.pinnedLaunch.Some? ==> |policy.pinnedLaunch.value| == 48) && CheckPin(policy.pin).Ok?
                      && |policy.pinnedTdx| == 5 && (forall i :: 0 <= i < 5 && policy.pinnedTdx[i].Some? ==> |policy.pinnedTdx[i].value| == 48)
                      && !(policy.pinnedLaunch.Some? && AnyPin(policy.pinnedTdx))
                      && Distinct(policy.registryIds) && (forall i :: 0 <= i < |policy.registryIds| ==> IsRegistryId(policy.registryIds[i]))
                      && CheckKeys(trust.configKeys, "config keys", false).Ok? && CheckKeys(trust.freshnessKeys, "freshness keys", false).Ok? && CheckKeys(trust.registryRoots, "registry roots", true).Ok?
  {
    if nonce.Some? && |nonce.value| != 32 then Fail(InvalidInput, "nonce: not 32 bytes")
    else if policy.pinnedLaunch.Some? && |policy.pinnedLaunch.value| != 48 then Fail(InvalidInput, "pinned launch: not 48 bytes")
    else if |policy.pinnedTdx| != 5 then Fail(InvalidInput, "pinned TDX registers: not five")
    else if exists i :: 0 <= i < 5 && policy.pinnedTdx[i].Some? && |policy.pinnedTdx[i].value| != 48 then Fail(InvalidInput, "pinned TDX register: not 48 bytes")
    else if policy.pinnedLaunch.Some? && AnyPin(policy.pinnedTdx) then Fail(InvalidInput, "pinned registers: both platforms")
    else
      var _ :- CheckPin(policy.pin);
      if !Distinct(policy.registryIds) then Fail(InvalidInput, "registry ids: repeated")
      else if !(forall i :: 0 <= i < |policy.registryIds| ==> IsRegistryId(policy.registryIds[i])) then Fail(InvalidInput, "registry ids: not a registry id")
      else
        var _ :- CheckKeys(trust.configKeys, "config keys", false);
        var _ :- CheckKeys(trust.freshnessKeys, "freshness keys", false);
        CheckKeys(trust.registryRoots, "registry roots", true)
  }

  // ---------------------------------------------------------------------------
  // SPEC 3.2 to 3.4: the document.

  /** 3.2.2: the document format. */
  const DocFormat := "https://tinfoil.sh/predicate/attestation/v3"
  /** 3.2.3.2: the report-data algorithm. */
  const ReportDataAlg := "https://tinfoil.sh/report-data/v1"
  /** 3.2.5: the SEV-SNP evidence format. */
  const SevFormat := "https://tinfoil.sh/format/sev-snp-report/v1"
  /** 3.2.5: the TDX evidence format. */
  const TdxFormat := "https://tinfoil.sh/format/tdx-quote/v1"
  /** 3.2.8: the release-profile collateral format. */
  const CollateralV2 := "https://tinfoil.sh/predicate/attestation-collaterals/v2"
  /** 3.2.8: the config-profile collateral format. */
  const CollateralV3 := "https://tinfoil.sh/predicate/attestation-collaterals/v3"
  /** 3.3.2: the crypto material section format. */
  const CryptoFormat := "https://tinfoil.sh/crypto-material/v1"
  /** 3.3.7.2: the device evidence section format. */
  const DeviceFormat := "https://tinfoil.sh/device-evidence/v1"
  /** 3.3.4, 5.6.1: the TLS key fingerprint item format. */
  const TlsFormat := "https://tinfoil.sh/key/spki-fp-sha256/v1"
  /** 3.3.4, 5.6.2: the HPKE key item format. */
  const HpkeFormat := "https://tinfoil.sh/key/x25519-hpke/v1"
  /** 3.4.4: the collateral format prefix. */
  const CollateralPrefix := "https://tinfoil.sh/collateral/"

  /** A crypto material item (3.3.1): id, format and the hex data as sent. */
  datatype Item = Item(id: string, format: string, data: string)

  /** A collateral entry (3.4.1) with its data object, decoded by the step that reads it. */
  datatype Entry = Entry(id: string, role: string, format: string, subjects: seq<string>, data: Members)

  /** The parsed document (3.2 to 3.4): the challenge echo, the quote, the endorsed hashes, the section bytes, the items and the entries. */
  datatype Doc = Doc(nonceHex: string, reportDataHex: string, cpuFormat: string, quote: bytes, cmHash: bytes, deHash: bytes,
                     cmBytes: bytes, deBytes: bytes, items: seq<Item>, config: bool, entries: seq<Entry>)

  /** 3.2.3: the challenge. */
  function ParseChallenge(ms: Members): (r: Chk<(string, string)>)
    ensures r.Err? ==> r.fault.code == EnvelopeInvalid || r.fault.code == EnvelopeUnsupportedFormat
  {
    var _ :- Closed(ms, ["nonce", "report_data", "report_data_algorithm"], "challenge", EnvelopeInvalid);
    var nonce :- HexN(ms, "nonce", 32, EnvelopeInvalid);
    var rd :- HexN(ms, "report_data", 64, EnvelopeInvalid);
    var alg :- NonEmptyStr(ms, "report_data_algorithm", EnvelopeInvalid);
    if alg != ReportDataAlg then Fail(EnvelopeUnsupportedFormat, "report_data_algorithm: " + alg)
    else Ok((EncodeHex(nonce), EncodeHex(rd)))
  }

  /** 3.2.4, 3.2.5: cpu_evidence as (format, quote, crypto material hash, device evidence hash). */
  function ParseCpuEvidence(ms: Members): (r: Chk<(string, bytes, bytes, bytes)>)
    ensures r.Err? ==> r.fault.code == EnvelopeInvalid || r.fault.code == EnvelopeUnsupportedFormat
    ensures r.Ok? ==> |r.value.2| == 32 && |r.value.3| == 32
  {
    var _ :- Closed(ms, ["format", "report_base64", "endorsed"], "cpu_evidence", EnvelopeInvalid);
    var format :- NonEmptyStr(ms, "format", EnvelopeInvalid);
    var quote :- B64(ms, "report_base64", EnvelopeInvalid);
    var endorsed :- Obj(ms, "endorsed", EnvelopeInvalid);
    var _ :- Closed(endorsed, ["crypto_material_hash", "device_evidence_hash"], "endorsed", EnvelopeInvalid);
    var cm :- HexN(endorsed, "crypto_material_hash", 32, EnvelopeInvalid);
    var de :- HexN(endorsed, "device_evidence_hash", 32, EnvelopeInvalid);
    if |quote| == 0 then Fail(EnvelopeInvalid, "report_base64: empty")
    else if format != SevFormat && format != TdxFormat then Fail(EnvelopeUnsupportedFormat, "cpu_evidence.format: " + format)
    else Ok((format, quote, cm, de))
  }

  /** 3.3.3, 3.3.4: one crypto material item. */
  function ParseItem(v: Value): (r: Chk<Item>)
    ensures r.Err? ==> r.fault.code == EnvelopeInvalid
  {
    match v {
      case JObject(ms) =>
        var _ :- Closed(ms, ["id", "format", "data"], "item", EnvelopeInvalid);
        var id :- NonEmptyStr(ms, "id", EnvelopeInvalid);
        var format :- NonEmptyStr(ms, "format", EnvelopeInvalid);
        var data :- Str(ms, "data", EnvelopeInvalid);
        if !IsLowerHex(data) || |data| == 0 then Fail(EnvelopeInvalid, "item " + id + ": data not lowercase hex")
        else if (format == TlsFormat || format == HpkeFormat) && |data| != 64 then Fail(EnvelopeInvalid, "item " + id + ": data not 32 bytes")
        else Ok(Item(id, format, data))
      case _ => Fail(EnvelopeInvalid, "items: not an object")
    }
  }

  /** Holds when no two items share an id (3.3.3). */
  predicate DistinctItemIds(items: seq<Item>) { forall i, j :: 0 <= i < j < |items| ==> items[i].id != items[j].id }

  /** 3.3.1 to 3.3.4: the crypto_material section. */
  function ParseCryptoSection(b: bytes): (r: Chk<seq<Item>>)
    ensures r.Err? ==> r.fault.code == EnvelopeInvalid || r.fault.code == EnvelopeUnsupportedFormat
    ensures r.Ok? ==> DistinctItemIds(r.value)
  {
    var ms :- ParseObj(b, EnvelopeInvalid, "crypto_material");
    var _ :- Closed(ms, ["format", "items"], "crypto_material", EnvelopeInvalid);
    var format :- NonEmptyStr(ms, "format", EnvelopeInvalid);
    var items :- ReqArr(ms, "items", EnvelopeInvalid);
    var parsed :- Collect(seq(|items|, i requires 0 <= i < |items| => ParseItem(items[i])));
    if !DistinctItemIds(parsed) then Fail(EnvelopeInvalid, "crypto_material: duplicate item id")
    else if format != CryptoFormat then Fail(EnvelopeUnsupportedFormat, "crypto_material.format: " + format)
    else Ok(parsed)
  }

  /** 3.3.7.1: one device evidence item's id. */
  function ParseDeviceItem(v: Value): (r: Chk<string>)
    ensures r.Err? ==> r.fault.code == EnvelopeInvalid
  {
    match v {
      case JObject(ms) =>
        var _ :- Closed(ms, ["id", "kind", "vendor", "format", "evidence"], "device item", EnvelopeInvalid);
        NonEmptyStr(ms, "id", EnvelopeInvalid)
      case _ => Fail(EnvelopeInvalid, "device items: not an object")
    }
  }

  /** Holds when no two strings repeat. */
  predicate Distinct(ids: seq<string>) { forall i, j :: 0 <= i < j < |ids| ==> ids[i] != ids[j] }

  /** 3.3.7: the device_evidence section, which proves nothing (7.2.5). */
  function ParseDeviceSection(b: bytes): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == EnvelopeInvalid || r.fault.code == EnvelopeUnsupportedFormat
  {
    var ms :- ParseObj(b, EnvelopeInvalid, "device_evidence");
    var _ :- Closed(ms, ["format", "items"], "device_evidence", EnvelopeInvalid);
    var format :- NonEmptyStr(ms, "format", EnvelopeInvalid);
    var items :- ReqArr(ms, "items", EnvelopeInvalid);
    var ids :- Collect(seq(|items|, i requires 0 <= i < |items| => ParseDeviceItem(items[i])));
    if !Distinct(ids) then Fail(EnvelopeInvalid, "device_evidence: duplicate item id")
    else if format != DeviceFormat then Fail(EnvelopeUnsupportedFormat, "device_evidence.format: " + format)
    else Ok(())
  }

  /** The format suffix after the collateral prefix, or the whole format when it has none. */
  function Suffix(format: string): string { if StartsWith(format, CollateralPrefix) then format[|CollateralPrefix|..] else format }

  /** 3.4.4: the data shape of a known (role, format); an unknown pair has no shape and is ignored. */
  function CheckEntryData(role: string, format: string, data: Members): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == CollateralInvalid
  {
    var f := Suffix(format);
    var code := CollateralInvalid;
    var bundleShape := (ms: Members) => (match Member(ms, "sigstore_bundle") { case Some(JObject(_)) => true case None => true case _ => false });
    if role == "endorsement" && f == "amd-vcek/v1" then
      var _ :- Closed(data, ["vcek_der_base64", "cert_chain_pem"], f, code);
      var _ :- OptB64(data, "vcek_der_base64", code);
      var _ :- OptStr(data, "cert_chain_pem", code);
      Ok(())
    else if role == "endorsement" && f == "amd-crl/v1" then
      var _ :- Closed(data, ["crl_der_base64"], f, code);
      var _ :- OptB64(data, "crl_der_base64", code);
      Ok(())
    else if role == "endorsement" && f == "intel-pcs/v1" then
      var _ :- Closed(data, ["responses"], f, code);
      var rs :- Arr(data, "responses", code);
      if forall i :: 0 <= i < |rs| ==> rs[i].JObject? && OnlyMembers(rs[i].members, ["url", "headers", "body_base64"]) then Ok(())
      else Fail(code, "intel-pcs responses: malformed")
    else if role == "reference-values" && (f == "sigstore-code/v1" || f == "sigstore-platform/v1") then
      var _ :- Closed(data, ["repo", "tag", "digest", "sigstore_bundle"], f, code);
      var _ :- OptStr(data, "repo", code);
      var _ :- OptStr(data, "tag", code);
      var _ :- OptStr(data, "digest", code);
      if bundleShape(data) then Ok(()) else Fail(code, f + ": sigstore_bundle not an object")
    else if role == "reference-values" && (f == "sigstore-freshness/v1" || f == "artifact-freshness/v1") then
      var _ :- Closed(data, ["sigstore_bundle"], f, code);
      if bundleShape(data) then Ok(()) else Fail(code, f + ": sigstore_bundle not an object")
    else if role == "reference-values" && (f == "config-endorsement/v1" || f == "config-endorsement/v2") then
      var _ :- Closed(data, if f == "config-endorsement/v1" then ["endorsement_ref", "config_base64", "sigstore_bundle"] else ["endorsement_ref", "config_base64", "sigstore_bundle", "issuer_certificate_der"], f, code);
      var _ :- OptStr(data, "endorsement_ref", code);
      var _ :- OptB64(data, "config_base64", code);
      var _ :- OptB64(data, "issuer_certificate_der", code);
      if bundleShape(data) then Ok(()) else Fail(code, f + ": sigstore_bundle not an object")
    else if role == "reference-values" && f == "config/v1" then
      var _ :- Closed(data, ["config_base64"], f, code);
      var _ :- OptB64(data, "config_base64", code);
      Ok(())
    else if role == "reference-values" && f == "igvm-runtime/v1" then
      var _ :- Closed(data, ["repo", "tag", "digest", "manifest_base64", "sigstore_bundle"], f, code);
      var _ :- OptStr(data, "repo", code);
      var _ :- OptStr(data, "tag", code);
      var _ :- OptStr(data, "digest", code);
      var _ :- OptB64(data, "manifest_base64", code);
      if bundleShape(data) then Ok(()) else Fail(code, f + ": sigstore_bundle not an object")
    else if role == "reference-values" && f == "container-provenance/v1" then
      var _ :- Closed(data, ["digest", "sigstore_bundle"], f, code);
      var _ :- OptStr(data, "digest", code);
      if bundleShape(data) then Ok(()) else Fail(code, f + ": sigstore_bundle not an object")
    else Ok(())
  }

  /** 3.4.5, 3.4.6: the reserved ids and the profile rules of one entry. */
  function CheckEntryRules(e: Entry, config: bool): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == CollateralConflict
  {
    var f := Suffix(e.format);
    var code := CollateralConflict;
    var isConfig := f == "config-endorsement/v1" || f == "config-endorsement/v2" || f == "config/v1";
    var refv := e.role == "reference-values";
    if (e.id == "tinfoil-config" || isConfig) && !(e.id == "tinfoil-config" && isConfig && refv) then Fail(code, e.id + ": the config entry has id tinfoil-config, a config format and role reference-values")
    else if (e.id == "runtime" || f == "igvm-runtime/v1") && !(e.id == "runtime" && f == "igvm-runtime/v1" && refv) then Fail(code, e.id + ": the runtime entry has id runtime, format igvm-runtime/v1 and role reference-values")
    else if (f == "artifact-freshness/v1" || e.id == "runtime-freshness") && !(f == "artifact-freshness/v1" && refv && (e.id == "platform-freshness" || e.id == "runtime-freshness")) then Fail(code, e.id + ": artifact freshness entries are platform-freshness or runtime-freshness")
    else if e.id == "platform" && !(f == "sigstore-platform/v1" && refv) then Fail(code, "platform: the platform entry has format sigstore-platform/v1 and role reference-values")
    else if config && f == "sigstore-code/v1" then Fail(code, e.id + ": sigstore-code/v1 under the config profile")
    else if !config && (e.id == "tinfoil-config" || e.id == "runtime") then Fail(code, e.id + ": a config entry under the release profile")
    else if config && f == "sigstore-freshness/v1" then Fail(code, e.id + ": sigstore-freshness/v1 under the config profile")
    else if !config && f == "artifact-freshness/v1" then Fail(code, e.id + ": artifact-freshness/v1 under the release profile")
    else Ok(())
  }

  /** 3.4.1 to 3.4.6: one collateral entry. */
  function ParseEntry(v: Value, config: bool): (r: Chk<Entry>)
    ensures r.Err? ==> r.fault.code == CollateralInvalid || r.fault.code == CollateralConflict
  {
    match v {
      case JObject(ms) =>
        var code := CollateralInvalid;
        var _ :- Closed(ms, ["id", "role", "format", "subjects", "data"], "collateral entry", code);
        var id :- NonEmptyStr(ms, "id", code);
        var role :- Str(ms, "role", code);
        var format :- NonEmptyStr(ms, "format", code);
        var subjects :- Arr(ms, "subjects", code);
        var data :- Obj(ms, "data", code);
        if !(forall i :: 0 <= i < |subjects| ==> subjects[i].JString?) then Fail(code, id + ": subjects not strings")
        else if role != "endorsement" && role != "reference-values" then Fail(code, id + ": role " + role)
        else
          var _ :- CheckEntryData(role, format, data);
          var e := Entry(id, role, format, seq(|subjects|, i requires 0 <= i < |subjects| => subjects[i].s), data);
          var _ :- CheckEntryRules(e, config);
          Ok(e)
      case _ => Fail(CollateralInvalid, "collateral: entry not an object")
    }
  }

  /** Holds when no two entries share an id (3.4.1). */
  predicate DistinctEntryIds(es: seq<Entry>) { forall i, j :: 0 <= i < j < |es| ==> es[i].id != es[j].id }

  /** 3.2.1 to 3.2.9: the envelope members, the sections decoded, the collateral array kept for 3.4. */
  datatype Header = Header(nonceHex: string, reportDataHex: string, cpuFormat: string, quote: bytes, cmHash: bytes, deHash: bytes,
                           cmBytes: bytes, deBytes: bytes, config: bool, collateral: seq<Value>)

  /** 3.2.1 to 3.2.9, in order: the envelope. */
  function ParseHeader(raw: bytes): (r: Chk<Header>)
    ensures r.Err? ==> Layer(r.fault.code) == "envelope"
    ensures r.Ok? ==> |r.value.cmHash| == 32 && |r.value.deHash| == 32 && |r.value.cmBytes| > 0 && |r.value.deBytes| > 0
  {
    var ms :- ParseObj(raw, EnvelopeInvalid, "document");
    var _ :- Closed(ms, ["format", "challenge", "cpu_evidence", "crypto_material", "device_evidence", "collateral", "collateral_format"], "document", EnvelopeInvalid);
    var format :- NonEmptyStr(ms, "format", EnvelopeInvalid);
    var challenge :- Obj(ms, "challenge", EnvelopeInvalid);
    var cpu :- Obj(ms, "cpu_evidence", EnvelopeInvalid);
    var cm :- B64(ms, "crypto_material", EnvelopeInvalid);
    var de :- B64(ms, "device_evidence", EnvelopeInvalid);
    var collateral :- Arr(ms, "collateral", EnvelopeInvalid);
    var cf :- OptStr(ms, "collateral_format", EnvelopeInvalid);
    if format != DocFormat then Fail(EnvelopeUnsupportedFormat, "format: " + format)
    else
      var (nonceHex, rdHex) :- ParseChallenge(challenge);
      var (cpuFormat, quote, cmHash, deHash) :- ParseCpuEvidence(cpu);
      if |cm| == 0 || |de| == 0 then Fail(EnvelopeInvalid, "crypto_material or device_evidence: empty")
      else
        var cfv := if cf.Some? then cf.value else "";
        if cfv != "" && cfv != CollateralV2 && cfv != CollateralV3 then Fail(EnvelopeUnsupportedFormat, "collateral_format: " + cfv)
        else Ok(Header(nonceHex, rdHex, cpuFormat, quote, cmHash, deHash, cm, de, cfv == CollateralV3, collateral))
  }

  /** 3.2.1 to 3.4.6, in order: the document. */
  function ParseDocument(raw: bytes): (r: Chk<Doc>)
    ensures r.Err? ==> Layer(r.fault.code) == "envelope"
    ensures r.Ok? ==> |r.value.cmHash| == 32 && |r.value.deHash| == 32 && |r.value.cmBytes| > 0 && |r.value.deBytes| > 0
  {
    var h :- ParseHeader(raw);
    var items :- ParseCryptoSection(h.cmBytes);
    var _ :- ParseDeviceSection(h.deBytes);
    var entries :- Collect(seq(|h.collateral|, i requires 0 <= i < |h.collateral| => ParseEntry(h.collateral[i], h.config)));
    if !DistinctEntryIds(entries) then Fail(CollateralInvalid, "collateral: duplicate id")
    else Ok(Doc(h.nonceHex, h.reportDataHex, h.cpuFormat, h.quote, h.cmHash, h.deHash, h.cmBytes, h.deBytes, items, h.config, entries))
  }

  /** 3.4.7: the first entry of a role and format, serving the CPU when asked. */
  function FindEntry(es: seq<Entry>, role: string, suffix: string, cpu: bool): Option<Entry>
    ensures FindEntry(es, role, suffix, cpu).Some? ==> FindEntry(es, role, suffix, cpu).value in es
  {
    if |es| == 0 then None
    else if es[0].role == role && Suffix(es[0].format) == suffix && (!cpu || "cpu" in es[0].subjects) then Some(es[0])
    else FindEntry(es[1..], role, suffix, cpu)
  }

  /** 3.4.7: the entry with an id. */
  function FindId(es: seq<Entry>, id: string): Option<Entry>
    ensures FindId(es, id).Some? ==> FindId(es, id).value in es
  {
    if |es| == 0 then None else if es[0].id == id then Some(es[0]) else FindId(es[1..], id)
  }

  // ---------------------------------------------------------------------------
  // SPEC 5.1: the envelope.

  /** 5.1.5: the label of the expected REPORT_DATA, 33 ASCII bytes. */
  const ReportDataLabel: bytes := AsciiBytes("https://tinfoil.sh/report-data/v1")

  /** 5.1.5: what the hash of the expected REPORT_DATA covers. */
  function ReportDataInput(nonce: bytes, cmHash: bytes, deHash: bytes): bytes { ReportDataLabel + nonce + cmHash + deHash }

  /** What the envelope step established: the document, the section hashes and the expected REPORT_DATA when a nonce was given. */
  datatype Env = Env(doc: Doc, cmHash: bytes, deHash: bytes, reportData: Option<bytes>)

  /** 5.1.4 to 5.1.6 as a ghost model over the native hash: the hashes and the challenge agree. */
  ghost predicate EnvelopeBound(c: Crypto, doc: Doc, nonce: Option<bytes>, env: Env)
    reads c
  {
    && env.doc == doc
    && env.cmHash == c.Sha256Of(doc.cmBytes) && env.deHash == c.Sha256Of(doc.deBytes)
    && (nonce.Some? ==> doc.cmHash == env.cmHash && doc.deHash == env.deHash
                        && doc.nonceHex == EncodeHex(nonce.value)
                        && env.reportData == Some(c.Sha256Of(ReportDataInput(nonce.value, env.cmHash, env.deHash)) + Zeros(32))
                        && doc.reportDataHex == EncodeHex(env.reportData.value))
    && (nonce.None? ==> env.reportData.None?)
  }

  /** 5.1: parse the document, then bind the challenge to the nonce and the sections (5.1.3 to 5.1.6 only with a nonce; a block stage passes none). */
  method CheckEnvelope(c: Crypto, raw: bytes, nonce: Option<bytes>) returns (r: Chk<Env>)
    requires nonce.Some? ==> |nonce.value| == 32
    ensures r.Ok? ==> ParseDocument(raw) == Ok(r.value.doc) && EnvelopeBound(c, r.value.doc, nonce, r.value)
    ensures r.Err? ==> Layer(r.fault.code) == "envelope"
    ensures ParseDocument(raw).Err? ==> r.Err? && r.fault == ParseDocument(raw).fault
  {
    var parsed := ParseDocument(raw);
    if parsed.Err? { return Err(parsed.fault); }
    var doc := parsed.value;
    var cmHash := c.Sha256(doc.cmBytes);
    var deHash := c.Sha256(doc.deBytes);
    if nonce.None? { return Ok(Env(doc, cmHash, deHash, None)); }
    if doc.nonceHex != EncodeHex(nonce.value) { return Fail(EnvelopeNonceMismatch, "challenge.nonce differs from the caller's nonce"); }
    if doc.cmHash != cmHash || doc.deHash != deHash { return Fail(EnvelopeHashMismatch, "endorsed hashes differ from the section hashes"); }
    var h := c.Sha256(ReportDataInput(nonce.value, cmHash, deHash));
    var rd := h + Zeros(32);
    if doc.reportDataHex != EncodeHex(rd) { return Fail(EnvelopeReportDataMismatch, "challenge.report_data differs from the expected REPORT_DATA"); }
    return Ok(Env(doc, cmHash, deHash, Some(rd)));
  }

  // ---------------------------------------------------------------------------
  // The native surface (NOTES section 5): the Sigstore trait plus RSASSA-PSS
  // (SHA-384, MGF1-SHA-384, salt 48) over a SHA-384 digest, for the AMD chain
  // and CRL. One native class implements both traits.

  /** The primitives a port supplies: Sigstore's six plus RSASSA-PSS (SHA-384, MGF1-SHA-384, salt 48) over the message with an SPKI key. */
  @AssumeCrossModuleTermination
  trait Crypto extends Sigstore.Crypto {
    ghost predicate RsaPssOk(spki: bytes, digest: bytes, sig: bytes)
    method VerifyRsaPssSha384(spki: bytes, msg: bytes, sig: bytes) returns (ok: bool) ensures ok == RsaPssOk(spki, Sha384Of(msg), sig)
  }

  // ---------------------------------------------------------------------------
  // SPEC 5.2: provenance, delegated to the Sigstore core bundle by bundle.

  /** The bundle kinds of 6.1.3. */
  datatype Kind = CodeKind | PlatformKind | WitnessKind | ConfigKind | RuntimeKind | ContainerKind | FreshnessKind

  /** The kind's name in a PROVENANCE_BUNDLE message (6.1.3). */
  function KindName(k: Kind): string
  {
    match k
    case CodeKind => "code" case PlatformKind => "platform" case WitnessKind => "witness"
    case ConfigKind => "config" case RuntimeKind => "runtime" case ContainerKind => "container" case FreshnessKind => "freshness"
  }

  /** The kinds verified under a certificate identity with a pattern (5.2.8, 5.2.12.3, 5.2.17). */
  predicate IsPatternKind(k: Kind) { k.CodeKind? || k.PlatformKind? || k.WitnessKind? }

  /** 4.5.1: the OIDC issuer of every certificate-signed bundle. */
  const GithubIssuer := "https://token.actions.githubusercontent.com"
  /** 4.5.1: the Fulcio runner environment extension and its required value. */
  const RunnerExt: (string, string) := ("1.3.6.1.4.1.57264.1.11", "github-hosted")
  /** 4.5.3: the platform endorsements repository. */
  const CvmimageRepo := "tinfoilsh/cvmimage"
  /** 4.5.3: the SAN prefix of a platform release, the tag's `platform-v` included. */
  const PlatformSanPrefix := "https://github.com/tinfoilsh/cvmimage/.github/workflows/platform-release.yml@refs/tags/platform-v"
  /** 4.5.4: the exact SAN of a freshness witness. */
  const WitnessSanText := "https://github.com/tinfoilsh/freshness-witness/.github/workflows/freshness.yml@refs/heads/main"
  /** 5.2.10: the code statement's predicate type. */
  const MultiplatformType := "https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1"
  /** 5.2.13.1: the release-profile platform endorsements format. */
  const EndorsementsV1 := "https://tinfoil.sh/predicate/platform-endorsements/v1"
  /** 5.2.13.1: the config-profile platform endorsements format. */
  const EndorsementsV2 := "https://tinfoil.sh/predicate/platform-endorsements/v2"
  /** 5.2.18.1: the witness statement's predicate type. */
  const FreshnessType := "https://tinfoil.sh/predicate/freshness-witness/v1"
  /** The Fulcio extension OID prefix. */
  const Fulcio := "1.3.6.1.4.1.57264.1."

  /** 4.5.2: the SAN pattern of the pinned repository's code release. */
  function CodeSan(repo: string): Sigstore.SanSpec { Sigstore.Pat("https://github.com/" + repo + "/.github/workflows/*@refs/tags/**") }

  /** 4.5.3: the SAN pattern of a platform release. */
  const PlatformSan: Sigstore.SanSpec := Sigstore.Pat(PlatformSanPrefix + "**")

  /** 4.5.4: the SAN of a freshness witness. */
  const WitnessSan: Sigstore.SanSpec := Sigstore.Exact(WitnessSanText)

  /** 5.2.1: the Sigstore policy of a certificate-signed bundle with a SAN: the 4.5.1 identity, thresholds 1 and 1, observer time required, selector first, no now. */
  function CertPolicy(san: Sigstore.SanSpec): Sigstore.Policy
  {
    Sigstore.Policy(Sigstore.CertIdentity(Sigstore.Identity(san, Sigstore.URI, GithubIssuer, [RunnerExt])), 1, 1, Sigstore.First, true, None)
  }

  /** The policy of each pattern kind (5.2.8, 5.2.12.3, 5.2.17); the config profile's kinds build theirs by name (RuntimePolicy, ContainerPolicy, KeySetPolicy). */
  function PolicyOf(k: Kind, repo: string): Sigstore.Policy
    requires IsPatternKind(k)
  {
    if k.CodeKind? then CertPolicy(CodeSan(repo)) else if k.PlatformKind? then CertPolicy(PlatformSan) else CertPolicy(WitnessSan)
  }

  /** 3.4.4, 5.2.1: the serialized bytes of an entry's sigstore_bundle (JCS of the parsed member); empty when absent or unserializable, which the Sigstore core rejects. */
  function BundleBytes(e: Entry): bytes
  {
    // shortcut: the member is re-serialized canonically rather than cut out of the document; equal for the Sigstore core, which parses it again
    match Member(e.data, "sigstore_bundle") {
      case Some(JObject(ms)) => (match Jcs.Serialize(JObject(ms)) { case Some(s) => Utf8Strict.Encode(s) case None => [] })
      case _ => []
    }
  }

  /** The Sigstore artifact input of a digest. */
  function DigestInput(digest: bytes): Sigstore.ArtifactInput { Sigstore.ArtifactInput(None, Some(digest)) }

  /** What a successful delegation proves: the Sigstore core's Proves for the bundle under the policy and the digest. */
  ghost predicate Passed(c: Crypto, bundle: bytes, root: bytes, policy: Sigstore.Policy, digest: bytes, v: Sigstore.Verified)
    reads c
  {
    exists keys :: Sigstore.Proves(c, bundle, root, policy, DigestInput(digest), keys, digest, v)
  }

  /** 5.2.1: one bundle through the Sigstore core; a failure is PROVENANCE_BUNDLE with the core's code nested (6.1.3).
      `rt` is the root LoadRoot returned for `root` when the caller loaded it once (the release profile verifies four
      bundles against one root); None loads it here. */
  method VerifyBundle(c: Crypto, kind: Kind, bundle: bytes, root: bytes, rt: Option<Sigstore.Root>, policy: Sigstore.Policy, digest: bytes) returns (r: Chk<Sigstore.Verified>)
    requires rt.Some? ==> Sigstore.Loaded(c, root, rt.value)
    ensures r.Ok? ==> Passed(c, bundle, root, policy, digest, r.value)
    ensures r.Err? ==> r.fault.code == ProvenanceBundle
  {
    if rt.Some? { r := VerifyBundleWith(c, kind, bundle, rt.value, root, policy, digest); return; }
    var out := Sigstore.Verify(c, bundle, root, policy, DigestInput(digest));
    match out {
      case Success(v) => return Ok(v);
      case Failure(f) => return Err(VerFault(ProvenanceBundle, KindName(kind) + ": " + f.message, Some(f.code)));
    }
  }

  /** 5.2.1 over a root LoadRoot returned (the config profile verifies several bundles against one root). */
  method VerifyBundleWith(c: Crypto, kind: Kind, bundle: bytes, rt: Sigstore.Root, ghost root: bytes, policy: Sigstore.Policy, digest: bytes) returns (r: Chk<Sigstore.Verified>)
    requires Sigstore.Loaded(c, root, rt)
    ensures r.Ok? ==> Passed(c, bundle, root, policy, digest, r.value)
    ensures r.Err? ==> r.fault.code == ProvenanceBundle
  {
    var out := Sigstore.VerifyWithRoot(c, bundle, rt, root, policy, DigestInput(digest));
    match out {
      case Ok(v) => return Ok(v);
      case Err(f) => return Err(VerFault(ProvenanceBundle, KindName(kind) + ": " + f.message, Some(f.code)));
    }
  }

  /** The statement of a successful delegation (5.2.6): its members, subjects, predicate type and predicate value. */
  datatype Statement = Statement(subjects: seq<Value>, predicateType: string, pred: Value)

  /** 5.2.6: the statement bytes parsed again; the predicate is the parsed member's value, as the strict reader is deterministic. */
  function ParseStatement(payload: Option<bytes>): (r: Chk<Statement>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement
  {
    // shortcut: the predicate is read as the parsed member, not as a byte span; equal under the strict reader of 3.1
    if payload.None? then Fail(ProvenanceStatement, "no in-toto statement")
    else
      var ms :- ParseObj(payload.value, ProvenanceStatement, "statement");
      var subjects :- ReqArr(ms, "subject", ProvenanceStatement);
      var pt :- Str(ms, "predicateType", ProvenanceStatement);
      match Member(ms, "predicate") { case Some(p) => Ok(Statement(subjects, pt, p)) case None => Fail(ProvenanceStatement, "predicate: missing") }
  }

  /** The authenticated artifact of a bundle (5.2.5): repository, tag, commit, the first subject's name and the digest. */
  datatype Artifact = Artifact(repo: string, tag: string, commit: string, subjectName: string, digest: bytes)

  /** The Fulcio extensions of a result's signer, empty for a key signer. */
  function FulcioOf(v: Sigstore.Verified): seq<(string, string)>
  {
    match v.signer case IdentityOut(_, _, f) => f case KeyOut(_) => []
  }

  /** The SAN of a result's signer, empty for a key signer. */
  function SanOf(v: Sigstore.Verified): string
  {
    match v.signer case IdentityOut(san, _, _) => san.value case KeyOut(_) => ""
  }

  /** Holds for a 40-character lowercase hex commit (5.2.5.1). */
  predicate IsCommit(s: string) { |s| == 40 && IsLowerHex(s) }

  /** 4.5.7: the cvmimage repository and owner ids. */
  predicate CvmimageIds(fulcio: seq<(string, string)>)
  {
    Sigstore.Lookup(fulcio, Fulcio + "15") == Some("902195777") && Sigstore.Lookup(fulcio, Fulcio + "17") == Some("168487856")
  }

  /** 5.2.5: the authenticated artifact of a successful delegation. */
  function ReadArtifact(v: Sigstore.Verified, st: Statement, repo: string, digest: bytes): (r: Chk<Artifact>)
    ensures r.Err? ==> r.fault.code == ProvenanceIdentity || r.fault.code == ProvenanceSubject
    ensures r.Ok? ==> r.value.repo == repo && r.value.digest == digest && |r.value.tag| > 0 && IsCommit(r.value.commit)
  {
    var f := FulcioOf(v);
    var ref := Sigstore.Lookup(f, Fulcio + "14");
    var commit := Sigstore.Lookup(f, Fulcio + "13");
    if ref.None? then Fail(ProvenanceIdentity, "source repository ref extension absent")
    else if !StartsWith(ref.value, "refs/tags/") then Fail(ProvenanceIdentity, "ref is not a tag: " + ref.value)
    else if |ref.value| == 10 then Fail(ProvenanceIdentity, "ref names an empty tag")
    else if commit.None? then Fail(ProvenanceIdentity, "source repository digest extension absent")
    else if !IsCommit(commit.value) then Fail(ProvenanceIdentity, "source repository digest is not a commit")
    else if |st.subjects| == 0 || !st.subjects[0].JObject? then Fail(ProvenanceSubject, "subject[0]: not an object")
    else match Member(st.subjects[0].members, "name") {
      case Some(JString(name)) => if |name| == 0 then Fail(ProvenanceSubject, "subject[0].name: empty") else Ok(Artifact(repo, ref.value[10..], commit.value, name, digest))
      case _ => Fail(ProvenanceSubject, "subject[0].name: missing")
    }
  }

  /** A register (2.1.10) of hex of either case, 96 characters. */
  function Register(s: string): Option<bytes>
    ensures Register(s).Some? ==> |Register(s).value| == 48
  {
    if |s| == 96 then (match DecodeHex(s) { case Some(b) => if |b| == 48 then Some(b) else None case None => None }) else None
  }

  /** 5.2.10: a JSON number whose value is an integer in [0, 2^63): digits, optionally a fraction of zeros. */
  function IntegralNumber(v: Value): Option<nat>
  {
    // shortcut: an exponent form like 8e0 is refused; add it when a producer emits one
    match v {
      case JNumber(raw) =>
        var j := Digits(raw, 0);
        if j == 0 || !(j == |raw| || (raw[j] == '.' && j + 1 < |raw| && forall k :: j < k < |raw| ==> raw[k] == '0')) then None
        else
          DigitsRun(raw, 0);
          var n := Sigstore.DigitsValue(raw[..j]);
          if n <= Sigstore.Int64Max then Some(n) else None
      case _ => None
    }
  }

  /** Proof helper: every character before Digits(s, i) from i on is a digit. */
  lemma DigitsRun(s: string, i: nat)
    requires i <= |s|
    ensures forall k :: i <= k < Digits(s, i) ==> IsDigit(s[k])
    decreases |s| - i
  {
    if i < |s| && IsDigit(s[i]) { DigitsRun(s, i + 1); }
  }

  /** The vm_shape of a code release (5.2.10). */
  datatype Shape = Shape(cpus: nat, memoryMb: nat, gpus: nat, disks: nat)

  /** One vm_shape member as an integral number. */
  function ShapeMember(ms: Members, name: string): (r: Chk<nat>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement
  {
    match Member(ms, name) {
      case Some(v) => (match IntegralNumber(v) { case Some(n) => Ok(n) case None => Fail(ProvenanceStatement, "vm_shape." + name + ": not a non-negative integer") })
      case None => Fail(ProvenanceStatement, "vm_shape." + name + ": missing")
    }
  }

  /** A register member of hex of either case (5.2.10). */
  function RegisterMember(ms: Members, name: string): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement
    ensures r.Ok? ==> |r.value| == 48
  {
    var s :- Str(ms, name, ProvenanceStatement);
    match Register(s) { case Some(b) => Ok(b) case None => Fail(ProvenanceStatement, name + ": not a 48-byte register") }
  }

  /** The code release's values (5.2.10, 5.2.11): the SEV-SNP launch, the TDX RTMR1 and RTMR2, the shape. */
  datatype CodeValues = CodeValues(launch: bytes, rtmr1: bytes, rtmr2: bytes, shape: Shape)

  /** 5.2.10: the code statement's predicate. */
  function ParseCodePredicate(st: Statement): (r: Chk<CodeValues>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement
    ensures r.Ok? ==> |r.value.launch| == 48
  {
    var code := ProvenanceStatement;
    if st.predicateType != MultiplatformType then Fail(code, "predicateType: " + st.predicateType)
    else if !st.pred.JObject? then Fail(code, "predicate: not an object")
    else
      var ms := st.pred.members;
      var launch :- RegisterMember(ms, "snp_measurement");
      var tdx :- Obj(ms, "tdx_measurement", code);
      var rtmr1 :- RegisterMember(tdx, "rtmr1");
      var rtmr2 :- RegisterMember(tdx, "rtmr2");
      var shape :- Obj(ms, "vm_shape", code);
      var cpus :- ShapeMember(shape, "cpus");
      var memoryMb :- ShapeMember(shape, "memory_mb");
      var gpus :- ShapeMember(shape, "gpus");
      var disks :- ShapeMember(shape, "disks");
      Ok(CodeValues(launch, rtmr1, rtmr2, Shape(cpus, memoryMb, gpus, disks)))
  }

  /** 5.2.4: a digest handed to the core is lowercase hex of 32 bytes. */
  function DigestOf(s: string): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement
    ensures r.Ok? ==> |r.value| == 32
  {
    match LowerHex(s) { case Some(b) => if |b| == 32 then Ok(b) else Fail(ProvenanceStatement, "digest: not 32 bytes") case None => Fail(ProvenanceStatement, "digest: not lowercase hex") }
  }

  /** The optional string hint of an entry, empty when absent. */
  function Hint(e: Entry, name: string): string
  {
    match Member(e.data, name) { case Some(JString(s)) => s case _ => "" }
  }

  /** What the code bundle established (5.2.7 to 5.2.11). */
  datatype CodeOut = CodeOut(artifact: Artifact, values: CodeValues)

  /** 5.2.7: the code entry and the tag and digest in force. */
  function CodeInputs(doc: Doc, pin: Pin): (r: Chk<(Entry, string, bytes)>)
    ensures r.Err? ==> r.fault.code == ProvenanceCollateralMissing || r.fault.code == ProvenanceStatement
    ensures r.Ok? ==> FindEntry(doc.entries, "reference-values", "sigstore-code/v1", false) == Some(r.value.0) && |r.value.2| == 32
  {
    match FindEntry(doc.entries, "reference-values", "sigstore-code/v1", false) {
      case None => Fail(ProvenanceCollateralMissing, "no sigstore-code/v1 entry")
      case Some(e) =>
        var tag := if pin.tag.Some? then pin.tag.value else Hint(e, "tag");
        var digest :- (if pin.digest.Some? then Ok(pin.digest.value) else DigestOf(Hint(e, "digest")));
        if |digest| != 32 then Fail(ProvenanceStatement, "digest: not 32 bytes") else Ok((e, tag, digest))
    }
  }

  /** 5.2.9: the post-checks on the code signer identity. */
  function CheckCodeIdentity(a: Artifact, tag: string, fulcio: seq<(string, string)>): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == ProvenanceIdentity
  {
    if |tag| > 0 && a.tag != tag then Fail(ProvenanceIdentity, "authenticated tag " + a.tag + " differs from " + tag)
    else if a.repo == CvmimageRepo && !CvmimageIds(fulcio) then Fail(ProvenanceIdentity, "cvmimage repository ids absent or different")
    else Ok(())
  }

  /** What the code bundle proves: the Sigstore core passed it under the code policy for the pinned repository and the digest in force. */
  ghost predicate CodePassed(c: Crypto, doc: Doc, pin: Pin, root: bytes, out: CodeOut)
    reads c
  {
    && CodeInputs(doc, pin).Ok?
    && var (e, tag, digest) := CodeInputs(doc, pin).value;
    && out.artifact.repo == pin.repo && out.artifact.digest == digest
    && exists v :: Passed(c, BundleBytes(e), root, PolicyOf(CodeKind, pin.repo), digest, v)
  }

  /** 5.2.7 to 5.2.11: the code bundle of the release profile. */
  method AuthenticateCode(c: Crypto, doc: Doc, pin: Pin, root: bytes, rt: Option<Sigstore.Root>) returns (r: Chk<CodeOut>)
    requires rt.Some? ==> Sigstore.Loaded(c, root, rt.value)
    ensures r.Ok? ==> CodePassed(c, doc, pin, root, r.value)
    ensures r.Err? ==> Layer(r.fault.code) == "provenance"
  {
    var inputs := CodeInputs(doc, pin);
    if inputs.Err? { return Err(inputs.fault); }
    var (e, tag, digest) := inputs.value;
    var vR := VerifyBundle(c, CodeKind, BundleBytes(e), root, rt, PolicyOf(CodeKind, pin.repo), digest);
    if vR.Err? { return Err(vR.fault); }
    var v := vR.value;
    var stR := ParseStatement(v.statement);
    if stR.Err? { return Err(stR.fault); }
    var aR := ReadArtifact(v, stR.value, pin.repo, digest);
    if aR.Err? { return Err(aR.fault); }
    var idR := CheckCodeIdentity(aR.value, tag, FulcioOf(v));
    if idR.Err? { return Err(idR.fault); }
    var pR := ParseCodePredicate(stR.value);
    if pR.Err? { return Err(pR.fault); }
    return Ok(CodeOut(aR.value, pR.value));
  }

  // --- 5.2.12 to 5.2.16: the platform endorsements -----------------------------

  /** A platform measurement's shape (5.2.14); gpus absent matches any count (5.5.7). */
  datatype MShape = MShape(cpus: nat, memoryMb: nat, disks: nat, gpus: Option<nat>)

  /** A named TDX platform measurement (5.2.14). */
  datatype Measurement = Measurement(mrtd: bytes, rtmr0: bytes, shape: MShape)

  /** A TCB floor of a policy (5.2.15): fmc_spl optional, absent levels 0 (5.5.3). */
  datatype TcbSpec = TcbSpec(fmc: Option<nat>, bl: nat, tee: nat, snp: nat, ucode: nat)

  /** The guest policy bits a policy fixes (5.2.15, 5.5.13.2). */
  datatype GuestPolicy = GuestPolicy(debug: bool, smt: bool, migrateMa: bool, singleSocket: bool, cxlAllowed: bool, memAes256Xts: bool, raplDis: bool, ciphertextHidingDram: bool, pageSwapDisable: bool)

  /** The platform info bits a policy fixes (5.2.15, 5.5.19). */
  datatype PlatformInfo = PlatformInfo(smtEnabled: bool, tsmeEnabled: bool, eccEnabled: bool, raplDisabled: bool, ciphertextHidingDram: bool, aliasCheckComplete: bool, iommuWriteSafe: bool, tioEnabled: bool)

  /** An sev_snp policy block (5.2.15); versions are `major * 256 + minor`. */
  datatype SevPolicy = SevPolicy(minBuild: nat, minApi: nat, minAbi: nat, minGuestSvn: nat, minTcb: TcbSpec, minLaunchTcb: TcbSpec,
                                 guestPolicy: GuestPolicy, platformInfo: PlatformInfo, permitProvisional: bool, vmpl: nat,
                                 hostData: bytes, imageId: bytes, familyId: bytes, minLaunchMit: nat, minCurrentMit: nat)

  /** A tdx policy block (5.2.16). */
  datatype TdxPolicy = TdxPolicy(qeVendorId: bytes, minTeeTcbSvn: bytes, mrSeam: bytes, tdAttributes: bytes, xfam: bytes, minTcbEval: nat, platformMeasurements: seq<string>)

  /** A named policy: the block its platform names. */
  datatype PolicyBlock = SevBlock(sev: SevPolicy) | TdxBlock(tdx: TdxPolicy)

  /** The platform endorsements artifact (5.2.14): measurements, machines and policies by name. */
  datatype Endorsements = Endorsements(measurements: seq<(string, Measurement)>, machines: seq<(string, string)>, policies: seq<(string, PolicyBlock)>)

  /** The value under a name in an association list. */
  function Assoc<T>(pairs: seq<(string, T)>, key: string): Option<T>
  {
    if |pairs| == 0 then None else if pairs[0].0 == key then Some(pairs[0].1) else Assoc(pairs[1..], key)
  }

  /** 5.2.15: a `<maj>.<min>` version with each part 0..255, as `maj * 256 + min`. */
  function VersionOf(ms: Members, name: string): (r: Chk<nat>)
    ensures r.Err? ==> r.fault.code == PolicyArtifactInvalid
  {
    var s :- Str(ms, name, PolicyArtifactInvalid);
    match IndexOf(s, '.') {
      case None => Fail(PolicyArtifactInvalid, name + ": not <maj>.<min>")
      case Some(i) =>
        var a, b := s[..i], s[i + 1..];
        if |a| == 0 || |b| == 0 || !Sigstore.AllDigits(a) || !Sigstore.AllDigits(b) || |a| > 3 || |b| > 3 then Fail(PolicyArtifactInvalid, name + ": not <maj>.<min>")
        else
          var maj, min := Sigstore.DigitsValue(a), Sigstore.DigitsValue(b);
          if maj > 255 || min > 255 then Fail(PolicyArtifactInvalid, name + ": part above 255") else Ok(maj * 256 + min)
    }
  }

  /** 5.2.15: a TCB floor object. */
  function ParseTcbSpec(ms: Members, what: string): (r: Chk<TcbSpec>)
    ensures r.Err? ==> r.fault.code == PolicyArtifactInvalid
  {
    var code := PolicyArtifactInvalid;
    var _ :- Closed(ms, ["fmc_spl", "bl_spl", "tee_spl", "snp_spl", "ucode_spl"], what, code);
    var fmc :- OptIntIn(ms, "fmc_spl", 0, 255, code);
    var bl :- IntIn(ms, "bl_spl", 0, 255, code);
    var tee :- IntIn(ms, "tee_spl", 0, 255, code);
    var snp :- IntIn(ms, "snp_spl", 0, 255, code);
    var ucode :- IntIn(ms, "ucode_spl", 0, 255, code);
    Ok(TcbSpec(if fmc.Some? then Some(fmc.value as nat) else None, bl as nat, tee as nat, snp as nat, ucode as nat))
  }

  /** 5.2.15: the guest_policy object. */
  function ParseGuestPolicy(ms: Members): (r: Chk<GuestPolicy>)
    ensures r.Err? ==> r.fault.code == PolicyArtifactInvalid
  {
    var code := PolicyArtifactInvalid;
    var _ :- Closed(ms, ["debug", "smt", "migrate_ma", "single_socket", "cxl_allowed", "mem_aes256_xts", "rapl_dis", "ciphertext_hiding_dram", "page_swap_disable"], "guest_policy", code);
    var debug :- Bool(ms, "debug", code);
    var smt :- Bool(ms, "smt", code);
    var migrateMa :- Bool(ms, "migrate_ma", code);
    var singleSocket :- Bool(ms, "single_socket", code);
    var cxl :- OptBool(ms, "cxl_allowed", code);
    var aes :- OptBool(ms, "mem_aes256_xts", code);
    var rapl :- OptBool(ms, "rapl_dis", code);
    var chd :- OptBool(ms, "ciphertext_hiding_dram", code);
    var psd :- OptBool(ms, "page_swap_disable", code);
    Ok(GuestPolicy(debug, smt, migrateMa, singleSocket, cxl, aes, rapl, chd, psd))
  }

  /** 5.2.15: the platform_info object. */
  function ParsePlatformInfo(ms: Members): (r: Chk<PlatformInfo>)
    ensures r.Err? ==> r.fault.code == PolicyArtifactInvalid
  {
    var code := PolicyArtifactInvalid;
    var _ :- Closed(ms, ["smt_enabled", "tsme_enabled", "ecc_enabled", "rapl_disabled", "ciphertext_hiding_dram", "alias_check_complete", "iommu_write_safe", "tio_enabled"], "platform_info", code);
    var smt :- Bool(ms, "smt_enabled", code);
    var tsme :- Bool(ms, "tsme_enabled", code);
    var ecc :- Bool(ms, "ecc_enabled", code);
    var rapl :- Bool(ms, "rapl_disabled", code);
    var chd :- Bool(ms, "ciphertext_hiding_dram", code);
    var alias :- OptBool(ms, "alias_check_complete", code);
    var iommu :- OptBool(ms, "iommu_write_safe", code);
    var tio :- OptBool(ms, "tio_enabled", code);
    Ok(PlatformInfo(smt, tsme, ecc, rapl, chd, alias, iommu, tio))
  }

  /** 5.2.15: the members of an sev_snp block. */
  const SevPolicyMembers: seq<string> := ["minimum_build", "minimum_api_version", "minimum_abi_version", "minimum_guest_svn", "minimum_tcb", "minimum_launch_tcb", "guest_policy", "platform_info",
                                          "permit_provisional_firmware", "vmpl", "host_data", "image_id", "family_id", "require_author_key", "require_id_block",
                                          "minimum_launch_mitigation_vector", "minimum_current_mitigation_vector"]

  /** 5.2.15: host_data, required under /v1, absent or empty under /v2 (then empty). */
  function HostDataOf(ms: Members, v2: bool): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == PolicyArtifactInvalid
    ensures r.Ok? ==> |r.value| == (if v2 then 0 else 32)
    ensures r.Ok? && !v2 ==> HexN(ms, "host_data", 32, PolicyArtifactInvalid) == Ok(r.value)
    ensures r.Ok? && v2 ==> OptStr(ms, "host_data", PolicyArtifactInvalid).Ok? && OptStr(ms, "host_data", PolicyArtifactInvalid).value in [None, Some("")]
  {
    if !v2 then HexN(ms, "host_data", 32, PolicyArtifactInvalid)
    else var h :- OptStr(ms, "host_data", PolicyArtifactInvalid); if h.Some? && |h.value| > 0 then Fail(PolicyArtifactInvalid, "host_data: present under v2") else Ok([])
  }

  /** 5.2.15: an sev_snp block; v2 selects the /v2 artifact format's host_data rule. */
  function {:isolate_assertions} ParseSevPolicy(ms: Members, v2: bool): (r: Chk<SevPolicy>)
    ensures r.Err? ==> r.fault.code == PolicyArtifactInvalid
    ensures r.Ok? ==> |r.value.hostData| == (if v2 then 0 else 32) && |r.value.imageId| == 16 && |r.value.familyId| == 16
    ensures r.Ok? ==> OnlyMembers(ms, SevPolicyMembers) && r.value.vmpl <= 3 && r.value.minBuild <= 255 && r.value.minGuestSvn <= 0xFFFF_FFFF
    ensures r.Ok? ==> HostDataOf(ms, v2) == Ok(r.value.hostData)
                      && OptBool(ms, "require_author_key", PolicyArtifactInvalid) == Ok(false) && OptBool(ms, "require_id_block", PolicyArtifactInvalid) == Ok(false)
  {
    var code := PolicyArtifactInvalid;
    var _ :- Closed(ms, SevPolicyMembers, "sev_snp", code);
    var minBuild :- IntIn(ms, "minimum_build", 0, 255, code);
    var minApi :- VersionOf(ms, "minimum_api_version");
    var minAbi :- VersionOf(ms, "minimum_abi_version");
    var minGuestSvn :- IntIn(ms, "minimum_guest_svn", 0, 0xFFFF_FFFF, code);
    var tcbMs :- Obj(ms, "minimum_tcb", code);
    var minTcb :- ParseTcbSpec(tcbMs, "minimum_tcb");
    var ltcbMs :- Obj(ms, "minimum_launch_tcb", code);
    var minLaunchTcb :- ParseTcbSpec(ltcbMs, "minimum_launch_tcb");
    var gpMs :- Obj(ms, "guest_policy", code);
    var gp :- ParseGuestPolicy(gpMs);
    var piMs :- Obj(ms, "platform_info", code);
    var pi :- ParsePlatformInfo(piMs);
    var permit :- Bool(ms, "permit_provisional_firmware", code);
    var vmpl :- IntIn(ms, "vmpl", 0, 3, code);
    var hostData :- HostDataOf(ms, v2);
    var imageId :- HexN(ms, "image_id", 16, code);
    var familyId :- HexN(ms, "family_id", 16, code);
    var authorKey :- OptBool(ms, "require_author_key", code);
    var idBlock :- OptBool(ms, "require_id_block", code);
    // shortcut: the two mitigation vectors are read as int64, so a minimum of 2^63 or more is refused; widen when AMD defines such a bit
    var minLaunchMit :- IntIn(ms, "minimum_launch_mitigation_vector", 0, Sigstore.Int64Max, code);
    var minCurrentMit :- IntIn(ms, "minimum_current_mitigation_vector", 0, Sigstore.Int64Max, code);
    if authorKey || idBlock then Fail(code, "require_author_key and require_id_block must be false")
    else Ok(SevPolicy(minBuild as nat, minApi, minAbi, minGuestSvn as nat, minTcb, minLaunchTcb, gp, pi, permit, vmpl as nat, hostData, imageId, familyId, minLaunchMit as nat, minCurrentMit as nat))
  }

  /** 5.2.16: the members of a tdx block. */
  const TdxPolicyMembers: seq<string> := ["qe_vendor_id", "minimum_tee_tcb_svn", "mr_seam", "td_attributes", "xfam", "minimum_tcb_evaluation_data_number", "platform_measurements"]

  /** 5.2.16: a tdx block; every platform measurement name must be a key of measurements (checked by the caller); under /v2 there are none. */
  function {:isolate_assertions} ParseTdxPolicy(ms: Members, v2: bool): (r: Chk<TdxPolicy>)
    ensures r.Err? ==> r.fault.code == PolicyArtifactInvalid
    ensures r.Ok? ==> OnlyMembers(ms, TdxPolicyMembers) && (|r.value.platformMeasurements| > 0 <==> !v2) && |r.value.qeVendorId| == 16 && |r.value.mrSeam| == 48
  {
    var code := PolicyArtifactInvalid;
    var _ :- Closed(ms, TdxPolicyMembers, "tdx", code);
    var qe :- HexN(ms, "qe_vendor_id", 16, code);
    var svn :- HexN(ms, "minimum_tee_tcb_svn", 16, code);
    var mrSeam :- HexN(ms, "mr_seam", 48, code);
    var tda :- HexN(ms, "td_attributes", 8, code);
    var xfam :- HexN(ms, "xfam", 8, code);
    var minEval :- IntIn(ms, "minimum_tcb_evaluation_data_number", 0, Sigstore.Int64Max, code);
    var pm :- Arr(ms, "platform_measurements", code);
    if !(forall i :: 0 <= i < |pm| ==> pm[i].JString?) then Fail(code, "platform_measurements: not strings")
    else if |pm| == 0 && !v2 then Fail(code, "platform_measurements: required and non-empty under v1")
    else if |pm| > 0 && v2 then Fail(code, "platform_measurements: present under v2")
    else Ok(TdxPolicy(qe, svn, mrSeam, tda, xfam, minEval as nat, seq(|pm|, i requires 0 <= i < |pm| => pm[i].s)))
  }

  /** 5.2.14: one named policy. */
  function ParsePolicyBlock(name: string, v: Value, v2: bool): (r: Chk<(string, PolicyBlock)>)
    ensures r.Err? ==> r.fault.code == PolicyArtifactInvalid
    ensures r.Ok? ==> r.value.0 == name
  {
    var code := PolicyArtifactInvalid;
    match v {
      case JObject(ms) =>
        var _ :- Closed(ms, ["platform", "sev_snp", "tdx"], "policy " + name, code);
        var platform :- Str(ms, "platform", code);
        if platform == "sev-snp" then
          (if Has(ms, "tdx") then Fail(code, "policy " + name + ": tdx block under sev-snp")
           else var block :- Obj(ms, "sev_snp", code); var sev :- ParseSevPolicy(block, v2); Ok((name, SevBlock(sev))))
        else if platform == "tdx" then
          (if Has(ms, "sev_snp") then Fail(code, "policy " + name + ": sev_snp block under tdx")
           else var block :- Obj(ms, "tdx", code); var tdx :- ParseTdxPolicy(block, v2); Ok((name, TdxBlock(tdx))))
        else Fail(code, "policy " + name + ": platform " + platform)
      case _ => Fail(code, "policy " + name + ": not an object")
    }
  }

  /** 5.2.14: one named measurement. */
  function ParseMeasurement(name: string, v: Value): (r: Chk<(string, Measurement)>)
    ensures r.Err? ==> r.fault.code == PolicyArtifactInvalid
    ensures r.Ok? ==> r.value.0 == name
  {
    var code := PolicyArtifactInvalid;
    match v {
      case JObject(ms) =>
        var _ :- Closed(ms, ["mrtd", "rtmr0", "shape", "stack"], "measurement " + name, code);
        var mrtd :- HexN(ms, "mrtd", 48, code);
        var rtmr0 :- HexN(ms, "rtmr0", 48, code);
        var shape :- Obj(ms, "shape", code);
        var _ :- Closed(shape, ["cpus", "memory_mb", "disks", "gpus"], "measurement " + name + " shape", code);
        var cpus :- IntIn(shape, "cpus", 1, Sigstore.Int64Max, code);
        var mem :- IntIn(shape, "memory_mb", 1, Sigstore.Int64Max, code);
        var disks :- IntIn(shape, "disks", 1, Sigstore.Int64Max, code);
        var gpus :- OptIntIn(shape, "gpus", 0, Sigstore.Int64Max, code);
        Ok((name, Measurement(mrtd, rtmr0, MShape(cpus as nat, mem as nat, disks as nat, if gpus.Some? then Some(gpus.value as nat) else None))))
      case _ => Fail(code, "measurement " + name + ": not an object")
    }
  }

  /** Holds for a non-empty lowercase hex key that is not all zeros. */
  predicate NonZeroHexKey(s: string) { |s| > 0 && IsLowerHex(s) && exists i :: 0 <= i < |s| && s[i] != '0' }

  /** 5.2.16: a machines key is lowercase hex, not all zeros, of 128 characters for sev-snp and 32 for tdx. */
  function CheckMachine(key: string, policyName: string, policies: seq<(string, PolicyBlock)>): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == PolicyArtifactInvalid
    ensures r.Ok? ==> Assoc(policies, policyName).Some? && NonZeroHexKey(key) && |key| == (if Assoc(policies, policyName).value.SevBlock? then 128 else 32)
  {
    match Assoc(policies, policyName) {
      case None => Fail(PolicyArtifactInvalid, "machine " + key + ": names no policy")
      case Some(p) =>
        var want := if p.SevBlock? then 128 else 32;
        if |key| != want || !NonZeroHexKey(key) then Fail(PolicyArtifactInvalid, "machine key: not " + Der.NatString(want) + " lowercase hex characters or all zeros") else Ok(())
    }
  }

  /** 5.2.16: every platform measurement a tdx policy names is a key of measurements. */
  function CheckPlatformMeasurements(p: PolicyBlock, measurements: seq<(string, Measurement)>): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == PolicyArtifactInvalid
    ensures r.Ok? && p.TdxBlock? ==> forall n <- p.tdx.platformMeasurements :: Assoc(measurements, n).Some?
  {
    match p {
      case SevBlock(_) => Ok(())
      case TdxBlock(t) => if forall i :: 0 <= i < |t.platformMeasurements| ==> Assoc(measurements, t.platformMeasurements[i]).Some? then Ok(())
                          else Fail(PolicyArtifactInvalid, "platform_measurements: names no measurement")
    }
  }

  /** A machines member as (key, policy name). */
  function MachineOf(m: (string, Value)): (r: Chk<(string, string)>)
    ensures r.Err? ==> r.fault.code == PolicyArtifactInvalid
  {
    match m.1 { case JString(s) => Ok((m.0, s)) case _ => Fail(PolicyArtifactInvalid, "machine " + m.0 + ": not a string") }
  }

  /** 5.2.13.1: the artifact format of a profile. */
  function FormatOf(v2: bool): string { if v2 then EndorsementsV2 else EndorsementsV1 }

  /** 5.2.13.2 to 5.2.16: the platform endorsements artifact; v2 selects the config profile's format and its rules (no measurements, no host_data, no platform_measurements). */
  function ParseEndorsements(pv: Value, v2: bool): (r: Chk<Endorsements>)
    ensures r.Err? ==> r.fault.code == PolicyArtifactInvalid
    ensures r.Ok? && v2 ==> r.value.measurements == []
  {
    var code := PolicyArtifactInvalid;
    if !pv.JObject? then Fail(code, "artifact: not an object")
    else
      var ms := pv.members;
      var _ :- Closed(ms, ["format", "measurements", "machines", "policies"], "artifact", code);
      var format :- Str(ms, "format", code);
      var mOpt :- OptObj(ms, "measurements", code);
      var machinesMs :- Obj(ms, "machines", code);
      var policiesMs :- Obj(ms, "policies", code);
      if format != FormatOf(v2) then Fail(code, "artifact format: " + format)
      else
        var mMs := if mOpt.Some? then mOpt.value else [];
        if v2 && |mMs| > 0 then Fail(code, "measurements: present under v2")
        else
        var measurements :- Collect(seq(|mMs|, i requires 0 <= i < |mMs| => ParseMeasurement(mMs[i].0, mMs[i].1)));
        var policies :- Collect(seq(|policiesMs|, i requires 0 <= i < |policiesMs| => ParsePolicyBlock(policiesMs[i].0, policiesMs[i].1, v2)));
        var machines :- Collect(seq(|machinesMs|, i requires 0 <= i < |machinesMs| => MachineOf(machinesMs[i])));
        var _ :- Collect(seq(|machines|, i requires 0 <= i < |machines| => CheckMachine(machines[i].0, machines[i].1, policies)));
        var _ :- Collect(seq(|policies|, i requires 0 <= i < |policies| => CheckPlatformMeasurements(policies[i].1, measurements)));
        Ok(Endorsements(measurements, machines, policies))
  }

  /** 5.2.13: the platform statement's predicate type, then its predicate as the artifact. */
  function CheckPlatformStatement(st: Statement, v2: bool): (r: Chk<Endorsements>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement || r.fault.code == PolicyArtifactInvalid
    ensures r.Ok? ==> st.predicateType == FormatOf(v2) && ParseEndorsements(st.pred, v2) == r
  {
    if st.predicateType != FormatOf(v2) then Fail(ProvenanceStatement, "platform predicateType: " + st.predicateType) else ParseEndorsements(st.pred, v2)
  }

  /** What the platform bundle established (5.2.12 to 5.2.16). */
  datatype PlatformOut = PlatformOut(artifact: Artifact, endorsements: Endorsements)

  /** 5.2.12.2, 5.2.4: a platform entry's repository hint and digest. */
  function PlatformEntryInputs(e: Entry): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == ProvenanceArtifactMismatch || r.fault.code == ProvenanceStatement
    ensures r.Ok? ==> |r.value| == 32 && Hint(e, "repo") == CvmimageRepo
  {
    if Hint(e, "repo") != CvmimageRepo then Fail(ProvenanceArtifactMismatch, "platform entry repo: " + Hint(e, "repo"))
    else DigestOf(Hint(e, "digest"))
  }

  /** 5.2.12.1, 5.2.12.2, 5.2.4: the release profile's platform entry and its digest. */
  function PlatformInputs(doc: Doc): (r: Chk<(Entry, bytes)>)
    ensures r.Err? ==> r.fault.code == ProvenanceCollateralMissing || r.fault.code == ProvenanceArtifactMismatch || r.fault.code == ProvenanceStatement
    ensures r.Ok? ==> FindEntry(doc.entries, "reference-values", "sigstore-platform/v1", false) == Some(r.value.0) && |r.value.1| == 32
  {
    match FindEntry(doc.entries, "reference-values", "sigstore-platform/v1", false) {
      case None => Fail(ProvenanceCollateralMissing, "no sigstore-platform/v1 entry")
      case Some(e) => var digest :- PlatformEntryInputs(e); Ok((e, digest))
    }
  }

  /** 5.2.12.3: the post-checks on the platform signer identity. */
  function CheckPlatformIdentity(san: string, a: Artifact, entryTag: string, fulcio: seq<(string, string)>): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == ProvenanceIdentity
  {
    if !StartsWith(san, PlatformSanPrefix) then Fail(ProvenanceIdentity, "SAN is not a platform release")
    else
      var rest := san[|PlatformSanPrefix|..];
      if |rest| == 0 || !IsDigit(rest[0]) then Fail(ProvenanceIdentity, "platform tag does not start with a digit")
      else if IndexOf(rest, '@').Some? then Fail(ProvenanceIdentity, "platform tag contains @")
      else if !CvmimageIds(fulcio) then Fail(ProvenanceIdentity, "cvmimage repository ids absent or different")
      else if |entryTag| > 0 && entryTag != a.tag then Fail(ProvenanceIdentity, "platform entry tag " + entryTag + " differs from " + a.tag)
      else Ok(())
  }

  /** What a platform entry proves: the Sigstore core passed its bundle under the platform policy and the entry's digest, and the artifact is of the profile's format. */
  ghost predicate PlatformEntryPassed(c: Crypto, e: Entry, root: bytes, v2: bool, out: PlatformOut)
    reads c
  {
    && PlatformEntryInputs(e).Ok?
    && var digest := PlatformEntryInputs(e).value;
    && out.artifact.repo == CvmimageRepo && out.artifact.digest == digest
    && (v2 ==> out.endorsements.measurements == [])
    && exists v :: Passed(c, BundleBytes(e), root, PolicyOf(PlatformKind, ""), digest, v)
  }

  /** 5.2.12.2 to 5.2.16: one platform entry's bundle and artifact under the profile's format. */
  method AuthenticatePlatformEntry(c: Crypto, e: Entry, root: bytes, rt: Option<Sigstore.Root>, v2: bool) returns (r: Chk<PlatformOut>)
    requires rt.Some? ==> Sigstore.Loaded(c, root, rt.value)
    ensures r.Ok? ==> PlatformEntryPassed(c, e, root, v2, r.value)
    ensures r.Err? ==> Layer(r.fault.code) == "provenance"
  {
    var inputs := PlatformEntryInputs(e);
    if inputs.Err? { return Err(inputs.fault); }
    var digest := inputs.value;
    var vR := VerifyBundle(c, PlatformKind, BundleBytes(e), root, rt, PolicyOf(PlatformKind, ""), digest);
    if vR.Err? { return Err(vR.fault); }
    var v := vR.value;
    var stR := ParseStatement(v.statement);
    if stR.Err? { return Err(stR.fault); }
    var aR := ReadArtifact(v, stR.value, CvmimageRepo, digest);
    if aR.Err? { return Err(aR.fault); }
    var idR := CheckPlatformIdentity(SanOf(v), aR.value, Hint(e, "tag"), FulcioOf(v));
    if idR.Err? { return Err(idR.fault); }
    var endR := CheckPlatformStatement(stR.value, v2);
    if endR.Err? { return Err(endR.fault); }
    return Ok(PlatformOut(aR.value, endR.value));
  }

  /** What the release profile's platform bundle proves: the first sigstore-platform/v1 entry passed under the /v1 format. */
  ghost predicate PlatformPassed(c: Crypto, doc: Doc, root: bytes, out: PlatformOut)
    reads c
  {
    PlatformInputs(doc).Ok? && PlatformEntryPassed(c, PlatformInputs(doc).value.0, root, false, out)
  }

  /** 5.2.12 to 5.2.16: the release profile's platform bundle and its artifact. */
  method AuthenticatePlatform(c: Crypto, doc: Doc, root: bytes, rt: Option<Sigstore.Root>) returns (r: Chk<PlatformOut>)
    requires rt.Some? ==> Sigstore.Loaded(c, root, rt.value)
    ensures r.Ok? ==> PlatformPassed(c, doc, root, r.value)
    ensures r.Err? ==> Layer(r.fault.code) == "provenance"
  {
    var inputs := PlatformInputs(doc);
    if inputs.Err? { return Err(inputs.fault); }
    r := AuthenticatePlatformEntry(c, inputs.value.0, root, rt, false);
  }

  // --- 5.2.17 to 5.2.19, 5.7.2: the freshness witnesses ------------------------

  /** 5.2.18: the witness statement against the artifact it must endorse. */
  function CheckWitnessStatement(st: Statement, a: Artifact): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement || r.fault.code == ProvenanceArtifactMismatch
  {
    var code := ProvenanceStatement;
    if st.predicateType != FreshnessType then Fail(code, "witness predicateType: " + st.predicateType)
    else if |st.subjects| != 1 || !st.subjects[0].JObject? then Fail(code, "witness: not exactly one subject")
    else
      var sm := st.subjects[0].members;
      var _ :- Closed(sm, ["name", "digest"], "witness subject", code);
      var sname :- Str(sm, "name", code);
      var sd :- Obj(sm, "digest", code);
      var _ :- Closed(sd, ["sha256"], "witness subject digest", code);
      var sha :- Str(sd, "sha256", code);
      if !st.pred.JObject? then Fail(code, "witness predicate: not an object")
      else
        var pm := st.pred.members;
        var _ :- Closed(pm, ["format", "endorses"], "witness predicate", code);
        var format :- Str(pm, "format", code);
        var en :- Obj(pm, "endorses", code);
        var _ :- Closed(en, ["repo", "tag", "commit", "subject"], "endorses", code);
        var repo :- Str(en, "repo", code);
        var tag :- Str(en, "tag", code);
        var commit :- Str(en, "commit", code);
        var es :- Obj(en, "subject", code);
        var _ :- Closed(es, ["name", "digest"], "endorses.subject", code);
        var ename :- Str(es, "name", code);
        var edigest :- Str(es, "digest", code);
        var hex := EncodeHex(a.digest);
        if format != FreshnessType then Fail(ProvenanceArtifactMismatch, "witness format: " + format)
        else if sname != a.subjectName || sha != hex then Fail(ProvenanceArtifactMismatch, "witness subject differs from the artifact")
        else if repo != a.repo || tag != a.tag || commit != a.commit then Fail(ProvenanceArtifactMismatch, "witness endorses another release")
        else if ename != a.subjectName || edigest != "sha256:" + hex then Fail(ProvenanceArtifactMismatch, "witness endorses another subject")
        else Ok(())
  }

  /** The integrated times of the bundle's entries with a promise that the Sigstore core counted as observer times (5.2.19). */
  function LogTimes(entries: seq<Sigstore.Entry>, times: seq<Sigstore.Instant>): seq<int>
  {
    if |entries| == 0 then []
    else (if entries[0].promise.Some? && Sigstore.Secs(entries[0].integratedTime) in times then [entries[0].integratedTime] else []) + LogTimes(entries[1..], times)
  }

  /** The smallest of a non-empty sequence. */
  function MinOf(xs: seq<int>): int
    requires |xs| > 0
    ensures forall i :: 0 <= i < |xs| ==> MinOf(xs) <= xs[i]
    ensures exists i :: 0 <= i < |xs| && MinOf(xs) == xs[i]
  {
    if |xs| == 1 then xs[0] else var m := MinOf(xs[1..]); if xs[0] <= m then xs[0] else m
  }

  /** 5.2.19: the witness's log time, the earliest counted integrated time. */
  function WitnessLogTime(bundle: bytes, v: Sigstore.Verified): (r: Chk<int>)
    ensures r.Err? ==> r.fault.code == FreshnessMissing
  {
    var b := Sigstore.ParseBundle(bundle);
    if b.Err? then Fail(FreshnessMissing, "witness bundle does not parse")
    else
      var ts := LogTimes(b.value.entries, v.observerTimes);
      if |ts| == 0 then Fail(FreshnessMissing, "no verified Rekor v1 integrated time") else Ok(MinOf(ts))
  }

  /** 5.7.2: a witness log time against now, the skew and the maximum age. */
  function CheckWitnessTime(t: int, now: int, maxAge: nat): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == FreshnessFuture || r.fault.code == FreshnessStale
    ensures r.Ok? <==> t <= now + Skew && now - t <= maxAge
  {
    if t > now + Skew then Fail(FreshnessFuture, "witness log time is after now plus the skew")
    else if now - t > maxAge then Fail(FreshnessStale, "witness log time is older than the maximum age")
    else Ok(())
  }

  /** 5.2.17: the witness entry of an id, of the release-profile format. */
  function WitnessEntry(doc: Doc, id: string): (r: Chk<Entry>)
    ensures r.Err? ==> r.fault.code == ProvenanceCollateralMissing
    ensures r.Ok? ==> FindId(doc.entries, id) == Some(r.value)
  {
    match FindId(doc.entries, id) {
      case Some(e) => if Suffix(e.format) == "sigstore-freshness/v1" && e.role == "reference-values" then Ok(e) else Fail(ProvenanceCollateralMissing, id + ": not a sigstore-freshness/v1 entry")
      case None => Fail(ProvenanceCollateralMissing, "no " + id + " entry")
    }
  }

  /** What a witness proves: the Sigstore core passed its bundle under the witness policy and the artifact's digest, and its log time is inside the window. */
  ghost predicate WitnessPassed(c: Crypto, doc: Doc, id: string, a: Artifact, root: bytes, now: int, maxAge: nat, t: int)
    reads c
  {
    && WitnessEntry(doc, id).Ok?
    && (exists v :: Passed(c, BundleBytes(WitnessEntry(doc, id).value), root, PolicyOf(WitnessKind, ""), a.digest, v))
    && t <= now + Skew && now - t <= maxAge
  }

  /** 5.2.17 to 5.2.19 with 5.7.2: one freshness witness; returns its log time. */
  method VerifyWitness(c: Crypto, doc: Doc, id: string, a: Artifact, root: bytes, rt: Option<Sigstore.Root>, now: int, maxAge: nat) returns (r: Chk<int>)
    requires rt.Some? ==> Sigstore.Loaded(c, root, rt.value)
    ensures r.Ok? ==> WitnessPassed(c, doc, id, a, root, now, maxAge, r.value)
    ensures r.Err? ==> Layer(r.fault.code) == "provenance"
  {
    var eR := WitnessEntry(doc, id);
    if eR.Err? { return Err(eR.fault); }
    var bundle := BundleBytes(eR.value);
    var vR := VerifyBundle(c, WitnessKind, bundle, root, rt, PolicyOf(WitnessKind, ""), a.digest);
    if vR.Err? { return Err(vR.fault); }
    var stR := ParseStatement(vR.value.statement);
    if stR.Err? { return Err(stR.fault); }
    var wR := CheckWitnessStatement(stR.value, a);
    if wR.Err? { return Err(wR.fault); }
    var tR := WitnessLogTime(bundle, vR.value);
    if tR.Err? { return Err(tR.fault); }
    var fR := CheckWitnessTime(tR.value, now, maxAge);
    if fR.Err? { return Err(fR.fault); }
    return Ok(tR.value);
  }

  /** What the provenance layer established (5.2.36): the release profile's code release, or the config profile's approval, runtime and containers; both the platform endorsements and the witnessed times. */
  datatype Prov = Release(code: CodeOut, platform: PlatformOut, witnessed: seq<int>)
                | ConfigProv(config: ConfigOut, runtime: RuntimeOut, containers: seq<bytes>, platform: PlatformOut, witnessed: seq<int>)

  /** 5.2.35: the freshness deadline, the earliest witnessed time plus the maximum age. */
  function FreshnessDeadline(p: Prov, maxAge: nat): int
    requires |p.witnessed| > 0
  {
    MinOf(p.witnessed) + maxAge
  }

  /** What the release profile's provenance layer proves: every bundle passed the Sigstore core under its kind's policy and both witnesses are fresh. */
  ghost predicate ReleasePassed(c: Crypto, doc: Doc, policy: Policy, root: bytes, now: int, p: Prov)
    requires p.Release?
    reads c
  {
    && !doc.config
    && CodePassed(c, doc, policy.pin, root, p.code)
    && PlatformPassed(c, doc, root, p.platform)
    && |p.witnessed| == 2
    && WitnessPassed(c, doc, "code-freshness", p.code.artifact, root, now, MaxAgeOf(policy), p.witnessed[0])
    && WitnessPassed(c, doc, "platform-freshness", p.platform.artifact, root, now, MaxAgeOf(policy), p.witnessed[1])
  }

  /** What the provenance layer proves: the pin kind agrees with the profile (3.6.2) and the profile's bundles passed. */
  ghost predicate ProvenancePassed(c: Crypto, doc: Doc, policy: Policy, trust: Trust, now: int, p: Prov)
    reads c
  {
    && (doc.config <==> policy.pin.project)
    && (p.Release? ==> ReleasePassed(c, doc, policy, trust.sigstoreRoot, now, p))
    && (p.ConfigProv? ==> ConfigPassed(c, doc, trust, policy, now, p))
  }

  /** 3.6.2, then 5.2.7 to 5.2.19 with 5.7.2 (release) or 5.2.24 to 5.2.35 with 5.7.3 (config): the provenance layer. */
  method AuthenticateProvenance(c: Crypto, doc: Doc, policy: Policy, trust: Trust, now: int) returns (r: Chk<Prov>)
    ensures r.Ok? ==> ProvenancePassed(c, doc, policy, trust, now, r.value)
    ensures r.Err? ==> Layer(r.fault.code) == "provenance" || r.fault.code == InvalidInput
  {
    if doc.config != policy.pin.project { return Fail(ProvenancePinMismatch, if doc.config then "a repository pin with the config profile" else "a project pin with the release profile"); }
    if doc.config { r := AuthenticateConfig(c, doc, trust, policy, now); return; }
    var root := trust.sigstoreRoot;
    // The root is loaded once for the four bundles; a root that fails to load is reported by the first bundle, as before.
    var rtR := Sigstore.LoadRoot(c, root);
    var rt := if rtR.Ok? then Some(rtR.value) else None;
    var codeR := AuthenticateCode(c, doc, policy.pin, root, rt);
    if codeR.Err? { return Err(codeR.fault); }
    var platR := AuthenticatePlatform(c, doc, root, rt);
    if platR.Err? { return Err(platR.fault); }
    var maxAge := MaxAgeOf(policy);
    var t1 := VerifyWitness(c, doc, "code-freshness", codeR.value.artifact, root, rt, now, maxAge);
    if t1.Err? { return Err(t1.fault); }
    var t2 := VerifyWitness(c, doc, "platform-freshness", platR.value.artifact, root, rt, now, maxAge);
    if t2.Err? { return Err(t2.fault); }
    return Ok(Release(codeR.value, platR.value, [t1.value, t2.value]));
  }

  // ---------------------------------------------------------------------------
  // SPEC 3.8.2 to 3.8.6: the X.509 subset, CRLs and PEM over Kit.Der, sharing
  // the Sigstore core's node helpers. Serial 0 is accepted and RSASSA-PSS is a
  // signature algorithm here, which the Sigstore parser refuses (3.8.4).

  /** id-RSASSA-PSS. */
  const OidRsaPss := "1.2.840.113549.1.1.10"
  /** id-mgf1. */
  const OidMgf1 := "1.2.840.113549.1.1.8"
  /** rsaEncryption. */
  const OidRsaEncryption := "1.2.840.113549.1.1.1"
  /** authorityKeyIdentifier. */
  const OidAki := "2.5.29.35"
  /** The X.520 attribute types a subject rule reads: C, ST, L, O, OU, CN. */
  const OidC := "2.5.4.6"
  const OidSt := "2.5.4.8"
  const OidL := "2.5.4.7"
  const OidO := "2.5.4.10"
  const OidOu := "2.5.4.11"
  const OidCn := "2.5.4.3"
  /** The CRL extension OIDs 3.8.5 refuses: delta CRL indicator, issuing distribution point, certificate issuer. */
  const CrlRefused: seq<string> := ["2.5.29.27", "2.5.29.28", "2.5.29.29"]

  /** The one TLV that is the whole buffer, under code. */
  function Open(b: bytes, code: VerCode): (r: Chk<Der.Node>)
    ensures r.Err? ==> r.fault.code == code
    ensures r.Ok? ==> Der.Valid(b, r.value) && r.value.start == 0 && r.value.end == |b|
  {
    Lift(Sigstore.OpenDer(b), code)
  }

  /** The children of a node, under code. */
  function Kids(b: bytes, n: Der.Node, code: VerCode): (r: Chk<seq<Der.Node>>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == code
    ensures r.Ok? ==> forall k :: 0 <= k < |r.value| ==> Der.Valid(b, r.value[k]) && n.contentStart <= r.value[k].start && r.value[k].end <= n.end
  {
    Lift(Sigstore.Kids(b, n), code)
  }

  /** The children of a SEQUENCE node, under code. */
  function SeqOf(b: bytes, n: Der.Node, code: VerCode): (r: Chk<seq<Der.Node>>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == code
    ensures r.Ok? ==> forall k :: 0 <= k < |r.value| ==> Der.Valid(b, r.value[k]) && n.contentStart <= r.value[k].start && r.value[k].end <= n.end
  {
    Lift(Sigstore.Seq(b, n), code)
  }

  /** The dotted OID of a node, under code. */
  function Oid(b: bytes, n: Der.Node, code: VerCode): (r: Chk<string>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == code
  {
    Lift(Sigstore.OidOf(b, n), code)
  }

  /** The bytes of a node. */
  function Raw(b: bytes, n: Der.Node): bytes requires Der.Valid(b, n) { Sigstore.Raw(b, n) }

  /** AlgorithmIdentifier: (oid, the parameter nodes). */
  function AlgId(b: bytes, n: Der.Node, code: VerCode): (r: Chk<(string, seq<Der.Node>)>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == code
    ensures r.Ok? ==> forall k :: 0 <= k < |r.value.1| ==> Der.Valid(b, r.value.1[k])
  {
    var ks :- SeqOf(b, n, code);
    if |ks| == 0 then Fail(code, "AlgorithmIdentifier: empty") else var oid :- Oid(b, ks[0], code); Ok((oid, ks[1..]))
  }

  /** The only child of a constructed node, when it has exactly one. */
  function OnlyChild(b: bytes, n: Der.Node): (r: Option<Der.Node>)
    requires Der.Valid(b, n)
    ensures r.Some? ==> Der.Valid(b, r.value)
  {
    var ks := Der.Children(b, n);
    if ks.Success? && |ks.value| == 1 then Some(ks.value[0]) else None
  }

  /** The dotted OID of a node, when it is one. */
  function OidText(b: bytes, n: Der.Node): Option<string>
    requires Der.Valid(b, n)
  {
    var a := Der.OidArcs(b, n);
    if a.Success? then Some(Der.OidString(a.value)) else None
  }

  /** 3.8.2: an AlgorithmIdentifier naming SHA-384 with NULL or absent parameters. */
  predicate HashIs384(b: bytes, n: Der.Node)
    requires Der.Valid(b, n)
  {
    var ks := Der.Children(b, n);
    n.tag == Der.Sequence && ks.Success? && (|ks.value| == 1 || (|ks.value| == 2 && Der.NullValue(b, ks.value[1]).Success?))
    && OidText(b, ks.value[0]) == Some(Sigstore.OidSha384)
  }

  /** 3.8.2: an AlgorithmIdentifier naming MGF1 with SHA-384. */
  predicate MgfIs384(b: bytes, n: Der.Node)
    requires Der.Valid(b, n)
  {
    var ks := Der.Children(b, n);
    n.tag == Der.Sequence && ks.Success? && |ks.value| == 2 && OidText(b, ks.value[0]) == Some(OidMgf1) && HashIs384(b, ks.value[1])
  }

  /** 3.8.2: RSASSA-PSS-params with SHA-384, MGF1-SHA-384, salt length 48 and trailer field 1 or absent. */
  predicate PssParamsOk(b: bytes, params: seq<Der.Node>)
    requires forall k :: 0 <= k < |params| ==> Der.Valid(b, params[k])
  {
    |params| == 1 && params[0].tag == Der.Sequence
    && var ks := Der.Children(b, params[0]);
    && ks.Success? && (|ks.value| == 3 || |ks.value| == 4)
    && var k := ks.value;
    && k[0].tag == Der.ContextTag(0, true) && OnlyChild(b, k[0]).Some? && HashIs384(b, OnlyChild(b, k[0]).value)
    && k[1].tag == Der.ContextTag(1, true) && OnlyChild(b, k[1]).Some? && MgfIs384(b, OnlyChild(b, k[1]).value)
    && k[2].tag == Der.ContextTag(2, true) && OnlyChild(b, k[2]).Some? && Der.IntegerNat(b, OnlyChild(b, k[2]).value) == Success(48)
    && (|k| == 4 ==> k[3].tag == Der.ContextTag(3, true) && OnlyChild(b, k[3]).Some? && Der.IntegerNat(b, OnlyChild(b, k[3]).value) == Success(1))
  }

  /** The signature algorithms of 3.8.1. */
  datatype XAlg = XEcdsa256 | XEcdsa384 | XRsaPss

  /** 3.8.2: the signature algorithm a node names; any other fails. */
  function XAlgOf(b: bytes, n: Der.Node, code: VerCode): (r: Chk<XAlg>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == code
  {
    var (oid, params) :- AlgId(b, n, code);
    if oid == Sigstore.OidEcdsaSha256 && |params| == 0 then Ok(XEcdsa256)
    else if oid == Sigstore.OidEcdsaSha384 && |params| == 0 then Ok(XEcdsa384)
    else if oid == OidRsaPss && PssParamsOk(b, params) then Ok(XRsaPss)
    else Fail(code, "signature algorithm not of 3.8.2: " + oid)
  }

  /** 3.8.2: the public key algorithm of an SPKI is a named NIST curve, rsaEncryption (NULL or absent parameters) or id-RSASSA-PSS without parameters. */
  function CheckKeyAlg(spkiDer: bytes, spki: Sigstore.Spki, code: VerCode): (r: Chk<string>)
    ensures r.Err? ==> r.fault.code == code
  {
    var top :- Open(spkiDer, code);
    var ks :- SeqOf(spkiDer, top, code);
    if |ks| != 2 then Fail(code, "SPKI: expected algorithm and key")
    else
      var (oid, params) :- AlgId(spkiDer, ks[0], code);
      if oid == Sigstore.OidEcPublicKey then (if spki.kind == Sigstore.P256 || spki.kind == Sigstore.P384 then Ok(oid) else Fail(code, "SPKI: curve not P-256 or P-384"))
      else if oid == OidRsaEncryption && (|params| == 0 || (|params| == 1 && Der.NullValue(spkiDer, params[0]).Success?)) then Ok(oid)
      else if oid == OidRsaPss && |params| == 0 then Ok(oid)
      else Fail(code, "SPKI: public key algorithm not of 3.8.2: " + oid)
  }

  /** A certificate of the 3.8.4 subset: the fields its rules read. */
  datatype XCert = XCert(der: bytes, tbs: bytes, serial: bytes, alg: XAlg, issuer: bytes, notBefore: int, notAfter: int, subject: bytes,
                         spki: Sigstore.Spki, keyAlg: string, exts: seq<Sigstore.Ext>, signature: bytes)

  /** 3.8.4: a strict DER version 3 certificate; the code is the reading rule's. */
  function ParseCert(der: bytes, code: VerCode): (r: Chk<XCert>)
    ensures r.Err? ==> r.fault.code == code
    ensures r.Ok? ==> r.value.der == der && Sigstore.NoDuplicateOids(r.value.exts) && 0 < |r.value.serial| <= 20
  {
    if |der| > Sigstore.MaxCertificate then Fail(code, "certificate above 16 KiB")
    else
      var top :- Open(der, code);
      var ks :- SeqOf(der, top, code);
      if |ks| != 3 then Fail(code, "Certificate: expected three elements")
      else
        var tbsNode := ks[0];
        var tbs :- SeqOf(der, tbsNode, code);
        if |tbs| < 7 then Fail(code, "TBSCertificate: too few elements")
        else if tbs[0].tag != Der.ContextTag(0, true) then Fail(code, "TBSCertificate: version missing")
        else
          var vk :- Kids(der, tbs[0], code);
          if |vk| != 1 || Der.IntegerNat(der, vk[0]) != Success(2) then Fail(code, "TBSCertificate: not version 3")
          else
            var serial := Der.IntegerBytes(der, tbs[1]);
            if serial.Failure? then Fail(code, serial.error)
            else if |serial.value| > 20 then Fail(code, "TBSCertificate: serialNumber above 20 bytes")
            else if Raw(der, tbs[2]) != Raw(der, ks[1]) then Fail(code, "Certificate: signatureAlgorithm differs from tbsCertificate.signature")
            else
              var alg :- XAlgOf(der, ks[1], code);
              if tbs[3].tag != Der.Sequence || tbs[5].tag != Der.Sequence then Fail(code, "TBSCertificate: Name not a SEQUENCE")
              else
                var val :- SeqOf(der, tbs[4], code);
                if |val| != 2 then Fail(code, "Validity: expected two times")
                else
                  var nb, na := Der.TimeValue(der, val[0]), Der.TimeValue(der, val[1]);
                  if nb.Failure? || na.Failure? then Fail(code, "Validity: malformed time")
                  else
                    var spkiDer := Raw(der, tbs[6]);
                    var spki :- Lift(Sigstore.ParseSpki(spkiDer), code);
                    var keyAlg :- CheckKeyAlg(spkiDer, spki, code);
                    var sig := Der.BitStringBytes(der, ks[2]);
                    if sig.Failure? then Fail(code, sig.error)
                    else if sig.value.0 != 0 then Fail(code, "Certificate: signature bits not octet-aligned")
                    else
                      var rest := tbs[7..];
                      var n1 := if |rest| > 0 && rest[0].tag == Der.ContextTag(1, false) then 1 else 0;
                      var n2 := if |rest| > n1 && rest[n1].tag == Der.ContextTag(2, false) then n1 + 1 else n1;
                      if |rest| > n2 + 1 then Fail(code, "TBSCertificate: trailing elements")
                      else if |rest| == n2 then
                        Ok(XCert(der, Raw(der, tbsNode), serial.value, alg, Raw(der, tbs[3]), nb.value, na.value, Raw(der, tbs[5]), spki, keyAlg, [], sig.value.1))
                      else if rest[n2].tag != Der.ContextTag(3, true) then Fail(code, "TBSCertificate: unexpected element")
                      else
                        var ek :- Kids(der, rest[n2], code);
                        if |ek| != 1 then Fail(code, "Extensions: expected one SEQUENCE")
                        else
                          var en :- SeqOf(der, ek[0], code);
                          if |en| == 0 then Fail(code, "Extensions: empty")
                          else
                            var exts :- Lift(Sigstore.ParseExts(der, en), code);
                            if !Sigstore.NoDuplicateOids(exts) then Fail(code, "Extensions: duplicate OID")
                            else Ok(XCert(der, Raw(der, tbsNode), serial.value, alg, Raw(der, tbs[3]), nb.value, na.value, Raw(der, tbs[5]), spki, keyAlg, exts, sig.value.1))
  }

  /** The first byte of keyUsage (digitalSignature 0x80 .. cRLSign 0x02), None when absent. */
  function KeyUsageByte(exts: seq<Sigstore.Ext>, code: VerCode): (r: Chk<Option<nat>>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Sigstore.FindExt(exts, Sigstore.OidKeyUsage) {
      case None => Ok(None)
      case Some(e) =>
        var n :- Open(e.value, code);
        var bits := Der.BitStringBytes(e.value, n);
        if bits.Failure? then Fail(code, bits.error) else Ok(Some(if |bits.value.1| > 0 then bits.value.1[0] as nat else 0))
    }
  }

  /** (cA, pathLenConstraint); None when the extension is absent. */
  function BasicConstraintsOf(exts: seq<Sigstore.Ext>, code: VerCode): (r: Chk<Option<(bool, Option<nat>)>>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Sigstore.FindExt(exts, Sigstore.OidBasicConstraints) {
      case None => Ok(None)
      case Some(e) =>
        var n :- Open(e.value, code);
        var ks :- SeqOf(e.value, n, code);
        if |ks| == 0 then Ok(Some((false, None)))
        else if ks[0].tag == Der.Boolean then
          var ca := Der.Bool(e.value, ks[0]);
          if ca.Failure? then Fail(code, ca.error)
          else if !ca.value then Fail(code, "basicConstraints: cA FALSE encoded")
          else if |ks| == 1 then Ok(Some((true, None)))
          else if |ks| == 2 then (var p := Der.IntegerNat(e.value, ks[1]); if p.Success? then Ok(Some((true, Some(p.value)))) else Fail(code, p.error))
          else Fail(code, "basicConstraints: too many elements")
        else if |ks| == 1 then (var p := Der.IntegerNat(e.value, ks[0]); if p.Success? then Ok(Some((false, Some(p.value)))) else Fail(code, p.error))
        else Fail(code, "basicConstraints: malformed")
    }
  }

  /** 3.8.4: every critical extension is basicConstraints, keyUsage, extKeyUsage or subjectAltName. */
  predicate CriticalKnown(c: XCert)
  {
    forall i :: 0 <= i < |c.exts| && c.exts[i].critical ==> c.exts[i].oid in [Sigstore.OidKeyUsage, Sigstore.OidBasicConstraints, Sigstore.OidSubjectAltName, Sigstore.OidExtKeyUsage]
  }

  /** One attribute value as text: UTF8String, PrintableString or IA5String (5.3.10). */
  function AttrText(b: bytes, n: Der.Node, code: VerCode): (r: Chk<string>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == code
  {
    var v := if n.tag == Der.Utf8String then Der.Utf8StringValue(b, n) else if n.tag == Der.PrintableString then Der.PrintableStringValue(b, n) else Der.IA5StringValue(b, n);
    if v.Success? then Ok(v.value) else Fail(code, v.error)
  }

  /** One RDN SET as its (type, value) pairs. */
  function RdnAttrs(b: bytes, n: Der.Node, code: VerCode): (r: Chk<seq<(string, string)>>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == code
  {
    if n.tag != Der.Set then Fail(code, "Name: RDN not a SET")
    else
      var atvs :- Kids(b, n, code);
      Collect(seq(|atvs|, i requires 0 <= i < |atvs| => AttrOf(b, atvs[i], code)))
  }

  /** One AttributeTypeAndValue as (type, value). */
  function AttrOf(b: bytes, n: Der.Node, code: VerCode): (r: Chk<(string, string)>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == code
  {
    var ks :- SeqOf(b, n, code);
    if |ks| != 2 then Fail(code, "Name: attribute not a pair")
    else var oid :- Oid(b, ks[0], code); var v :- AttrText(b, ks[1], code); Ok((oid, v))
  }

  /** The flattened attributes of a Name TLV, in order (3.8.4). */
  function NameAttrs(name: bytes, code: VerCode): (r: Chk<seq<(string, string)>>)
    ensures r.Err? ==> r.fault.code == code
  {
    var top :- Open(name, code);
    var rdns :- SeqOf(name, top, code);
    var each :- Collect(seq(|rdns|, i requires 0 <= i < |rdns| => RdnAttrs(name, rdns[i], code)));
    Ok(Flatten(each))
  }

  /** The concatenation of sequences. */
  function Flatten<T>(xs: seq<seq<T>>): seq<T> { if |xs| == 0 then [] else xs[0] + Flatten(xs[1..]) }

  /** How many attributes of a type carry a value. */
  function CountAttr(attrs: seq<(string, string)>, oid: string, value: string): nat
  {
    if |attrs| == 0 then 0 else (if attrs[0] == (oid, value) then 1 else 0) + CountAttr(attrs[1..], oid, value)
  }

  /** The first value of an attribute type. */
  function AttrValue(attrs: seq<(string, string)>, oid: string): Option<string> { Assoc(attrs, oid) }

  /** Holds when every certificate of the chain is valid at t (3.8.4). */
  predicate ChainWindows(chain: seq<XCert>, t: int) { forall i :: 0 <= i < |chain| ==> chain[i].notBefore <= t <= chain[i].notAfter }

  /** 3.8.4: the conditions of chain verification other than the signatures and the windows: the anchor, the critical extensions, the CA flags, the path lengths, the issuer names. */
  function ChainShape(chain: seq<XCert>, anchor: XCert, code: VerCode): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == code
  {
    if |chain| == 0 then Fail(code, "chain: empty")
    else if chain[|chain| - 1].der != anchor.der then Fail(code, "chain: the last certificate is not the trust anchor")
    else if !(forall i :: 0 <= i < |chain| ==> CriticalKnown(chain[i])) then Fail(code, "chain: unknown critical extension")
    else if !(forall i :: 0 <= i < |chain| - 1 ==> chain[i].issuer == chain[i + 1].subject) then Fail(code, "chain: issuer does not equal the next subject")
    else var _ :- Collect(seq(|chain|, i requires 0 <= i < |chain| => if i == 0 then Ok(()) else CaShape(chain[i], i, code))); Ok(())
  }

  /** 3.8.4: c[i] for i >= 1 is a CA that may sign certificates, with a path length of at least i - 1. */
  function CaShape(c: XCert, i: nat, code: VerCode): (r: Chk<()>)
    requires i >= 1
    ensures r.Err? ==> r.fault.code == code
  {
    var bc :- BasicConstraintsOf(c.exts, code);
    var ku :- KeyUsageByte(c.exts, code);
    if bc.None? || !bc.value.0 then Fail(code, "chain: certificate " + Der.NatString(i) + " is not a CA")
    else if ku.Some? && ku.value / 4 % 2 == 0 then Fail(code, "chain: certificate " + Der.NatString(i) + " may not sign certificates")
    else if bc.value.1.Some? && bc.value.1.value < i - 1 then Fail(code, "chain: pathLenConstraint exceeded")
    else Ok(())
  }

  /** The signature of child verified under parent's key with child's algorithm (3.8.4), as the native model states it. */
  ghost predicate XLinkOk(c: Crypto, child: XCert, parent: XCert)
    reads c
  {
    match child.alg
    case XEcdsa256 => c.EcdsaOk(parent.spki.der, c.Sha256Of(child.tbs), child.signature)
    case XEcdsa384 => c.EcdsaOk(parent.spki.der, c.Sha384Of(child.tbs), child.signature)
    case XRsaPss => c.RsaPssOk(parent.spki.der, c.Sha384Of(child.tbs), child.signature)
  }

  /** 3.8.4: one link. */
  method VerifyXLink(c: Crypto, child: XCert, parent: XCert) returns (ok: bool)
    ensures ok == XLinkOk(c, child, parent)
  {
    match child.alg {
      case XEcdsa256 => ok := c.VerifyEcdsaSha256(parent.spki.der, child.tbs, child.signature);
      case XEcdsa384 => ok := c.VerifyEcdsaSha384(parent.spki.der, child.tbs, child.signature);
      case XRsaPss => ok := c.VerifyRsaPssSha384(parent.spki.der, child.tbs, child.signature);
    }
  }

  /** Holds when every link of the chain verified. */
  ghost predicate ChainLinked(c: Crypto, chain: seq<XCert>)
    reads c
  {
    forall i :: 0 <= i < |chain| - 1 ==> XLinkOk(c, chain[i], chain[i + 1])
  }

  /** 3.8.4 whole: chain verification against the anchor at t. */
  ghost predicate ChainOk(c: Crypto, chain: seq<XCert>, anchor: XCert, t: int)
    reads c
  {
    ChainShape(chain, anchor, QuoteChainInvalid).Ok? && ChainLinked(c, chain) && ChainWindows(chain, t)
  }

  /** 3.8.4, 5.3.11: chain verification; a failing window alone is QUOTE_COLLATERAL_EXPIRED. */
  method VerifyChain(c: Crypto, chain: seq<XCert>, anchor: XCert, t: int) returns (r: Chk<()>)
    ensures r.Ok? ==> ChainOk(c, chain, anchor, t)
    ensures r.Err? ==> r.fault.code == QuoteChainInvalid || r.fault.code == QuoteCollateralExpired
  {
    var shape := ChainShape(chain, anchor, QuoteChainInvalid);
    if shape.Err? { return Err(shape.fault); }
    var k := 0;
    while k + 1 < |chain|
      invariant k <= |chain|
      invariant forall j :: 0 <= j < k && j + 1 < |chain| ==> XLinkOk(c, chain[j], chain[j + 1])
    {
      var ok := VerifyXLink(c, chain[k], chain[k + 1]);
      if !ok { return Fail(QuoteChainInvalid, "chain: a link does not verify"); }
      k := k + 1;
    }
    if !ChainWindows(chain, t) { return Fail(QuoteCollateralExpired, "chain: a certificate is not valid at now"); }
    return Ok(());
  }

  /** A CRL of the 3.8.5 subset: the fields its rules read and the revoked serials. */
  datatype Crl = Crl(der: bytes, tbs: bytes, alg: XAlg, issuer: bytes, thisUpdate: int, nextUpdate: int, revoked: seq<bytes>, signature: bytes)

  /** 3.8.5: extensions of a CRL or an entry: none critical, none of the refused OIDs. */
  function CrlExts(b: bytes, n: Der.Node, code: VerCode): (r: Chk<()>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == code
  {
    var en :- SeqOf(b, n, code);
    var exts :- Lift(Sigstore.ParseExts(b, en), code);
    if exists i :: 0 <= i < |exts| && (exts[i].critical || exts[i].oid in CrlRefused) then Fail(code, "CRL: a critical or refused extension") else Ok(())
  }

  /** 3.8.5: one revoked entry's serial. */
  function CrlEntry(b: bytes, n: Der.Node, code: VerCode): (r: Chk<bytes>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == code
  {
    var ks :- SeqOf(b, n, code);
    if |ks| != 2 && |ks| != 3 then Fail(code, "CRL entry: expected two or three elements")
    else
      var serial := Der.IntegerBytes(b, ks[0]);
      var t := Der.TimeValue(b, ks[1]);
      if serial.Failure? then Fail(code, serial.error)
      else if t.Failure? then Fail(code, t.error)
      else var _ :- (if |ks| == 3 then CrlExts(b, ks[2], code) else Ok(())); Ok(serial.value)
  }

  /** 3.8.5: a strict DER CertificateList of version 1 or 2 with nextUpdate. */
  function ParseCrl(der: bytes, code: VerCode): (r: Chk<Crl>)
    ensures r.Err? ==> r.fault.code == code
    ensures r.Ok? ==> r.value.der == der && r.value.thisUpdate <= r.value.nextUpdate
  {
    var top :- Open(der, code);
    var ks :- SeqOf(der, top, code);
    if |ks| != 3 then Fail(code, "CertificateList: expected three elements")
    else
      var tbsNode := ks[0];
      var k :- SeqOf(der, tbsNode, code);
      var i := if |k| > 0 && k[0].tag == Der.Integer then 1 else 0;
      if i == 1 && Der.IntegerNat(der, k[0]) != Success(1) then Fail(code, "CertificateList: version not 2")
      else if |k| < i + 4 then Fail(code, "TBSCertList: too few elements")
      else if Raw(der, k[i]) != Raw(der, ks[1]) then Fail(code, "CertificateList: signatureAlgorithm differs from tbsCertList.signature")
      else
        var alg :- XAlgOf(der, ks[1], code);
        if k[i + 1].tag != Der.Sequence then Fail(code, "TBSCertList: issuer not a SEQUENCE")
        else
          var tu, nu := Der.TimeValue(der, k[i + 2]), Der.TimeValue(der, k[i + 3]);
          if tu.Failure? || nu.Failure? then Fail(code, "TBSCertList: malformed thisUpdate or nextUpdate")
          else if tu.value > nu.value then Fail(code, "TBSCertList: thisUpdate after nextUpdate")
          else
            var rest := k[i + 4..];
            var hasRevoked := |rest| > 0 && rest[0].tag == Der.Sequence;
            var rest2 := if hasRevoked then rest[1..] else rest;
            var hasExts := |rest2| > 0 && rest2[0].tag == Der.ContextTag(0, true);
            if |rest2| > (if hasExts then 1 else 0) then Fail(code, "TBSCertList: trailing elements")
            else
              var entries :- (if hasRevoked then (var es :- SeqOf(der, rest[0], code); Collect(seq(|es|, j requires 0 <= j < |es| => CrlEntry(der, es[j], code)))) else Ok([]));
              var _ :- (if hasExts then (var ek :- Kids(der, rest2[0], code); if |ek| != 1 then Fail(code, "CRL extensions: expected one SEQUENCE") else CrlExts(der, ek[0], code)) else Ok(()));
              var sig := Der.BitStringBytes(der, ks[2]);
              if sig.Failure? then Fail(code, sig.error)
              else if sig.value.0 != 0 then Fail(code, "CertificateList: signature bits not octet-aligned")
              else Ok(Crl(der, Raw(der, tbsNode), alg, Raw(der, k[i + 1]), tu.value, nu.value, entries, sig.value.1))
  }

  /** 3.8.5: the issuer certificate may sign this CRL: names agree, cA TRUE, cRLSign when keyUsage is present. */
  function CrlIssuerOk(crl: Crl, issuer: XCert, code: VerCode): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == code
  {
    var bc :- BasicConstraintsOf(issuer.exts, code);
    var ku :- KeyUsageByte(issuer.exts, code);
    if crl.issuer != issuer.subject then Fail(code, "CRL: issuer differs from the certificate's subject")
    else if bc.None? || !bc.value.0 then Fail(code, "CRL: the issuer is not a CA")
    else if ku.Some? && ku.value / 2 % 2 == 0 then Fail(code, "CRL: the issuer may not sign CRLs")
    else Ok(())
  }

  /** The CRL signature verified under the issuer's key, as the native model states it. */
  ghost predicate CrlSigned(c: Crypto, crl: Crl, issuer: XCert)
    reads c
  {
    match crl.alg
    case XEcdsa256 => c.EcdsaOk(issuer.spki.der, c.Sha256Of(crl.tbs), crl.signature)
    case XEcdsa384 => c.EcdsaOk(issuer.spki.der, c.Sha384Of(crl.tbs), crl.signature)
    case XRsaPss => c.RsaPssOk(issuer.spki.der, c.Sha384Of(crl.tbs), crl.signature)
  }

  /** 3.8.5: the CRL signature. */
  method VerifyCrlSignature(c: Crypto, crl: Crl, issuer: XCert) returns (ok: bool)
    ensures ok == CrlSigned(c, crl, issuer)
  {
    match crl.alg {
      case XEcdsa256 => ok := c.VerifyEcdsaSha256(issuer.spki.der, crl.tbs, crl.signature);
      case XEcdsa384 => ok := c.VerifyEcdsaSha384(issuer.spki.der, crl.tbs, crl.signature);
      case XRsaPss => ok := c.VerifyRsaPssSha384(issuer.spki.der, crl.tbs, crl.signature);
    }
  }

  /** 3.8.5: t lies inside [thisUpdate, nextUpdate]. */
  predicate CrlWindow(crl: Crl, t: int) { crl.thisUpdate <= t <= crl.nextUpdate }

  /** 3.8.5: a serial is revoked when some entry carries it. */
  predicate Revoked(crl: Crl, serial: bytes) { serial in crl.revoked }

  /** 3.8.6: the PEM `CERTIFICATE` blocks of a text, in order; None on anything else than whitespace and well-formed blocks. */
  function PemBlocks(text: bytes): Option<seq<bytes>>
  {
    match Der.AsciiString(text) { case None => None case Some(s) => Blocks(Sigstore.Lines(s), false, "", []) }
  }

  /** The block scanner of PemBlocks over the lines. */
  function Blocks(ls: seq<string>, inside: bool, body: string, acc: seq<bytes>): Option<seq<bytes>>
    decreases |ls|
  {
    if |ls| == 0 then (if inside then None else Some(acc))
    else
      var l := Sigstore.TrimWs(ls[0]);
      if !inside then
        (if l == "" then Blocks(ls[1..], false, "", acc)
         else if l == "-----BEGIN CERTIFICATE-----" then Blocks(ls[1..], true, "", acc)
         else None)
      else if l == "-----END CERTIFICATE-----" then
        (if body == "" then None
         else match Base64.DecodeStrict(body) { case Some(der) => Blocks(ls[1..], false, "", acc + [der]) case None => None })
      else if IndexOf(l, ':').Some? || StartsWith(l, "-----") then None
      else Blocks(ls[1..], true, body + Sigstore.StripWs(l), acc)
  }
  by method {
    // The lines are scanned in place; a block's body is gathered as pieces in an array and joined once (Concat) at
    // its end; the blocks go into an array too.
    var k, ins := 0, inside;
    var out := new bytes[0](_ => []);
    var on := 0;
    var parts := new string[1](_ => body);
    var pn := 1;
    ghost var b := body;
    assert Jcs.Concat([body]) == body by { assert [body][..0] == []; }
    assert Jcs.Concat([""]) == "" by { assert [""][..0] == []; }
    assert parts[..1] == [body] && out[..0] == [] && acc + [] == acc;
    while k < |ls|
      invariant k <= |ls| && fresh(parts) && fresh(out) && 1 <= pn <= parts.Length && on <= out.Length
      invariant b == Jcs.Concat(parts[..pn]) && Blocks(ls, inside, body, acc) == Blocks(ls[k..], ins, b, acc + out[..on])
      decreases |ls| - k
    {
      var l := Sigstore.TrimWs(ls[k]);
      assert ls[k..][1..] == ls[k + 1..];
      if !ins {
        if l != "" && l != "-----BEGIN CERTIFICATE-----" { return None; }
        ins, pn, b := l != "", 1, "";
        parts[0] := "";
        assert parts[..1] == [""];
      } else if l == "-----END CERTIFICATE-----" {
        var text := Jcs.Concat(parts[..pn]);
        if text == "" { return None; }
        var der := Base64.DecodeStrict(text);
        if der.None? { return None; }
        ghost var pre := acc + out[..on];
        out := Append(out, on, der.value);
        assert acc + out[..on + 1] == pre + [der.value];
        on, ins, pn, b := on + 1, false, 1, "";
        parts[0] := "";
        assert parts[..1] == [""];
      } else if IndexOf(l, ':').Some? || StartsWith(l, "-----") {
        return None;
      } else {
        var piece := Sigstore.StripWs(l);
        ghost var pre := parts[..pn];
        parts := Append(parts, pn, piece);
        assert parts[..pn + 1] == pre + [piece] && parts[..pn + 1][..pn] == pre;
        pn, b := pn + 1, b + piece;
      }
      k := k + 1;
    }
    assert ls[k..] == [];
    return if ins then None else Some(acc + out[..on]);
  }

  // ---------------------------------------------------------------------------
  // SPEC 5.3: the SEV-SNP quote.

  /** 5.3.2: the report length. */
  const ReportLen: nat := 1184

  /** 5.3.15: the P-384 group order. */
  const P384Order: nat := 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973

  /** The product lines of 2.1.17. */
  datatype Product = Genoa | Turin

  /** The KDS product name. */
  function ProductName(p: Product): string { match p case Genoa => "Genoa" case Turin => "Turin" }

  /** 5.3.17: the TCB layout of a product line, 0 for Genoa and 1 for Turin. */
  function LayoutOf(p: Product): nat { match p case Genoa => 0 case Turin => 1 }

  /** A decomposed TCB_VERSION (5.3.17): every level, absent ones 0. */
  datatype Tcb = Tcb(fmc: nat, bl: nat, tee: nat, snp: nat, spl4: nat, spl5: nat, spl6: nat, spl7: nat, ucode: nat)

  /** Byte k of a 64-bit value, k = 0 the least significant. */
  function TcbByte(t: nat, k: nat): nat { (t / Pow256(k)) % 256 }

  /** 5.3.17: a 64-bit TCB value decomposed under the product line's layout; None when layout 1's reserved bits are set. */
  function Decompose(t: nat, p: Product): Option<Tcb>
  {
    match p
    case Genoa => Some(Tcb(0, TcbByte(t, 0), TcbByte(t, 1), TcbByte(t, 6), TcbByte(t, 2), TcbByte(t, 3), TcbByte(t, 4), TcbByte(t, 5), TcbByte(t, 7)))
    case Turin => if TcbByte(t, 4) != 0 || TcbByte(t, 5) != 0 || TcbByte(t, 6) != 0 then None
                  else Some(Tcb(TcbByte(t, 0), TcbByte(t, 1), TcbByte(t, 2), TcbByte(t, 3), 0, 0, 0, 0, TcbByte(t, 7)))
  }

  /** 5.3.17: `A <= B`, every level at most the same level of B. */
  predicate TcbLeq(a: Tcb, b: Tcb)
  {
    a.fmc <= b.fmc && a.bl <= b.bl && a.tee <= b.tee && a.snp <= b.snp && a.spl4 <= b.spl4 && a.spl5 <= b.spl5 && a.spl6 <= b.spl6 && a.spl7 <= b.spl7 && a.ucode <= b.ucode
  }

  /** 5.5.3: a policy's TCB floor as a TCB, fmc_spl as fmcSPL and absent levels 0. */
  function SpecTcb(s: TcbSpec): Tcb { Tcb(if s.fmc.Some? then s.fmc.value else 0, s.bl, s.tee, s.snp, 0, 0, 0, 0, s.ucode) }

  /** The fields of an attestation report (5.3.2), at their offsets. */
  datatype Report = Report(version: nat, guestSvn: nat, policy: nat, familyId: bytes, imageId: bytes, vmpl: nat, sigAlgo: nat, currentTcb: nat,
                           platformInfo: nat, signerInfo: nat, reportData: bytes, measurement: bytes, hostData: bytes, idKeyDigest: bytes, authorKeyDigest: bytes,
                           reportedTcb: nat, famId: nat, modId: nat, step: nat, chipId: bytes, committedTcb: nat,
                           currentBuild: nat, currentMinor: nat, currentMajor: nat, committedBuild: nat, committedMinor: nat, committedMajor: nat,
                           launchTcb: nat, launchMit: nat, currentMit: nat, r: nat, s: nat)

  /** 5.3.2: the report read little-endian at the table's offsets. */
  function ReadReport(b: bytes): (rp: Report)
    requires |b| == ReportLen
    ensures |rp.reportData| == 64 && |rp.measurement| == 48 && |rp.chipId| == 64 && |rp.hostData| == 32 && |rp.familyId| == 16 && |rp.imageId| == 16
  {
    Report(LE(b, 0x000, 4), LE(b, 0x004, 4), LE(b, 0x008, 8), b[0x010 .. 0x020], b[0x020 .. 0x030], LE(b, 0x030, 4), LE(b, 0x034, 4), LE(b, 0x038, 8),
           LE(b, 0x040, 8), LE(b, 0x048, 4), b[0x050 .. 0x090], b[0x090 .. 0x0C0], b[0x0C0 .. 0x0E0], b[0x0E0 .. 0x110], b[0x110 .. 0x140],
           LE(b, 0x180, 8), b[0x188] as nat, b[0x189] as nat, b[0x18A] as nat, b[0x1A0 .. 0x1E0], LE(b, 0x1E0, 8),
           b[0x1E8] as nat, b[0x1E9] as nat, b[0x1EA] as nat, b[0x1EC] as nat, b[0x1ED] as nat, b[0x1EE] as nat,
           LE(b, 0x1F0, 8), LE(b, 0x1F8, 8), LE(b, 0x200, 8), LE(b, 0x2A0, 72), LE(b, 0x2E8, 72))
  }

  /** 5.3.4: every range and bit marked MBZ for the version is zero. */
  predicate MbzOk(b: bytes, version: nat)
    requires |b| == ReportLen
  {
    && IsZero(b, 0x04C, 0x050)
    && (if version < 3 then IsZero(b, 0x188, 0x1A0) else IsZero(b, 0x18B, 0x1A0) && b[0x18A] < 16)
    && b[0x1EB] == 0 && b[0x1EF] == 0
    && (version < 5 ==> IsZero(b, 0x1F8, 0x208))
    && IsZero(b, 0x208, 0x2A0)
    && IsZero(b, 0x330, 0x4A0)
  }

  /** 5.3.7: CPUID(1).EAX recomposed from the report's family, model and stepping. */
  function CpuidEax(rp: Report): nat
  {
    var extFamily := if rp.famId >= 0xF then rp.famId - 0xF else 0;
    var baseFamily := if rp.famId >= 0xF then 0xF else rp.famId;
    (extFamily * 0x100000) + ((rp.modId / 16) * 0x10000) + (baseFamily * 0x100) + ((rp.modId % 16) * 0x10) + rp.step
  }

  /** 5.3.7: the product line of a report. */
  function ProductOf(rp: Report): Option<Product>
  {
    if CpuidEax(rp) == 0 then None
    else if rp.famId == 0x19 && rp.modId == 0x11 then Some(Genoa)
    else if rp.famId == 0x1A && rp.modId == 0x02 then Some(Turin)
    else None
  }

  /** The four TCB values of a report decomposed (5.3.17): reported, current, committed, launch. */
  datatype Tcbs = Tcbs(reported: Tcb, current: Tcb, committed: Tcb, launch: Tcb)

  /** 5.3.17: the report's four TCB values under the product line's layout. */
  function DecomposeAll(rp: Report, p: Product): Option<Tcbs>
  {
    match (Decompose(rp.reportedTcb, p), Decompose(rp.currentTcb, p), Decompose(rp.committedTcb, p), Decompose(rp.launchTcb, p)) {
      case (Some(a), Some(b), Some(c), Some(d)) => Some(Tcbs(a, b, c, d))
      case _ => None
    }
  }

  /** 5.3.2 to 5.3.7 and 5.3.17: the report's own rules, in order. */
  function CheckReport(b: bytes): (r: Chk<(Report, Product, Tcbs)>)
    ensures r.Err? ==> Layer(r.fault.code) == "quote"
    ensures r.Ok? ==> |b| == ReportLen && r.value.0 == ReadReport(b) && ProductOf(r.value.0) == Some(r.value.1) && MbzOk(b, r.value.0.version)
                      && DecomposeAll(r.value.0, r.value.1) == Some(r.value.2)
  {
    if |b| != ReportLen then Fail(QuoteInvalid, "report: not 1184 bytes")
    else
      var rp := ReadReport(b);
      if rp.version < 3 || rp.version > 5 then Fail(QuoteUnsupported, "report version " + Der.NatString(rp.version))
      else if !MbzOk(b, rp.version) then Fail(QuoteInvalid, "report: a reserved field is not zero")
      else if rp.sigAlgo != 1 then Fail(QuoteUnsupported, "SIGNATURE_ALGO " + Der.NatString(rp.sigAlgo))
      else if rp.signerInfo / 32 != 0 then Fail(QuoteUnsupported, "SIGNER_INFO: reserved bits set")
      else if Bits(rp.signerInfo, 2, 4) != 0 then Fail(QuoteUnsupported, "SIGNER_INFO: signing key is not the VCEK")
      else if Bit(rp.signerInfo, 1) then Fail(QuoteIdentityInvalid, "SIGNER_INFO: MASK_CHIP_KEY set")
      else if rp.chipId == Zeros(64) then Fail(QuoteIdentityInvalid, "CHIP_ID: all zeros")
      else if !Bit(rp.policy, 17) then Fail(QuoteInvalid, "POLICY: bit 17 clear")
      else if rp.policy / Pow2(26) != 0 then Fail(QuoteInvalid, "POLICY: reserved bits set")
      else match ProductOf(rp) {
        case None => Fail(QuoteUnsupported, "unsupported product: family " + Der.NatString(rp.famId) + " model " + Der.NatString(rp.modId))
        case Some(p) =>
          match DecomposeAll(rp, p) { case Some(t) => Ok((rp, p, t)) case None => Fail(QuoteInvalid, "a TCB value has reserved bits set") }
      }
  }

  /** 5.3.1: the VCEK DER, the cert_chain_pem text and the CRL DER of the entries serving the CPU. */
  function SevInputs(doc: Doc): (r: Chk<(bytes, string, bytes)>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralMissing || r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> |r.value.0| > 0 && |r.value.2| > 0
  {
    var ve := FindEntry(doc.entries, "endorsement", "amd-vcek/v1", true);
    var ce := FindEntry(doc.entries, "endorsement", "amd-crl/v1", true);
    if ve.None? then Fail(QuoteCollateralMissing, "no amd-vcek/v1 entry serving the CPU")
    else if ce.None? then Fail(QuoteCollateralMissing, "no amd-crl/v1 entry serving the CPU")
    else
      var vcek :- OptB64(ve.value.data, "vcek_der_base64", QuoteCollateralInvalid);
      var crl :- OptB64(ce.value.data, "crl_der_base64", QuoteCollateralInvalid);
      if vcek.None? || |vcek.value| == 0 then Fail(QuoteCollateralInvalid, "vcek_der_base64: absent or empty")
      else if crl.None? || |crl.value| == 0 then Fail(QuoteCollateralInvalid, "crl_der_base64: absent or empty")
      else Ok((vcek.value, Hint(ve.value, "cert_chain_pem"), crl.value))
  }

  /** 4.2.1: the product's ASK and ARK from the trust material, selected by the ASK's CN `SEV-<product>`. */
  function AmdChain(trust: Trust, p: Product): (r: Chk<(XCert, XCert)>)
    ensures r.Err? ==> r.fault.code == InvalidInput
  {
    AmdChainFrom(trust.amdChains, p)
  }

  /** The chain scanner of AmdChain. */
  function AmdChainFrom(chains: seq<bytes>, p: Product): (r: Chk<(XCert, XCert)>)
    ensures r.Err? ==> r.fault.code == InvalidInput
  {
    if |chains| == 0 then Fail(InvalidInput, "trust: no AMD chain for " + ProductName(p))
    else match PemBlocks(chains[0]) {
      case Some(blocks) =>
        if |blocks| != 2 then Fail(InvalidInput, "trust: an AMD chain is not two PEM blocks")
        else
          var ask :- ParseCert(blocks[0], InvalidInput);
          var ark :- ParseCert(blocks[1], InvalidInput);
          var attrs :- NameAttrs(ask.subject, InvalidInput);
          if AttrValue(attrs, OidCn) == Some("SEV-" + ProductName(p)) then Ok((ask, ark)) else AmdChainFrom(chains[1..], p)
      case None => Fail(InvalidInput, "trust: an AMD chain is not PEM")
    }
  }

  /** 5.3.10: the VCEK's subject carries exactly one each of the six AMD attributes. */
  function CheckVcekSubject(cert: XCert): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
  {
    var attrs :- NameAttrs(cert.subject, QuoteCollateralInvalid);
    if |attrs| == 6 && CountAttr(attrs, OidC, "US") == 1 && CountAttr(attrs, OidSt, "CA") == 1 && CountAttr(attrs, OidL, "Santa Clara") == 1
       && CountAttr(attrs, OidO, "Advanced Micro Devices") == 1 && CountAttr(attrs, OidOu, "Engineering") == 1 && CountAttr(attrs, OidCn, "SEV-VCEK") == 1
    then Ok(()) else Fail(QuoteCollateralInvalid, "VCEK: subject attributes are not AMD's")
  }

  /** 5.3.10: the VCEK parsed with its algorithm, key and subject rules. */
  function ParseVcek(der: bytes): (r: Chk<XCert>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> ParseCert(der, QuoteCollateralInvalid) == Ok(r.value) && r.value.alg == XRsaPss && r.value.spki.kind == Sigstore.P384
  {
    var cert :- ParseCert(der, QuoteCollateralInvalid);
    if cert.alg != XRsaPss then Fail(QuoteCollateralInvalid, "VCEK: signature algorithm is not RSASSA-PSS")
    else if cert.spki.kind != Sigstore.P384 then Fail(QuoteCollateralInvalid, "VCEK: key is not P-384")
    else var _ :- CheckVcekSubject(cert); Ok(cert)
  }

  /** The AMD extension arc. */
  const AmdArc := "1.3.6.1.4.1.3704.1."

  /** 5.3.12: the extension OIDs of the table. */
  const AmdOids: seq<string> := [AmdArc + "1", AmdArc + "2", AmdArc + "3.1", AmdArc + "3.2", AmdArc + "3.3", AmdArc + "3.4", AmdArc + "3.5", AmdArc + "3.6", AmdArc + "3.7", AmdArc + "3.8", AmdArc + "3.9", AmdArc + "4", AmdArc + "5"]

  /** 5.3.12: an INTEGER extension in 0..255, None when absent. */
  function IntExt(exts: seq<Sigstore.Ext>, suffix: string): (r: Chk<Option<nat>>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? && r.value.Some? ==> r.value.value <= 255
  {
    match Sigstore.FindExt(exts, AmdArc + suffix) {
      case None => Ok(None)
      case Some(e) =>
        var n :- Open(e.value, QuoteCollateralInvalid);
        var v := Der.IntegerNat(e.value, n);
        if v.Failure? then Fail(QuoteCollateralInvalid, "VCEK extension ." + suffix + ": " + v.error)
        else if v.value > 255 then Fail(QuoteCollateralInvalid, "VCEK extension ." + suffix + ": above 255")
        else Ok(Some(v.value))
    }
  }

  /** 5.3.12: a required INTEGER extension. */
  function ReqIntExt(exts: seq<Sigstore.Ext>, suffix: string): (r: Chk<nat>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
  {
    var v :- IntExt(exts, suffix);
    if v.None? then Fail(QuoteCollateralInvalid, "VCEK extension ." + suffix + ": absent") else Ok(v.value)
  }

  /** 5.3.12: the hwID bytes, raw or as an OCTET STRING, of the layout's width. */
  function HwidExt(exts: seq<Sigstore.Ext>, width: nat): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> |r.value| == width
  {
    match Sigstore.FindExt(exts, AmdArc + "4") {
      case None => Fail(QuoteCollateralInvalid, "VCEK extension .4: absent")
      case Some(e) =>
        if |e.value| == width then Ok(e.value)
        else
          var n := Der.Open(e.value);
          if n.Success? && Der.OctetStringBytes(e.value, n.value).Success? && |Der.OctetStringBytes(e.value, n.value).value| == width then Ok(Der.OctetStringBytes(e.value, n.value).value)
          else Fail(QuoteCollateralInvalid, "VCEK extension .4: not the hwID width")
    }
  }

  /** 5.3.12: the VCEK extensions under the product line's layout: the VCEK TCB and HWID. */
  function ReadVcekExts(exts: seq<Sigstore.Ext>, p: Product): (r: Chk<(Tcb, bytes)>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
  {
    var code := QuoteCollateralInvalid;
    var layout := LayoutOf(p);
    if !(forall i :: 0 <= i < |exts| ==> exts[i].oid == OidAki || exts[i].oid in AmdOids) then Fail(code, "VCEK: an extension outside the AMD table")
    else if Sigstore.FindExt(exts, AmdArc + "5").Some? then Fail(code, "VCEK: cspID present")
    else
      var sv :- ReqIntExt(exts, "1");
      if sv != layout then Fail(code, "VCEK: structVersion differs from the product line's layout")
      else match Sigstore.FindExt(exts, AmdArc + "2") {
        case None => Fail(code, "VCEK: productName absent")
        case Some(pn) =>
          var pnode :- Open(pn.value, code);
          if Der.IA5StringValue(pn.value, pnode).Failure? then Fail(code, "VCEK: productName not an IA5String")
          else
            var bl :- ReqIntExt(exts, "3.1");
            var tee :- ReqIntExt(exts, "3.2");
            var snp :- ReqIntExt(exts, "3.3");
            var spl4 :- IntExt(exts, "3.4");
            var spl5 :- ReqIntExt(exts, "3.5");
            var spl6 :- ReqIntExt(exts, "3.6");
            var spl7 :- ReqIntExt(exts, "3.7");
            var ucode :- ReqIntExt(exts, "3.8");
            var fmc :- IntExt(exts, "3.9");
            if layout == 0 && (spl4.None? || fmc.Some?) then Fail(code, "VCEK: layout 0 needs spl4 and no fmcSPL")
            else if layout == 1 && (spl4.Some? || fmc.None?) then Fail(code, "VCEK: layout 1 needs fmcSPL and no spl4")
            else
              var hwid :- HwidExt(exts, if layout == 0 then 64 else 8);
              Ok((Tcb(if fmc.Some? then fmc.value else 0, bl, tee, snp, if spl4.Some? then spl4.value else 0, spl5, spl6, spl7, ucode), hwid))
      }
  }

  /** A DER INTEGER of a positive value. */
  function DerUint(n: nat): bytes
    requires n > 0
  {
    var b := Sigstore.BEBytes(n);
    Sigstore.Tlv(Der.Integer, if |b| > 0 && b[0] >= 0x80 then [0] + b else b)
  }

  /** 5.3.15: the report signature as a DER Ecdsa-Sig-Value. */
  function EcdsaSigDer(r: nat, s: nat): bytes
    requires r > 0 && s > 0
  {
    Sigstore.Tlv(Der.Sequence, DerUint(r) + DerUint(s))
  }

  /** The authenticated quote (5.3.18): the report, its product line, its TCBs, the VCEK TCB and HWID, and the collateral deadline (4.6.3). */
  datatype Quote = Quote(report: Report, product: Product, tcbs: Tcbs, vcekTcb: Tcb, hwid: bytes, deadline: int)

  /** 5.3.16: the platform identity, the lowercase hex of CHIP_ID. */
  function Identity(q: Quote): string { EncodeHex(q.report.chipId) }

  /** The smaller of two ints. */
  function Min(a: int, b: int): int { if a <= b then a else b }

  /** What the quote layer proves: the report passed its rules, the VCEK chains to the product's ARK at now, the CRL verifies and does not revoke the ASK, and the report signature verified under the VCEK. */
  ghost predicate SevProven(c: Crypto, doc: Doc, trust: Trust, now: int, q: Quote)
    reads c
  {
    && doc.cpuFormat == SevFormat
    && CheckReport(doc.quote).Ok? && CheckReport(doc.quote).value == (q.report, q.product, q.tcbs)
    && SevInputs(doc).Ok?
    && var (vcekDer, chainPem, crlDer) := SevInputs(doc).value;
    && ParseVcek(vcekDer).Ok? && AmdChain(trust, q.product).Ok? && ParseCrl(crlDer, QuoteCollateralInvalid).Ok?
    && var vcek := ParseVcek(vcekDer).value;
    && var (ask, ark) := AmdChain(trust, q.product).value;
    && var crl := ParseCrl(crlDer, QuoteCollateralInvalid).value;
    && ChainOk(c, [vcek, ask, ark], ark, now)
    && ReadVcekExts(vcek.exts, q.product) == Ok((q.vcekTcb, q.hwid))
    && CrlIssuerOk(crl, ark, QuoteCollateralInvalid).Ok? && CrlSigned(c, crl, ark) && CrlWindow(crl, now) && !Revoked(crl, ask.serial)
    && PemBlocks(AsciiBytes(chainPem)).Some? && |PemBlocks(AsciiBytes(chainPem)).value| == 2
    && 0 < q.report.r < P384Order && 0 < q.report.s < P384Order && c.EcdsaOk(vcek.spki.der, c.Sha384Of(doc.quote[.. 0x2A0]), EcdsaSigDer(q.report.r, q.report.s))
    && q.deadline == Min(Min(vcek.notAfter, ask.notAfter), Min(ark.notAfter, crl.nextUpdate))
  }

  /** 5.3: the SEV-SNP quote layer. */
  method {:isolate_assertions} AuthenticateSev(c: Crypto, doc: Doc, trust: Trust, now: int) returns (r: Chk<Quote>)
    requires doc.cpuFormat == SevFormat
    ensures r.Ok? ==> SevProven(c, doc, trust, now, r.value)
    ensures r.Err? ==> Layer(r.fault.code) == "quote" || r.fault.code == InvalidInput
  {
    // 5.3.1
    var inputs := SevInputs(doc);
    if inputs.Err? { return Err(inputs.fault); }
    var (vcekDer, chainPem, crlDer) := inputs.value;
    // 5.3.2 to 5.3.7, 5.3.17
    var checked := CheckReport(doc.quote);
    if checked.Err? { return Err(checked.fault); }
    var (rp, product, tcbs) := checked.value;
    // 5.3.8
    var chainR := AmdChain(trust, product);
    if chainR.Err? { return Err(chainR.fault); }
    var (ask, ark) := chainR.value;
    // 5.3.9
    var blocks := PemBlocks(AsciiBytes(chainPem));
    if blocks.None? || |blocks.value| != 2 { return Fail(QuoteCollateralInvalid, "cert_chain_pem: not exactly two CERTIFICATE blocks"); }
    // 5.3.10
    var vcekR := ParseVcek(vcekDer);
    if vcekR.Err? { return Err(vcekR.fault); }
    var vcek := vcekR.value;
    // 5.3.11
    var chainOk := VerifyChain(c, [vcek, ask, ark], ark, now);
    if chainOk.Err? { return Err(chainOk.fault); }
    // 5.3.12
    var extsR := ReadVcekExts(vcek.exts, product);
    if extsR.Err? { return Err(extsR.fault); }
    var (vcekTcb, hwid) := extsR.value;
    // 5.3.13
    var crlR := ParseCrl(crlDer, QuoteCollateralInvalid);
    if crlR.Err? { return Err(crlR.fault); }
    var crl := crlR.value;
    var issuerOk := CrlIssuerOk(crl, ark, QuoteCollateralInvalid);
    if issuerOk.Err? { return Err(issuerOk.fault); }
    var signed := VerifyCrlSignature(c, crl, ark);
    if !signed { return Fail(QuoteCollateralInvalid, "CRL: the signature does not verify under the ARK"); }
    if !CrlWindow(crl, now) { return Fail(QuoteCollateralExpired, "CRL: now is outside [thisUpdate, nextUpdate]"); }
    // 5.3.14
    if Revoked(crl, ask.serial) { return Fail(QuoteRevoked, "the ASK is revoked"); }
    // 5.3.15
    if rp.r == 0 || rp.s == 0 || rp.r >= P384Order || rp.s >= P384Order { return Fail(QuoteSignatureInvalid, "report signature: r or s out of range"); }
    var sigOk := c.VerifyEcdsaSha384(vcek.spki.der, doc.quote[.. 0x2A0], EcdsaSigDer(rp.r, rp.s));
    if !sigOk { return Fail(QuoteSignatureInvalid, "report signature does not verify under the VCEK"); }
    var deadline := Min(Min(vcek.notAfter, ask.notAfter), Min(ark.notAfter, crl.nextUpdate));
    return Ok(Quote(rp, product, tcbs, vcekTcb, hwid, deadline));
  }

  // ---------------------------------------------------------------------------
  // SPEC 5.4: the TDX quote. Where the text and tinfoil-go (go-tdx-guest v0.3.1)
  // differ the core follows Go; NOTES section 2 records each deviation.

  /** 5.4.2: the minimum quote length. */
  const TdxMinLen: nat := 0x3FC
  /** 5.4.2, 5.4.18: the signed part of the quote, header and TD body. */
  const TdxSignedLen: nat := 632
  /** 5.4.3.1: the TEE type of a TDX quote. */
  const TeeTdx: nat := 0x81
  /** 5.4.13.5, 5.4.18: the P-256 group order. */
  const P256Order: nat := 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
  /** The Intel subject CNs of 5.4.7.2 and 5.4.11; the Processor CA as Go accepts it. */
  const CnPck := "Intel SGX PCK Certificate"
  const CnPlatformCa := "Intel SGX PCK Platform CA"
  const CnProcessorCa := "Intel SGX PCK Processor CA"
  const CnIntelRoot := "Intel SGX Root CA"
  const CnTcbSigning := "Intel SGX TCB Signing"
  /** 5.4.9: the SGX extension arc. */
  const SgxArc := "1.2.840.113741.1.13.1"
  /** cRLDistributionPoints. */
  const OidCdp := "2.5.29.31"
  /** 5.4.10: the PCS bases. */
  const PcsTdx := "https://api.trustedservices.intel.com/tdx/certification/v4/"
  const PcsSgx := "https://api.trustedservices.intel.com/sgx/certification/v4/"
  /** 5.4.14, 5.4.15: the TCB statuses. */
  const TcbStatuses: seq<string> := ["UpToDate", "SWHardeningNeeded", "ConfigurationNeeded", "ConfigurationAndSWHardeningNeeded", "OutOfDate", "OutOfDateConfigurationNeeded", "Revoked"]
  /** DER of the OIDs id-ecPublicKey and prime256v1 (5.4.18). */
  const OidEcPublicKeyDer: bytes := [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
  const OidP256Der: bytes := [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]

  /** The TD report body (5.4.4). */
  datatype TdBody = TdBody(teeTcbSvn: bytes, mrSeam: bytes, mrSignerSeam: bytes, seamAttributes: bytes, tdAttributes: bytes, xfam: bytes, mrTd: bytes,
                           mrConfigId: bytes, mrOwner: bytes, mrOwnerConfig: bytes, rtmrs: seq<bytes>, reportData: bytes)

  /** 5.4.4: the body read at offset 48. */
  function ReadTdBody(b: bytes): (body: TdBody)
    requires |b| >= TdxSignedLen
    ensures |body.teeTcbSvn| == 16 && |body.seamAttributes| == 8 && |body.tdAttributes| == 8 && |body.xfam| == 8 && |body.mrTd| == 48 && |body.rtmrs| == 4 && |body.reportData| == 64
  {
    var o := 48;
    TdBody(b[o .. o + 0x10], b[o + 0x10 .. o + 0x40], b[o + 0x40 .. o + 0x70], b[o + 0x70 .. o + 0x78], b[o + 0x78 .. o + 0x80], b[o + 0x80 .. o + 0x88], b[o + 0x88 .. o + 0xB8],
           b[o + 0xB8 .. o + 0xE8], b[o + 0xE8 .. o + 0x118], b[o + 0x118 .. o + 0x148],
           [b[o + 0x148 .. o + 0x178], b[o + 0x178 .. o + 0x1A8], b[o + 0x1A8 .. o + 0x1D8], b[o + 0x1D8 .. o + 0x208]], b[o + 0x208 .. o + 0x248])
  }

  /** The SGX REPORT body of the QE (5.4.6); MISCSELECT kept as its four bytes. */
  datatype QeReport = QeReport(cpuSvn: bytes, miscSelect: bytes, attributes: bytes, mrEnclave: bytes, mrSigner: bytes, isvProdId: nat, isvSvn: nat, reportData: bytes)

  /** 5.4.6: the QE report read at its own offsets. */
  function ReadQeReport(b: bytes): (qe: QeReport)
    requires |b| == 384
    ensures |qe.miscSelect| == 4 && |qe.attributes| == 16 && |qe.mrSigner| == 32 && |qe.reportData| == 64
  {
    QeReport(b[0 .. 0x10], b[0x10 .. 0x14], b[0x30 .. 0x40], b[0x40 .. 0x60], b[0x80 .. 0xA0], LE(b, 0x100, 2), LE(b, 0x102, 2), b[0x140 .. 0x180])
  }

  /** A parsed TDX quote (5.4.2 to 5.4.6): the header's QE vendor id, the TD body and the signature data members. */
  datatype TdxQuote = TdxQuote(qeVendorId: bytes, body: TdBody, signature: bytes, attestationKey: bytes, qeReportBytes: bytes, qeReport: QeReport,
                               qeReportSignature: bytes, qeAuthData: bytes, pckChain: bytes)

  /** 5.4.2 to 5.4.6: a version-4 TDX quote at the table's offsets. */
  function ParseTdxQuote(b: bytes): (r: Chk<TdxQuote>)
    ensures r.Err? ==> r.fault.code == QuoteInvalid || r.fault.code == QuoteUnsupported
    ensures r.Ok? ==> |b| >= TdxMinLen && r.value.body == ReadTdBody(b) && r.value.qeVendorId == b[12 .. 28] && |r.value.qeVendorId| == 16
                      && |r.value.signature| == 64 && |r.value.attestationKey| == 64 && |r.value.qeReportBytes| == 384 && r.value.qeReport == ReadQeReport(r.value.qeReportBytes)
  {
    if |b| < TdxMinLen then Fail(QuoteInvalid, "quote: below 1020 bytes")
    else if LE(b, 0, 2) != 4 || LE(b, 2, 2) != 2 || LE(b, 4, 4) != TeeTdx then Fail(QuoteUnsupported, "quote: not version 4, ECDSA P-256, TDX")
    else if !IsZero(b, 8, 12) then Fail(QuoteInvalid, "quote: reserved header bytes set")
    else
      var n := LE(b, TdxSignedLen, 4);
      if n > |b| - 636 then Fail(QuoteInvalid, "quote: signature data length past the end")
      else if !IsZero(b, 636 + n, |b|) then Fail(QuoteInvalid, "quote: non-zero extra bytes")
      else
        var s := b[636 .. 636 + n];
        if |s| < 134 then Fail(QuoteInvalid, "signature data: too short")
        else if LE(s, 128, 2) != 6 then Fail(QuoteInvalid, "signature data: certification data type is not 6")
        else if LE(s, 130, 4) != |s| - 134 then Fail(QuoteInvalid, "signature data: certification data size")
        else if |s| < 584 then Fail(QuoteInvalid, "QE report certification data: too short")
        else
          var a := LE(s, 582, 2);
          if |s| < 584 + a + 6 then Fail(QuoteInvalid, "QE authentication data: past the end")
          else if LE(s, 584 + a, 2) != 5 then Fail(QuoteInvalid, "certification data type is not 5")
          else if LE(s, 584 + a + 2, 4) != |s| - (584 + a + 6) then Fail(QuoteInvalid, "PCK chain size")
          else Ok(TdxQuote(b[12 .. 28], ReadTdBody(b), s[0 .. 64], s[64 .. 128], s[134 .. 518], ReadQeReport(s[134 .. 518]), s[518 .. 582], s[584 .. 584 + a], s[584 + a + 6 ..]))
  }

  // --- 4.3, 5.4.7 to 5.4.9: the Intel certificates ------------------------------

  /** The subject CN of a certificate, "" when absent. */
  function SubjectCn(c: XCert): string
  {
    match NameAttrs(c.subject, QuoteCollateralInvalid) { case Ok(a) => (match AttrValue(a, OidCn) case Some(v) => v case None => "") case Err(_) => "" }
  }

  /** 5.4.7.2, 5.4.11 (and Go's validateCertificate): ecdsa-with-SHA256 under a P-256 key with the subject CN. */
  function IntelCert(der: bytes, cn: string, code: VerCode): (r: Chk<XCert>)
    ensures r.Err? ==> r.fault.code == code
    ensures r.Ok? ==> ParseCert(der, code) == Ok(r.value) && r.value.alg == XEcdsa256 && r.value.spki.kind == Sigstore.P256 && SubjectCn(r.value) == cn
  {
    var c :- ParseCert(der, code);
    if c.alg != XEcdsa256 then Fail(code, "Intel certificate: not ecdsa-with-SHA256")
    else if c.spki.kind != Sigstore.P256 then Fail(code, "Intel certificate: key not P-256")
    else if SubjectCn(c) != cn then Fail(code, "Intel certificate: subject CN is not " + cn)
    else Ok(c)
  }

  /** 5.4.7.1: the chain bytes without one trailing NUL. */
  function TrimNul(b: bytes): bytes { if |b| > 0 && b[|b| - 1] == 0 then b[.. |b| - 1] else b }

  /** 5.4.7: the PCK leaf, its CA (Platform, or Processor as Go accepts) and the root block. */
  function PckChain(chainBytes: bytes): (r: Chk<(XCert, XCert, XCert)>)
    ensures r.Err? ==> r.fault.code == QuoteInvalid || r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> SubjectCn(r.value.0) == CnPck && (SubjectCn(r.value.1) == CnPlatformCa || SubjectCn(r.value.1) == CnProcessorCa) && SubjectCn(r.value.2) == CnIntelRoot
  {
    match PemBlocks(TrimNul(chainBytes)) {
      case None => Fail(QuoteInvalid, "PCK chain: not PEM")
      case Some(blocks) =>
        if |blocks| != 3 then Fail(QuoteInvalid, "PCK chain: not exactly three CERTIFICATE blocks")
        else
          var leaf :- IntelCert(blocks[0], CnPck, QuoteCollateralInvalid);
          var platform := IntelCert(blocks[1], CnPlatformCa, QuoteCollateralInvalid);
          var ca :- (if platform.Ok? then platform else IntelCert(blocks[1], CnProcessorCa, QuoteCollateralInvalid));
          var root :- IntelCert(blocks[2], CnIntelRoot, QuoteCollateralInvalid);
          Ok((leaf, ca, root))
    }
  }

  /** 4.3: the trusted Intel root from the trust material. */
  function IntelRoot(trust: Trust): (r: Chk<XCert>)
    ensures r.Err? ==> r.fault.code == InvalidInput
  {
    match PemBlocks(trust.intelRootPem) {
      case Some(blocks) => if |blocks| != 1 then Fail(InvalidInput, "trust: the Intel root is not one PEM block") else ParseCert(blocks[0], InvalidInput)
      case None => Fail(InvalidInput, "trust: the Intel root is not PEM")
    }
  }

  /** 5.4.8.3, 5.4.13.2: keyUsage, when present, includes digitalSignature or nonRepudiation. */
  function SigningUsage(c: XCert, code: VerCode): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == code
  {
    var ku :- KeyUsageByte(c.exts, code);
    if ku.Some? && ku.value / 64 % 4 == 0 then Fail(code, "keyUsage: neither digitalSignature nor nonRepudiation") else Ok(())
  }

  /** The PCK extensions (5.4.9): PPID, the sixteen CPU SVN components, PCESVN, CPUSVN, PCEID, FMSPC. */
  datatype PckExt = PckExt(ppid: bytes, cpu: seq<nat>, pcesvn: nat, cpusvn: bytes, pceid: bytes, fmspc: bytes)

  /** One SEQUENCE { OID, value } pair. */
  function OidPair(b: bytes, n: Der.Node): (r: Chk<(string, Der.Node)>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> Der.Valid(b, r.value.1)
  {
    var ks :- SeqOf(b, n, QuoteCollateralInvalid);
    if |ks| != 2 then Fail(QuoteCollateralInvalid, "SGX extension: a pair is not two elements")
    else var oid :- Oid(b, ks[0], QuoteCollateralInvalid); Ok((oid, ks[1]))
  }

  /** The (OID, value node) pairs of a SEQUENCE of pairs. */
  function OidPairs(b: bytes, n: Der.Node): (r: Chk<seq<(string, Der.Node)>>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> forall k :: 0 <= k < |r.value| ==> Der.Valid(b, r.value[k].1)
  {
    var ks :- SeqOf(b, n, QuoteCollateralInvalid);
    Collect(seq(|ks|, i requires 0 <= i < |ks| => OidPair(b, ks[i])))
  }

  /** Holds when no OID repeats. */
  predicate DistinctOids(ps: seq<(string, Der.Node)>) { forall i, j :: 0 <= i < j < |ps| ==> ps[i].0 != ps[j].0 }

  /** The value node at an OID, when present. */
  function PairNode(b: bytes, ps: seq<(string, Der.Node)>, oid: string): (r: Option<Der.Node>)
    requires forall k :: 0 <= k < |ps| ==> Der.Valid(b, ps[k].1)
    ensures r.Some? ==> Der.Valid(b, r.value)
  {
    if |ps| == 0 then None else if ps[0].0 == oid then Some(ps[0].1) else PairNode(b, ps[1..], oid)
  }

  /** 5.4.9: the OCTET STRING of n bytes at an OID. */
  function OctetOf(b: bytes, ps: seq<(string, Der.Node)>, oid: string, n: nat, what: string): (r: Chk<bytes>)
    requires forall k :: 0 <= k < |ps| ==> Der.Valid(b, ps[k].1)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> |r.value| == n
  {
    match PairNode(b, ps, oid) {
      case None => Fail(QuoteCollateralInvalid, "SGX extension: " + what + " missing")
      case Some(node) =>
        if node.tag != Der.OctetString then Fail(QuoteCollateralInvalid, "SGX extension: " + what + " not an OCTET STRING")
        else if |Der.Content(b, node)| != n then Fail(QuoteCollateralInvalid, "SGX extension: " + what + " not " + Der.NatString(n) + " bytes")
        else Ok(Der.Content(b, node))
    }
  }

  /** 5.4.9: the INTEGER 0..max at an OID. */
  function IntOf(b: bytes, ps: seq<(string, Der.Node)>, oid: string, max: nat, what: string): (r: Chk<nat>)
    requires forall k :: 0 <= k < |ps| ==> Der.Valid(b, ps[k].1)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> r.value <= max
  {
    match PairNode(b, ps, oid) {
      case None => Fail(QuoteCollateralInvalid, "SGX extension: " + what + " missing")
      case Some(node) =>
        var v := Der.IntegerNat(b, node);
        if v.Failure? then Fail(QuoteCollateralInvalid, "SGX extension: " + what + ": " + v.error)
        else if v.value > max then Fail(QuoteCollateralInvalid, "SGX extension: " + what + " above " + Der.NatString(max))
        else Ok(v.value)
    }
  }

  /** 5.4.9: the SGX extension of the PCK leaf; six extensions in all, as Go requires. */
  function ReadPckExts(leaf: XCert): (r: Chk<PckExt>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> |r.value.ppid| == 16 && |r.value.cpu| == 16 && |r.value.fmspc| == 6 && |r.value.pceid| == 2 && |r.value.cpusvn| == 16 && r.value.pcesvn <= 65535
  {
    if |leaf.exts| != 6 then Fail(QuoteCollateralInvalid, "PCK certificate: not six extensions")
    else match Sigstore.FindExt(leaf.exts, SgxArc) {
      case None => Fail(QuoteCollateralInvalid, "PCK certificate: no SGX extension")
      case Some(e) =>
        var b := e.value;
        var top :- Open(b, QuoteCollateralInvalid);
        var ps :- OidPairs(b, top);
        if !DistinctOids(ps) then Fail(QuoteCollateralInvalid, "SGX extension: a repeated OID")
        else
          var ppid :- OctetOf(b, ps, SgxArc + ".1", 16, "PPID");
          var pceid :- OctetOf(b, ps, SgxArc + ".3", 2, "PCEID");
          var fmspc :- OctetOf(b, ps, SgxArc + ".4", 6, "FMSPC");
          match PairNode(b, ps, SgxArc + ".2") {
            case None => Fail(QuoteCollateralInvalid, "SGX extension: TCB missing")
            case Some(tcbNode) =>
              var tps :- OidPairs(b, tcbNode);
              if |tps| != 18 || !DistinctOids(tps) then Fail(QuoteCollateralInvalid, "SGX extension: TCB is not eighteen distinct pairs")
              else
                var cpu :- Collect(seq(16, i requires 0 <= i < 16 => IntOf(b, tps, SgxArc + ".2." + Der.NatString(i + 1), 255, "TCB component")));
                var pcesvn :- IntOf(b, tps, SgxArc + ".2.17", 65535, "PCESVN");
                var cpusvn :- OctetOf(b, tps, SgxArc + ".2.18", 16, "CPUSVN");
                Ok(PckExt(ppid, cpu, pcesvn, cpusvn, pceid, fmspc))
          }
    }
  }

  /** 4.3.1, 5.4.10: the URIs of a certificate's cRLDistributionPoints, in order (malformed points contribute none). */
  function Cdps(c: XCert): seq<string>
  {
    match Sigstore.FindExt(c.exts, OidCdp) {
      case None => []
      case Some(e) =>
        var b := e.value;
        match Der.Open(b) {
          case Failure(_) => []
          case Success(top) => match Der.Children(b, top) { case Failure(_) => [] case Success(dps) => Flatten(seq(|dps|, i requires 0 <= i < |dps| => DpUris(b, dps[i]))) }
        }
    }
  }

  /** A GeneralName as its URI when it is a uniformResourceIdentifier [6] in ASCII, else none (a function, not a match in the comprehension: the Python backend). */
  function UriOf(b: bytes, gn: Der.Node): seq<string>
    requires Der.Valid(b, gn)
  {
    if gn.tag != Der.ContextTag(6, false) then [] else match Der.AsciiString(Der.Content(b, gn)) { case Some(s) => [s] case None => [] }
  }

  /** The URIs of one DistributionPoint: distributionPoint [0] fullName [0] GeneralNames with uniformResourceIdentifier [6]. */
  function DpUris(b: bytes, dp: Der.Node): seq<string>
    requires Der.Valid(b, dp)
  {
    match Der.Children(b, dp) {
      case Failure(_) => []
      case Success(ks) =>
        if |ks| == 0 || ks[0].tag != Der.ContextTag(0, true) then []
        else match Der.Children(b, ks[0]) {
          case Failure(_) => []
          case Success(ns) =>
            if |ns| != 1 || ns[0].tag != Der.ContextTag(0, true) then []
            else match Der.Children(b, ns[0]) {
              case Failure(_) => []
              case Success(gns) => Flatten(seq(|gns|, i requires 0 <= i < |gns| => UriOf(b, gns[i])))
            }
        }
    }
  }

  // --- 5.4.1, 5.4.10, 5.4.11: the captured PCS responses -----------------------

  /** One captured PCS response (3.4.4): the URL, the headers as (name, values) pairs and the body, when given. */
  datatype Response = Response(url: string, headers: seq<(string, seq<string>)>, body: Option<bytes>)

  /** One header member as (name, values). */
  function ReadHeader(m: (string, Value)): (r: Chk<(string, seq<string>)>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
  {
    // shortcut: a separate function, not a match inside the comprehension, which Dafny's Python backend miscompiles; fold back when the backend is fixed
    match m.1 {
      case JArray(vs) => if forall j :: 0 <= j < |vs| ==> vs[j].JString? then Ok((m.0, seq(|vs|, j requires 0 <= j < |vs| => vs[j].s))) else Fail(QuoteCollateralInvalid, "headers: a value is not a string")
      case _ => Fail(QuoteCollateralInvalid, "headers: not an array of strings")
    }
  }

  /** A headers object as (name, values) pairs. */
  function ReadHeaders(ms: Members): (r: Chk<seq<(string, seq<string>)>>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
  {
    Collect(seq(|ms|, i requires 0 <= i < |ms| => ReadHeader(ms[i])))
  }

  /** One response object; a missing url never matches. */
  function ReadResponse(v: Value): (r: Chk<Response>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
  {
    if !v.JObject? then Fail(QuoteCollateralInvalid, "responses: not an object")
    else
      var ms := v.members;
      var url :- OptStr(ms, "url", QuoteCollateralInvalid);
      var hs :- OptObj(ms, "headers", QuoteCollateralInvalid);
      var headers :- (if hs.Some? then ReadHeaders(hs.value) else Ok([]));
      var body :- OptB64(ms, "body_base64", QuoteCollateralInvalid);
      Ok(Response(if url.Some? then url.value else "", headers, body))
  }

  /** 5.4.1, 3.4.4: the responses of the first intel-pcs/v1 entry serving the CPU. */
  function TdxInputs(doc: Doc): (r: Chk<seq<Response>>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralMissing || r.fault.code == QuoteCollateralInvalid
  {
    match FindEntry(doc.entries, "endorsement", "intel-pcs/v1", true) {
      case None => Fail(QuoteCollateralMissing, "no intel-pcs/v1 entry serving the CPU")
      case Some(e) =>
        var rs :- Arr(e.data, "responses", QuoteCollateralInvalid);
        Collect(seq(|rs|, i requires 0 <= i < |rs| => ReadResponse(rs[i])))
    }
  }

  /** The pieces of s split at c. */
  function Split(s: string, c: char): seq<string>
    decreases |s|
  {
    match IndexOf(s, c) { case None => [s] case Some(i) => [s[..i]] + Split(s[i + 1..], c) }
  }

  /** 5.4.10: the query parameters other than tcbEvaluationDataNumber, lowercased. */
  function KeptParams(ps: seq<string>): seq<string>
  {
    if |ps| == 0 then [] else (if StartsWith(ps[0], "tcbEvaluationDataNumber=") || ps[0] == "tcbEvaluationDataNumber" then [] else [Sigstore.Lower(ps[0])]) + KeptParams(ps[1..])
  }

  /** 5.4.10: the collateral key: the lowercased URL before `?` and its kept parameters as a multiset (order-free, as sorting them). */
  function CollateralKey(url: string): (string, multiset<string>)
  {
    match IndexOf(url, '?') {
      case None => (Sigstore.Lower(url), multiset{})
      case Some(i) => (Sigstore.Lower(url[..i]), multiset(KeptParams(Split(url[i + 1..], '&'))))
    }
  }

  /** 5.4.10: the last response whose key equals the URL's. */
  function Lookup(rs: seq<Response>, url: string): Option<Response>
  {
    if |rs| == 0 then None
    else if CollateralKey(rs[|rs| - 1].url) == CollateralKey(url) then Some(rs[|rs| - 1]) else Lookup(rs[..|rs| - 1], url)
  }

  /** Holds when a response carries a non-empty body. */
  predicate HasBody(resp: Response) { resp.body.Some? && |resp.body.value| > 0 }

  /** 5.4.10: a required response with a non-empty body. */
  function Required(rs: seq<Response>, url: string, what: string): (r: Chk<Response>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> HasBody(r.value)
  {
    match Lookup(rs, url) {
      case None => Fail(QuoteCollateralInvalid, what + ": no captured response")
      case Some(resp) => if !HasBody(resp) then Fail(QuoteCollateralInvalid, what + ": body_base64 absent or empty") else Ok(resp)
    }
  }

  /** 5.4.10: the root CA CRL at the first distribution point URI with a (non-empty) response. */
  function RootCrlResponse(rs: seq<Response>, uris: seq<string>): (r: Chk<Response>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> HasBody(r.value)
  {
    if |uris| == 0 then Fail(QuoteCollateralInvalid, "root CA CRL: no captured response at a distribution point of the root")
    else match Lookup(rs, uris[0]) { case Some(resp) => if HasBody(resp) then Ok(resp) else RootCrlResponse(rs, uris[1..]) case None => RootCrlResponse(rs, uris[1..]) }
  }

  /** 5.4.11: the values of every header of the name, compared case-insensitively. */
  function HeaderValues(hs: seq<(string, seq<string>)>, name: string): seq<seq<string>>
  {
    if |hs| == 0 then [] else (if Sigstore.Lower(hs[0].0) == Sigstore.Lower(name) then [hs[0].1] else []) + HeaderValues(hs[1..], name)
  }

  /** 5.4.11: exactly one header of the name with exactly one non-empty value. */
  function HeaderValue(hs: seq<(string, seq<string>)>, name: string): (r: Chk<string>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
  {
    var vs := HeaderValues(hs, name);
    if |vs| != 1 then Fail(QuoteCollateralInvalid, name + ": not exactly one header")
    else if |vs[0]| != 1 || vs[0][0] == "" then Fail(QuoteCollateralInvalid, name + ": not exactly one non-empty value")
    else Ok(vs[0][0])
  }

  /** 5.4.11: URL percent-decoding with `+` as space, over ASCII. */
  function PercentDecode(s: string): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    decreases |s|
  {
    if |s| == 0 then Ok([])
    else if s[0] == '%' then
      (if |s| < 3 || HexDigitValue(s[1]).None? || HexDigitValue(s[2]).None? then Fail(QuoteCollateralInvalid, "issuer chain: malformed percent escape")
       else var rest :- PercentDecode(s[3..]); Ok([HexDigitValue(s[1]).value * 16 + HexDigitValue(s[2]).value] + rest))
    else if s[0] as int >= 128 then Fail(QuoteCollateralInvalid, "issuer chain: not ASCII")
    else var rest :- PercentDecode(s[1..]); Ok([(if s[0] == '+' then 32 else s[0] as int) as uint8] + rest)
  }
  by method {
    // One pass into a preallocated array (the recursion above is one frame per byte): the invariant is the
    // definition unfolded up to i, Glue joining the bytes so far with the rest.
    var a := new uint8[|s|];
    var i, n := 0, 0;
    GlueEmpty(PercentDecode(s));
    assert s[0..] == s;
    while i < |s|
      invariant i <= |s| && n <= i
      invariant PercentDecode(s) == Glue(a[..n], PercentDecode(s[i..]))
      decreases |s| - i
    {
      var t := s[i..];
      assert |t| == |s| - i && forall k :: 0 <= k < |t| ==> t[k] == s[i + k];
      if s[i] == '%' {
        if |s| - i < 3 || HexDigitValue(s[i + 1]).None? || HexDigitValue(s[i + 2]).None? {
          assert PercentDecode(t) == Fail(QuoteCollateralInvalid, "issuer chain: malformed percent escape");
          return Fail(QuoteCollateralInvalid, "issuer chain: malformed percent escape");
        }
        var b: uint8 := HexDigitValue(s[i + 1]).value * 16 + HexDigitValue(s[i + 2]).value;
        assert t[3..] == s[i + 3..];
        assert PercentDecode(t) == Glue([b], PercentDecode(s[i + 3..]));
        GlueGlue(a[..n], b, PercentDecode(s[i + 3..]));
        a[n] := b;
        assert a[..n + 1] == a[..n] + [b];
        i, n := i + 3, n + 1;
      } else if s[i] as int >= 128 {
        assert PercentDecode(t) == Fail(QuoteCollateralInvalid, "issuer chain: not ASCII");
        return Fail(QuoteCollateralInvalid, "issuer chain: not ASCII");
      } else {
        var b: uint8 := (if s[i] == '+' then 32 else s[i] as int) as uint8;
        assert t[1..] == s[i + 1..];
        assert PercentDecode(t) == Glue([b], PercentDecode(s[i + 1..]));
        GlueGlue(a[..n], b, PercentDecode(s[i + 1..]));
        a[n] := b;
        assert a[..n + 1] == a[..n] + [b];
        i, n := i + 1, n + 1;
      }
    }
    assert s[i..] == [];
    GlueNil(a[..n]);
    return Ok(a[..n]);
  }

  /** `pre` before the bytes of a decoding, its fault otherwise. */
  function Glue(pre: bytes, r: Chk<bytes>): Chk<bytes> { match r case Ok(b) => Ok(pre + b) case Err(f) => Err(f) }

  lemma GlueEmpty(r: Chk<bytes>)
    ensures Glue([], r) == r
  {
    match r { case Ok(b) => assert [] + b == b; case Err(_) => }
  }

  lemma GlueNil(pre: bytes)
    ensures Glue(pre, Ok([])) == Ok(pre)
  {
    assert pre + [] == pre;
  }

  lemma GlueGlue(pre: bytes, b: uint8, r: Chk<bytes>)
    ensures Glue(pre, Glue([b], r)) == Glue(pre + [b], r)
  {
    match r { case Ok(c) => assert pre + ([b] + c) == (pre + [b]) + c; case Err(_) => }
  }

  /** 5.4.11: the two certificates of an issuer-chain header; with a signing CN the first MUST carry it and the second is the Intel root. */
  function IssuerChain(resp: Response, name: string, signingCn: Option<string>): (r: Chk<(XCert, XCert)>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
  {
    var v :- HeaderValue(resp.headers, name);
    var text :- PercentDecode(v);
    match PemBlocks(text) {
      case None => Fail(QuoteCollateralInvalid, name + ": not PEM")
      case Some(blocks) =>
        if |blocks| != 2 then Fail(QuoteCollateralInvalid, name + ": not exactly two CERTIFICATE blocks")
        else
          var signing :- (if signingCn.Some? then IntelCert(blocks[0], signingCn.value, QuoteCollateralInvalid) else ParseCert(blocks[0], QuoteCollateralInvalid));
          var root :- (if signingCn.Some? then IntelCert(blocks[1], CnIntelRoot, QuoteCollateralInvalid) else ParseCert(blocks[1], QuoteCollateralInvalid));
          Ok((signing, root))
    }
  }

  /** The collateral of 5.4.10 to 5.4.12.1: the statement responses with their issuer chains, the PCK CRL chain and both CRLs parsed. */
  datatype Coll = Coll(tcb: Response, tcbChain: (XCert, XCert), qe: Response, qeChain: (XCert, XCert), crlChain: (XCert, XCert), pckCrl: Crl, rootCrl: Crl)

  /** 5.4.10 to 5.4.12.1: the collateral located by key, its issuer chains and CRLs parsed. */
  function Collateral(rs: seq<Response>, fmspc: bytes, ca: string, cdps: seq<string>): (r: Chk<Coll>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> HasBody(r.value.tcb) && HasBody(r.value.qe)
  {
    var tcb :- Required(rs, PcsTdx + "tcb?fmspc=" + EncodeHex(fmspc), "TCB info");
    var qe :- Required(rs, PcsTdx + "qe/identity", "QE identity");
    var pckCrlResp :- Required(rs, PcsSgx + "pckcrl?ca=" + ca + "&encoding=der", "PCK CRL");
    var rootCrlResp :- RootCrlResponse(rs, cdps);
    var tcbChain :- IssuerChain(tcb, "Tcb-Info-Issuer-Chain", Some(CnTcbSigning));
    var qeChain :- IssuerChain(qe, "Sgx-Enclave-Identity-Issuer-Chain", Some(CnTcbSigning));
    var crlChain :- IssuerChain(pckCrlResp, "Sgx-Pck-Crl-Issuer-Chain", None);
    var pckCrl :- ParseCrl(pckCrlResp.body.value, QuoteCollateralInvalid);
    var rootCrl :- ParseCrl(rootCrlResp.body.value, QuoteCollateralInvalid);
    Ok(Coll(tcb, tcbChain, qe, qeChain, crlChain, pckCrl, rootCrl))
  }

  // --- 5.4.13 to 5.4.15: the statements ------------------------------------------

  /** The span of the value of the member named name inside a JSON object text, as the strict reader scans it. */
  function MemberSpan(s: string, name: string): (r: Option<(nat, nat)>)
    ensures r.Some? ==> r.value.0 <= r.value.1 <= |s|
  {
    var i := SkipWs(s, 0);
    if i >= |s| || s[i] != '{' then None else SpanFrom(s, SkipWs(s, i + 1), name)
  }

  /** The member scanner of MemberSpan from a member's opening quote. */
  function SpanFrom(s: string, i: nat, name: string): (r: Option<(nat, nat)>)
    requires i <= |s|
    ensures r.Some? ==> r.value.0 <= r.value.1 <= |s|
    decreases |s| - i
  {
    if i >= |s| || s[i] != '"' then None
    else match ParseString(s, i + 1, []) {
      case None => None
      case Some((key, j)) =>
        var k := SkipWs(s, j);
        if k >= |s| || s[k] != ':' then None
        else
          var v := SkipWs(s, k + 1);
          match ParseValue(s, v, 1) {
            case None => None
            case Some((_, e)) =>
              if key == name then Some((v, e))
              else var n := SkipWs(s, e); if n < |s| && s[n] == ',' then SpanFrom(s, SkipWs(s, n + 1), name) else None
          }
    }
  }

  /** Hex of either case of n bytes (5.4.13.1, 5.4.14, 5.4.15). */
  function HexAny(s: string, n: nat, what: string): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> |r.value| == n
  {
    match DecodeHex(s) { case Some(b) => if |b| == n then Ok(b) else Fail(QuoteCollateralInvalid, what + ": not " + Der.NatString(n) + " bytes") case None => Fail(QuoteCollateralInvalid, what + ": not hex") }
  }

  /** A required hex member of either case. */
  function HexMember(ms: Members, name: string, n: nat): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> |r.value| == n
  {
    var s :- Str(ms, name, QuoteCollateralInvalid); HexAny(s, n, name)
  }

  /** A required RFC 3339 instant member. */
  function TimeMember(ms: Members, name: string): (r: Chk<Sigstore.Instant>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
  {
    var s :- Str(ms, name, QuoteCollateralInvalid);
    match Sigstore.ParseTimestamp(s) { case Some(t) => Ok(t) case None => Fail(QuoteCollateralInvalid, name + ": not an RFC 3339 instant") }
  }

  /** 5.4.14: tcbStatus is one of the seven strings. */
  function StatusMember(ms: Members): (r: Chk<string>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> r.value in TcbStatuses
  {
    var s :- Str(ms, "tcbStatus", QuoteCollateralInvalid);
    if s in TcbStatuses then Ok(s) else Fail(QuoteCollateralInvalid, "tcbStatus: unknown status " + s)
  }

  /** advisoryIDs, when present, is an array of strings (Go's []string). */
  function OptAdvisories(ms: Members): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
  {
    match Member(ms, "advisoryIDs") {
      case None => Ok(())
      case Some(JArray(vs)) => if forall j :: 0 <= j < |vs| ==> vs[j].JString? then Ok(()) else Fail(QuoteCollateralInvalid, "advisoryIDs: not strings")
      case Some(_) => Fail(QuoteCollateralInvalid, "advisoryIDs: not an array")
    }
  }

  /** 5.4.14: the svn of one `{ "svn": 0..255 }` component. */
  function ComponentOf(v: Value): (r: Chk<nat>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> r.value <= 255
  {
    if v.JObject? then (var n :- IntIn(v.members, "svn", 0, 255, QuoteCollateralInvalid); Ok(n as nat)) else Fail(QuoteCollateralInvalid, "tcbcomponents: not an object")
  }

  /** 5.4.14: the svn of each component. */
  function Components(vs: seq<Value>): (r: Chk<seq<nat>>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> |r.value| == |vs|
  {
    Collect(seq(|vs|, i requires 0 <= i < |vs| => ComponentOf(vs[i])))
  }

  /** A TCB level of the TCB info (5.4.14). */
  datatype TcbLevel = TcbLevel(sgx: seq<nat>, pcesvn: nat, tdx: seq<nat>, status: string)

  /** 5.4.14: one element of tcbLevels. */
  function ParseTcbLevel(v: Value): (r: Chk<TcbLevel>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
  {
    var code := QuoteCollateralInvalid;
    if !v.JObject? then Fail(code, "tcbLevels: not an object")
    else
      var ms := v.members;
      var tcb :- Obj(ms, "tcb", code);
      var sgxArr :- ReqArr(tcb, "sgxtcbcomponents", code);
      var sgx :- Components(sgxArr);
      var tdxArr :- ReqArr(tcb, "tdxtcbcomponents", code);
      var tdx :- Components(tdxArr);
      var pce :- IntIn(tcb, "pcesvn", 0, 65535, code);
      var _ :- Str(ms, "tcbDate", code);
      var st :- StatusMember(ms);
      var _ :- OptAdvisories(ms);
      Ok(TcbLevel(sgx, pce as nat, tdx, st))
  }

  /** A level keyed by ISVSVN (5.4.14 module identities, 5.4.15). */
  datatype IsvLevel = IsvLevel(isvsvn: nat, status: string)

  /** 5.4.14, 5.4.15: one `{ "tcb": { "isvsvn" }, "tcbDate", "tcbStatus", "advisoryIDs"? }` element. */
  function ParseIsvLevel(v: Value): (r: Chk<IsvLevel>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
  {
    var code := QuoteCollateralInvalid;
    if !v.JObject? then Fail(code, "tcbLevels: not an object")
    else
      var ms := v.members;
      var tcb :- Obj(ms, "tcb", code);
      var svn :- IntIn(tcb, "isvsvn", 0, 0xFFFF_FFFF, code);
      var _ :- Str(ms, "tcbDate", code);
      var st :- StatusMember(ms);
      var _ :- OptAdvisories(ms);
      Ok(IsvLevel(svn as nat, st))
  }

  /** A TDX module identity (5.4.14): its id and levels (mrsigner and attributes are validated, not matched: Go). */
  datatype ModuleIdentity = ModuleIdentity(id: string, levels: seq<IsvLevel>)

  /** 5.4.14: one element of tdxModuleIdentities. */
  function ParseModuleIdentity(v: Value): (r: Chk<ModuleIdentity>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
  {
    var code := QuoteCollateralInvalid;
    if !v.JObject? then Fail(code, "tdxModuleIdentities: not an object")
    else
      var ms := v.members;
      var id :- Str(ms, "id", code);
      var _ :- HexMember(ms, "mrsigner", 48);
      var _ :- HexMember(ms, "attributes", 8);
      var _ :- HexMember(ms, "attributesMask", 8);
      var lvls :- ReqArr(ms, "tcbLevels", code);
      var levels :- Collect(seq(|lvls|, i requires 0 <= i < |lvls| => ParseIsvLevel(lvls[i])));
      Ok(ModuleIdentity(id, levels))
  }

  /** The TCB info (5.4.14): fmspc and pceId as written (compared as text, Go), the window, the module and the levels. */
  datatype TcbInfo = TcbInfo(fmspc: string, pceId: string, evalNumber: nat, issue: Sigstore.Instant, next: Sigstore.Instant,
                             moduleMrsigner: bytes, moduleAttributes: bytes, moduleMask: bytes, modules: seq<ModuleIdentity>, levels: seq<TcbLevel>)

  /** 5.4.14: the tcbInfo object. */
  function ParseTcbInfo(ms: Members): (r: Chk<TcbInfo>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> |r.value.levels| > 0 && |r.value.moduleMrsigner| == 48 && |r.value.moduleAttributes| == 8 && |r.value.moduleMask| == 8
  {
    var code := QuoteCollateralInvalid;
    var id :- Str(ms, "id", code);
    if id != "TDX" then Fail(code, "tcbInfo.id is not TDX")
    else
      var _ :- IntIn(ms, "version", 3, 3, code);
      var issue :- TimeMember(ms, "issueDate");
      var next :- TimeMember(ms, "nextUpdate");
      var fmspc :- Str(ms, "fmspc", code);
      var _ :- HexAny(fmspc, 6, "fmspc");
      var pceId :- Str(ms, "pceId", code);
      var _ :- HexAny(pceId, 2, "pceId");
      var _ :- OptIntIn(ms, "tcbType", 0, 0, code);
      var eval :- IntIn(ms, "tcbEvaluationDataNumber", 0, Sigstore.Int64Max, code);
      var tdxModule :- Obj(ms, "tdxModule", code);
      var mrsigner :- HexMember(tdxModule, "mrsigner", 48);
      var attrs :- HexMember(tdxModule, "attributes", 8);
      var mask :- HexMember(tdxModule, "attributesMask", 8);
      var mods :- Arr(ms, "tdxModuleIdentities", code);
      var modules :- Collect(seq(|mods|, i requires 0 <= i < |mods| => ParseModuleIdentity(mods[i])));
      var lvls :- ReqArr(ms, "tcbLevels", code);
      var levels :- Collect(seq(|lvls|, i requires 0 <= i < |lvls| => ParseTcbLevel(lvls[i])));
      if |levels| == 0 then Fail(code, "tcbLevels: empty")
      else Ok(TcbInfo(fmspc, pceId, eval as nat, issue, next, mrsigner, attrs, mask, modules, levels))
  }

  /** The QE identity (5.4.15). */
  datatype QeIdentity = QeIdentity(evalNumber: nat, issue: Sigstore.Instant, next: Sigstore.Instant, miscselect: bytes, miscselectMask: bytes,
                                   attributes: bytes, attributesMask: bytes, mrsigner: bytes, isvprodid: nat, levels: seq<IsvLevel>)

  /** 5.4.15: the enclaveIdentity object. */
  function ParseQeIdentity(ms: Members): (r: Chk<QeIdentity>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> |r.value.levels| > 0 && |r.value.miscselect| == 4 && |r.value.miscselectMask| == 4 && |r.value.attributes| == 16 && |r.value.attributesMask| == 16 && |r.value.mrsigner| == 32
  {
    var code := QuoteCollateralInvalid;
    var id :- Str(ms, "id", code);
    if id != "TD_QE" then Fail(code, "enclaveIdentity.id is not TD_QE")
    else
      var _ :- IntIn(ms, "version", 2, 2, code);
      var issue :- TimeMember(ms, "issueDate");
      var next :- TimeMember(ms, "nextUpdate");
      var eval :- IntIn(ms, "tcbEvaluationDataNumber", 0, Sigstore.Int64Max, code);
      var misc :- HexMember(ms, "miscselect", 4);
      var miscMask :- HexMember(ms, "miscselectMask", 4);
      var attrs :- HexMember(ms, "attributes", 16);
      var attrsMask :- HexMember(ms, "attributesMask", 16);
      var mrsigner :- HexMember(ms, "mrsigner", 32);
      var prodid :- IntIn(ms, "isvprodid", 0, 65535, code);
      var lvls :- ReqArr(ms, "tcbLevels", code);
      var levels :- Collect(seq(|lvls|, i requires 0 <= i < |lvls| => ParseIsvLevel(lvls[i])));
      if |levels| == 0 then Fail(code, "tcbLevels: empty")
      else Ok(QeIdentity(eval as nat, issue, next, misc, miscMask, attrs, attrsMask, mrsigner, prodid as nat, levels))
  }

  /** 5.4.13.1: a statement body as the member's object, the member's exact bytes and the 64-byte signature. */
  function StatementParts(body: bytes, member: string): (r: Chk<(Members, bytes, bytes)>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> |r.value.2| == 64
  {
    var ms :- ParseObj(body, QuoteCollateralInvalid, member + " response");
    if |ms| != 2 || !Has(ms, member) || !Has(ms, "signature") then Fail(QuoteCollateralInvalid, member + " response: not exactly the statement and signature members")
    else
      var inner :- Obj(ms, member, QuoteCollateralInvalid);
      var sigHex :- Str(ms, "signature", QuoteCollateralInvalid);
      var sig :- HexAny(sigHex, 64, "signature");
      // shortcut: the member's bytes are taken from the ASCII text, so a body with non-ASCII bytes is refused; lift when a PCS body ever carries one
      match Der.AsciiString(body) {
        case None => Fail(QuoteCollateralInvalid, member + " response: not ASCII")
        case Some(s) => match MemberSpan(s, member) { case None => Fail(QuoteCollateralInvalid, member + ": value not found") case Some((i, j)) => Ok((inner, AsciiBytes(s[i .. j]), sig)) }
      }
  }

  /** The parsed statements (5.4.14, 5.4.15) with their signed bytes and signatures. */
  datatype Stmts = Stmts(tcb: TcbInfo, tcbSigned: bytes, tcbSig: bytes, qe: QeIdentity, qeSigned: bytes, qeSig: bytes)

  /** 5.4.13.1, 5.4.14, 5.4.15: both statements of the collateral. */
  function Statements(coll: Coll): (r: Chk<Stmts>)
    ensures r.Err? ==> r.fault.code == QuoteCollateralInvalid
    ensures r.Ok? ==> |r.value.tcbSig| == 64 && |r.value.qeSig| == 64
  {
    if coll.tcb.body.None? || coll.qe.body.None? then Fail(QuoteCollateralInvalid, "statement: no body")
    else
      var (tcbMs, tcbSigned, tcbSig) :- StatementParts(coll.tcb.body.value, "tcbInfo");
      var tcb :- ParseTcbInfo(tcbMs);
      var (qeMs, qeSigned, qeSig) :- StatementParts(coll.qe.body.value, "enclaveIdentity");
      var qe :- ParseQeIdentity(qeMs);
      Ok(Stmts(tcb, tcbSigned, tcbSig, qe, qeSigned, qeSig))
  }

  /** 5.4.17: now lies inside [issueDate, nextUpdate]. */
  predicate StatementWindow(issue: Sigstore.Instant, next: Sigstore.Instant, now: int) { Sigstore.Leq(issue, Sigstore.Secs(now)) && Sigstore.Leq(Sigstore.Secs(now), next) }

  // --- 5.4.18 to 5.4.22: signatures and the TCB -----------------------------------

  /** 5.4.13.5, 5.4.18: a raw `r || s` P-256 signature as a DER Ecdsa-Sig-Value; None when r or s is 0 or not below the order. */
  function RawSig(sig: bytes): Option<bytes>
  {
    if |sig| != 64 then None
    else
      var r, s := Der.BE(sig, 0, 32), Der.BE(sig, 32, 32);
      if 0 < r < P256Order && 0 < s < P256Order then Some(EcdsaSigDer(r, s)) else None
  }

  /** 5.4.18: the SPKI of an uncompressed P-256 point `x || y`; whether it lies on the curve is the native verify's refusal. */
  function P256Spki(point: bytes): bytes
  {
    Sigstore.Tlv(Der.Sequence, Sigstore.Tlv(Der.Sequence, OidEcPublicKeyDer + OidP256Der) + Sigstore.Tlv(Der.BitString, [0, 4] + point))
  }

  /** Bytewise AND of two sequences of one length. */
  function AndBytes(a: bytes, b: bytes): bytes
    requires |a| == |b|
  {
    seq(|a|, i requires 0 <= i < |a| => ((a[i] as bv8) & (b[i] as bv8)) as uint8)
  }

  /** 5.4.20: a level matches the PCK components, PCESVN and TEE_TCB_SVN, the latter from index 2 when tee[1] > 0 (go-tdx-guest). */
  predicate LevelMatches(l: TcbLevel, cpu: seq<nat>, pce: nat, tee: bytes)
  {
    |cpu| == 16 && |tee| == 16 && |l.sgx| == 16 && |l.tdx| == 16
    && (forall i :: 0 <= i < 16 ==> cpu[i] >= l.sgx[i]) && pce >= l.pcesvn
    && (var from := if tee[1] > 0 then 2 else 0; forall i :: from <= i < 16 ==> tee[i] as nat >= l.tdx[i])
  }

  /** 5.4.20: the first matching level. */
  function PlatformLevel(levels: seq<TcbLevel>, cpu: seq<nat>, pce: nat, tee: bytes): Option<TcbLevel>
  {
    if |levels| == 0 then None else if LevelMatches(levels[0], cpu, pce, tee) then Some(levels[0]) else PlatformLevel(levels[1..], cpu, pce, tee)
  }

  /** 5.4.20, 5.4.22: the first level with isvsvn <= svn. */
  function IsvLevelOf(levels: seq<IsvLevel>, svn: nat): Option<IsvLevel>
  {
    if |levels| == 0 then None else if levels[0].isvsvn <= svn then Some(levels[0]) else IsvLevelOf(levels[1..], svn)
  }

  /** 5.4.20: the first module identity of an id. */
  function ModuleOf(mods: seq<ModuleIdentity>, id: string): Option<ModuleIdentity>
  {
    if |mods| == 0 then None else if mods[0].id == id then Some(mods[0]) else ModuleOf(mods[1..], id)
  }

  /** 5.4.20 (go-tdx-guest): the module identity id, `TDX_` then the lowercase hex of tee[1]. */
  function ModuleId(tee: bytes): string requires |tee| == 16 { "TDX_" + EncodeHex([tee[1]]) }

  /** 5.4.20, 5.4.21: the module level's status when tee[1] > 0: matched by id and ISVSVN alone (Go). */
  function CheckModule(info: TcbInfo, tee: bytes): (r: Chk<()>)
    requires |tee| == 16
    ensures r.Err? ==> r.fault.code == QuoteTcbStatus
  {
    if tee[1] == 0 then Ok(())
    else match ModuleOf(info.modules, ModuleId(tee)) {
      case None => Fail(QuoteTcbStatus, "no TDX module identity " + ModuleId(tee))
      case Some(m) => match IsvLevelOf(m.levels, tee[0] as nat) {
        case None => Fail(QuoteTcbStatus, "no TDX module TCB level at or below the ISVSVN")
        case Some(ml) => if ml.status != "UpToDate" then Fail(QuoteTcbStatus, "TDX module TCB status is " + ml.status) else Ok(())
      }
    }
  }

  /** 5.4.19 to 5.4.21: the TD body and the PCK TCB against the TCB info (FMSPC and PCEID compared as Go does, lowercase hex to the text). */
  function CheckTdBody(body: TdBody, ext: PckExt, info: TcbInfo): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == QuoteTcbStatus
    ensures r.Ok? ==> |body.teeTcbSvn| == 16 && PlatformLevel(info.levels, ext.cpu, ext.pcesvn, body.teeTcbSvn).Some? && PlatformLevel(info.levels, ext.cpu, ext.pcesvn, body.teeTcbSvn).value.status == "UpToDate"
  {
    if EncodeHex(ext.fmspc) != info.fmspc then Fail(QuoteTcbStatus, "FMSPC differs from the TCB info's")
    else if EncodeHex(ext.pceid) != info.pceId then Fail(QuoteTcbStatus, "PCEID differs from the TCB info's")
    else if body.mrSignerSeam != info.moduleMrsigner then Fail(QuoteTcbStatus, "MRSIGNERSEAM differs from tdxModule.mrsigner")
    else if |body.seamAttributes| != |info.moduleMask| || AndBytes(body.seamAttributes, info.moduleMask) != info.moduleAttributes then Fail(QuoteTcbStatus, "SEAMATTRIBUTES differ from tdxModule.attributes under the mask")
    else if |body.teeTcbSvn| != 16 then Fail(QuoteTcbStatus, "TEE_TCB_SVN is not 16 bytes")
    else match PlatformLevel(info.levels, ext.cpu, ext.pcesvn, body.teeTcbSvn) {
      case None => Fail(QuoteTcbStatus, "no matching TCB level")
      case Some(level) =>
        var _ :- CheckModule(info, body.teeTcbSvn);
        if level.status != "UpToDate" then Fail(QuoteTcbStatus, "TCB status is " + level.status) else Ok(())
    }
  }

  /** 5.4.22: the QE report against the QE identity. */
  function CheckQeReport(qe: QeReport, id: QeIdentity): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == QuoteTcbStatus
    ensures r.Ok? ==> qe.mrSigner == id.mrsigner && qe.isvProdId == id.isvprodid && IsvLevelOf(id.levels, qe.isvSvn).Some? && IsvLevelOf(id.levels, qe.isvSvn).value.status == "UpToDate"
  {
    if |qe.miscSelect| != |id.miscselectMask| || AndBytes(qe.miscSelect, id.miscselectMask) != id.miscselect then Fail(QuoteTcbStatus, "MISCSELECT differs from the QE identity's under the mask")
    else if |qe.attributes| != |id.attributesMask| || AndBytes(qe.attributes, id.attributesMask) != id.attributes then Fail(QuoteTcbStatus, "ATTRIBUTES differ from the QE identity's under the mask")
    else if qe.mrSigner != id.mrsigner then Fail(QuoteTcbStatus, "MRSIGNER differs from the QE identity's")
    else if qe.isvProdId != id.isvprodid then Fail(QuoteTcbStatus, "ISVPRODID differs from the QE identity's")
    else match IsvLevelOf(id.levels, qe.isvSvn) {
      case None => Fail(QuoteTcbStatus, "no QE TCB level at or below ISVSVN")
      case Some(l) => if l.status != "UpToDate" then Fail(QuoteTcbStatus, "QE TCB status is " + l.status) else Ok(())
    }
  }

  // --- 5.4 whole ------------------------------------------------------------------

  /** The authenticated TDX quote (5.4.24): the parsed quote, the platform identity (5.4.9), the evaluation number (5.4.23) and the collateral deadline (4.6.3). */
  datatype TdxAuth = TdxAuth(quote: TdxQuote, identity: string, evalNumber: nat, deadline: int)

  /** 5.4.24: the five registers of a TDX quote, MRTD then RTMR0 to RTMR3. */
  function Registers(q: TdxQuote): seq<bytes> { [q.body.mrTd] + q.body.rtmrs }

  /** 5.4.10: the PCK CRL `ca` parameter from the PCK CA's CN (Go). */
  function CaName(ca: XCert): string { if SubjectCn(ca) == CnProcessorCa then "processor" else "platform" }

  /** 4.6.3: the earliest notAfter of a non-empty chain. */
  function ChainNotAfter(chain: seq<XCert>): int
    requires |chain| > 0
  {
    if |chain| == 1 then chain[0].notAfter else Min(chain[0].notAfter, ChainNotAfter(chain[1..]))
  }

  /** The seconds of an instant, rounded down. */
  function SecsOf(t: Sigstore.Instant): int { t.sec }

  /** 4.6.3 (as Go): the collateral deadline over every chain certificate, both CRLs and both statements. */
  function TdxDeadline(leaf: XCert, ca: XCert, root: XCert, coll: Coll, st: Stmts): int
  {
    Min(Min(Min(ChainNotAfter([leaf, ca, root]), ChainNotAfter([coll.tcbChain.0, coll.tcbChain.1])), Min(ChainNotAfter([coll.qeChain.0, coll.qeChain.1]), ChainNotAfter([coll.crlChain.0, coll.crlChain.1]))),
        Min(Min(coll.rootCrl.nextUpdate, coll.pckCrl.nextUpdate), Min(SecsOf(st.tcb.next), SecsOf(st.qe.next))))
  }

  /** What the TDX quote layer proves: the quote parsed, the PCK chain to the trusted Intel root at now with the collateral located and its CRLs and statement chains verified, the QE report under the PCK leaf endorsing the attestation key, the quote signature under that key, and the TCB info and QE identity accepting the body and the QE. */
  ghost predicate TdxProven(c: Crypto, doc: Doc, trust: Trust, now: int, t: TdxAuth)
    reads c
  {
    && doc.cpuFormat == TdxFormat
    && ParseTdxQuote(doc.quote) == Ok(t.quote)
    && IntelRoot(trust).Ok? && PckChain(t.quote.pckChain).Ok?
    && var anchor := IntelRoot(trust).value;
    && var (leaf, ca, root) := PckChain(t.quote.pckChain).value;
    && ChainOk(c, [leaf, ca, root], anchor, now) && SigningUsage(leaf, QuoteCollateralInvalid).Ok?
    && ReadPckExts(leaf).Ok? && t.identity == EncodeHex(ReadPckExts(leaf).value.ppid)
    && var ext := ReadPckExts(leaf).value;
    && TdxInputs(doc).Ok? && Collateral(TdxInputs(doc).value, ext.fmspc, CaName(ca), Cdps(anchor)).Ok?
    && var coll := Collateral(TdxInputs(doc).value, ext.fmspc, CaName(ca), Cdps(anchor)).value;
    && CrlIssuerOk(coll.rootCrl, anchor, QuoteCollateralInvalid).Ok? && CrlSigned(c, coll.rootCrl, anchor) && CrlWindow(coll.rootCrl, now) && !Revoked(coll.rootCrl, ca.serial)
    && CrlIssuerOk(coll.pckCrl, ca, QuoteCollateralInvalid).Ok? && CrlSigned(c, coll.pckCrl, ca) && CrlWindow(coll.pckCrl, now) && !Revoked(coll.pckCrl, leaf.serial)
    && now <= coll.crlChain.0.notAfter && now <= coll.crlChain.1.notAfter
    && Statements(coll).Ok?
    && var st := Statements(coll).value;
    && ChainOk(c, [coll.tcbChain.0, coll.tcbChain.1], anchor, now) && !Revoked(coll.rootCrl, coll.tcbChain.0.serial)
    && RawSig(st.tcbSig).Some? && c.EcdsaOk(coll.tcbChain.0.spki.der, c.Sha256Of(st.tcbSigned), RawSig(st.tcbSig).value)
    && ChainOk(c, [coll.qeChain.0, coll.qeChain.1], anchor, now) && !Revoked(coll.rootCrl, coll.qeChain.0.serial)
    && RawSig(st.qeSig).Some? && c.EcdsaOk(coll.qeChain.0.spki.der, c.Sha256Of(st.qeSigned), RawSig(st.qeSig).value)
    && StatementWindow(st.tcb.issue, st.tcb.next, now) && StatementWindow(st.qe.issue, st.qe.next, now)
    && RawSig(t.quote.qeReportSignature).Some? && c.EcdsaOk(leaf.spki.der, c.Sha256Of(t.quote.qeReportBytes), RawSig(t.quote.qeReportSignature).value)
    && t.quote.qeReport.reportData == c.Sha256Of(t.quote.attestationKey + t.quote.qeAuthData) + Zeros(32)
    && RawSig(t.quote.signature).Some? && c.EcdsaOk(P256Spki(t.quote.attestationKey), c.Sha256Of(doc.quote[.. TdxSignedLen]), RawSig(t.quote.signature).value)
    && CheckTdBody(t.quote.body, ext, st.tcb).Ok? && CheckQeReport(t.quote.qeReport, st.qe).Ok?
    && t.evalNumber == Min(st.tcb.evalNumber, st.qe.evalNumber) && t.deadline == TdxDeadline(leaf, ca, root, coll, st)
  }

  /** 5.4.13.2 to 5.4.13.5: one statement's chain, revocation and signature. */
  method VerifyStatement(c: Crypto, chain: (XCert, XCert), anchor: XCert, rootCrl: Crl, signed: bytes, sig: bytes, now: int) returns (r: Chk<()>)
    ensures r.Ok? ==> ChainOk(c, [chain.0, chain.1], anchor, now) && !Revoked(rootCrl, chain.0.serial) && RawSig(sig).Some? && c.EcdsaOk(chain.0.spki.der, c.Sha256Of(signed), RawSig(sig).value)
    ensures r.Err? ==> Layer(r.fault.code) == "quote"
  {
    var chainOk := VerifyChain(c, [chain.0, chain.1], anchor, now);
    if chainOk.Err? { return Err(chainOk.fault); }
    var usage := SigningUsage(chain.0, QuoteChainInvalid);
    if usage.Err? { return Err(usage.fault); }
    if Revoked(rootCrl, chain.0.serial) { return Fail(QuoteRevoked, "the statement signing certificate is revoked"); }
    var der := RawSig(sig);
    if der.None? { return Fail(QuoteSignatureInvalid, "statement signature: r or s out of range"); }
    var ok := c.VerifyEcdsaSha256(chain.0.spki.der, signed, der.value);
    if !ok { return Fail(QuoteSignatureInvalid, "statement signature does not verify under the signing certificate"); }
    return Ok(());
  }

  /** 5.4: the TDX quote layer. */
  method {:isolate_assertions} AuthenticateTdx(c: Crypto, doc: Doc, trust: Trust, now: int) returns (r: Chk<TdxAuth>)
    requires doc.cpuFormat == TdxFormat
    ensures r.Ok? ==> TdxProven(c, doc, trust, now, r.value)
    ensures r.Err? ==> Layer(r.fault.code) == "quote" || r.fault.code == InvalidInput
  {
    // 5.4.1
    var inputs := TdxInputs(doc);
    if inputs.Err? { return Err(inputs.fault); }
    var rs := inputs.value;
    // 5.4.2 to 5.4.6
    var parsed := ParseTdxQuote(doc.quote);
    if parsed.Err? { return Err(parsed.fault); }
    var q := parsed.value;
    // 4.3, 5.4.7
    var anchorR := IntelRoot(trust);
    if anchorR.Err? { return Err(anchorR.fault); }
    var anchor := anchorR.value;
    var chainR := PckChain(q.pckChain);
    if chainR.Err? { return Err(chainR.fault); }
    var (leaf, ca, root) := chainR.value;
    // 5.4.8
    var chainOk := VerifyChain(c, [leaf, ca, root], anchor, now);
    if chainOk.Err? { return Err(chainOk.fault); }
    var usage := SigningUsage(leaf, QuoteCollateralInvalid);
    if usage.Err? { return Err(usage.fault); }
    // 5.4.9
    var extR := ReadPckExts(leaf);
    if extR.Err? { return Err(extR.fault); }
    var ext := extR.value;
    // 5.4.10, 5.4.11, 5.4.12.1
    var collR := Collateral(rs, ext.fmspc, CaName(ca), Cdps(anchor));
    if collR.Err? { return Err(collR.fault); }
    var coll := collR.value;
    // 5.4.12
    var rootIssuer := CrlIssuerOk(coll.rootCrl, anchor, QuoteCollateralInvalid);
    if rootIssuer.Err? { return Err(rootIssuer.fault); }
    var rootSigned := VerifyCrlSignature(c, coll.rootCrl, anchor);
    if !rootSigned { return Fail(QuoteCollateralInvalid, "root CA CRL: the signature does not verify under the Intel root"); }
    var pckIssuer := CrlIssuerOk(coll.pckCrl, ca, QuoteCollateralInvalid);
    if pckIssuer.Err? { return Err(pckIssuer.fault); }
    var pckSigned := VerifyCrlSignature(c, coll.pckCrl, ca);
    if !pckSigned { return Fail(QuoteCollateralInvalid, "PCK CRL: the signature does not verify under the PCK CA"); }
    if !CrlWindow(coll.rootCrl, now) { return Fail(QuoteCollateralExpired, "root CA CRL: now is outside [thisUpdate, nextUpdate]"); }
    if !CrlWindow(coll.pckCrl, now) { return Fail(QuoteCollateralExpired, "PCK CRL: now is outside [thisUpdate, nextUpdate]"); }
    if Revoked(coll.rootCrl, ca.serial) { return Fail(QuoteRevoked, "the PCK CA is revoked"); }
    if Revoked(coll.pckCrl, leaf.serial) { return Fail(QuoteRevoked, "the PCK leaf is revoked"); }
    // 5.4.11 as Go: the PCK CRL issuer chain is not expired at now
    if now > coll.crlChain.0.notAfter || now > coll.crlChain.1.notAfter { return Fail(QuoteCollateralExpired, "PCK CRL issuer chain: a certificate is expired at now"); }
    // 5.4.13.1, 5.4.14, 5.4.15
    var stR := Statements(coll);
    if stR.Err? { return Err(stR.fault); }
    var st := stR.value;
    // 5.4.13.2 to 5.4.13.5
    var tcbOk := VerifyStatement(c, coll.tcbChain, anchor, coll.rootCrl, st.tcbSigned, st.tcbSig, now);
    if tcbOk.Err? { return Err(tcbOk.fault); }
    var qeOk := VerifyStatement(c, coll.qeChain, anchor, coll.rootCrl, st.qeSigned, st.qeSig, now);
    if qeOk.Err? { return Err(qeOk.fault); }
    // 5.4.17
    if !StatementWindow(st.tcb.issue, st.tcb.next, now) { return Fail(QuoteCollateralExpired, "TCB info: now is outside [issueDate, nextUpdate]"); }
    if !StatementWindow(st.qe.issue, st.qe.next, now) { return Fail(QuoteCollateralExpired, "QE identity: now is outside [issueDate, nextUpdate]"); }
    // 5.4.18
    var qeSigDer := RawSig(q.qeReportSignature);
    if qeSigDer.None? { return Fail(QuoteSignatureInvalid, "QE report signature: r or s out of range"); }
    var qeSigOk := c.VerifyEcdsaSha256(leaf.spki.der, q.qeReportBytes, qeSigDer.value);
    if !qeSigOk { return Fail(QuoteSignatureInvalid, "QE report signature does not verify under the PCK leaf"); }
    var keyHash := c.Sha256(q.attestationKey + q.qeAuthData);
    if q.qeReport.reportData != keyHash + Zeros(32) { return Fail(QuoteSignatureInvalid, "QE REPORTDATA does not bind the attestation key"); }
    var sigDer := RawSig(q.signature);
    if sigDer.None? { return Fail(QuoteSignatureInvalid, "quote signature: r or s out of range"); }
    var sigOk := c.VerifyEcdsaSha256(P256Spki(q.attestationKey), doc.quote[.. TdxSignedLen], sigDer.value);
    if !sigOk { return Fail(QuoteSignatureInvalid, "quote signature does not verify under the attestation key"); }
    // 5.4.19 to 5.4.22
    var bodyOk := CheckTdBody(q.body, ext, st.tcb);
    if bodyOk.Err? { return Err(bodyOk.fault); }
    var qeReportOk := CheckQeReport(q.qeReport, st.qe);
    if qeReportOk.Err? { return Err(qeReportOk.fault); }
    // 5.4.23, 5.4.24, 4.6.3
    return Ok(TdxAuth(q, EncodeHex(ext.ppid), Min(st.tcb.evalNumber, st.qe.evalNumber), TdxDeadline(leaf, ca, root, coll, st)));
  }

  // ---------------------------------------------------------------------------
  // SPEC 5.5: policy assembly and validation, pure over the authenticated facts.

  /** The expected state of an SEV-SNP quote (5.5.9, 5.5.10): the policy block, the launch measurement, HOST_DATA and REPORT_DATA. */
  datatype Expected = Expected(sev: SevPolicy, launch: bytes, hostData: bytes, reportData: bytes)

  /** 5.5.3: every level of a TCB floor other than ucode_spl is at most 127. */
  predicate TcbSpecBounded(s: TcbSpec) { s.bl <= 127 && s.tee <= 127 && s.snp <= 127 && (s.fmc.Some? ==> s.fmc.value <= 127) }

  /** 5.5.3: the product rules of a policy block. */
  function CheckProductRules(sev: SevPolicy, p: Product): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == PolicyUnresolved
  {
    var bounded := TcbSpecBounded(sev.minTcb) && TcbSpecBounded(sev.minLaunchTcb);
    match p {
      case Genoa => if sev.minTcb.fmc.Some? || sev.minLaunchTcb.fmc.Some? then Fail(PolicyUnresolved, "a Genoa policy carries fmc_spl")
                    else if sev.platformInfo.iommuWriteSafe then Fail(PolicyUnresolved, "a Genoa policy requires iommu_write_safe")
                    else if !bounded then Fail(PolicyUnresolved, "a TCB level above 127") else Ok(())
      case Turin => if sev.minTcb.fmc.None? || sev.minLaunchTcb.fmc.None? then Fail(PolicyUnresolved, "a Turin policy without fmc_spl")
                    else if !sev.platformInfo.iommuWriteSafe then Fail(PolicyUnresolved, "a Turin policy without iommu_write_safe")
                    else if !bounded then Fail(PolicyUnresolved, "a TCB level above 127") else Ok(())
    }
  }

  /** 5.5.2, 5.5.3: the machine's sev-snp policy under the product rules. */
  function SevPolicyOf(e: Endorsements, q: Quote): (r: Chk<SevPolicy>)
    ensures r.Err? ==> Layer(r.fault.code) == "policy"
    ensures r.Ok? ==> Assoc(e.machines, Identity(q)).Some? && Assoc(e.policies, Assoc(e.machines, Identity(q)).value) == Some(SevBlock(r.value))
  {
    match Assoc(e.machines, Identity(q)) {
      case None => Fail(PolicyNotEndorsed, "the machine is not in the endorsed machines")
      case Some(name) =>
        var block := Assoc(e.policies, name);
        if block.None? || !block.value.SevBlock? then Fail(PolicyPlatformMismatch, "the machine's policy is not sev-snp")
        else var _ :- CheckProductRules(block.value.sev, q.product); Ok(block.value.sev)
    }
  }

  /** 5.5.2 to 5.5.9: the expected state of an SEV-SNP quote under the endorsements and the code release; pinned TDX registers are a platform conflict (5.5.6). */
  function AssembleSev(e: Endorsements, q: Quote, code: CodeValues, pinnedLaunch: Option<bytes>, pinnedTdx: seq<Option<bytes>>, reportData: bytes): (r: Chk<Expected>)
    ensures r.Err? ==> Layer(r.fault.code) == "policy"
    ensures r.Ok? ==> r.value.launch == code.launch && r.value.reportData == reportData && Assoc(e.machines, Identity(q)).Some? && !AnyPin(pinnedTdx)
                      && Assoc(e.policies, Assoc(e.machines, Identity(q)).value) == Some(SevBlock(r.value.sev)) && r.value.hostData == r.value.sev.hostData
  {
    var sev :- SevPolicyOf(e, q);
    if AnyPin(pinnedTdx) then Fail(PolicyPinConflict, "pinned TDX registers under an SEV-SNP quote")
    else if pinnedLaunch.Some? && pinnedLaunch.value != code.launch then Fail(PolicyPinConflict, "the pinned launch differs from the code release's")
    else Ok(Expected(sev, code.launch, sev.hostData, reportData))
  }

  /** 5.5.2 to 5.5.9 under the config profile: the launch is the runtime's and HOST_DATA the config digest (5.5.5, 5.5.8). */
  function AssembleSevConfig(e: Endorsements, q: Quote, launch: bytes, digest: bytes, pinnedLaunch: Option<bytes>, pinnedTdx: seq<Option<bytes>>, reportData: bytes): (r: Chk<Expected>)
    ensures r.Err? ==> Layer(r.fault.code) == "policy"
    ensures r.Ok? ==> r.value.launch == launch && r.value.hostData == digest && r.value.reportData == reportData && SevPolicyOf(e, q) == Ok(r.value.sev) && !AnyPin(pinnedTdx)
  {
    var sev :- SevPolicyOf(e, q);
    if AnyPin(pinnedTdx) then Fail(PolicyPinConflict, "pinned TDX registers under an SEV-SNP quote")
    else if pinnedLaunch.Some? && pinnedLaunch.value != launch then Fail(PolicyPinConflict, "the pinned launch differs from the runtime's")
    else Ok(Expected(sev, launch, digest, reportData))
  }

  /** 5.5.13.2: the guest policy bits a policy fixes, as the report carries them. */
  function GuestPolicyOf(policy: nat): GuestPolicy
  {
    GuestPolicy(Bit(policy, 19), Bit(policy, 16), Bit(policy, 18), Bit(policy, 20), Bit(policy, 21), Bit(policy, 22), Bit(policy, 23), Bit(policy, 24), Bit(policy, 25))
  }

  /** 5.5.19: the platform info bits 0..7 as the report carries them. */
  function PlatformInfoOf(info: nat): PlatformInfo
  {
    PlatformInfo(Bit(info, 0), Bit(info, 1), Bit(info, 2), Bit(info, 3), Bit(info, 4), Bit(info, 5), Bit(info, 6), Bit(info, 7))
  }

  /** 2 to the 64. */
  const TwoTo64: nat := 0x1_0000_0000_0000_0000

  /** `(have AND want) == want` on the low 64 bits (5.5.20). */
  opaque predicate Covers(have: nat, want: nat) { (((have % TwoTo64) as bv64) & ((want % TwoTo64) as bv64)) == (want % TwoTo64) as bv64 }

  /** 5.5.17: the TCB floors and orderings. */
  function CheckTcb(sev: SevPolicy, t: Tcbs, cert: Tcb, rp: Report): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == PolicyFloor
  {
    var minTcb, minLaunch := SpecTcb(sev.minTcb), SpecTcb(sev.minLaunchTcb);
    if !sev.permitProvisional && rp.committedTcb != rp.currentTcb then Fail(PolicyFloor, "COMMITTED_TCB differs from CURRENT_TCB")
    else if sev.permitProvisional && !(TcbLeq(t.committed, t.current) && TcbLeq(minTcb, t.committed)) then Fail(PolicyFloor, "COMMITTED_TCB is not between the minimum and CURRENT_TCB")
    else if !TcbLeq(minLaunch, t.launch) then Fail(PolicyFloor, "LAUNCH_TCB below the minimum launch TCB")
    else if t.reported != cert then Fail(PolicyFloor, "REPORTED_TCB differs from the VCEK TCB")
    else if !TcbLeq(cert, t.current) then Fail(PolicyFloor, "the VCEK TCB is above CURRENT_TCB")
    else if !TcbLeq(minTcb, t.reported) then Fail(PolicyFloor, "REPORTED_TCB below the minimum TCB")
    else Ok(())
  }

  /** 5.5.18: the firmware build and version floors and orderings. */
  function CheckVersions(sev: SevPolicy, rp: Report): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == PolicyFloor
  {
    var current, committed := rp.currentMajor * 256 + rp.currentMinor, rp.committedMajor * 256 + rp.committedMinor;
    if rp.currentBuild < sev.minBuild then Fail(PolicyFloor, "CURRENT_BUILD below the minimum build")
    else if current < sev.minApi then Fail(PolicyFloor, "the current version is below the minimum API version")
    else if !sev.permitProvisional && (rp.committedBuild != rp.currentBuild || committed != current) then Fail(PolicyFloor, "the committed build or version differs from the current one")
    else if sev.permitProvisional && !(rp.committedBuild <= rp.currentBuild && committed <= current && rp.committedBuild >= sev.minBuild && committed >= sev.minApi) then Fail(PolicyFloor, "the committed build or version is out of range")
    else Ok(())
  }

  /** 5.5.12 to 5.5.23, in order: the SEV-SNP quote against the expected state. */
  function {:isolate_assertions} ValidateSev(q: Quote, e: Expected): (r: Chk<()>)
    ensures r.Err? ==> Layer(r.fault.code) == "policy"
    ensures r.Ok? ==> q.report.reportData == e.reportData && q.report.measurement == e.launch
  {
    var rp, sev := q.report, e.sev;
    if rp.guestSvn < sev.minGuestSvn then Fail(PolicyFloor, "GUEST_SVN below the minimum")
    else if Bits(rp.policy, 0, 15) < sev.minAbi then Fail(PolicyFloor, "the ABI version is below the minimum")
    else if GuestPolicyOf(rp.policy) != sev.guestPolicy then Fail(PolicyFieldMismatch, "a guest policy bit differs from the policy")
    else if rp.reportData != e.reportData then Fail(PolicyReportDataMismatch, "REPORT_DATA differs from the expected REPORT_DATA")
    else if rp.hostData != e.hostData then Fail(PolicyFieldMismatch, "HOST_DATA differs from the policy")
    else if rp.familyId != sev.familyId then Fail(PolicyFieldMismatch, "FAMILY_ID differs from the policy")
    else if rp.imageId != sev.imageId then Fail(PolicyFieldMismatch, "IMAGE_ID differs from the policy")
    else if rp.measurement != e.launch then Fail(PolicyMeasurementMismatch, "MEASUREMENT differs from the expected launch measurement")
    else
      var _ :- CheckTcb(sev, q.tcbs, q.vcekTcb, rp);
      var _ :- CheckVersions(sev, rp);
      var _ :- CheckPlatformInfo(sev, rp);
      var _ :- CheckMitigation(sev, rp);
      CheckSigner(sev, q)
  }

  /** 5.5.19: PLATFORM_INFO bits 0..7 against the policy, bits 63:8 zero. */
  function CheckPlatformInfo(sev: SevPolicy, rp: Report): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == PolicyFieldMismatch
    ensures r.Ok? <==> PlatformInfoOf(rp.platformInfo) == sev.platformInfo && rp.platformInfo < 256
  {
    if PlatformInfoOf(rp.platformInfo) != sev.platformInfo then Fail(PolicyFieldMismatch, "a PLATFORM_INFO bit differs from the policy")
    else if rp.platformInfo >= 256 then Fail(PolicyFieldMismatch, "PLATFORM_INFO reserved bits set")
    else Ok(())
  }

  /** 5.5.20: both mitigation vectors cover the policy's minimum. */
  function CheckMitigation(sev: SevPolicy, rp: Report): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == PolicyFloor
    ensures r.Ok? <==> Covers(rp.launchMit, sev.minLaunchMit) && Covers(rp.currentMit, sev.minCurrentMit)
  {
    if !Covers(rp.launchMit, sev.minLaunchMit) then Fail(PolicyFloor, "LAUNCH_MIT_VECTOR lacks a required mitigation")
    else if !Covers(rp.currentMit, sev.minCurrentMit) then Fail(PolicyFloor, "CURRENT_MIT_VECTOR lacks a required mitigation")
    else Ok(())
  }

  /** 5.5.21 to 5.5.23: VMPL, the HWID and the signer state. */
  function CheckSigner(sev: SevPolicy, q: Quote): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == PolicyFieldMismatch || r.fault.code == PolicySigner
    ensures r.Ok? ==> q.report.vmpl == sev.vmpl && (if |q.hwid| == 64 then q.report.chipId == q.hwid else |q.hwid| == 8 && |q.report.chipId| >= 8 && q.report.chipId[..8] == q.hwid)
                      && !Bit(q.report.signerInfo, 0) && q.report.idKeyDigest == Zeros(48) && q.report.authorKeyDigest == Zeros(48)
  {
    var rp := q.report;
    if rp.vmpl != sev.vmpl then Fail(PolicyFieldMismatch, "VMPL differs from the policy")
    else if !(if |q.hwid| == 64 then rp.chipId == q.hwid else |q.hwid| == 8 && |rp.chipId| >= 8 && rp.chipId[..8] == q.hwid) then Fail(PolicySigner, "CHIP_ID differs from the VCEK HWID")
    else if Bit(rp.signerInfo, 0) then Fail(PolicySigner, "AUTHOR_KEY_EN set")
    else if rp.idKeyDigest != Zeros(48) || rp.authorKeyDigest != Zeros(48) then Fail(PolicySigner, "ID_KEY_DIGEST or AUTHOR_KEY_DIGEST not zero")
    else Ok(())
  }

  // --- 5.5 for TDX: assembly and validation --------------------------------------

  /** The expected state of a TDX quote (5.5.7 to 5.5.10): the policy block, the five registers, MRCONFIGID and REPORT_DATA. */
  datatype ExpectedTdx = ExpectedTdx(tdx: TdxPolicy, registers: seq<bytes>, mrConfigId: bytes, reportData: bytes)

  /** 5.5.7: a platform measurement's shape satisfies the code shape; gpus only when the measurement declares it. */
  predicate ShapeMatches(m: MShape, s: Shape) { m.cpus == s.cpus && m.memoryMb == s.memoryMb && m.disks == s.disks && (m.gpus.Some? ==> m.gpus.value == s.gpus) }

  /** 5.5.7: the measurements the policy names, in array order (every name is a key, 5.2.16). */
  function Named(names: seq<string>, ms: seq<(string, Measurement)>): seq<Measurement>
  {
    if |names| == 0 then [] else (match Assoc(ms, names[0]) case Some(m) => [m] case None => []) + Named(names[1..], ms)
  }

  /** 5.5.7: the candidates, those whose shape satisfies the code shape. */
  function Candidates(ms: seq<Measurement>, shape: Shape): seq<Measurement>
  {
    if |ms| == 0 then [] else (if ShapeMatches(ms[0].shape, shape) then [ms[0]] else []) + Candidates(ms[1..], shape)
  }

  /** 5.5.7: the first candidate carrying the quote's MRTD and RTMR0. */
  function FirstMatching(cs: seq<Measurement>, mrtd: bytes, rtmr0: bytes): Option<Measurement>
  {
    if |cs| == 0 then None else if cs[0].mrtd == mrtd && cs[0].rtmr0 == rtmr0 then Some(cs[0]) else FirstMatching(cs[1..], mrtd, rtmr0)
  }

  /** 5.5.7: the resolved platform measurement. */
  function ResolvePlatform(p: TdxPolicy, ms: seq<(string, Measurement)>, shape: Shape, mrtd: bytes, rtmr0: bytes): (r: Chk<Measurement>)
    ensures r.Err? ==> r.fault.code == PolicyUnresolved
    ensures r.Ok? ==> r.value.mrtd == mrtd && r.value.rtmr0 == rtmr0 && r.value in Candidates(Named(p.platformMeasurements, ms), shape)
  {
    var cs := Candidates(Named(p.platformMeasurements, ms), shape);
    if |cs| == 0 then Fail(PolicyUnresolved, "no platform measurement matches the code shape")
    else match FirstMatching(cs, mrtd, rtmr0) {
      case None => Fail(PolicyUnresolved, "no candidate platform measurement carries the quote's MRTD and RTMR0")
      case Some(m) => FirstMatchingIn(cs, mrtd, rtmr0); Ok(m)
    }
  }

  /** FirstMatching returns an element of its input. */
  lemma FirstMatchingIn(cs: seq<Measurement>, mrtd: bytes, rtmr0: bytes)
    ensures FirstMatching(cs, mrtd, rtmr0).Some? ==> FirstMatching(cs, mrtd, rtmr0).value in cs && FirstMatching(cs, mrtd, rtmr0).value.mrtd == mrtd && FirstMatching(cs, mrtd, rtmr0).value.rtmr0 == rtmr0
  {}

  /** 5.5.2, 5.5.6: the machine's tdx policy; a pinned SEV-SNP launch is a platform conflict. */
  function TdxPolicyOf(e: Endorsements, t: TdxAuth, pinnedLaunch: Option<bytes>): (r: Chk<TdxPolicy>)
    ensures r.Err? ==> Layer(r.fault.code) == "policy"
    ensures r.Ok? ==> Assoc(e.machines, t.identity).Some? && Assoc(e.policies, Assoc(e.machines, t.identity).value) == Some(TdxBlock(r.value)) && pinnedLaunch.None? && |t.quote.body.rtmrs| == 4
  {
    match Assoc(e.machines, t.identity) {
      case None => Fail(PolicyNotEndorsed, "the machine is not in the endorsed machines")
      case Some(name) =>
        var block := Assoc(e.policies, name);
        if block.None? || !block.value.TdxBlock? then Fail(PolicyPlatformMismatch, "the machine's policy is not tdx")
        else if pinnedLaunch.Some? then Fail(PolicyPinConflict, "a pinned SEV-SNP launch register under a TDX quote")
        else if |t.quote.body.rtmrs| != 4 then Fail(PolicyUnresolved, "the quote does not carry four RTMRs")
        else Ok(block.value.tdx)
    }
  }

  /** 5.5.2, 5.5.5 to 5.5.9 for TDX: the expected state under the endorsements and the code release; a pinned SEV-SNP launch is a platform conflict, a pinned RTMR1 or RTMR2 must equal the release's, a pinned MRTD, RTMR0 or RTMR3 fixes the register (5.5.6, 5.5.7). */
  function AssembleTdx(e: Endorsements, t: TdxAuth, code: CodeValues, pinnedLaunch: Option<bytes>, pinnedTdx: seq<Option<bytes>>, reportData: bytes): (r: Chk<ExpectedTdx>)
    ensures r.Err? ==> Layer(r.fault.code) == "policy"
    ensures r.Ok? ==> Assoc(e.machines, t.identity).Some? && Assoc(e.policies, Assoc(e.machines, t.identity).value) == Some(TdxBlock(r.value.tdx)) && pinnedLaunch.None?
                      && |r.value.registers| == 5 && r.value.registers[0] == Pinned(pinnedTdx, 0, t.quote.body.mrTd) && |t.quote.body.rtmrs| == 4 && r.value.registers[1] == Pinned(pinnedTdx, 1, t.quote.body.rtmrs[0])
                      && r.value.registers[2] == code.rtmr1 && r.value.registers[3] == code.rtmr2 && r.value.registers[4] == Pinned(pinnedTdx, 4, Zeros(48))
                      && PinAgrees(pinnedTdx, 2, code.rtmr1) && PinAgrees(pinnedTdx, 3, code.rtmr2)
                      && r.value.mrConfigId == Zeros(48) && r.value.reportData == reportData
  {
    var p :- TdxPolicyOf(e, t, pinnedLaunch);
    if !PinAgrees(pinnedTdx, 2, code.rtmr1) || !PinAgrees(pinnedTdx, 3, code.rtmr2) then Fail(PolicyPinConflict, "a pinned RTMR1 or RTMR2 differs from the code release's")
    else
      var m :- ResolvePlatform(p, e.measurements, code.shape, t.quote.body.mrTd, t.quote.body.rtmrs[0]);
      Ok(ExpectedTdx(p, [Pinned(pinnedTdx, 0, m.mrtd), Pinned(pinnedTdx, 1, m.rtmr0), code.rtmr1, code.rtmr2, Pinned(pinnedTdx, 4, Zeros(48))], Zeros(48), reportData))
  }

  /** 5.5.2, 5.5.5, 5.5.6, 5.5.8, 5.5.9 under the config profile: the five registers are the runtime's, every pinned one must equal it, and MRCONFIGID is the config digest then zeros. */
  function AssembleTdxConfig(e: Endorsements, t: TdxAuth, regs: seq<bytes>, digest: bytes, pinnedLaunch: Option<bytes>, pinnedTdx: seq<Option<bytes>>, reportData: bytes): (r: Chk<ExpectedTdx>)
    requires |regs| == 5
    ensures r.Err? ==> Layer(r.fault.code) == "policy"
    ensures r.Ok? ==> TdxPolicyOf(e, t, pinnedLaunch) == Ok(r.value.tdx) && r.value.registers == regs && r.value.mrConfigId == digest + Zeros(16) && r.value.reportData == reportData
                      && forall i :: 0 <= i < 5 ==> PinAgrees(pinnedTdx, i, regs[i])
  {
    var p :- TdxPolicyOf(e, t, pinnedLaunch);
    if !(forall i :: 0 <= i < 5 ==> PinAgrees(pinnedTdx, i, regs[i])) then Fail(PolicyPinConflict, "a pinned TDX register differs from the runtime's")
    else Ok(ExpectedTdx(p, regs, digest + Zeros(16), reportData))
  }

  /** 5.5.31: XFAM bits that may be set. */
  const XfamFixed0: nat := 0x0006DBE7
  /** 5.5.31: XFAM bits that must be set. */
  const XfamFixed1: nat := 0x3
  /** 5.5.31: TDATTRIBUTES bits that may be set: 0, 28, 30, 63. */
  const TdAttributesFixed0: nat := 0x8000_0000_5000_0001

  /** `(have AND NOT mask) == 0` on the low 64 bits: no bit outside the mask (5.5.31). */
  opaque predicate Within(have: nat, mask: nat) { (((have % TwoTo64) as bv64) & !((mask % TwoTo64) as bv64)) == 0 }

  /** 5.5.30: every byte of a is at least the same byte of b. */
  predicate SvnAtLeast(a: bytes, b: bytes) { |a| == |b| && forall i :: 0 <= i < |a| ==> a[i] >= b[i] }

  /** 5.5.27 to 5.5.32, in order: the TDX quote against the expected state; a debuggable TD is refused whatever the policy says (tinfoil-go). */
  function {:isolate_assertions} ValidateTdx(t: TdxAuth, e: ExpectedTdx): (r: Chk<()>)
    ensures r.Err? ==> Layer(r.fault.code) == "policy"
    ensures r.Ok? ==> t.quote.body.reportData == e.reportData && Registers(t.quote) == e.registers && t.evalNumber >= e.tdx.minTcbEval
  {
    var b, p := t.quote.body, e.tdx;
    if t.quote.qeVendorId != p.qeVendorId then Fail(PolicyFieldMismatch, "QE vendor id differs from the policy")
    else if b.mrSeam != p.mrSeam then Fail(PolicyFieldMismatch, "MRSEAM differs from the policy")
    else if |b.tdAttributes| != 8 || |b.xfam| != 8 then Fail(PolicyFieldMismatch, "TDATTRIBUTES or XFAM not 8 bytes")
    else if Bit(LE(b.tdAttributes, 0, 8), 0) then Fail(PolicyFieldMismatch, "TDATTRIBUTES: DEBUG set")
    else if b.tdAttributes != p.tdAttributes then Fail(PolicyFieldMismatch, "TDATTRIBUTES differ from the policy")
    else if b.xfam != p.xfam then Fail(PolicyFieldMismatch, "XFAM differs from the policy")
    else if b.mrConfigId != e.mrConfigId then Fail(PolicyFieldMismatch, "MRCONFIGID differs from the expected MRCONFIGID")
    else if b.mrOwner != Zeros(48) || b.mrOwnerConfig != Zeros(48) then Fail(PolicyFieldMismatch, "MROWNER or MROWNERCONFIG not zero")
    else if Registers(t.quote) != e.registers then Fail(PolicyMeasurementMismatch, "a register differs from the expected measurement")
    else if b.reportData != e.reportData then Fail(PolicyReportDataMismatch, "REPORTDATA differs from the expected REPORT_DATA")
    else if !SvnAtLeast(b.teeTcbSvn, p.minTeeTcbSvn) then Fail(PolicyFloor, "TEE_TCB_SVN below minimum_tee_tcb_svn")
    else if !Covers(LE(b.xfam, 0, 8), XfamFixed1) || !Within(LE(b.xfam, 0, 8), XfamFixed0) then Fail(PolicyFieldMismatch, "XFAM outside the fixed masks")
    else if !Within(LE(b.tdAttributes, 0, 8), TdAttributesFixed0) then Fail(PolicyFieldMismatch, "TDATTRIBUTES outside the fixed mask")
    else if t.evalNumber < p.minTcbEval then Fail(PolicyFloor, "tcbEvaluationDataNumber below the minimum")
    else Ok(())
  }

  // ---------------------------------------------------------------------------
  // SPEC 5.2.20 to 5.2.35 with 5.7.3: approvals and the config profile. Every
  // bundle goes through the Sigstore core as the release profile's do; the
  // approvals under a key-set policy (5.2.2, 5.2.3) and their inner RFC 3161
  // timestamp through the core's TSA verification over the timestamp input
  // (5.2.22). The config is JSON (5.2.27, NOTES question 4).

  /** 5.2.26.1: the config endorsement predicate types. */
  const ConfigTypeV1 := "https://tinfoil.sh/predicate/config-endorsement/v1"
  const ConfigTypeV2 := "https://tinfoil.sh/predicate/config-endorsement/v2"
  /** 5.2.34.2: the artifact freshness predicate type. */
  const ArtifactFreshnessType := "https://tinfoil.sh/predicate/artifact-freshness/v1"
  /** 5.2.31.1, 5.2.32.3: the SLSA provenance predicate type. */
  const SlsaType := "https://slsa.dev/provenance/v1"
  /** 5.2.20: the timestamp input domains, each with its NUL. */
  const ConfigDomainV1: bytes := AsciiBytes("tinfoil-config-freshness/v1") + [0]
  const ConfigDomainV2: bytes := AsciiBytes("tinfoil-config-freshness/v2") + [0]
  const ArtifactDomain: bytes := AsciiBytes("tinfoil-artifact-freshness/v1") + [0]
  /** 5.2.22: the TSTInfo policy of a Tinfoil approval timestamp. */
  const TsaPolicyOid := "1.3.6.1.4.1.57264.2"
  /** 4.5.5: the SAN prefix of a runtime release, the tag to follow. */
  const RuntimeSanPrefix := "https://github.com/tinfoilsh/cvmimage/.github/workflows/release.yml@refs/tags/"
  /** 5.2.33.2: the config profile's platform artifact name. */
  const PlatformName := "platform-endorsements.json"
  /** 5.2.24.2, 5.2.30.2: the size bound of a config and of a manifest. */
  const MiB: nat := 1024 * 1024
  /** 5.2.21: the most tlog entries of an approval. */
  const MaxApprovalEntries: nat := 8
  /** 5.2.29.2: the most the approval time may follow the signature time, in seconds. */
  const CertifiedSkew: nat := 60

  // --- Semantic versions (5.2.28) ---------------------------------------------

  /** Holds for a character of a semver identifier. */
  predicate IdentChar(c: char) { ('A' <= c <= 'Z') || ('a' <= c <= 'z') || ('0' <= c <= '9') || c == '-' }

  /** A decimal number without leading zeros. */
  predicate SemverNum(s: string) { |s| > 0 && Sigstore.AllDigits(s) && (|s| == 1 || s[0] != '0') }

  /** A prerelease identifier: identifier characters, a numeric one without leading zeros. */
  predicate PreIdent(s: string) { |s| > 0 && (forall i :: 0 <= i < |s| ==> IdentChar(s[i])) && (Sigstore.AllDigits(s) ==> |s| == 1 || s[0] != '0') }

  /** A build identifier: identifier characters. */
  predicate BuildIdent(s: string) { |s| > 0 && forall i :: 0 <= i < |s| ==> IdentChar(s[i]) }

  /** Dot-separated prerelease identifiers. */
  predicate PreIdents(s: string)
    decreases |s|
  {
    match IndexOf(s, '.') case Some(i) => PreIdent(s[..i]) && PreIdents(s[i + 1..]) case None => PreIdent(s)
  }

  /** Dot-separated build identifiers. */
  predicate BuildIdents(s: string)
    decreases |s|
  {
    match IndexOf(s, '.') case Some(i) => BuildIdent(s[..i]) && BuildIdents(s[i + 1..]) case None => BuildIdent(s)
  }

  /** `<major>.<minor>.<patch>`, three numbers. */
  predicate VersionCore(s: string)
  {
    match IndexOf(s, '.') {
      case None => false
      case Some(i) =>
        SemverNum(s[..i]) && (match IndexOf(s[i + 1..], '.') case None => false case Some(j) => SemverNum(s[i + 1..][..j]) && SemverNum(s[i + 1..][j + 1..]))
    }
  }

  /** The canonical part of a tag, up to its build metadata (5.2.28 `canonical`). */
  function Canonical(s: string): string { match IndexOf(s, '+') case Some(i) => s[..i] case None => s }

  /** 5.2.28: a canonical semver tag `v<major>.<minor>.<patch>[-pre][+build]`. */
  predicate IsCanonicalTag(s: string)
  {
    && |s| > 1 && s[0] == 'v'
    && var core := Canonical(s)[1..];
    && (match IndexOf(core, '-') case Some(i) => VersionCore(core[..i]) && PreIdents(core[i + 1..]) case None => VersionCore(core))
    && (match IndexOf(s, '+') case Some(i) => BuildIdents(s[i + 1..]) case None => true)
  }

  /** A runtime reference (5.2.27, 5.2.28): repository, tag and manifest digest. */
  datatype RuntimeRef = RuntimeRef(repo: string, tag: string, digest: bytes)

  /** 5.2.28: a runtime reference is valid. */
  predicate IsRuntimeRef(r: RuntimeRef) { r.repo == CvmimageRepo && IsCanonicalTag(r.tag) && |r.digest| == 32 }

  /** 5.2.31.1: the manifest subject name of a runtime tag. */
  function ManifestName(tag: string): string { "tinfoil-inference-" + tag + "-manifest.json" }

  // --- The policies handed to the Sigstore core (5.2.2, 5.2.3, 4.5.5, 4.5.6) --

  /** 5.2.2: the key set of SPKIs, each with its default hint and no validFor. */
  function KeysOf(spkis: seq<bytes>): seq<Sigstore.TrustedKey>
  {
    seq(|spkis|, i requires 0 <= i < |spkis| => Sigstore.TrustedKey(spkis[i], Sigstore.KdP256, None, None))
  }

  /** 5.2.2: the policy of an approval: a key set, tlogThreshold 1, sctThreshold 0, no observer time required, selector first, now + 300 s. */
  function KeySetPolicy(keys: seq<Sigstore.TrustedKey>, now: int): Sigstore.Policy
  {
    Sigstore.Policy(Sigstore.KeySet(keys), 1, 0, Sigstore.First, false, Some(Sigstore.Secs(now + Skew)))
  }

  /** 5.2.3: the certified approval's policy, the registry signing certificate pinned. */
  function PinnedPolicy(leafDer: bytes, now: int): Sigstore.Policy { KeySetPolicy([Sigstore.PinnedCert(leafDer, None, None)], now) }

  /** 4.5.5, 5.2.31.1: the runtime bundle's policy: the exact SAN of the canonical tag, the manifest subject named. */
  function RuntimePolicy(tag: string): Sigstore.Policy
  {
    Sigstore.Policy(Sigstore.CertIdentity(Sigstore.Identity(Sigstore.Exact(RuntimeSanPrefix + Canonical(tag)), Sigstore.URI, GithubIssuer, [RunnerExt])), 1, 1, Sigstore.Named(ManifestName(tag)), true, None)
  }

  /** A container build requirement (5.2.32.1): the image digest and the GitHub run that must have built it. */
  datatype ContainerReq = ContainerReq(digest: bytes, repository: string, repositoryId: string, workflow: string, ref: string, commit: string)

  /** 4.5.6: the exact SAN of a container build. */
  function ContainerSan(q: ContainerReq): string { "https://github.com/" + q.repository + "/.github/workflows/" + q.workflow + "@" + q.ref }

  /** 5.2.32.3: the container bundle's policy. */
  function ContainerPolicy(q: ContainerReq): Sigstore.Policy { CertPolicy(Sigstore.Exact(ContainerSan(q))) }

  // --- 5.2.24: the config entry -------------------------------------------------

  /** 5.2.24.1: the pins of a project reference and the registry ids in force; an unset pin part is empty. */
  datatype Pins = Pins(identity: string, revision: string, digest: Option<bytes>, registryIds: seq<string>)

  /** 5.2.24.1: the pins a policy sets. */
  function PinsOf(policy: Policy): Pins
  {
    Pins("/" + policy.pin.repo, if policy.pin.tag.Some? then policy.pin.tag.value else "", policy.pin.digest, RegistryIdsOf(policy))
  }

  /** What 5.2.24 established: the entry, the config bytes when carried, the endorsement reference, the issuer certificate and whether the certified path applies. */
  datatype ConfigIn = ConfigIn(entry: Entry, config: Option<bytes>, endorsementRef: string, issuer: Option<bytes>, certified: bool)

  /** 3.6.6: the config keys were replaced, so no registry root applies. */
  predicate KeysReplaced(trust: Trust) { |trust.registryRoots| == 0 }

  /** 5.2.24.1, 5.2.24.2: the config entry and what it carries. */
  function ConfigInputs(doc: Doc, trust: Trust): (r: Chk<ConfigIn>)
    ensures r.Err? ==> r.fault.code == ProvenanceCollateralMissing || r.fault.code == ProvenanceApproval
    ensures r.Ok? ==> FindId(doc.entries, "tinfoil-config") == Some(r.value.entry) && (r.value.config.Some? ==> 0 < |r.value.config.value| <= MiB)
                      && DigestSuffix(r.value.endorsementRef).Some? && (r.value.certified <==> r.value.issuer.Some? && !KeysReplaced(trust))
  {
    match FindId(doc.entries, "tinfoil-config") {
      case None => Fail(ProvenanceCollateralMissing, "no tinfoil-config entry")
      case Some(e) =>
        var code := ProvenanceApproval;
        var f := Suffix(e.format);
        var c :- OptB64(e.data, "config_base64", code);
        var issuer :- OptB64(e.data, "issuer_certificate_der", code);
        var ref :- OptStr(e.data, "endorsement_ref", code);
        var config := if c.Some? && |c.value| > 0 then c else None;
        if f == "config/v1" then Fail(code, "an unsigned config needs a caller authorizer, which is out of scope")
        else if config.Some? && |config.value| > MiB then Fail(code, "config above 1 MiB")
        else if config.None? && f == "config-endorsement/v1" then Fail(code, "a config-endorsement/v1 entry without config bytes")
        else if ref.None? || DigestSuffix(ref.value).None? then Fail(code, "endorsement_ref: not sha256:<hex64>")
        else Ok(ConfigIn(e, config, ref.value, if issuer.Some? && |issuer.value| > 0 then issuer else None, issuer.Some? && |issuer.value| > 0 && !KeysReplaced(trust)))
    }
  }

  // --- 5.2.21: the approval bundle layout ------------------------------------------

  /** 5.2.21: one tlog entry of an approval: hashedrekord 0.0.2 with a proof, no promise, integratedTime absent or 0. */
  predicate ApprovalEntry(e: Sigstore.Entry) { Sigstore.IsV2(e) && e.promise.None? && e.integratedTime == 0 }

  /** 5.2.21: the layout of a parsed approval bundle; the media type, the single signature and the proofs are the core's parser's. */
  function ApprovalLayout(b: Sigstore.Bundle, certified: bool): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == ProvenanceApproval
    ensures r.Ok? ==> b.content.Dsse? && b.content.payloadType == Sigstore.InTotoPayloadType && 1 <= |b.entries| <= MaxApprovalEntries && (forall i :: 0 <= i < |b.entries| ==> ApprovalEntry(b.entries[i]))
                      && (certified ==> b.material.CertMat? && |b.timestamps| == 1) && (!certified ==> b.material.KeyMat? && |b.timestamps| == 0)
  {
    var code := ProvenanceApproval;
    if !b.content.Dsse? || b.content.payloadType != Sigstore.InTotoPayloadType then Fail(code, "approval: not a DSSE in-toto bundle")
    else if |b.entries| == 0 || |b.entries| > MaxApprovalEntries then Fail(code, "approval: between 1 and 8 tlog entries")
    else if !(forall i :: 0 <= i < |b.entries| ==> ApprovalEntry(b.entries[i])) then Fail(code, "approval: every tlog entry is hashedrekord 0.0.2 with a proof, no promise and no integrated time")
    else if certified && !(b.material.CertMat? && |b.timestamps| == 1) then Fail(code, "certified approval: a certificate and exactly one rfc3161 timestamp")
    else if !certified && !(b.material.KeyMat? && |b.timestamps| == 0) then Fail(code, "key-signed approval: a public key hint and no rfc3161 timestamp")
    else Ok(())
  }

  /** 5.2.21: the bundle parsed and laid out as an approval; a bundle the core cannot parse is left to the core (PROVENANCE_BUNDLE). */
  function CheckApproval(bundle: bytes, certified: bool): (r: Chk<Sigstore.Bundle>)
    ensures r.Err? ==> r.fault.code == ProvenanceApproval || r.fault.code == ProvenanceBundle
    ensures r.Ok? ==> Sigstore.ParseBundle(bundle).Ok? && Sigstore.ParseBundle(bundle).value == r.value && ApprovalLayout(r.value, certified).Ok?
  {
    match Sigstore.ParseBundle(bundle) {
      case Err(f) => Err(VerFault(ProvenanceBundle, "approval: " + f.message, Some(f.code)))
      case Ok(b) => var _ :- ApprovalLayout(b, certified); Ok(b)
    }
  }

  // --- 5.2.20: the canonical core and the timestamp input ----------------------------

  /** The members without one name. */
  function Without(ms: Members, name: string): Members
  {
    if |ms| == 0 then [] else (if ms[0].0 == name then [] else [ms[0]]) + Without(ms[1..], name)
  }

  /** 5.2.20: the statement members with predicate.freshness removed. */
  function CoreMembers(ms: Members): Members
  {
    if |ms| == 0 then []
    else (if ms[0].0 == "predicate" && ms[0].1.JObject? then [("predicate", JObject(Without(ms[0].1.members, "freshness")))] else [ms[0]]) + CoreMembers(ms[1..])
  }

  /** 5.2.20: the timestamp input, the domain then the JCS text of the canonical core. */
  function TimestampInput(domain: bytes, payload: bytes): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement
    ensures r.Ok? ==> ParseObj(payload, ProvenanceStatement, "statement").Ok? && Jcs.Serialize(JObject(CoreMembers(ParseObj(payload, ProvenanceStatement, "statement").value))).Some?
                      && r.value == domain + Utf8Strict.Encode(Jcs.Serialize(JObject(CoreMembers(ParseObj(payload, ProvenanceStatement, "statement").value))).value)
  {
    var ms :- ParseObj(payload, ProvenanceStatement, "statement");
    match Jcs.Serialize(JObject(CoreMembers(ms))) { case Some(s) => Ok(domain + Utf8Strict.Encode(s)) case None => Fail(ProvenanceStatement, "statement: not canonicalizable") }
  }

  // --- 5.2.26: the config statement -------------------------------------------------

  /** A config statement (5.2.26.1): the predicate version, the subject, the scope, the runtime and the inner timestamp. */
  datatype ConfigStmt = ConfigStmt(v2: bool, name: string, identity: string, revision: string, digest: bytes, scope: Option<string>, runtime: Option<RuntimeRef>, tsr: bytes)

  /** 5.2.26.1: the single subject of an approval statement: exactly name and digest, digest exactly { sha256: hex64 }. */
  function ApprovalSubject(st: Statement): (r: Chk<(string, bytes)>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement
    ensures r.Ok? ==> |r.value.1| == 32 && |st.subjects| == 1
  {
    var code := ProvenanceStatement;
    if |st.subjects| != 1 || !st.subjects[0].JObject? then Fail(code, "subject: not exactly one object")
    else
      var sm := st.subjects[0].members;
      var _ :- Closed(sm, ["name", "digest"], "subject", code);
      var name :- Str(sm, "name", code);
      var sd :- Obj(sm, "digest", code);
      var _ :- Closed(sd, ["sha256"], "subject digest", code);
      var sha :- HexN(sd, "sha256", 32, code);
      Ok((name, sha))
  }

  /** 5.2.26.1: `<identity>/<revision>`, split at the last `/`, no NUL. */
  function SplitName(name: string): (r: Chk<(string, string)>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement
    ensures r.Ok? ==> IsIdentity(r.value.0) && IsRevision(r.value.1) && name == r.value.0 + "/" + r.value.1
  {
    var last := LastIndexOf(name, '/');
    if last.None? || HasNul(name) then Fail(ProvenanceStatement, "subject name: no revision or a NUL")
    else
      var (identity, revision) := (name[..last.value], name[last.value + 1..]);
      if !IsIdentity(identity) then Fail(ProvenanceStatement, "subject name: identity is not /org/project")
      else if !IsRevision(revision) then Fail(ProvenanceStatement, "subject name: malformed revision")
      else Ok((identity, revision))
  }

  /** Holds when s contains a NUL. */
  predicate HasNul(s: string) { exists i :: 0 <= i < |s| && s[i] == 0 as char }

  /** The index of the last c in s. */
  function LastIndexOf(s: string, c: char): Option<nat>
    ensures LastIndexOf(s, c).Some? ==> LastIndexOf(s, c).value < |s| && s[LastIndexOf(s, c).value] == c
  {
    if |s| == 0 then None else if s[|s| - 1] == c then Some(|s| - 1) else LastIndexOf(s[..|s| - 1], c)
  }

  /** 5.2.26.1, 5.2.28: a runtime member `{ repo, tag, digest }`, valid. */
  function RuntimeMember(ms: Members, code: VerCode): (r: Chk<RuntimeRef>)
    ensures r.Err? ==> r.fault.code == code
    ensures r.Ok? ==> IsRuntimeRef(r.value)
  {
    var _ :- Closed(ms, ["repo", "tag", "digest"], "runtime", code);
    var repo :- Str(ms, "repo", code);
    var tag :- Str(ms, "tag", code);
    var digest :- HexN(ms, "digest", 32, code);
    var ref := RuntimeRef(repo, tag, digest);
    if !IsRuntimeRef(ref) then Fail(code, "runtime: not tinfoilsh/cvmimage at a canonical semver tag") else Ok(ref)
  }

  /** 5.2.26.1: the freshness member `{ rfc3161Timestamp }`, non-empty. */
  function FreshnessMember(pm: Members): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement
    ensures r.Ok? ==> |r.value| > 0
  {
    var fm :- Obj(pm, "freshness", ProvenanceStatement);
    var _ :- Closed(fm, ["rfc3161Timestamp"], "freshness", ProvenanceStatement);
    var tsr :- B64(fm, "rfc3161Timestamp", ProvenanceStatement);
    if |tsr| == 0 then Fail(ProvenanceStatement, "freshness.rfc3161Timestamp: empty") else Ok(tsr)
  }

  /** 5.2.26.1: the config statement. */
  function ParseConfigStatement(st: Statement): (r: Chk<ConfigStmt>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement
    ensures r.Ok? ==> (st.predicateType == (if r.value.v2 then ConfigTypeV2 else ConfigTypeV1)) && |r.value.digest| == 32 && IsIdentity(r.value.identity) && IsRevision(r.value.revision)
                      && (r.value.v2 ==> r.value.scope.Some? && IsRegistryId(r.value.scope.value) && r.value.runtime.Some? && IsRuntimeRef(r.value.runtime.value))
                      && (!r.value.v2 ==> r.value.scope.None? && r.value.runtime.None?)
  {
    var code := ProvenanceStatement;
    if st.predicateType != ConfigTypeV1 && st.predicateType != ConfigTypeV2 then Fail(code, "config predicateType: " + st.predicateType)
    else
      var v2 := st.predicateType == ConfigTypeV2;
      var (name, digest) :- ApprovalSubject(st);
      var (identity, revision) :- SplitName(name);
      if !st.pred.JObject? then Fail(code, "config predicate: not an object")
      else
        var pm := st.pred.members;
        var _ :- Closed(pm, ["scope", "runtime", "freshness"], "config predicate", code);
        var scope :- OptStr(pm, "scope", code);
        var rm :- OptObj(pm, "runtime", code);
        var tsr :- FreshnessMember(pm);
        if v2 && (scope.None? || !IsRegistryId(scope.value)) then Fail(code, "scope: not a registry id")
        else if v2 && rm.None? then Fail(code, "runtime: missing under v2")
        else if !v2 && (scope.Some? || rm.Some?) then Fail(code, "scope or runtime under v1")
        else if rm.Some? then (var rt :- RuntimeMember(rm.value, code); Ok(ConfigStmt(v2, name, identity, revision, digest, scope, Some(rt), tsr)))
        else Ok(ConfigStmt(v2, name, identity, revision, digest, scope, None, tsr))
  }

  /** 5.2.26.2: the statement against the pins. */
  function CheckConfigPins(s: ConfigStmt, pins: Pins): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == ProvenancePinMismatch
    ensures r.Ok? <==> (pins.identity == "/" || s.identity == pins.identity) && (pins.revision == "" || s.revision == pins.revision) && (pins.digest.None? || s.digest == pins.digest.value)
  {
    if pins.identity != "/" && s.identity != pins.identity then Fail(ProvenancePinMismatch, "config identity differs from the pinned identity")
    else if pins.revision != "" && s.revision != pins.revision then Fail(ProvenancePinMismatch, "config revision differs from the pinned revision")
    else if pins.digest.Some? && s.digest != pins.digest.value then Fail(ProvenancePinMismatch, "config digest differs from the pinned digest")
    else Ok(())
  }

  /** 5.2.21, 5.2.26.1, 5.2.24.2 (the v2 rule), 5.2.26.2: the approval bundle's layout and statement against the entry and the pins; the statement's digest is the core's D. */
  function {:isolate_assertions} ConfigStatementOf(cin: ConfigIn, trust: Trust, pins: Pins): (r: Chk<(Sigstore.Bundle, ConfigStmt)>)
    ensures r.Err? ==> Layer(r.fault.code) == "provenance"
    ensures r.Ok? ==> CheckApproval(BundleBytes(cin.entry), cin.certified) == Ok(r.value.0) && r.value.0.content.Dsse? && ParseStatement(Some(r.value.0.content.payload)).Ok?
                      && ParseConfigStatement(ParseStatement(Some(r.value.0.content.payload)).value) == Ok(r.value.1) && CheckConfigPins(r.value.1, pins).Ok?
                      && (cin.config.None? ==> r.value.1.v2) && (r.value.1.v2 && !cin.certified ==> KeysReplaced(trust))
  {
    var b :- CheckApproval(BundleBytes(cin.entry), cin.certified);
    var st :- ParseStatement(Some(b.content.payload));
    var s :- ParseConfigStatement(st);
    var _ :- CheckConfigPins(s, pins);
    if cin.config.None? && !s.v2 then Fail(ProvenanceApproval, "no config bytes under a v1 predicate")
    else if s.v2 && !cin.certified && !KeysReplaced(trust) then Fail(ProvenanceApproval, "a v2 predicate under the default registry roots needs an issuer certificate")
    else Ok((b, s))
  }

  // --- 5.2.25: the registry certificates ------------------------------------------

  /** The extKeyUsage OIDs of a certificate; None when absent. */
  function ExtKeyUsageOf(exts: seq<Sigstore.Ext>, code: VerCode): (r: Chk<Option<seq<string>>>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Sigstore.FindExt(exts, Sigstore.OidExtKeyUsage) {
      case None => Ok(None)
      case Some(e) =>
        var n :- Open(e.value, code);
        var ks :- SeqOf(e.value, n, code);
        var oids :- Collect(seq(|ks|, i requires 0 <= i < |ks| => Oid(e.value, ks[i], code)));
        Ok(Some(oids))
    }
  }

  /** The keyUsage bits as bytes; None when absent. */
  function KeyUsageBits(exts: seq<Sigstore.Ext>, code: VerCode): (r: Chk<Option<bytes>>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Sigstore.FindExt(exts, Sigstore.OidKeyUsage) {
      case None => Ok(None)
      case Some(e) =>
        var n :- Open(e.value, code);
        var bits := Der.BitStringBytes(e.value, n);
        if bits.Failure? then Fail(code, bits.error) else Ok(Some(bits.value.1))
    }
  }

  /** 5.2.25: the critical subjectAltName of the registry leaf, exactly one URI GeneralName. */
  function RegistryUri(exts: seq<Sigstore.Ext>, code: VerCode): (r: Chk<string>)
    ensures r.Err? ==> r.fault.code == code
    ensures r.Ok? ==> IsRegistryId(r.value)
  {
    match Sigstore.FindExt(exts, Sigstore.OidSubjectAltName) {
      case None => Fail(code, "registry certificate: no subjectAltName")
      case Some(e) =>
        var n :- Open(e.value, code);
        var ks :- SeqOf(e.value, n, code);
        if !e.critical then Fail(code, "registry certificate: subjectAltName not critical")
        else if |ks| != 1 || |UriOf(e.value, ks[0])| != 1 then Fail(code, "registry certificate: not exactly one URI GeneralName")
        else if !IsRegistryId(UriOf(e.value, ks[0])[0]) then Fail(code, "registry certificate: the URI is not a registry id")
        else Ok(UriOf(e.value, ks[0])[0])
    }
  }

  /** 5.2.25: the issuer's shape: a registry root, a CA that may sign certificates, code signing or any extended key usage when stated. */
  function CheckIssuerShape(i: XCert, roots: seq<bytes>): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == ProvenanceRegistryCertificate
    ensures r.Ok? ==> i.spki.der in roots && i.issuer == i.subject
  {
    var code := ProvenanceRegistryCertificate;
    var bc :- BasicConstraintsOf(i.exts, code);
    var ku :- KeyUsageByte(i.exts, code);
    var eku :- ExtKeyUsageOf(i.exts, code);
    if !(i.spki.der in roots) then Fail(code, "issuer: not a registry root")
    else if i.issuer != i.subject then Fail(code, "issuer: not self-issued")
    else if bc.None? || !bc.value.0 then Fail(code, "issuer: not a CA")
    else if ku.Some? && ku.value / 4 % 2 == 0 then Fail(code, "issuer: keyUsage without keyCertSign")
    else if eku.Some? && !(Sigstore.OidCodeSigning in eku.value || Sigstore.OidAnyEku in eku.value) then Fail(code, "issuer: extKeyUsage without codeSigning")
    else Ok(())
  }

  /** 5.2.25: the leaf's shape; returns its registry id. */
  function CheckLeafShape(l: XCert, i: XCert, roots: seq<bytes>): (r: Chk<string>)
    ensures r.Err? ==> r.fault.code == ProvenanceRegistryCertificate
    ensures r.Ok? ==> IsRegistryId(r.value) && l.alg == XEcdsa256 && l.notAfter - l.notBefore <= 600 && i.notBefore <= l.notBefore && l.notAfter <= i.notAfter
                      && l.subject == [0x30, 0x00] && !(l.spki.der in roots) && CriticalKnown(l)
  {
    var code := ProvenanceRegistryCertificate;
    var bc :- BasicConstraintsOf(l.exts, code);
    var ku :- KeyUsageBits(l.exts, code);
    var eku :- ExtKeyUsageOf(l.exts, code);
    var uri :- RegistryUri(l.exts, code);
    if bc.None? || bc.value.0 then Fail(code, "leaf: basicConstraints absent or cA")
    else if ku.None? || ku.value != [0x80] then Fail(code, "leaf: keyUsage is not exactly digitalSignature")
    else if eku.None? || eku.value != [Sigstore.OidCodeSigning] then Fail(code, "leaf: extKeyUsage is not exactly codeSigning")
    else if l.alg != XEcdsa256 then Fail(code, "leaf: not signed ecdsa-with-SHA256")
    else if l.notAfter - l.notBefore > 600 then Fail(code, "leaf: valid for more than 600 s")
    else if l.notBefore < i.notBefore || l.notAfter > i.notAfter then Fail(code, "leaf: outside the issuer's validity")
    else if l.subject != [0x30, 0x00] then Fail(code, "leaf: subject not empty")
    else if Sigstore.FindExt(l.exts, Fulcio + "1").Some? || Sigstore.FindExt(l.exts, Fulcio + "8").Some? then Fail(code, "leaf: carries a Fulcio issuer extension")
    else if !CriticalKnown(l) then Fail(code, "leaf: unknown critical extension")
    else if l.spki.der in roots then Fail(code, "leaf: a registry root cannot sign configs")
    else Ok(uri)
  }

  /** What 5.2.25 proves: both certificates parsed with their shapes, the issuer self-signed and the chain [L, I] verified against I at the signature time. */
  ghost predicate RegistryCertsOk(c: Crypto, issuerDer: bytes, leafDer: bytes, roots: seq<bytes>, t: int, registryId: string)
    reads c
  {
    && ParseCert(issuerDer, ProvenanceRegistryCertificate).Ok? && ParseCert(leafDer, ProvenanceRegistryCertificate).Ok?
    && var i := ParseCert(issuerDer, ProvenanceRegistryCertificate).value;
    && var l := ParseCert(leafDer, ProvenanceRegistryCertificate).value;
    && CheckIssuerShape(i, roots).Ok? && CheckLeafShape(l, i, roots) == Ok(registryId)
    && XLinkOk(c, i, i) && ChainOk(c, [l, i], i, t)
  }

  /** 5.2.25: the certified path's certificates at the signature time t; returns the leaf's registry id. */
  method VerifyRegistryCerts(c: Crypto, issuerDer: bytes, leafDer: bytes, roots: seq<bytes>, t: int) returns (r: Chk<string>)
    ensures r.Ok? ==> RegistryCertsOk(c, issuerDer, leafDer, roots, t, r.value)
    ensures r.Err? ==> r.fault.code == ProvenanceRegistryCertificate
  {
    var code := ProvenanceRegistryCertificate;
    var iR := ParseCert(issuerDer, code);
    if iR.Err? { return Err(iR.fault); }
    var lR := ParseCert(leafDer, code);
    if lR.Err? { return Err(lR.fault); }
    var i, l := iR.value, lR.value;
    var shape := CheckIssuerShape(i, roots);
    if shape.Err? { return Err(shape.fault); }
    var selfSigned := VerifyXLink(c, i, i);
    if !selfSigned { return Fail(code, "issuer: not self-signed"); }
    var idR := CheckLeafShape(l, i, roots);
    if idR.Err? { return Err(idR.fault); }
    var chain := VerifyChain(c, [l, i], i, t);
    if chain.Err? { return Fail(code, "registry chain: " + chain.fault.message); }
    return Ok(idR.value);
  }

  // --- 5.2.22, 5.7.3: the inner timestamp ---------------------------------------------

  /** The TSTInfo policy OID: the second element of the TSTInfo SEQUENCE. */
  function TstPolicy(tstInfo: bytes): (r: Chk<string>)
    ensures r.Err? ==> r.fault.code == ProvenanceTimestamp
  {
    var top :- Open(tstInfo, ProvenanceTimestamp);
    var ks :- SeqOf(tstInfo, top, ProvenanceTimestamp);
    if |ks| < 2 then Fail(ProvenanceTimestamp, "TSTInfo: no policy") else Oid(tstInfo, ks[1], ProvenanceTimestamp)
  }

  /** 5.7.3: an approval time against now, the skew and the maximum age. */
  function CheckApprovalTime(t: int, now: int, maxAge: nat): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == FreshnessFuture || r.fault.code == FreshnessStale
    ensures r.Ok? <==> t <= now + Skew && t >= now - maxAge
  {
    if t > now + Skew then Fail(FreshnessFuture, "approval time is after now plus the skew")
    else if t < now - maxAge then Fail(FreshnessStale, "approval time is older than the maximum age")
    else Ok(())
  }

  /** What 5.2.22 and 5.7.3 prove of an approval time: a granted token over the input under a TSA of the root with the Tinfoil policy and a SHA-256 imprint, inside the window. */
  ghost predicate ApprovalTimeOk(c: Crypto, rt: Sigstore.Root, tsr: bytes, input: bytes, now: int, maxAge: nat, t: int)
    reads c
  {
    && Sigstore.ParseToken(tsr).Ok?
    && var tok := Sigstore.ParseToken(tsr).value;
    && (exists i :: 0 <= i < |rt.tsas| && Sigstore.TimestampOk(c, rt.tsas[i], tsr, input))
    && TstPolicy(tok.tstInfo) == Ok(TsaPolicyOid) && tok.imprintAlg == Sigstore.Sha256H && t == tok.genTime.sec
    && t <= now + Skew && t >= now - maxAge
  }

  /** 5.2.22, 5.2.23: the inner timestamp over the timestamp input under the root's TSAs; returns the approval time. */
  method VerifyApprovalTime(c: Crypto, rt: Sigstore.Root, ghost root: bytes, tsr: bytes, input: bytes, now: int, maxAge: nat) returns (r: Chk<int>)
    requires Sigstore.Loaded(c, root, rt)
    ensures r.Ok? ==> ApprovalTimeOk(c, rt, tsr, input, now, maxAge, r.value)
    ensures r.Err? ==> r.fault.code == ProvenanceTimestamp || r.fault.code == FreshnessFuture || r.fault.code == FreshnessStale
  {
    assert forall a <- rt.tsas :: |a.chain| > 0;
    var vR := Sigstore.VerifyTimestamp(c, rt, tsr, input);
    if vR.Err? { return Fail(ProvenanceTimestamp, "inner timestamp: " + vR.fault.message); }
    if vR.value.None? { return Fail(ProvenanceTimestamp, "inner timestamp: the TSA is not supported by the root"); }
    var tok := Sigstore.ParseToken(tsr).value;
    var pol := TstPolicy(tok.tstInfo);
    if pol != Ok(TsaPolicyOid) { return Fail(ProvenanceTimestamp, "inner timestamp: policy is not the Tinfoil timestamp policy"); }
    if tok.imprintAlg != Sigstore.Sha256H { return Fail(ProvenanceTimestamp, "inner timestamp: messageImprint is not SHA-256"); }
    var t := tok.genTime.sec;
    var w := CheckApprovalTime(t, now, maxAge);
    if w.Err? { return Err(w.fault); }
    return Ok(t);
  }

  // --- 5.2.27: the config runtime pin -------------------------------------------------

  /** 5.2.27: the runtime a `cvm-version` value pins: `<version>@sha256:<hex64>`. */
  function RuntimeFromPin(pin: string): (r: Chk<RuntimeRef>)
    ensures r.Err? ==> r.fault.code == ProvenanceApproval
    ensures r.Ok? ==> IsRuntimeRef(r.value) && r.value.repo == CvmimageRepo
  {
    match IndexOf(pin, '@') {
      case None => Fail(ProvenanceApproval, "cvm-version: no @sha256: digest")
      case Some(i) =>
        var version := pin[..i];
        match DigestSuffix(pin[i + 1..]) {
          case None => Fail(ProvenanceApproval, "cvm-version: malformed digest")
          case Some(d) =>
            var tag := "v" + (if |version| > 0 && version[0] == 'v' then version[1..] else version);
            var ref := RuntimeRef(CvmimageRepo, tag, d);
            if !IsRuntimeRef(ref) then Fail(ProvenanceApproval, "cvm-version: not a canonical semver version") else Ok(ref)
        }
    }
  }

  /** 5.2.27: the config runtime of config bytes: a JSON object whose cvm-version member pins it. */
  function ConfigRuntime(config: bytes): (r: Chk<RuntimeRef>)
    ensures r.Err? ==> r.fault.code == ProvenanceApproval
    ensures r.Ok? ==> IsRuntimeRef(r.value)
  {
    var ms :- ParseObj(config, ProvenanceApproval, "config");
    var pin :- Str(ms, "cvm-version", ProvenanceApproval);
    RuntimeFromPin(pin)
  }

  /** 5.2.27: the expected runtime: the predicate's when present, agreeing with the config's when both are known, else the config's. */
  function ExpectedRuntime(config: Option<bytes>, stmtRuntime: Option<RuntimeRef>): (r: Chk<RuntimeRef>)
    requires config.Some? || stmtRuntime.Some?
    ensures r.Err? ==> r.fault.code == ProvenanceApproval
    ensures r.Ok? ==> (config.Some? ==> ConfigRuntime(config.value) == Ok(r.value)) && (stmtRuntime.Some? ==> r.value == stmtRuntime.value)
  {
    if config.None? then Ok(stmtRuntime.value)
    else
      var fromConfig :- ConfigRuntime(config.value);
      if stmtRuntime.Some? && stmtRuntime.value != fromConfig then Fail(ProvenanceApproval, "the predicate's runtime differs from the config's cvm-version")
      else Ok(fromConfig)
  }

  // --- 5.2.30, 5.2.31: the runtime ------------------------------------------------------

  /** 5.2.30.1, 5.2.30.2: the runtime entry whose hints equal the expected runtime, and its manifest bytes. */
  function RuntimeEntry(doc: Doc, expected: RuntimeRef): (r: Chk<(Entry, bytes)>)
    ensures r.Err? ==> r.fault.code == ProvenanceCollateralMissing || r.fault.code == ProvenanceArtifactMismatch
    ensures r.Ok? ==> FindId(doc.entries, "runtime") == Some(r.value.0) && 0 < |r.value.1| <= MiB
  {
    match FindId(doc.entries, "runtime") {
      case None => Fail(ProvenanceCollateralMissing, "no runtime entry")
      case Some(e) =>
        var m :- OptB64(e.data, "manifest_base64", ProvenanceArtifactMismatch);
        if Hint(e, "repo") != expected.repo || Hint(e, "tag") != expected.tag || Hint(e, "digest") != EncodeHex(expected.digest) then Fail(ProvenanceArtifactMismatch, "runtime entry differs from the expected runtime")
        else if m.None? || |m.value| == 0 then Fail(ProvenanceArtifactMismatch, "runtime manifest: empty")
        else if |m.value| > MiB then Fail(ProvenanceArtifactMismatch, "runtime manifest above 1 MiB")
        else Ok((e, m.value))
    }
  }

  /** 96 zero characters (the lambda is not a const: Dafny 4.11 crashes inlining one into a let chain). */
  function Zeros96(): string { seq(96, i => '0') }

  /** 5.2.30.2: the manifest: version equal to the tag and the igvm launch measurements; returns (snp launch, the five TDX registers). */
  function ParseManifest(m: bytes, tag: string): (r: Chk<(bytes, seq<bytes>)>)
    ensures r.Err? ==> r.fault.code == ProvenanceArtifactMismatch
    ensures r.Ok? ==> |r.value.0| == 48 && |r.value.1| == 5 && (forall i :: 0 <= i < 5 ==> |r.value.1[i]| == 48) && r.value.1[1..] == [Zeros(48), Zeros(48), Zeros(48), Zeros(48)]
  {
    var code := ProvenanceArtifactMismatch;
    var ms :- ParseObj(m, code, "runtime manifest");
    var version :- Str(ms, "version", code);
    var igvm :- Obj(ms, "igvm", code);
    var fv :- IntIn(igvm, "format_version", 1, 1, code);
    var snp :- Obj(igvm, "snp_launch", code);
    var launch :- HexN(snp, "measurement", 48, code);
    var tdx :- Obj(igvm, "tdx_launch", code);
    var mrtd :- HexN(tdx, "mrtd", 48, code);
    var r0 :- Str(tdx, "rtmr0", code);
    var r1 :- Str(tdx, "rtmr1", code);
    var r2 :- Str(tdx, "rtmr2", code);
    var r3 :- Str(tdx, "rtmr3", code);
    if version != tag then Fail(code, "runtime manifest version differs from the tag")
    else if r0 != Zeros96() || r1 != Zeros96() || r2 != Zeros96() || r3 != Zeros96() then Fail(code, "runtime manifest: rtmr0 to rtmr3 are not zero")
    else Ok((launch, [mrtd, Zeros(48), Zeros(48), Zeros(48), Zeros(48)]))
  }

  /** What the runtime established (5.2.30, 5.2.31): the artifact and the runtime measurements. */
  datatype RuntimeOut = RuntimeOut(artifact: Artifact, launch: bytes, tdx: seq<bytes>)

  /** 5.2.31.1, 5.2.31.2: the runtime statement is SLSA v1 with an object predicate, and the artifact's tag is the canonical tag with the cvmimage ids. */
  function CheckRuntimeArtifact(st: Statement, a: Artifact, tag: string, fulcio: seq<(string, string)>): (r: Chk<Artifact>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement || r.fault.code == ProvenanceIdentity
    ensures r.Ok? ==> st.predicateType == SlsaType && st.pred.JObject? && r.value == a.(subjectName := ManifestName(tag)) && a.tag == Canonical(tag) && CvmimageIds(fulcio)
  {
    if st.predicateType != SlsaType then Fail(ProvenanceStatement, "runtime predicateType: " + st.predicateType)
    else if !st.pred.JObject? then Fail(ProvenanceStatement, "runtime predicate: not an object")
    else if a.tag != Canonical(tag) then Fail(ProvenanceIdentity, "authenticated tag " + a.tag + " differs from " + Canonical(tag))
    else if !CvmimageIds(fulcio) then Fail(ProvenanceIdentity, "cvmimage repository ids absent or different")
    else Ok(a.(subjectName := ManifestName(tag)))
  }

  /** What the runtime proves: the entry's manifest hashes to the expected digest and parsed to the measurements, and the bundle passed under the runtime policy of the tag. */
  ghost predicate RuntimePassed(c: Crypto, doc: Doc, root: bytes, expected: RuntimeRef, out: RuntimeOut)
    reads c
  {
    && RuntimeEntry(doc, expected).Ok?
    && var (e, m) := RuntimeEntry(doc, expected).value;
    && c.Sha256Of(m) == expected.digest && ParseManifest(m, expected.tag) == Ok((out.launch, out.tdx))
    && out.artifact.repo == CvmimageRepo && out.artifact.digest == expected.digest && out.artifact.tag == Canonical(expected.tag) && out.artifact.subjectName == ManifestName(expected.tag)
    && exists v :: Passed(c, BundleBytes(e), root, RuntimePolicy(expected.tag), expected.digest, v)
  }

  /** 5.2.30, 5.2.31: the runtime entry, its manifest and its bundle. */
  method VerifyRuntime(c: Crypto, doc: Doc, root: bytes, rt: Sigstore.Root, expected: RuntimeRef) returns (r: Chk<RuntimeOut>)
    requires Sigstore.Loaded(c, root, rt)
    ensures r.Ok? ==> RuntimePassed(c, doc, root, expected, r.value)
    ensures r.Err? ==> Layer(r.fault.code) == "provenance"
  {
    var eR := RuntimeEntry(doc, expected);
    if eR.Err? { return Err(eR.fault); }
    var (e, m) := eR.value;
    var h := c.Sha256(m);
    if h != expected.digest { return Fail(ProvenanceArtifactMismatch, "runtime manifest does not hash to the expected digest"); }
    var mR := ParseManifest(m, expected.tag);
    if mR.Err? { return Err(mR.fault); }
    var vR := VerifyBundle(c, RuntimeKind, BundleBytes(e), root, Some(rt), RuntimePolicy(expected.tag), expected.digest);
    if vR.Err? { return Err(vR.fault); }
    var stR := ParseStatement(vR.value.statement);
    if stR.Err? { return Err(stR.fault); }
    var aR := ReadArtifact(vR.value, stR.value, CvmimageRepo, expected.digest);
    if aR.Err? { return Err(aR.fault); }
    var art := CheckRuntimeArtifact(stR.value, aR.value, expected.tag, FulcioOf(vR.value));
    if art.Err? { return Err(art.fault); }
    return Ok(RuntimeOut(art.value, mR.value.0, mR.value.1));
  }

  // --- 5.2.32: the container builds ------------------------------------------------------

  /** Holds for the digits of a repository id. */
  predicate IsDigits(s: string) { |s| > 0 && Sigstore.AllDigits(s) }

  /** 5.2.32.1: one container's requirement, when its provenance member is present (`null` and `{}` included). */
  function ContainerReqOf(ms: Members): (r: Chk<Option<ContainerReq>>)
    ensures r.Err? ==> r.fault.code == ProvenanceApproval
    ensures r.Ok? ==> (r.value.Some? <==> Has(ms, "provenance"))
    ensures r.Ok? && r.value.Some? ==> var q := r.value.value;
                                       |q.digest| == 32 && IsRepoRef(q.repository) && IsDigits(q.repositoryId) && IsCommit(q.commit) && |q.workflow| > 0 && |q.ref| > 0
                                       && Obj(ms, "provenance", ProvenanceApproval).Ok? && OnlyMembers(Obj(ms, "provenance", ProvenanceApproval).value, ["github"])
  {
    var code := ProvenanceApproval;
    if !Has(ms, "provenance") then Ok(None)
    else
      var pv :- Obj(ms, "provenance", code);
      var _ :- Closed(pv, ["github"], "provenance", code);
      var gh :- Obj(pv, "github", code);
      var _ :- Closed(gh, ["repository", "repository_id", "workflow", "ref", "commit"], "provenance.github", code);
      var repository :- Str(gh, "repository", code);
      var repositoryId :- Str(gh, "repository_id", code);
      var workflow :- Str(gh, "workflow", code);
      var ref :- Str(gh, "ref", code);
      var commit :- Str(gh, "commit", code);
      var image :- Str(ms, "image", code);
      if !IsRepoRef(repository) then Fail(code, "provenance.github.repository: not owner/name")
      else if !IsDigits(repositoryId) then Fail(code, "provenance.github.repository_id: not digits")
      else if !IsCommit(commit) then Fail(code, "provenance.github.commit: not a commit")
      else if |workflow| == 0 || |ref| == 0 then Fail(code, "provenance.github.workflow or ref: empty")
      else if |image| < 72 || image[|image| - 72..|image| - 64] != "@sha256:" || LowerHex(image[|image| - 64..]).None? then Fail(code, "image: not pinned by @sha256:<hex64>")
      else Ok(Some(ContainerReq(LowerHex(image[|image| - 64..]).value, repository, repositoryId, workflow, ref, commit)))
  }

  /** 5.2.32.1: the requirements of the containers array, in order. */
  function ContainerReqsOf(items: seq<Value>): (r: Chk<seq<ContainerReq>>)
    ensures r.Err? ==> r.fault.code == ProvenanceApproval
    ensures r.Ok? ==> forall i :: 0 <= i < |r.value| ==> |r.value[i].digest| == 32
  {
    if |items| == 0 then Ok([])
    else if !items[0].JObject? then Fail(ProvenanceApproval, "containers: not an array of objects")
    else
      var first :- ContainerReqOf(items[0].members);
      var rest :- ContainerReqsOf(items[1..]);
      Ok((if first.Some? then [first.value] else []) + rest)
  }

  /** 5.2.32.1: the container builds a config requires; none without a containers member. */
  function ContainerReqs(config: bytes): (r: Chk<seq<ContainerReq>>)
    ensures r.Err? ==> r.fault.code == ProvenanceApproval
    ensures r.Ok? ==> forall i :: 0 <= i < |r.value| ==> |r.value[i].digest| == 32
  {
    var ms :- ParseObj(config, ProvenanceApproval, "config");
    match Member(ms, "containers") {
      case None => Ok([])
      case Some(JArray(items)) => ContainerReqsOf(items)
      case Some(_) => Fail(ProvenanceApproval, "containers: not an array")
    }
  }

  /** 5.2.32.2: the first container-provenance/v1 entry with the digest. */
  function ContainerEntry(es: seq<Entry>, digest: bytes): (r: Chk<Entry>)
    ensures r.Err? ==> r.fault.code == ProvenanceCollateralMissing
    ensures r.Ok? ==> r.value in es
  {
    if |es| == 0 then Fail(ProvenanceCollateralMissing, "no container-provenance/v1 entry for sha256:" + EncodeHex(digest))
    else if es[0].role == "reference-values" && Suffix(es[0].format) == "container-provenance/v1" && Hint(es[0], "digest") == EncodeHex(digest) then Ok(es[0])
    else ContainerEntry(es[1..], digest)
  }

  /** 5.2.32.3, 5.2.32.4: the container statement is SLSA v1 and the Fulcio source extensions equal the requirement. */
  function CheckContainerIdentity(st: Statement, q: ContainerReq, fulcio: seq<(string, string)>): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement || r.fault.code == ProvenanceIdentity
    ensures r.Ok? ==> st.predicateType == SlsaType && Sigstore.Lookup(fulcio, Fulcio + "12") == Some("https://github.com/" + q.repository) && Sigstore.Lookup(fulcio, Fulcio + "15") == Some(q.repositoryId)
                      && Sigstore.Lookup(fulcio, Fulcio + "14") == Some(q.ref) && Sigstore.Lookup(fulcio, Fulcio + "13") == Some(q.commit)
  {
    if st.predicateType != SlsaType then Fail(ProvenanceStatement, "container predicateType: " + st.predicateType)
    else if Sigstore.Lookup(fulcio, Fulcio + "12") != Some("https://github.com/" + q.repository) then Fail(ProvenanceIdentity, "container source repository URI differs from the requirement")
    else if Sigstore.Lookup(fulcio, Fulcio + "15") != Some(q.repositoryId) then Fail(ProvenanceIdentity, "container source repository id differs from the requirement")
    else if Sigstore.Lookup(fulcio, Fulcio + "14") != Some(q.ref) then Fail(ProvenanceIdentity, "container source ref differs from the requirement")
    else if Sigstore.Lookup(fulcio, Fulcio + "13") != Some(q.commit) then Fail(ProvenanceIdentity, "container source commit differs from the requirement")
    else Ok(())
  }

  /** What one container proves: its entry's bundle passed under the requirement's exact SAN and digest. */
  ghost predicate ContainerPassed(c: Crypto, doc: Doc, root: bytes, q: ContainerReq)
    reads c
  {
    ContainerEntry(doc.entries, q.digest).Ok? && exists v :: Passed(c, BundleBytes(ContainerEntry(doc.entries, q.digest).value), root, ContainerPolicy(q), q.digest, v)
  }

  /** What the containers prove: every requirement of the config passed, in order. */
  ghost predicate ContainersPassed(c: Crypto, doc: Doc, root: bytes, config: bytes, digests: seq<bytes>)
    reads c
  {
    && ContainerReqs(config).Ok?
    && var qs := ContainerReqs(config).value;
    && |digests| == |qs| && forall i :: 0 <= i < |qs| ==> digests[i] == qs[i].digest && ContainerPassed(c, doc, root, qs[i])
  }

  /** 5.2.32.2 to 5.2.32.4: one container build. */
  method VerifyContainer(c: Crypto, doc: Doc, root: bytes, rt: Sigstore.Root, q: ContainerReq) returns (r: Chk<()>)
    requires Sigstore.Loaded(c, root, rt)
    ensures r.Ok? ==> ContainerPassed(c, doc, root, q)
    ensures r.Err? ==> Layer(r.fault.code) == "provenance"
  {
    var eR := ContainerEntry(doc.entries, q.digest);
    if eR.Err? { return Err(eR.fault); }
    var vR := VerifyBundle(c, ContainerKind, BundleBytes(eR.value), root, Some(rt), ContainerPolicy(q), q.digest);
    if vR.Err? { return Err(vR.fault); }
    var stR := ParseStatement(vR.value.statement);
    if stR.Err? { return Err(stR.fault); }
    var idR := CheckContainerIdentity(stR.value, q, FulcioOf(vR.value));
    if idR.Err? { return Err(idR.fault); }
    return Ok(());
  }

  /** 5.2.32: every container build the config requires; returns their digests. */
  method VerifyContainers(c: Crypto, doc: Doc, root: bytes, rt: Sigstore.Root, config: bytes) returns (r: Chk<seq<bytes>>)
    requires Sigstore.Loaded(c, root, rt)
    ensures r.Ok? ==> ContainersPassed(c, doc, root, config, r.value)
    ensures r.Err? ==> Layer(r.fault.code) == "provenance"
  {
    var qsR := ContainerReqs(config);
    if qsR.Err? { return Err(qsR.fault); }
    var qs := qsR.value;
    var digests: seq<bytes> := [];
    for k := 0 to |qs|
      invariant |digests| == k && forall i :: 0 <= i < k ==> digests[i] == qs[i].digest && ContainerPassed(c, doc, root, qs[i])
    {
      var one := VerifyContainer(c, doc, root, rt, qs[k]);
      if one.Err? { return Err(one.fault); }
      digests := digests + [qs[k].digest];
    }
    return Ok(digests);
  }

  // --- 5.2.33: the platform entry of the config profile ----------------------------------

  /** The number of sigstore-platform/v1 entries. */
  function PlatformCount(es: seq<Entry>): nat
  {
    if |es| == 0 then 0 else (if Suffix(es[0].format) == "sigstore-platform/v1" then 1 else 0) + PlatformCount(es[1..])
  }

  /** 5.2.33.1: the entry with id platform, the only sigstore-platform/v1 entry. */
  function PlatformEntryOf(doc: Doc): (r: Chk<Entry>)
    ensures r.Err? ==> r.fault.code == ProvenanceCollateralMissing
    ensures r.Ok? ==> FindId(doc.entries, "platform") == Some(r.value) && PlatformCount(doc.entries) == 1
  {
    match FindId(doc.entries, "platform") {
      case None => Fail(ProvenanceCollateralMissing, "no platform entry")
      case Some(e) => if PlatformCount(doc.entries) != 1 then Fail(ProvenanceCollateralMissing, "more than one sigstore-platform/v1 entry") else Ok(e)
    }
  }

  /** What the config profile's platform proves: the platform entry passed under the /v2 format and names the platform artifact. */
  ghost predicate ConfigPlatformPassed(c: Crypto, doc: Doc, root: bytes, out: PlatformOut)
    reads c
  {
    PlatformEntryOf(doc).Ok? && PlatformEntryPassed(c, PlatformEntryOf(doc).value, root, true, out) && out.artifact.subjectName == PlatformName
  }

  /** 5.2.33: the config profile's platform endorsements. */
  method {:isolate_assertions} VerifyConfigPlatform(c: Crypto, doc: Doc, root: bytes, rt: Sigstore.Root) returns (r: Chk<PlatformOut>)
    requires Sigstore.Loaded(c, root, rt)
    ensures r.Ok? ==> ConfigPlatformPassed(c, doc, root, r.value)
    ensures r.Err? ==> Layer(r.fault.code) == "provenance"
  {
    var eR := PlatformEntryOf(doc);
    if eR.Err? { return Err(eR.fault); }
    var pR := AuthenticatePlatformEntry(c, eR.value, root, Some(rt), true);
    if pR.Err? { return Err(pR.fault); }
    if pR.value.artifact.subjectName != PlatformName { return Fail(ProvenanceArtifactMismatch, "platform artifact is not " + PlatformName); }
    return Ok(pR.value);
  }

  // --- 5.2.34: the artifact freshness approvals -------------------------------------------

  /** 5.2.34.1: the artifact freshness entry of an id. */
  function FreshnessEntry(doc: Doc, id: string): (r: Chk<Entry>)
    ensures r.Err? ==> r.fault.code == ProvenanceCollateralMissing
    ensures r.Ok? ==> FindId(doc.entries, id) == Some(r.value) && Suffix(r.value.format) == "artifact-freshness/v1"
  {
    match FindId(doc.entries, id) {
      case Some(e) => if Suffix(e.format) == "artifact-freshness/v1" && e.role == "reference-values" then Ok(e) else Fail(ProvenanceCollateralMissing, id + ": not an artifact-freshness/v1 entry")
      case None => Fail(ProvenanceCollateralMissing, "no " + id + " entry")
    }
  }

  /** 5.2.34.2: a platform tag `platform-<v>`, `<v>` a canonical semver tag without build metadata. */
  predicate IsPlatformTag(tag: string) { StartsWith(tag, "platform-") && IsCanonicalTag(tag[9..]) && IndexOf(tag, '+').None? }

  /** 5.2.34.2: a runtime manifest name `tinfoil-inference-<tag>-manifest.json`, `<tag>` a canonical semver tag. */
  predicate IsRuntimeName(name: string)
  {
    |name| > 32 && StartsWith(name, "tinfoil-inference-") && name[|name| - 14..] == "-manifest.json" && IsCanonicalTag(name[18..|name| - 14])
  }

  /** 5.2.34.2, 5.2.34.3: the freshness statement of a kind against the artifact; returns the inner timestamp. */
  function CheckFreshnessStatement(st: Statement, kind: string, a: Artifact): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == ProvenanceStatement || r.fault.code == ProvenanceArtifactMismatch
    ensures r.Ok? ==> st.predicateType == ArtifactFreshnessType && ApprovalSubject(st) == Ok((a.subjectName, a.digest)) && a.repo == CvmimageRepo
                      && st.pred.JObject? && OnlyMembers(st.pred.members, ["kind", "repo", "tag", "freshness"])
                      && Str(st.pred.members, "kind", ProvenanceStatement) == Ok(kind) && Str(st.pred.members, "repo", ProvenanceStatement) == Ok(CvmimageRepo) && Str(st.pred.members, "tag", ProvenanceStatement) == Ok(a.tag)
                      && (kind == "platform" ==> IsPlatformTag(a.tag)) && (kind == "runtime" ==> IsRuntimeName(a.subjectName))
  {
    var code := ProvenanceStatement;
    if st.predicateType != ArtifactFreshnessType then Fail(code, "freshness predicateType: " + st.predicateType)
    else
      var (name, digest) :- ApprovalSubject(st);
      if !st.pred.JObject? then Fail(code, "freshness predicate: not an object")
      else
        var pm := st.pred.members;
        var _ :- Closed(pm, ["kind", "repo", "tag", "freshness"], "freshness predicate", code);
        var k :- Str(pm, "kind", code);
        var repo :- Str(pm, "repo", code);
        var tag :- Str(pm, "tag", code);
        var tsr :- FreshnessMember(pm);
        if kind == "platform" && !IsPlatformTag(tag) then Fail(code, "freshness tag: not platform-<semver>")
        else if kind == "runtime" && !IsRuntimeName(name) then Fail(code, "freshness subject: not a runtime manifest name")
        else if k != kind || repo != CvmimageRepo || a.repo != CvmimageRepo || tag != a.tag || name != a.subjectName || digest != a.digest then Fail(ProvenanceArtifactMismatch, "freshness approval does not match the " + kind + " artifact")
        else Ok(tsr)
  }

  /** What an artifact freshness approval proves: its bundle passed under the freshness keys and the artifact's digest, and its approval time is inside the window. */
  ghost predicate FreshnessPassed(c: Crypto, doc: Doc, id: string, a: Artifact, trust: Trust, now: int, maxAge: nat, t: int)
    reads c
  {
    && FreshnessEntry(doc, id).Ok?
    && (exists v :: Passed(c, BundleBytes(FreshnessEntry(doc, id).value), trust.sigstoreRoot, KeySetPolicy(KeysOf(trust.freshnessKeys), now), a.digest, v))
    && t <= now + Skew && t >= now - maxAge
  }

  /** 5.2.34 with 5.2.21, 5.2.2, 5.2.22, 5.2.23: one artifact freshness approval; returns the witnessed time. */
  method VerifyFreshness(c: Crypto, doc: Doc, rt: Sigstore.Root, ghost root: bytes, trust: Trust, id: string, kind: string, a: Artifact, now: int, maxAge: nat) returns (r: Chk<int>)
    requires Sigstore.Loaded(c, root, rt) && root == trust.sigstoreRoot
    ensures r.Ok? ==> FreshnessPassed(c, doc, id, a, trust, now, maxAge, r.value)
    ensures r.Err? ==> Layer(r.fault.code) == "provenance"
  {
    var eR := FreshnessEntry(doc, id);
    if eR.Err? { return Err(eR.fault); }
    var bundle := BundleBytes(eR.value);
    var bR := CheckApproval(bundle, false);
    if bR.Err? { return Err(bR.fault); }
    var stR := ParseStatement(Some(bR.value.content.payload));
    if stR.Err? { return Err(stR.fault); }
    var tsrR := CheckFreshnessStatement(stR.value, kind, a);
    if tsrR.Err? { return Err(tsrR.fault); }
    var vR := VerifyBundleWith(c, FreshnessKind, bundle, rt, root, KeySetPolicy(KeysOf(trust.freshnessKeys), now), a.digest);
    if vR.Err? { return Err(vR.fault); }
    var inR := TimestampInput(ArtifactDomain, bR.value.content.payload);
    if inR.Err? { return Err(inR.fault); }
    var tR := VerifyApprovalTime(c, rt, root, tsrR.value, inR.value, now, maxAge);
    if tR.Err? { return Err(tR.fault); }
    return Ok(tR.value);
  }

  // --- The config approval (5.2.24 to 5.2.29) and the profile (5.2.35) ---------------------

  /** The config identity of 5.8.3: name, digest, endorsement reference, signing key hint, registry id and approval time. */
  datatype ConfigId = ConfigId(name: string, digest: bytes, endorsementRef: string, signingKeyHint: string, registryId: string, approvalTime: int)

  /** What the config approval established: the identity, the config bytes when carried and the expected runtime. */
  datatype ConfigOut = ConfigOut(id: ConfigId, config: Option<bytes>, runtime: RuntimeRef)

  /** 5.2.29.1: the approval's registry id and its place in the pins. */
  function CheckRegistryId(registryId: string, certified: bool, replaced: bool, scope: Option<string>, pins: Pins): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == ProvenanceApproval
    ensures r.Ok? ==> (certified ==> scope == Some(registryId)) && (!replaced ==> registryId in pins.registryIds)
  {
    if certified && scope != Some(registryId) then Fail(ProvenanceApproval, "certificate registry id differs from the predicate's scope")
    else if !replaced && !(registryId in pins.registryIds) then Fail(ProvenanceApproval, "registry id is not accepted by the caller")
    else Ok(())
  }

  /** 5.2.29.3: the entry's endorsement reference is `sha256:` of the PAE's hash. */
  function CheckEndorsementRef(ref: string, h: bytes): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == ProvenanceArtifactMismatch
    ensures r.Ok? <==> ref == "sha256:" + EncodeHex(h)
  {
    if ref != "sha256:" + EncodeHex(h) then Fail(ProvenanceArtifactMismatch, "endorsement_ref differs from the verified approval") else Ok(())
  }

  /** What the config approval proves: the entry's bundle passed the Sigstore core under a key-set policy at now with the statement's digest, the approval time is inside the window, the endorsement reference names the payload and the runtime is the expected one. */
  ghost predicate ConfigApprovalPassed(c: Crypto, doc: Doc, trust: Trust, policy: Policy, now: int, out: ConfigOut)
    reads c
  {
    && ConfigInputs(doc, trust).Ok?
    && var cin := ConfigInputs(doc, trust).value;
    && ConfigStatementOf(cin, trust, PinsOf(policy)).Ok?
    && var (b, s) := ConfigStatementOf(cin, trust, PinsOf(policy)).value;
    && out.id.digest == s.digest && out.id.name == s.name && out.config == cin.config
    && (cin.config.Some? ==> c.Sha256Of(cin.config.value) == s.digest)
    && (exists keys, v :: Passed(c, BundleBytes(cin.entry), trust.sigstoreRoot, KeySetPolicy(keys, now), s.digest, v)
                          && (cin.certified ==> keys == [Sigstore.PinnedCert(b.material.raw, None, None)]) && (!cin.certified ==> keys == KeysOf(trust.configKeys)))
    && (cin.certified ==> exists tSig :: RegistryCertsOk(c, cin.issuer.value, b.material.raw, trust.registryRoots, tSig, out.id.registryId) && out.id.approvalTime <= tSig + CertifiedSkew)
    && (!cin.certified ==> out.id.registryId == (if KeysReplaced(trust) then "" else PublicRegistryId))
    && CheckRegistryId(out.id.registryId, cin.certified, KeysReplaced(trust), s.scope, PinsOf(policy)).Ok?
    && out.id.approvalTime <= now + Skew && out.id.approvalTime >= now - MaxAgeOf(policy)
    && out.id.endorsementRef == cin.endorsementRef && cin.endorsementRef == "sha256:" + EncodeHex(c.Sha256Of(Sigstore.Pae(Sigstore.InTotoPayloadType, b.content.payload)))
    && ExpectedRuntime(cin.config, s.runtime) == Ok(out.runtime)
  }

  /** The signer hint of a key-signed result. */
  function HintOf(v: Sigstore.Verified): string { match v.signer case KeyOut(h) => h case IdentityOut(_, _, _) => "" }

  /** The signature time of a certified approval: the single observer time the core verified. */
  function SignatureTime(v: Sigstore.Verified): Option<int> { if |v.observerTimes| == 1 then Some(v.observerTimes[0].sec) else None }

  /** 5.2.24 to 5.2.29 with 5.2.20 to 5.2.23: the config approval. */
  method {:isolate_assertions} VerifyConfigApproval(c: Crypto, doc: Doc, rt: Sigstore.Root, ghost root: bytes, trust: Trust, policy: Policy, now: int) returns (r: Chk<ConfigOut>)
    requires Sigstore.Loaded(c, root, rt) && root == trust.sigstoreRoot
    ensures r.Ok? ==> ConfigApprovalPassed(c, doc, trust, policy, now, r.value)
    ensures r.Err? ==> Layer(r.fault.code) == "provenance"
  {
    var pins := PinsOf(policy);
    var cinR := ConfigInputs(doc, trust);
    if cinR.Err? { return Err(cinR.fault); }
    var cin := cinR.value;
    var bsR := ConfigStatementOf(cin, trust, pins);
    if bsR.Err? { return Err(bsR.fault); }
    var (b, s) := bsR.value;
    // 5.2.26.3
    if cin.config.Some? {
      var h := c.Sha256(cin.config.value);
      if h != s.digest { return Fail(ProvenanceApproval, "config bytes do not hash to the endorsed digest"); }
    }
    // 5.2.2 or 5.2.3
    var replaced := KeysReplaced(trust);
    var pol := if cin.certified then PinnedPolicy(b.material.raw, now) else KeySetPolicy(KeysOf(trust.configKeys), now);
    var vR := VerifyBundleWith(c, ConfigKind, BundleBytes(cin.entry), rt, root, pol, s.digest);
    if vR.Err? { return Err(vR.fault); }
    var v := vR.value;
    // 5.2.25, 5.2.29.1
    var registryId := if replaced then "" else PublicRegistryId;
    var tSig: int := 0;
    if cin.certified {
      var tOpt := SignatureTime(v);
      if tOpt.None? { return Fail(ProvenanceTimestamp, "certified approval: not exactly one verified signature time"); }
      tSig := tOpt.value;
      var idR := VerifyRegistryCerts(c, cin.issuer.value, b.material.raw, trust.registryRoots, tSig);
      if idR.Err? { return Err(idR.fault); }
      registryId := idR.value;
    }
    var regR := CheckRegistryId(registryId, cin.certified, replaced, s.scope, pins);
    if regR.Err? { return Err(regR.fault); }
    // 5.2.29.2: 5.2.22, 5.2.23
    var inR := TimestampInput(if s.v2 then ConfigDomainV2 else ConfigDomainV1, b.content.payload);
    if inR.Err? { return Err(inR.fault); }
    var tR := VerifyApprovalTime(c, rt, root, s.tsr, inR.value, now, MaxAgeOf(policy));
    if tR.Err? { return Err(tR.fault); }
    if cin.certified && tR.value > tSig + CertifiedSkew { return Fail(ProvenanceTimestamp, "approval time follows the signature time by more than 60 s"); }
    // 5.2.29.3
    var pae := c.Sha256(Sigstore.Pae(Sigstore.InTotoPayloadType, b.content.payload));
    var refR := CheckEndorsementRef(cin.endorsementRef, pae);
    if refR.Err? { return Err(refR.fault); }
    // 5.2.27
    var rtR := ExpectedRuntime(cin.config, s.runtime);
    if rtR.Err? { return Err(rtR.fault); }
    return Ok(ConfigOut(ConfigId(s.name, s.digest, cin.endorsementRef, HintOf(v), registryId, tR.value), cin.config, rtR.value));
  }

  /** What the config profile's provenance layer proves (5.2.24 to 5.2.35). */
  ghost predicate ConfigPassed(c: Crypto, doc: Doc, trust: Trust, policy: Policy, now: int, p: Prov)
    requires p.ConfigProv?
    reads c
  {
    && doc.config
    && Sigstore.ParseRoot(trust.sigstoreRoot).Ok? && |Sigstore.ParseRoot(trust.sigstoreRoot).value.tlogs| > 0
    && ConfigApprovalPassed(c, doc, trust, policy, now, p.config)
    && RuntimePassed(c, doc, trust.sigstoreRoot, p.config.runtime, p.runtime)
    && (p.config.config.Some? ==> ContainersPassed(c, doc, trust.sigstoreRoot, p.config.config.value, p.containers))
    && (p.config.config.None? ==> p.containers == [])
    && ConfigPlatformPassed(c, doc, trust.sigstoreRoot, p.platform)
    && |p.witnessed| == 3 && p.witnessed[0] == p.config.id.approvalTime
    && FreshnessPassed(c, doc, "runtime-freshness", p.runtime.artifact, trust, now, MaxAgeOf(policy), p.witnessed[1])
    && FreshnessPassed(c, doc, "platform-freshness", p.platform.artifact, trust, now, MaxAgeOf(policy), p.witnessed[2])
  }

  /** 4.1.3, 5.2.24 to 5.2.35: the provenance layer of the config profile. */
  method {:isolate_assertions} AuthenticateConfig(c: Crypto, doc: Doc, trust: Trust, policy: Policy, now: int) returns (r: Chk<Prov>)
    requires doc.config
    ensures r.Ok? ==> r.value.ConfigProv? && ConfigPassed(c, doc, trust, policy, now, r.value)
    ensures r.Err? ==> Layer(r.fault.code) == "provenance" || r.fault.code == InvalidInput
  {
    // 4.1.1, 4.1.3
    var rtR := Sigstore.LoadRoot(c, trust.sigstoreRoot);
    if rtR.Err? { return Fail(InvalidInput, "trusted root: " + rtR.fault.message); }
    var rt := rtR.value;
    if |rt.tlogs| == 0 { return Fail(InvalidInput, "trusted root: no tlog instance"); }
    var root := trust.sigstoreRoot;
    var maxAge := MaxAgeOf(policy);
    // 5.2.24 to 5.2.29
    var cfgR := VerifyConfigApproval(c, doc, rt, root, trust, policy, now);
    if cfgR.Err? { return Err(cfgR.fault); }
    var cfg := cfgR.value;
    // 5.2.30, 5.2.31
    var runR := VerifyRuntime(c, doc, root, rt, cfg.runtime);
    if runR.Err? { return Err(runR.fault); }
    // 5.2.32
    var containers: seq<bytes> := [];
    if cfg.config.Some? {
      var cR := VerifyContainers(c, doc, root, rt, cfg.config.value);
      if cR.Err? { return Err(cR.fault); }
      containers := cR.value;
    }
    // 5.2.33
    var platR := VerifyConfigPlatform(c, doc, root, rt);
    if platR.Err? { return Err(platR.fault); }
    // 5.2.34
    var t1 := VerifyFreshness(c, doc, rt, root, trust, "runtime-freshness", "runtime", runR.value.artifact, now, maxAge);
    if t1.Err? { return Err(t1.fault); }
    var t2 := VerifyFreshness(c, doc, rt, root, trust, "platform-freshness", "platform", platR.value.artifact, now, maxAge);
    if t2.Err? { return Err(t2.fault); }
    return Ok(ConfigProv(cfg, runR.value, containers, platR.value, [cfg.id.approvalTime, t1.value, t2.value]));
  }

  // ---------------------------------------------------------------------------
  // SPEC 5.6 to 5.8: the channel keys, the expiry and the result.

  /** The first item of an id. */
  function ItemOf(items: seq<Item>, id: string): Option<Item>
  {
    if |items| == 0 then None else if items[0].id == id then Some(items[0]) else ItemOf(items[1..], id)
  }

  /** 5.6.1: the TLS key fingerprint item's bytes, when the item exists with its format. */
  function TlsKey(items: seq<Item>): Option<bytes>
  {
    match ItemOf(items, "tls") { case Some(i) => if i.format == TlsFormat then LowerHex(i.data) else None case None => None }
  }

  /** 5.6.2: the HPKE public key item's bytes, when the item exists with its format. */
  function HpkeKey(items: seq<Item>): Option<bytes>
  {
    match ItemOf(items, "hpke") { case Some(i) => if i.format == HpkeFormat then LowerHex(i.data) else None case None => None }
  }

  /** 5.6: both channel keys, under envelope-layer codes. */
  function BindChannel(items: seq<Item>): (r: Chk<(bytes, bytes)>)
    ensures r.Err? ==> r.fault.code == EnvelopeKeyMissing || r.fault.code == EnvelopeKeyInvalid
    ensures r.Ok? ==> TlsKey(items) == Some(r.value.0) && HpkeKey(items) == Some(r.value.1)
  {
    match (TlsKey(items), HpkeKey(items)) {
      case (Some(tls), Some(hpke)) => Ok((tls, hpke))
      case (None, _) => Fail(EnvelopeKeyMissing, "no tls item of the SPKI fingerprint format")
      case (_, None) => Fail(EnvelopeKeyInvalid, "no hpke item of the X25519 format")
    }
  }

  /** The result of a successful verification (5.8.1, 5.8.3); measurements are register lists (SEV-SNP: the launch; TDX: MRTD, RTMR0 to RTMR3), an unfixed code register is empty; `platformArtifact` is the platform bundle's. */
  datatype Outcome = Outcome(platform: string, enclaveMeasurement: seq<bytes>, expectedMeasurement: seq<bytes>, codeMeasurement: seq<bytes>, items: seq<Item>,
                             tlsKey: bytes, hpkeKey: bytes, expiry: int, now: int, code: Artifact, config: Option<ConfigId>, containers: seq<bytes>, platformArtifact: Artifact)

  /** 5.8.5: the facts the layers before a rejection established, each None until its layer passed; `hpkeKeyFp` is the SHA-256 of the hpke item's key, never the key (2.1.21). */
  datatype Partial = Partial(cpuFormat: Option<string>, code: Option<Artifact>, config: Option<ConfigId>, platformArtifact: Option<Artifact>, codeMeasurement: Option<seq<bytes>>,
                             enclaveMeasurement: Option<seq<bytes>>, expectedMeasurement: Option<seq<bytes>>, tlsKey: Option<bytes>, hpkeKeyFp: Option<bytes>)

  /** No layer passed. */
  const NoFacts: Partial := Partial(None, None, None, None, None, None, None, None, None)

  /** A rejection (5.0.3, 5.8.5): the fault and the partial facts. */
  datatype Rejection = Rejection(fault: VerFault, partial: Partial)

  /** 5.8.3: the artifact a result names: the code artifact (release) or the runtime artifact (config). */
  function ArtifactOf(p: Prov): Artifact { match p case Release(code, _, _) => code.artifact case ConfigProv(_, runtime, _, _, _) => runtime.artifact }

  /** 5.8.3: the config identity of a config-profile result. */
  function ConfigOf(p: Prov): Option<ConfigId> { match p case Release(_, _, _) => None case ConfigProv(cfg, _, _, _, _) => Some(cfg.id) }

  /** The verified container digests of a config-profile result. */
  function ContainersOf(p: Prov): seq<bytes> { match p case Release(_, _, _) => [] case ConfigProv(_, _, containers, _, _) => containers }

  /** 5.5: the expected SEV-SNP state of a profile (AssembleSev or AssembleSevConfig). */
  function ExpectedSevOf(p: Prov, q: Quote, policy: Policy, rd: bytes): Chk<Expected>
  {
    match p
    case Release(code, platform, _) => AssembleSev(platform.endorsements, q, code.values, policy.pinnedLaunch, policy.pinnedTdx, rd)
    case ConfigProv(cfg, runtime, _, platform, _) => AssembleSevConfig(platform.endorsements, q, runtime.launch, cfg.id.digest, policy.pinnedLaunch, policy.pinnedTdx, rd)
  }

  /** 5.5: the expected TDX state of a profile (AssembleTdx or AssembleTdxConfig). */
  function ExpectedTdxOf(p: Prov, t: TdxAuth, policy: Policy, rd: bytes): Chk<ExpectedTdx>
    requires p.ConfigProv? ==> |p.runtime.tdx| == 5
  {
    match p
    case Release(code, platform, _) => AssembleTdx(platform.endorsements, t, code.values, policy.pinnedLaunch, policy.pinnedTdx, rd)
    case ConfigProv(cfg, runtime, _, platform, _) => AssembleTdxConfig(platform.endorsements, t, runtime.tdx, cfg.id.digest, policy.pinnedLaunch, policy.pinnedTdx, rd)
  }

  /** 5.5.5, 5.8.1: the SEV-SNP code measurement of a profile. */
  function CodeRegsSev(p: Prov): seq<bytes> { match p case Release(code, _, _) => [code.values.launch] case ConfigProv(_, runtime, _, _, _) => [runtime.launch] }

  /** 5.5.5, 5.8.1: the TDX code measurement of a profile, an unfixed register empty. */
  function CodeRegsTdx(p: Prov): seq<bytes> { match p case Release(code, _, _) => [[], [], code.values.rtmr1, code.values.rtmr2, []] case ConfigProv(_, runtime, _, _, _) => runtime.tdx }

  /** 5.5.5: the code measurement of a profile on the document's platform. */
  function CodeRegsOf(doc: Doc, p: Prov): seq<bytes> { if doc.cpuFormat == SevFormat then CodeRegsSev(p) else CodeRegsTdx(p) }

  /** The SEV-SNP case of Proves: the report under a VCEK chaining to the product's ARK, REPORT_DATA equal to the nonce binding, the measurement equal to the report's and the release's. */
  ghost predicate SevCase(c: Crypto, doc: Doc, trust: Trust, policy: Policy, now: int, rd: bytes, prov: Prov, out: Outcome)
    requires |prov.witnessed| > 0
    reads c
  {
    exists q, exp ::
      && SevProven(c, doc, trust, now, q)
      && ExpectedSevOf(prov, q, policy, rd) == Ok(exp)
      && ValidateSev(q, exp).Ok?
      && q.report.reportData == rd
      && out.enclaveMeasurement == [q.report.measurement] && out.expectedMeasurement == [exp.launch] && out.codeMeasurement == CodeRegsSev(prov)
      && out.platform == "sev-snp" && out.expiry == Min(FreshnessDeadline(prov, MaxAgeOf(policy)), q.deadline)
  }

  /** The TDX case of Proves: the quote signature under an attestation key endorsed by a QE report signed under a PCK leaf that chains to the trusted Intel root, REPORTDATA equal to the nonce binding, the five registers equal to the quote's and the policy's (RTMR1 and RTMR2 the release's). */
  ghost predicate TdxCase(c: Crypto, doc: Doc, trust: Trust, policy: Policy, now: int, rd: bytes, prov: Prov, out: Outcome)
    requires |prov.witnessed| > 0 && (prov.ConfigProv? ==> |prov.runtime.tdx| == 5)
    reads c
  {
    exists t, exp ::
      && TdxProven(c, doc, trust, now, t)
      && ExpectedTdxOf(prov, t, policy, rd) == Ok(exp)
      && ValidateTdx(t, exp).Ok?
      && t.quote.body.reportData == rd
      && out.enclaveMeasurement == Registers(t.quote) && out.expectedMeasurement == exp.registers && out.codeMeasurement == CodeRegsTdx(prov)
      && out.platform == "tdx" && out.expiry == Min(FreshnessDeadline(prov, MaxAgeOf(policy)), t.deadline)
  }

  /** The SEV-SNP case from its witnesses. */
  lemma SevCaseFrom(c: Crypto, doc: Doc, trust: Trust, policy: Policy, now: int, rd: bytes, prov: Prov, out: Outcome, q: Quote, exp: Expected)
    requires |prov.witnessed| > 0
    requires SevProven(c, doc, trust, now, q) && ExpectedSevOf(prov, q, policy, rd) == Ok(exp) && ValidateSev(q, exp).Ok? && q.report.reportData == rd
    requires out.enclaveMeasurement == [q.report.measurement] && out.expectedMeasurement == [exp.launch] && out.codeMeasurement == CodeRegsSev(prov)
    requires out.platform == "sev-snp" && out.expiry == Min(FreshnessDeadline(prov, MaxAgeOf(policy)), q.deadline)
    ensures SevCase(c, doc, trust, policy, now, rd, prov, out)
  {}

  /** The TDX case from its witnesses. */
  lemma TdxCaseFrom(c: Crypto, doc: Doc, trust: Trust, policy: Policy, now: int, rd: bytes, prov: Prov, out: Outcome, t: TdxAuth, exp: ExpectedTdx)
    requires |prov.witnessed| > 0 && (prov.ConfigProv? ==> |prov.runtime.tdx| == 5)
    requires TdxProven(c, doc, trust, now, t) && ExpectedTdxOf(prov, t, policy, rd) == Ok(exp) && ValidateTdx(t, exp).Ok? && t.quote.body.reportData == rd
    requires out.enclaveMeasurement == Registers(t.quote) && out.expectedMeasurement == exp.registers && out.codeMeasurement == CodeRegsTdx(prov)
    requires out.platform == "tdx" && out.expiry == Min(FreshnessDeadline(prov, MaxAgeOf(policy)), t.deadline)
    ensures TdxCase(c, doc, trust, policy, now, rd, prov, out)
  {}

  /** What a Success proves (7.1.1): a strict envelope bound to the nonce, every endorsement through the Sigstore core, the quote layer of the document's platform (SevCase or TdxCase), the measurement equal to the quote's and the expected one, and the channel keys the document endorsed. */
  ghost predicate Proves(c: Crypto, document: bytes, nonce: bytes, trust: Trust, policy: Policy, now: int, out: Outcome)
    reads c
  {
    && |nonce| == 32 && CheckInputs(Some(nonce), policy, trust).Ok?
    && ParseDocument(document).Ok?
    && var doc := ParseDocument(document).value;
    && (exists env, prov ::
          && EnvelopeBound(c, doc, Some(nonce), env) && env.reportData.Some?
          && ProvenancePassed(c, doc, policy, trust, now, prov)
          && |prov.witnessed| > 0 && (prov.ConfigProv? ==> |prov.runtime.tdx| == 5)
          && out.code == ArtifactOf(prov) && out.config == ConfigOf(prov) && out.containers == ContainersOf(prov) && out.platformArtifact == prov.platform.artifact
          && (SevCase(c, doc, trust, policy, now, env.reportData.value, prov, out) || TdxCase(c, doc, trust, policy, now, env.reportData.value, prov, out)))
    && out.enclaveMeasurement == out.expectedMeasurement
    && TlsKey(doc.items) == Some(out.tlsKey) && HpkeKey(doc.items) == Some(out.hpkeKey)
    && out.items == doc.items && out.now == now
  }

  /** 5.8.5: every partial fact equals what its layer returned for the document (the envelope's format and key fingerprints, the provenance's artifacts and code measurement, the quote's registers, the assembled expected measurement). */
  ghost predicate PartialSound(c: Crypto, document: bytes, nonce: bytes, trust: Trust, policy: Policy, now: int, p: Partial)
    reads c
  {
    && (p.cpuFormat.Some? ==> ParseDocument(document).Ok? && p.cpuFormat.value == ParseDocument(document).value.cpuFormat)
    && (p.tlsKey.Some? ==> ParseDocument(document).Ok? && TlsKey(ParseDocument(document).value.items) == p.tlsKey)
    && (p.hpkeKeyFp.Some? ==> ParseDocument(document).Ok? && HpkeKey(ParseDocument(document).value.items).Some? && p.hpkeKeyFp.value == c.Sha256Of(HpkeKey(ParseDocument(document).value.items).value))
    && (p.code.Some? ==> ParseDocument(document).Ok? && var doc := ParseDocument(document).value;
          exists prov :: ProvenancePassed(c, doc, policy, trust, now, prov) && p.code.value == ArtifactOf(prov) && p.config == ConfigOf(prov)
                         && p.platformArtifact == Some(prov.platform.artifact) && p.codeMeasurement == Some(CodeRegsOf(doc, prov)))
    && (p.enclaveMeasurement.Some? ==> ParseDocument(document).Ok? && var doc := ParseDocument(document).value;
          (exists q :: SevProven(c, doc, trust, now, q) && p.enclaveMeasurement.value == [q.report.measurement])
          || (exists t :: TdxProven(c, doc, trust, now, t) && p.enclaveMeasurement.value == Registers(t.quote)))
    && (p.expectedMeasurement.Some? ==> ParseDocument(document).Ok? && var doc := ParseDocument(document).value;
          ExpectedSevWitness(c, doc, nonce, trust, policy, now, p.expectedMeasurement.value) || ExpectedTdxWitness(c, doc, nonce, trust, policy, now, p.expectedMeasurement.value))
  }

  /** 5.8.5: `regs` is the SEV-SNP expected measurement assembled (5.5) from the bound envelope, a passed provenance and an authenticated report. */
  opaque ghost predicate ExpectedSevWitness(c: Crypto, doc: Doc, nonce: bytes, trust: Trust, policy: Policy, now: int, regs: seq<bytes>)
    reads c
  {
    exists env, prov, q, exp :: EnvelopeBound(c, doc, Some(nonce), env) && env.reportData.Some? && ProvenancePassed(c, doc, policy, trust, now, prov)
                                && SevProven(c, doc, trust, now, q) && ExpectedSevOf(prov, q, policy, env.reportData.value) == Ok(exp) && regs == [exp.launch]
  }

  /** The config profile's runtime carries the five TDX registers (5.2.30). */
  ghost predicate RuntimeRegs(p: Prov) { p.ConfigProv? ==> |p.runtime.tdx| == 5 }

  /** 5.8.5: `regs` is the TDX expected measurement assembled (5.5) from the bound envelope, a passed provenance and an authenticated quote. */
  opaque ghost predicate ExpectedTdxWitness(c: Crypto, doc: Doc, nonce: bytes, trust: Trust, policy: Policy, now: int, regs: seq<bytes>)
    reads c
  {
    exists env, prov, t, exp :: EnvelopeBound(c, doc, Some(nonce), env) && env.reportData.Some? && ProvenancePassed(c, doc, policy, trust, now, prov)
                                && TdxProven(c, doc, trust, now, t) && RuntimeRegs(prov)
                                && ExpectedTdxOf(prov, t, policy, env.reportData.value) == Ok(exp) && regs == exp.registers
  }

  /** The SEV-SNP witness from its parts. */
  lemma ExpectedSevWitnessFrom(c: Crypto, doc: Doc, nonce: bytes, trust: Trust, policy: Policy, now: int, env: Env, prov: Prov, q: Quote, exp: Expected)
    requires EnvelopeBound(c, doc, Some(nonce), env) && env.reportData.Some? && ProvenancePassed(c, doc, policy, trust, now, prov)
    requires SevProven(c, doc, trust, now, q) && ExpectedSevOf(prov, q, policy, env.reportData.value) == Ok(exp)
    ensures ExpectedSevWitness(c, doc, nonce, trust, policy, now, [exp.launch])
  {
    reveal ExpectedSevWitness();
  }

  /** The TDX witness from its parts. */
  lemma ExpectedTdxWitnessFrom(c: Crypto, doc: Doc, nonce: bytes, trust: Trust, policy: Policy, now: int, env: Env, prov: Prov, t: TdxAuth, exp: ExpectedTdx)
    requires EnvelopeBound(c, doc, Some(nonce), env) && env.reportData.Some? && ProvenancePassed(c, doc, policy, trust, now, prov)
    requires TdxProven(c, doc, trust, now, t) && RuntimeRegs(prov) && ExpectedTdxOf(prov, t, policy, env.reportData.value) == Ok(exp)
    ensures ExpectedTdxWitness(c, doc, nonce, trust, policy, now, exp.registers)
  {
    reveal ExpectedTdxWitness();
    assert EnvelopeBound(c, doc, Some(nonce), env) && env.reportData.Some? && ProvenancePassed(c, doc, policy, trust, now, prov)
           && TdxProven(c, doc, trust, now, t) && RuntimeRegs(prov) && ExpectedTdxOf(prov, t, policy, env.reportData.value) == Ok(exp) && exp.registers == exp.registers;
  }

  /** 5.0.1: the whole procedure, usage errors first, then the four layers, the binding and the result; a rejection carries the facts of the layers that passed (5.8.5). */
  method {:isolate_assertions} Verify(c: Crypto, document: bytes, nonce: bytes, trust: Trust, policy: Policy, now: int) returns (r: Result<Outcome, Rejection>)
    ensures r.Success? ==> Proves(c, document, nonce, trust, policy, now, r.value)
    ensures r.Failure? ==> PartialSound(c, document, nonce, trust, policy, now, r.error.partial)
  {
    var inputs := CheckInputs(Some(nonce), policy, trust);
    if inputs.Err? { return Failure(Rejection(inputs.fault, NoFacts)); }
    // 5.1
    var envR := CheckEnvelope(c, document, Some(nonce));
    if envR.Err? { return Failure(Rejection(envR.fault, NoFacts)); }
    var env := envR.value;
    var doc := env.doc;
    var tls, hpkeFp := TlsKey(doc.items), None;
    if HpkeKey(doc.items).Some? { var h := c.Sha256(HpkeKey(doc.items).value); hpkeFp := Some(h); }
    var p := NoFacts.(cpuFormat := Some(doc.cpuFormat), tlsKey := tls, hpkeKeyFp := hpkeFp);
    assert PartialSound(c, document, nonce, trust, policy, now, p);
    // 5.2 with 5.7
    var provR := AuthenticateProvenance(c, doc, policy, trust, now);
    if provR.Err? { return Failure(Rejection(provR.fault, p)); }
    var prov := provR.value;
    p := p.(code := Some(ArtifactOf(prov)), config := ConfigOf(prov), platformArtifact := Some(prov.platform.artifact), codeMeasurement := Some(CodeRegsOf(doc, prov)));
    assert PartialSound(c, document, nonce, trust, policy, now, p);
    // 5.3 or 5.4, then 5.5
    var enclave: seq<bytes>, expected: seq<bytes>, platform: string, deadline: int;
    ghost var qg: Option<Quote> := None;
    ghost var sevExp: Option<Expected> := None;
    ghost var tg: Option<TdxAuth> := None;
    ghost var tdxExp: Option<ExpectedTdx> := None;
    if doc.cpuFormat == SevFormat {
      var qR := AuthenticateSev(c, doc, trust, now);
      if qR.Err? { return Failure(Rejection(qR.fault, p)); }
      var q := qR.value;
      p := p.(enclaveMeasurement := Some([q.report.measurement]));
      assert PartialSound(c, document, nonce, trust, policy, now, p);
      var expR := ExpectedSevOf(prov, q, policy, env.reportData.value);
      if expR.Err? { return Failure(Rejection(expR.fault, p)); }
      p := p.(expectedMeasurement := Some([expR.value.launch]));
      ExpectedSevWitnessFrom(c, doc, nonce, trust, policy, now, env, prov, q, expR.value);
      assert PartialSound(c, document, nonce, trust, policy, now, p);
      var valR := ValidateSev(q, expR.value);
      if valR.Err? { return Failure(Rejection(valR.fault, p)); }
      enclave, expected, platform, deadline := [q.report.measurement], [expR.value.launch], "sev-snp", q.deadline;
      qg, sevExp := Some(q), Some(expR.value);
    } else {
      if doc.cpuFormat != TdxFormat { return Failure(Rejection(VerFault(Internal, "cpu_evidence.format: not a known platform", None), p)); }
      var tR := AuthenticateTdx(c, doc, trust, now);
      if tR.Err? { return Failure(Rejection(tR.fault, p)); }
      var t := tR.value;
      p := p.(enclaveMeasurement := Some(Registers(t.quote)));
      assert PartialSound(c, document, nonce, trust, policy, now, p);
      var expR := ExpectedTdxOf(prov, t, policy, env.reportData.value);
      if expR.Err? { return Failure(Rejection(expR.fault, p)); }
      p := p.(expectedMeasurement := Some(expR.value.registers));
      ExpectedTdxWitnessFrom(c, doc, nonce, trust, policy, now, env, prov, t, expR.value);
      assert PartialSound(c, document, nonce, trust, policy, now, p);
      var valR := ValidateTdx(t, expR.value);
      if valR.Err? { return Failure(Rejection(valR.fault, p)); }
      enclave, expected, platform, deadline := Registers(t.quote), expR.value.registers, "tdx", t.deadline;
      tg, tdxExp := Some(t), Some(expR.value);
    }
    // 5.6
    var keysR := BindChannel(doc.items);
    if keysR.Err? { return Failure(Rejection(keysR.fault, p)); }
    var (tlsKey, hpkeKey) := keysR.value;
    // 5.7.5, 5.8
    var expiry := Min(FreshnessDeadline(prov, MaxAgeOf(policy)), deadline);
    var out := Outcome(platform, enclave, expected, CodeRegsOf(doc, prov), doc.items, tlsKey, hpkeKey, expiry, now, ArtifactOf(prov), ConfigOf(prov), ContainersOf(prov), prov.platform.artifact);
    if doc.cpuFormat == SevFormat { SevCaseFrom(c, doc, trust, policy, now, env.reportData.value, prov, out, qg.value, sevExp.value); }
    else { TdxCaseFrom(c, doc, trust, policy, now, env.reportData.value, prov, out, tg.value, tdxExp.value); }
    assert SevCase(c, doc, trust, policy, now, env.reportData.value, prov, out) || TdxCase(c, doc, trust, policy, now, env.reportData.value, prov, out);
    assert Proves(c, document, nonce, trust, policy, now, out);
    return Success(out);
  }

  // ---------------------------------------------------------------------------
  // SPEC 3.9: the API inputs and outputs. The policy and the trust material
  // as JSON in the shape of conformance/schema/verifier-fixture.schema.json
  // (`inputs.trust` with the anchors inline; the policy members below), read
  // with the strict reader (a member outside the shape is INVALID_INPUT
  // naming it); the outcome as JSON; the conformance stage runner.

  /** 3.9.1: the TDX pin members, in register order (3.6.3). */
  const TdxPinMembers := ["pinned_mrtd", "pinned_rtmr0", "pinned_rtmr1", "pinned_rtmr2", "pinned_rtmr3"]
  const PolicyMembers := ["repo", "project", "tag", "digest", "max_age", "pinned_launch", "registry_ids"] + TdxPinMembers
  const TrustMembers := ["amd", "intel", "sigstore", "tinfoil"]
  const TinfoilMembers := ["config_keys_pem", "freshness_keys_pem", "registry_roots_pem"]

  function StrOf(v: Value, what: string): (r: Chk<string>)
    ensures r.Err? ==> r.fault.code == InvalidInput
    ensures r.Ok? ==> v == JString(r.value)
  {
    match v { case JString(s) => Ok(s) case _ => Fail(InvalidInput, what + ": not a string") }
  }

  /** The four pin members are strings when present. */
  predicate PinMembers(ms: Members)
  {
    Has(ms, "repo") != Has(ms, "project") && forall n <- ["repo", "project", "tag", "digest"] :: OptStr(ms, n, InvalidInput).Ok?
  }

  /** 3.9.1: the pin text of the policy members: `repo` or `project`, then `@tag`, then `@sha256:digest`. */
  function PinText(ms: Members): string
    requires PinMembers(ms)
  {
    var m := (n: string) requires OptStr(ms, n, InvalidInput).Ok? => OptStr(ms, n, InvalidInput).value;
    m(if Has(ms, "repo") then "repo" else "project").value
    + (if m("tag").Some? then "@" + m("tag").value else "")
    + (if m("digest").Some? then "@sha256:" + m("digest").value else "")
  }

  /** 3.9.1: the policy object. */
  function ParsePolicyJson(json: bytes): (r: Chk<Policy>)
    ensures r.Err? ==> r.fault.code == InvalidInput
    ensures r.Ok? ==> ParseObj(json, InvalidInput, "policy").Ok?
    ensures r.Ok? ==> var ms := ParseObj(json, InvalidInput, "policy").value;
                      && OnlyMembers(ms, PolicyMembers)
                      && PinMembers(ms)
                      && r.value.pin.project == Has(ms, "project")
                      && ParsePinOf(PinText(ms), Has(ms, "project")) == Ok(r.value.pin)
                      && OptIntIn(ms, "max_age", 0, MaxInt64, InvalidInput).Ok?
                      && r.value.maxAge == (if Has(ms, "max_age") then OptIntIn(ms, "max_age", 0, MaxInt64, InvalidInput).value.value else 0)
                      && (r.value.pinnedLaunch.Some? <==> Has(ms, "pinned_launch"))
                      && (r.value.pinnedLaunch.Some? ==> Sigstore.HexOf(ms, "pinned_launch", Sigstore.InvalidPolicy).Ok? && Sigstore.HexOf(ms, "pinned_launch", Sigstore.InvalidPolicy).value == r.value.pinnedLaunch)
                      && |r.value.pinnedTdx| == 5
                      && (forall i :: 0 <= i < 5 ==> Sigstore.HexOf(ms, TdxPinMembers[i], Sigstore.InvalidPolicy) == Sigstore.Ok(r.value.pinnedTdx[i]) && (r.value.pinnedTdx[i].Some? <==> Has(ms, TdxPinMembers[i])))
                      && (|r.value.registryIds| > 0 ==> Has(ms, "registry_ids"))
                      && Arr(ms, "registry_ids", InvalidInput).Ok? && |Arr(ms, "registry_ids", InvalidInput).value| == |r.value.registryIds|
                      && forall i :: 0 <= i < |r.value.registryIds| ==> Arr(ms, "registry_ids", InvalidInput).value[i] == JString(r.value.registryIds[i])
  {
    var ms :- ParseObj(json, InvalidInput, "policy");
    var _ :- Closed(ms, PolicyMembers, "policy", InvalidInput);
    var repo :- OptStr(ms, "repo", InvalidInput);
    var project :- OptStr(ms, "project", InvalidInput);
    var tag :- OptStr(ms, "tag", InvalidInput);
    var digest :- OptStr(ms, "digest", InvalidInput);
    var maxAge :- OptIntIn(ms, "max_age", 0, MaxInt64, InvalidInput);
    var launch :- Lift(Sigstore.HexOf(ms, "pinned_launch", Sigstore.InvalidPolicy), InvalidInput);
    var tdx :- Collect(seq(5, i requires 0 <= i < 5 => Lift(Sigstore.HexOf(ms, TdxPinMembers[i], Sigstore.InvalidPolicy), InvalidInput)));
    var idsV :- Arr(ms, "registry_ids", InvalidInput);
    var ids :- Collect(seq(|idsV|, i requires 0 <= i < |idsV| => StrOf(idsV[i], "registry_ids")));
    if repo.Some? == project.Some? then Fail(InvalidInput, "policy: exactly one of repo and project")
    else
      assert PinMembers(ms);
      var pin :- ParsePinOf(PinText(ms), project.Some?);
      Ok(Policy(pin, if maxAge.Some? then maxAge.value else 0, launch, tdx, ids))
  }

  const MaxInt64: int := 0x7FFF_FFFF_FFFF_FFFF

  /** 3.9.2: one AMD chain `{ ask_pem, ark_pem }` as the KDS cert_chain text, ASK then ARK. */
  function ChainOf(v: Value): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == InvalidInput
    ensures r.Ok? ==> v.JObject? && OnlyMembers(v.members, ["ask_pem", "ark_pem"]) && Str(v.members, "ask_pem", InvalidInput).Ok? && Str(v.members, "ark_pem", InvalidInput).Ok?
                      && r.value == AsciiBytes(Str(v.members, "ask_pem", InvalidInput).value + "\n" + Str(v.members, "ark_pem", InvalidInput).value + "\n")
  {
    match v {
      case JObject(ms) =>
        var _ :- Closed(ms, ["ask_pem", "ark_pem"], "amd", InvalidInput);
        var ask :- Str(ms, "ask_pem", InvalidInput);
        var ark :- Str(ms, "ark_pem", InvalidInput);
        Ok(AsciiBytes(ask + "\n" + ark + "\n"))
      case _ => Fail(InvalidInput, "amd: not an object")
    }
  }

  /** The non-blank lines of a PEM text, each trimmed; compiled as one pass into an array. */
  function PemLines(ls: seq<string>): seq<string>
  {
    if |ls| == 0 then [] else (var l := Sigstore.TrimWs(ls[0]); (if l == "" then [] else [l]) + PemLines(ls[1..]))
  }
  by method {
    var out := new string[0](_ => "");
    var n, k := 0, 0;
    assert out[..0] == [];
    while k < |ls|
      invariant k <= |ls| && fresh(out) && n <= out.Length && PemLines(ls) == out[..n] + PemLines(ls[k..])
      decreases |ls| - k
    {
      var l := Sigstore.TrimWs(ls[k]);
      assert ls[k..][1..] == ls[k + 1..];
      if l != "" {
        ghost var pre := out[..n];
        out := Append(out, n, l);
        assert out[..n + 1] == pre + [l];
        n := n + 1;
      }
      k := k + 1;
    }
    assert ls[k..] == [];
    return out[..n];
  }

  /** 3.9.2: a `PUBLIC KEY` PEM block as its DER: the two labels around base64 lines, nothing else. */
  function PemKey(s: string): Option<bytes>
  {
    var ls := PemLines(Sigstore.Lines(s));
    if |ls| < 3 || ls[0] != "-----BEGIN PUBLIC KEY-----" || ls[|ls| - 1] != "-----END PUBLIC KEY-----" then None
    else Base64.DecodeStrict(Jcs.Concat(ls[1..|ls| - 1]))
  }

  function PemKeyOf(v: Value, what: string): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == InvalidInput
    ensures r.Ok? ==> v.JString? && PemKey(v.s) == Some(r.value)
  {
    match v {
      case JString(s) => (match PemKey(s) { case Some(der) => Ok(der) case None => Fail(InvalidInput, what + ": not a PEM public key") })
      case _ => Fail(InvalidInput, what + ": not a string")
    }
  }

  function PemKeys(ms: Members, name: string): (r: Chk<seq<bytes>>)
    ensures r.Err? ==> r.fault.code == InvalidInput
    ensures r.Ok? ==> ReqArr(ms, name, InvalidInput).Ok? && |ReqArr(ms, name, InvalidInput).value| == |r.value|
                      && forall i :: 0 <= i < |r.value| ==> PemKeyOf(ReqArr(ms, name, InvalidInput).value[i], name) == Ok(r.value[i])
  {
    var vs :- ReqArr(ms, name, InvalidInput);
    Collect(seq(|vs|, i requires 0 <= i < |vs| => PemKeyOf(vs[i], name)))
  }

  /** 3.9.2: the Tinfoil key sets of 3.6.6, each PEM public key as its SPKI DER. */
  function TinfoilKeysOf(ms: Members): (r: Chk<(seq<bytes>, seq<bytes>, seq<bytes>)>)
    ensures r.Err? ==> r.fault.code == InvalidInput
    ensures r.Ok? ==> OnlyMembers(ms, TinfoilMembers) && PemKeys(ms, "config_keys_pem") == Ok(r.value.0) && PemKeys(ms, "freshness_keys_pem") == Ok(r.value.1) && PemKeys(ms, "registry_roots_pem") == Ok(r.value.2)
  {
    var _ :- Closed(ms, TinfoilMembers, "tinfoil", InvalidInput);
    var c :- PemKeys(ms, "config_keys_pem");
    var f :- PemKeys(ms, "freshness_keys_pem");
    var rr :- PemKeys(ms, "registry_roots_pem");
    Ok((c, f, rr))
  }

  /** 3.9.2: the trust object; an absent anchor is empty (the Tinfoil keys: the signing key of 4.4.1). */
  function ParseTrustJson(json: bytes): (r: Chk<Trust>)
    ensures r.Err? ==> r.fault.code == InvalidInput
    ensures r.Ok? ==> ParseObj(json, InvalidInput, "trust").Ok?
    ensures r.Ok? ==> var ms := ParseObj(json, InvalidInput, "trust").value;
                      && OnlyMembers(ms, TrustMembers)
                      && Arr(ms, "amd", InvalidInput).Ok? && |Arr(ms, "amd", InvalidInput).value| == |r.value.amdChains|
                      && (forall i :: 0 <= i < |r.value.amdChains| ==> ChainOf(Arr(ms, "amd", InvalidInput).value[i]) == Ok(r.value.amdChains[i]))
                      && (Has(ms, "intel") ==> Member(ms, "intel").value.JObject? && OnlyMembers(Member(ms, "intel").value.members, ["root_pem"]) && Str(Member(ms, "intel").value.members, "root_pem", InvalidInput).Ok? && r.value.intelRootPem == AsciiBytes(Str(Member(ms, "intel").value.members, "root_pem", InvalidInput).value))
                      && (!Has(ms, "intel") ==> r.value.intelRootPem == [])
                      && (Has(ms, "sigstore") ==> Member(ms, "sigstore").value.JObject? && OnlyMembers(Member(ms, "sigstore").value.members, ["trusted_root_json"]) && B64(Member(ms, "sigstore").value.members, "trusted_root_json", InvalidInput) == Ok(r.value.sigstoreRoot))
                      && (!Has(ms, "sigstore") ==> r.value.sigstoreRoot == [])
                      && (Has(ms, "tinfoil") ==> Member(ms, "tinfoil").value.JObject? && TinfoilKeysOf(Member(ms, "tinfoil").value.members) == Ok((r.value.configKeys, r.value.freshnessKeys, r.value.registryRoots)))
                      && (!Has(ms, "tinfoil") ==> r.value.configKeys == DefaultKeys && r.value.freshnessKeys == DefaultKeys && r.value.registryRoots == DefaultKeys)
  {
    var ms :- ParseObj(json, InvalidInput, "trust");
    var _ :- Closed(ms, TrustMembers, "trust", InvalidInput);
    var amd :- Arr(ms, "amd", InvalidInput);
    var chains :- Collect(seq(|amd|, i requires 0 <= i < |amd| => ChainOf(amd[i])));
    var intel :- OptObj(ms, "intel", InvalidInput);
    var intelPem :- (if intel.Some? then (var _ :- Closed(intel.value, ["root_pem"], "intel", InvalidInput); Str(intel.value, "root_pem", InvalidInput)) else Ok(""));
    var sig :- OptObj(ms, "sigstore", InvalidInput);
    var root :- (if sig.Some? then (var _ :- Closed(sig.value, ["trusted_root_json"], "sigstore", InvalidInput); B64(sig.value, "trusted_root_json", InvalidInput)) else Ok([]));
    var tinfoil :- OptObj(ms, "tinfoil", InvalidInput);
    var keys :- (if tinfoil.Some? then TinfoilKeysOf(tinfoil.value) else Ok((DefaultKeys, DefaultKeys, DefaultKeys)));
    Ok(Trust(root, chains, AsciiBytes(intelPem), keys.0, keys.1, keys.2))
  }

  /** 3.9.1, 3.9.2: Verify with the policy and the trust material as JSON; the policy is read first (3.6.7). */
  method VerifyJson(c: Crypto, document: bytes, nonce: bytes, trustJson: bytes, policyJson: bytes, now: int) returns (r: Result<Outcome, Rejection>)
    ensures r.Success? ==> ParsePolicyJson(policyJson).Ok? && ParseTrustJson(trustJson).Ok?
                           && Proves(c, document, nonce, ParseTrustJson(trustJson).value, ParsePolicyJson(policyJson).value, now, r.value)
    ensures r.Failure? && ParsePolicyJson(policyJson).Ok? && ParseTrustJson(trustJson).Ok?
            ==> PartialSound(c, document, nonce, ParseTrustJson(trustJson).value, ParsePolicyJson(policyJson).value, now, r.error.partial)
    ensures ParsePolicyJson(policyJson).Err? ==> r.Failure? && r.error == Rejection(ParsePolicyJson(policyJson).fault, NoFacts)
    ensures ParsePolicyJson(policyJson).Ok? && ParseTrustJson(trustJson).Err? ==> r.Failure? && r.error == Rejection(ParseTrustJson(trustJson).fault, NoFacts)
  {
    var p := ParsePolicyJson(policyJson);
    if p.Err? { return Failure(Rejection(p.fault, NoFacts)); }
    var t := ParseTrustJson(trustJson);
    if t.Err? { return Failure(Rejection(t.fault, NoFacts)); }
    r := Verify(c, document, nonce, t.value, p.value, now);
  }

  // 3.9.3: the outcome as JSON, every string quoted as JCS does, bytes as lowercase hex.

  function Hexes(xs: seq<bytes>): string { Sigstore.JsonHexes(xs) }

  function ItemJson(i: Item): string { "{\"id\":" + Jcs.Quote(i.id) + ",\"format\":" + Jcs.Quote(i.format) + ",\"data\":" + Jcs.Quote(i.data) + "}" }

  function ConfigJson(c: ConfigId): string
  {
    "{\"name\":" + Jcs.Quote(c.name) + ",\"digest\":" + Jcs.Quote(EncodeHex(c.digest)) + ",\"endorsement_ref\":" + Jcs.Quote(c.endorsementRef)
    + ",\"signing_key_hint\":" + Jcs.Quote(c.signingKeyHint) + ",\"registry_id\":" + Jcs.Quote(c.registryId) + ",\"approval_time\":" + Sigstore.IntText(c.approvalTime) + "}"
  }

  function ArtifactJson(a: Artifact): string
  {
    "{\"repo\":" + Jcs.Quote(a.repo) + ",\"tag\":" + Jcs.Quote(a.tag) + ",\"commit\":" + Jcs.Quote(a.commit) + ",\"subject_name\":" + Jcs.Quote(a.subjectName) + ",\"digest\":" + Jcs.Quote(EncodeHex(a.digest)) + "}"
  }

  /** 3.9.3: `{ platform, enclave_measurement, expected_measurement, code_measurement, items, tls_key, hpke_key, expiry, now, code, config, containers, platform_artifact }`. */
  function OutcomeJson(o: Outcome): string
  {
    "{\"platform\":" + Jcs.Quote(o.platform)
    + ",\"enclave_measurement\":" + Hexes(o.enclaveMeasurement) + ",\"expected_measurement\":" + Hexes(o.expectedMeasurement) + ",\"code_measurement\":" + Hexes(o.codeMeasurement)
    + ",\"items\":[" + Jcs.Join(seq(|o.items|, i requires 0 <= i < |o.items| => ItemJson(o.items[i])), ",") + "]"
    + ",\"tls_key\":" + Jcs.Quote(EncodeHex(o.tlsKey)) + ",\"hpke_key\":" + Jcs.Quote(EncodeHex(o.hpkeKey))
    + ",\"expiry\":" + Sigstore.IntText(o.expiry) + ",\"now\":" + Sigstore.IntText(o.now)
    + ",\"code\":" + ArtifactJson(o.code)
    + ",\"config\":" + (if o.config.Some? then ConfigJson(o.config.value) else "null")
    + ",\"containers\":" + Hexes(o.containers)
    + ",\"platform_artifact\":" + ArtifactJson(o.platformArtifact) + "}"
  }

  /** A value's JSON, or `null`. */
  function OrNull<T>(o: Option<T>, json: T -> string): string { match o case Some(v) => json(v) case None => "null" }

  /** 3.9.4: `{ cpu_format, code, config, platform_artifact, code_measurement, enclave_measurement, expected_measurement, tls_key, hpke_key_fp }`, each `null` until its layer passed. */
  function PartialJson(p: Partial): string
  {
    "{\"cpu_format\":" + OrNull(p.cpuFormat, Jcs.Quote)
    + ",\"code\":" + OrNull(p.code, ArtifactJson) + ",\"config\":" + OrNull(p.config, ConfigJson) + ",\"platform_artifact\":" + OrNull(p.platformArtifact, ArtifactJson)
    + ",\"code_measurement\":" + OrNull(p.codeMeasurement, Hexes) + ",\"enclave_measurement\":" + OrNull(p.enclaveMeasurement, Hexes) + ",\"expected_measurement\":" + OrNull(p.expectedMeasurement, Hexes)
    + ",\"tls_key\":" + OrNull(p.tlsKey, (b: bytes) => Jcs.Quote(EncodeHex(b))) + ",\"hpke_key_fp\":" + OrNull(p.hpkeKeyFp, (b: bytes) => Jcs.Quote(EncodeHex(b))) + "}"
  }

  // ---------------------------------------------------------------------------
  // The conformance stage runner (docs/conformance.md, the verifier family):
  // one tinfoil-conformance stage over the core, for the harness.

  /** Registers as comma-separated lowercase hex, an unfixed one empty. */
  function Regs(rs: seq<bytes>): string { Jcs.Join(seq(|rs|, i requires 0 <= i < |rs| => EncodeHex(rs[i])), ",") }

  /** The verified facts of a result as `name=value;...`. */
  function Facts(o: Outcome): string
  {
    "code_digest=" + EncodeHex(o.code.digest) + ";code_measurement=" + Regs(o.codeMeasurement) + ";enclave_measurement=" + Regs(o.enclaveMeasurement)
    + ";tls_public_key_fp=" + EncodeHex(o.tlsKey) + ";hpke_public_key=" + EncodeHex(o.hpkeKey)
    + (if o.config.Some? then ";config_digest=" + EncodeHex(o.config.value.digest) + ";config_name=" + o.config.value.name + ";registry_id=" + o.config.value.registryId
                                + ";runtime_tag=" + o.code.tag + ";container_digests=" + Regs(o.containers) else "")
  }

  /** One stage of a fixture: `verify-attestation-v3` is Verify; the block stages run one layer over the envelope. The facts, or the fault. */
  method RunStage(c: Crypto, stage: string, document: bytes, nonce: Option<bytes>, trustJson: bytes, policyJson: bytes, now: int) returns (r: Result<string, VerFault>)
  {
    var pR := ParsePolicyJson(policyJson);
    if pR.Err? { return Failure(pR.fault); }
    var tR := ParseTrustJson(trustJson);
    if tR.Err? { return Failure(tR.fault); }
    var policy, trust := pR.value, tR.value;
    if stage == "verify-attestation-v3" {
      if nonce.None? || |nonce.value| != 32 { return Failure(VerFault(InvalidInput, "nonce: not 32 bytes", None)); }
      var v := Verify(c, document, nonce.value, trust, policy, now);
      match v {
        case Success(o) => return Success(Facts(o));
        case Failure(rj) => return Failure(rj.fault);
      }
    }
    if nonce.Some? && |nonce.value| != 32 { return Failure(VerFault(InvalidInput, "nonce: not 32 bytes", None)); }
    var envR := CheckEnvelope(c, document, nonce);
    if envR.Err? { return Failure(envR.fault); }
    var doc := envR.value.doc;
    if stage == "v3-check-envelope" { return Success("cpu_evidence_format=" + doc.cpuFormat); }
    if stage == "v3-authenticate-provenance" {
      var out := AuthenticateCode(c, doc, policy.pin, trust.sigstoreRoot, None);
      if out.Err? { return Failure(out.fault); }
      var v := out.value.values;
      return Success("code_digest=" + EncodeHex(out.value.artifact.digest) + ";code_measurement=" + Regs([v.launch, v.rtmr1, v.rtmr2]));
    }
    if stage == "v3-assemble-policy" {
      var out := AuthenticatePlatform(c, doc, trust.sigstoreRoot, None);
      if out.Err? { return Failure(out.fault); }
      return Success("");
    }
    if stage == "v3-authenticate-quote" {
      if doc.cpuFormat == SevFormat {
        var q := AuthenticateSev(c, doc, trust, now);
        if q.Err? { return Failure(q.fault); }
        return Success("enclave_measurement=" + EncodeHex(q.value.report.measurement));
      }
      if doc.cpuFormat != TdxFormat { return Failure(VerFault(Internal, "cpu_evidence.format: not a known platform", None)); }
      var t := AuthenticateTdx(c, doc, trust, now);
      if t.Err? { return Failure(t.fault); }
      return Success("enclave_measurement=" + Regs(Registers(t.value.quote)));
    }
    return Failure(VerFault(InvalidInput, "unknown stage " + stage, None));
  }
}
