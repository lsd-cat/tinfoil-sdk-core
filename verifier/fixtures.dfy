// The fixture driver of the verifier core (conformance/tools/verifier_run.py):
// translated to Python by the runner, never into a port. RunStage takes one
// fixture's inputs (conformance/schema/verifier-fixture.schema.json), runs the
// tinfoil-conformance stage it names over the core with the Crypto the runner
// supplies, and reports "ok" or "<CODE>: <detail>" with the verified facts.
include "core.dfy"

module VerifierMain {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Kit.Hex
  import opened Verifier

  /** The outcome text of a result. */
  function Outcome<T>(r: Chk<T>): string { match r case Ok(_) => "ok" case Err(f) => FaultString(f) }

  /** One stage of a fixture: the outcome text and the facts as `name=value;...`. */
  method RunStage(c: Crypto, stage: string, document: bytes, nonce: Option<bytes>, repo: string, trust: Trust, now: int) returns (outcome: string, facts: string)
  {
    facts := "";
    var policy := Policy(Pin(repo, None, None), 0, None);
    if stage == "verify-attestation-v3" {
      if nonce.None? || |nonce.value| != 32 { return "INVALID_INPUT: nonce: not 32 bytes", ""; }
      var r := Verify(c, document, nonce.value, trust, policy, now);
      match r {
        case Success(o) =>
          var m := EncodeHex(o.expectedMeasurement);
          return "ok", "code_digest=" + EncodeHex(o.code.digest) + ";code_measurement=" + m + ";enclave_measurement=" + EncodeHex(o.enclaveMeasurement)
                       + ";tls_public_key_fp=" + EncodeHex(o.tlsKey) + ";hpke_public_key=" + EncodeHex(o.hpkeKey);
        case Failure(f) => return FaultString(f), "";
      }
    }
    if nonce.Some? && |nonce.value| != 32 { return "INVALID_INPUT: nonce: not 32 bytes", ""; }
    var envR := CheckEnvelope(c, document, nonce);
    if envR.Err? { return Outcome(envR), ""; }
    var doc := envR.value.doc;
    if stage == "v3-check-envelope" { return "ok", "cpu_evidence_format=" + doc.cpuFormat; }
    if stage == "v3-authenticate-provenance" {
      var pinR := ParsePin(repo);
      if pinR.Err? { return Outcome(pinR), ""; }
      var r := AuthenticateCode(c, doc, pinR.value, trust.sigstoreRoot);
      if r.Err? { return Outcome(r), ""; }
      var v := r.value.values;
      return "ok", "code_digest=" + EncodeHex(r.value.artifact.digest) + ";code_measurement=" + EncodeHex(v.launch) + "," + EncodeHex(v.rtmr1) + "," + EncodeHex(v.rtmr2);
    }
    if stage == "v3-assemble-policy" {
      var r := AuthenticatePlatform(c, doc, trust.sigstoreRoot);
      return Outcome(r), "";
    }
    if stage == "v3-authenticate-quote" {
      var r: Chk<Quote>;
      if doc.cpuFormat == SevFormat { r := AuthenticateSev(c, doc, trust, now); } else { r := AuthenticateTdx(c, doc, trust, now); }
      if r.Err? { return Outcome(r), ""; }
      return "ok", "enclave_measurement=" + EncodeHex(r.value.report.measurement);
    }
    return "INVALID_INPUT: unknown stage " + stage, "";
  }
}
