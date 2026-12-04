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

  /** Registers as comma-separated lowercase hex, an unfixed one empty. */
  function Regs(rs: seq<bytes>): string { if |rs| == 0 then "" else if |rs| == 1 then EncodeHex(rs[0]) else EncodeHex(rs[0]) + "," + Regs(rs[1..]) }

  /** One stage of a fixture: the outcome text and the facts as `name=value;...`. */
  method RunStage(c: Crypto, stage: string, document: bytes, nonce: Option<bytes>, repo: string, project: bool, registryIds: seq<string>, trust: Trust, now: int) returns (outcome: string, facts: string)
  {
    facts := "";
    var pinR := ParsePinOf(repo, project);
    if pinR.Err? { return Outcome(pinR), ""; }
    var policy := Policy(pinR.value, 0, None, registryIds);
    if stage == "verify-attestation-v3" {
      if nonce.None? || |nonce.value| != 32 { return "INVALID_INPUT: nonce: not 32 bytes", ""; }
      var r := Verify(c, document, nonce.value, trust, policy, now);
      match r {
        case Success(o) =>
          var config := if o.config.Some? then ";config_digest=" + EncodeHex(o.config.value.digest) + ";config_name=" + o.config.value.name + ";registry_id=" + o.config.value.registryId
                                                + ";runtime_tag=" + o.code.tag + ";container_digests=" + Regs(o.containers) else "";
          return "ok", "code_digest=" + EncodeHex(o.code.digest) + ";code_measurement=" + Regs(o.codeMeasurement) + ";enclave_measurement=" + Regs(o.enclaveMeasurement)
                       + ";tls_public_key_fp=" + EncodeHex(o.tlsKey) + ";hpke_public_key=" + EncodeHex(o.hpkeKey) + config;
        case Failure(f) => return FaultString(f), "";
      }
    }
    if nonce.Some? && |nonce.value| != 32 { return "INVALID_INPUT: nonce: not 32 bytes", ""; }
    var envR := CheckEnvelope(c, document, nonce);
    if envR.Err? { return Outcome(envR), ""; }
    var doc := envR.value.doc;
    if stage == "v3-check-envelope" { return "ok", "cpu_evidence_format=" + doc.cpuFormat; }
    if stage == "v3-authenticate-provenance" {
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
      if doc.cpuFormat == SevFormat {
        var r := AuthenticateSev(c, doc, trust, now);
        if r.Err? { return Outcome(r), ""; }
        return "ok", "enclave_measurement=" + EncodeHex(r.value.report.measurement);
      }
      if doc.cpuFormat != TdxFormat { return "INTERNAL: cpu_evidence.format: not a known platform", ""; }
      var t := AuthenticateTdx(c, doc, trust, now);
      if t.Err? { return Outcome(t), ""; }
      return "ok", "enclave_measurement=" + Regs(Registers(t.value.quote));
    }
    return "INVALID_INPUT: unknown stage " + stage, "";
  }
}
