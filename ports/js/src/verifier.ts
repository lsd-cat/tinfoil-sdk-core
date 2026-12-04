// verifier: the Tinfoil attestation verifier (verifier/SPEC.md) through the
// Dafny core (docs/verifier.md): the typed trust and policy to the core's
// Trust and Policy, Verify awaited over the WebCrypto trait object
// (build/patch-runtime.py makes the core's methods asynchronous), the Outcome
// back to native values. Every decision about the document, the quote and
// the policy is the core's; this file converts and throws.
import { type Bytes, type Datatype, Option, Seq, Sigstore, Verifier, int, num } from './bundle.js';
import { verifierCrypto } from './native/crypto.js';
import { bytes, hex, seq, str, string } from './native/pump.js';

/** The Tinfoil key sets of SPEC 3.6.6 as SPKI DER; absent: the signing key of 4.4.1 for each (registry roots empty when the config keys are replaced). */
export interface TinfoilKeys { configKeys: Uint8Array[]; freshnessKeys: Uint8Array[]; registryRoots: Uint8Array[] }
/** The trust material of verifier/SPEC.md section 4: the Sigstore trusted root (exact JSON bytes), the AMD KDS cert_chain PEM per product line (ASK then ARK), the Intel SGX root PEM and the Tinfoil keys. */
export interface VerifierTrust { sigstoreRoot: Uint8Array; amdChains: Uint8Array[]; intelRootPem: Uint8Array; tinfoilKeys?: TinfoilKeys }
/** The policy of SPEC 3.6: the pin (`owner/name` or, with `project`, `org/project`; optional tag and SHA-256 digest), the freshness maximum age in seconds (0 or absent: 7 days), the pinned SEV-SNP launch register and the registry ids (3.6.5; absent: the public registry). */
export interface VerifierPolicy { pin: { repo: string; tag?: string; digest?: Uint8Array; project?: boolean }; maxAge?: number; pinnedLaunch?: Uint8Array; registryIds?: string[] }
/** The config identity of SPEC 5.8.3 (config profile). */
export interface VerifierConfig { name: string; digest: Uint8Array; endorsementRef: string; signingKeyHint: string; registryId: string; approvalTime: number }
/** What a verified document proves (SPEC 5.8): the platform, the code or runtime artifact (5.8.3) and its digest, the config identity and the verified container digests (config profile), the code and enclave registers (an unfixed code register empty), the crypto_material items as sent (5.6.4), the channel keys and the expiry (seconds since the epoch). */
export interface VerifierResult {
  platform: string;
  codeDigest: Uint8Array;
  code: { repo: string; tag: string; commit: string; subjectName: string };
  config?: VerifierConfig;
  containers: Uint8Array[];
  items: { id: string; format: string; data: string }[];
  codeMeasurement: Uint8Array[];
  enclaveMeasurement: Uint8Array[];
  tlsKeyFingerprint: Uint8Array;
  hpkeKey: Uint8Array;
  expiry: number;
}

/** A failed verification; `code` is a code of verifier/SPEC.md section 6, `cause` the nested Sigstore code under PROVENANCE_BUNDLE (6.1.3), and the message is `<CODE>: <detail>`. */
export class VerifierError extends Error {
  readonly code: string;
  override readonly cause: string | undefined;
  constructor(code: string, detail: string, cause?: string) {
    super(`${code}: ${detail}`);
    this.code = code;
    this.cause = cause;
    this.name = 'VerifierError';
  }
}

const opt = <T>(v: T | undefined): Option<T> => (v === undefined ? Option.create_None() : Option.create_Some(v));
const regs = (rs: Iterable<Bytes>) => Array.from(rs, (r) => bytes(r));
/** The core's VerFault as a VerifierError: the message is its FaultString. */
function fault(f: Datatype): VerifierError {
  const cause = f.dtor_cause.is_Some ? string(Sigstore.__default.CodeString(f.dtor_cause.dtor_value)) : undefined;
  return new VerifierError(string(Verifier.__default.CodeString(f.dtor_code)), (cause === undefined ? '' : `${cause}: `) + string(f.dtor_message), cause);
}
/** The value of a Chk, or its fault thrown. */
const chk = (r: Datatype) => { if (r.is_Err) throw fault(r.dtor_fault); return r.dtor_value; };
const keysOf = (k?: Uint8Array[]) => (k === undefined ? Verifier.__default.DefaultKeys : Seq.of(...k.map(seq)));
const trustOf = (t: VerifierTrust) => Verifier.Trust.create_Trust(seq(t.sigstoreRoot), Seq.of(...t.amdChains.map(seq)), seq(t.intelRootPem),
  keysOf(t.tinfoilKeys?.configKeys), keysOf(t.tinfoilKeys?.freshnessKeys), keysOf(t.tinfoilKeys?.registryRoots));

/**
 * Verifies a Tinfoil v3 attestation document (exact JSON bytes) fetched under the caller's 32-byte `nonce`, against `trust`
 * and `policy`, at `now` seconds since the epoch (SPEC 3.7). Throws VerifierError.
 */
export async function verifyAttestation(document: Uint8Array, nonce: Uint8Array, trust: VerifierTrust, policy: VerifierPolicy, now: number): Promise<VerifierResult> {
  const pin = Verifier.Pin.create_Pin(str(policy.pin.repo), opt(policy.pin.tag === undefined ? undefined : str(policy.pin.tag)), opt(policy.pin.digest && seq(policy.pin.digest)), policy.pin.project === true);
  const p = Verifier.Policy.create_Policy(pin, int(policy.maxAge ?? 0), opt(policy.pinnedLaunch && seq(policy.pinnedLaunch)), Seq.of(...(policy.registryIds ?? []).map(str)));
  const r = await Verifier.__default.Verify(verifierCrypto, seq(document), seq(nonce), trustOf(trust), p, int(now));
  if (r.is_Failure) throw fault(r.dtor_error);
  const o = r.dtor_value;
  const cfg = o.dtor_config.is_Some ? o.dtor_config.dtor_value : undefined;
  return {
    platform: string(o.dtor_platform),
    codeDigest: bytes(o.dtor_code.dtor_digest),
    code: { repo: string(o.dtor_code.dtor_repo), tag: string(o.dtor_code.dtor_tag), commit: string(o.dtor_code.dtor_commit), subjectName: string(o.dtor_code.dtor_subjectName) },
    config: cfg && { name: string(cfg.dtor_name), digest: bytes(cfg.dtor_digest), endorsementRef: string(cfg.dtor_endorsementRef), signingKeyHint: string(cfg.dtor_signingKeyHint), registryId: string(cfg.dtor_registryId), approvalTime: num(cfg.dtor_approvalTime) },
    containers: regs(o.dtor_containers),
    items: Array.from(o.dtor_items as Datatype[], (i) => ({ id: string(i.dtor_id), format: string(i.dtor_format), data: string(i.dtor_data) })),
    codeMeasurement: regs(o.dtor_codeMeasurement),
    enclaveMeasurement: regs(o.dtor_enclaveMeasurement),
    tlsKeyFingerprint: bytes(o.dtor_tlsKey),
    hpkeKey: bytes(o.dtor_hpkeKey),
    expiry: num(o.dtor_expiry),
  };
}

/**
 * One tinfoil-conformance stage over the core, as RunStage of verifier/fixtures.dfy: the verified facts as `name=value;...`
 * (registers comma-separated, an unfixed one empty), or a VerifierError whose message is the outcome text. For the harness.
 */
export async function verifierStage(stage: string, document: Uint8Array, nonce: Uint8Array | undefined, repo: string, trust: VerifierTrust, now: number,
  options: { project?: boolean; registryIds?: string[] } = {}): Promise<string> {
  const V = Verifier.__default, c = verifierCrypto, t = trustOf(trust);
  const list = (rs: Uint8Array[]) => rs.map(hex).join(',');
  if (stage === 'verify-attestation-v3') {
    if (nonce === undefined || nonce.length !== 32) throw new VerifierError('INVALID_INPUT', 'nonce: not 32 bytes');
    const pin = chk(V.ParsePinOf(str(repo), options.project === true));  // the pin text of the fixture, as RunStage parses it
    const o = await verifyAttestation(document, nonce, trust, {
      pin: { repo: string(pin.dtor_repo), tag: pin.dtor_tag.is_Some ? string(pin.dtor_tag.dtor_value) : undefined, digest: pin.dtor_digest.is_Some ? bytes(pin.dtor_digest.dtor_value) : undefined, project: options.project },
      registryIds: options.registryIds }, now);
    const config = o.config ? `;config_digest=${hex(o.config.digest)};config_name=${o.config.name};registry_id=${o.config.registryId};runtime_tag=${o.code.tag};container_digests=${list(o.containers)}` : '';
    return `code_digest=${hex(o.codeDigest)};code_measurement=${list(o.codeMeasurement)};enclave_measurement=${list(o.enclaveMeasurement)}`
      + `;tls_public_key_fp=${hex(o.tlsKeyFingerprint)};hpke_public_key=${hex(o.hpkeKey)}` + config;
  }
  if (nonce !== undefined && nonce.length !== 32) throw new VerifierError('INVALID_INPUT', 'nonce: not 32 bytes');
  const doc = chk(await V.CheckEnvelope(c, seq(document), opt(nonce && seq(nonce)))).dtor_doc;
  const format = string(doc.dtor_cpuFormat);
  if (stage === 'v3-check-envelope') return `cpu_evidence_format=${format}`;
  if (stage === 'v3-authenticate-provenance') {
    const r = chk(await V.AuthenticateCode(c, doc, chk(V.ParsePin(str(repo))), t.dtor_sigstoreRoot)), v = r.dtor_values;
    return `code_digest=${hex(bytes(r.dtor_artifact.dtor_digest))};code_measurement=${list([v.dtor_launch, v.dtor_rtmr1, v.dtor_rtmr2].map(bytes))}`;
  }
  if (stage === 'v3-assemble-policy') { chk(await V.AuthenticatePlatform(c, doc, t.dtor_sigstoreRoot)); return ''; }
  if (stage === 'v3-authenticate-quote') {
    if (format === string(V.SevFormat)) return `enclave_measurement=${hex(bytes(chk(await V.AuthenticateSev(c, doc, t, int(now))).dtor_report.dtor_measurement))}`;
    if (format !== string(V.TdxFormat)) throw new VerifierError('INTERNAL', 'cpu_evidence.format: not a known platform');
    return `enclave_measurement=${list(regs(V.Registers(chk(await V.AuthenticateTdx(c, doc, t, int(now))).dtor_quote)))}`;
  }
  throw new VerifierError('INVALID_INPUT', `unknown stage ${stage}`);
}
