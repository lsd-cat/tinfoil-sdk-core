// verifier: the Tinfoil attestation verifier (verifier/SPEC.md) through the
// Dafny core (docs/verifier.md): the trust material and the policy as JSON
// (SPEC 3.9) to the core's VerifyJson, awaited over the native object
// (build/patch-runtime.py makes the core's methods asynchronous), the Outcome
// back to native values. Every decision about the document, the quote and
// the policy is the core's; this file converts and throws.
import { type Bytes, type Verifier_Artifact, type Verifier_ConfigId, type Verifier_Outcome, type Verifier_Partial, type Verifier_VerFault, Option, Seq, Sigstore, Verifier, _dafny, int, jsonBytes, num } from './bundle.js';
import { native } from './native/crypto.js';

/** The trust material of SPEC 3.9.2: the `trust` member of conformance/schema/verifier-fixture.schema.json with every anchor inline; an absent anchor is empty, `tinfoil` absent is the signing key of 4.4.1. */
export interface VerifierTrust {
  sigstore?: { trusted_root_json: string };
  amd?: { ask_pem: string; ark_pem: string }[];
  intel?: { root_pem: string };
  tinfoil?: { config_keys_pem: string[]; freshness_keys_pem: string[]; registry_roots_pem: string[] };
}
/** The policy of SPEC 3.9.1: `repo` or `project` (the pin text), `tag`, `digest` (hex), `max_age` (seconds), the pinned registers (hex: `pinned_launch` for SEV-SNP, `pinned_mrtd` and `pinned_rtmr0` to `pinned_rtmr3` for TDX), `registry_ids`. */
export interface VerifierPolicy {
  repo?: string; project?: string; tag?: string; digest?: string; max_age?: number; registry_ids?: string[];
  pinned_launch?: string; pinned_mrtd?: string; pinned_rtmr0?: string; pinned_rtmr1?: string; pinned_rtmr2?: string; pinned_rtmr3?: string;
}
/** The config identity of SPEC 5.8.3 (config profile). */
export interface VerifierConfig { name: string; digest: Uint8Array; endorsementRef: string; signingKeyHint: string; registryId: string; approvalTime: number }
/** An artifact of SPEC 5.8.3: the code or runtime artifact, or the platform artifact. */
export interface VerifierArtifact { repo: string; tag: string; commit: string; subjectName: string; digest: Uint8Array }
/** What a verified document proves (SPEC 5.8): the platform, the code or runtime artifact (5.8.3) and its digest, the platform artifact, the config identity and the verified container digests (config profile), the code and enclave registers (an unfixed code register empty), the crypto_material items as sent (5.6.4), the channel keys and the expiry (seconds since the epoch). */
export interface VerifierResult {
  platform: string;
  codeDigest: Uint8Array;
  code: VerifierArtifact;
  platformArtifact: VerifierArtifact;
  config?: VerifierConfig;
  containers: Uint8Array[];
  items: { id: string; format: string; data: string }[];
  codeMeasurement: Uint8Array[];
  enclaveMeasurement: Uint8Array[];
  tlsKeyFingerprint: Uint8Array;
  hpkeKey: Uint8Array;
  expiry: number;
}

/**
 * What the layers before a rejection established (SPEC 5.8.5); an absent member's layer did not pass. `cpuFormat` is the envelope's; `code`, `config`,
 * `platformArtifact` and `codeMeasurement` the provenance layer's; `enclaveMeasurement` the quote layer's; `expectedMeasurement` the policy assembly's.
 * The fingerprints are unverified: `tlsKeyFingerprint` as the document sent it, `hpkeKeyFingerprint` the SHA-256 of the HPKE key.
 */
export interface VerifierPartial {
  cpuFormat?: string;
  code?: VerifierArtifact;
  config?: VerifierConfig;
  platformArtifact?: VerifierArtifact;
  codeMeasurement?: Uint8Array[];
  enclaveMeasurement?: Uint8Array[];
  expectedMeasurement?: Uint8Array[];
  tlsKeyFingerprint?: Uint8Array;
  hpkeKeyFingerprint?: Uint8Array;
}

/** A failed verification; `code` is a code of verifier/SPEC.md section 6, `cause` the nested Sigstore code under PROVENANCE_BUNDLE (6.1.3), `partial` the facts of the layers that passed (from verifyAttestation; undefined from a stage), and the message is `<CODE>: <detail>`. */
export class VerifierError extends Error {
  readonly code: string;
  override readonly cause: string | undefined;
  readonly partial: VerifierPartial | undefined;
  constructor(code: string, detail: string, cause?: string, partial?: VerifierPartial) {
    super(`${code}: ${detail}`);
    this.code = code;
    this.cause = cause;
    this.partial = partial;
    this.name = 'VerifierError';
  }
}

const regs = (rs: Iterable<Bytes>) => Array.from(rs, (r) => r.toBytes());
/** The core's VerFault as a VerifierError: the message is its FaultString. */
function fault(f: Verifier_VerFault, partial?: VerifierPartial): VerifierError {
  const cause = f.dtor_cause.is_Some ? Sigstore.__default.CodeString(f.dtor_cause.dtor_value).toVerbatimString(false) : undefined;
  return new VerifierError(Verifier.__default.CodeString(f.dtor_code).toVerbatimString(false), (cause === undefined ? '' : `${cause}: `) + f.dtor_message.toVerbatimString(false), cause, partial);
}
const artifact = (a: Verifier_Artifact): VerifierArtifact => ({ repo: a.dtor_repo.toVerbatimString(false), tag: a.dtor_tag.toVerbatimString(false), commit: a.dtor_commit.toVerbatimString(false), subjectName: a.dtor_subjectName.toVerbatimString(false), digest: a.dtor_digest.toBytes() });
const config = (c: Verifier_ConfigId): VerifierConfig => ({ name: c.dtor_name.toVerbatimString(false), digest: c.dtor_digest.toBytes(), endorsementRef: c.dtor_endorsementRef.toVerbatimString(false), signingKeyHint: c.dtor_signingKeyHint.toVerbatimString(false), registryId: c.dtor_registryId.toVerbatimString(false), approvalTime: num(c.dtor_approvalTime) });
const opt = <T, U>(o: Option<T>, f: (v: T) => U): U | undefined => (o.is_Some ? f(o.dtor_value) : undefined);
/** The core's Partial; an absent fact is undefined. */
function partial(p: Verifier_Partial): VerifierPartial {
  return {
    cpuFormat: opt(p.dtor_cpuFormat, (s) => s.toVerbatimString(false)),
    code: opt(p.dtor_code, artifact),
    config: opt(p.dtor_config, config),
    platformArtifact: opt(p.dtor_platformArtifact, artifact),
    codeMeasurement: opt(p.dtor_codeMeasurement, regs),
    enclaveMeasurement: opt(p.dtor_enclaveMeasurement, regs),
    expectedMeasurement: opt(p.dtor_expectedMeasurement, regs),
    tlsKeyFingerprint: opt(p.dtor_tlsKey, (b) => b.toBytes()),
    hpkeKeyFingerprint: opt(p.dtor_hpkeKeyFp, (b) => b.toBytes()),
  };
}
function result(o: Verifier_Outcome): VerifierResult {
  return {
    platform: o.dtor_platform.toVerbatimString(false),
    codeDigest: o.dtor_code.dtor_digest.toBytes(),
    code: artifact(o.dtor_code),
    platformArtifact: artifact(o.dtor_platformArtifact),
    config: opt(o.dtor_config, config),
    containers: regs(o.dtor_containers),
    items: Array.from(o.dtor_items, (i) => ({ id: i.dtor_id.toVerbatimString(false), format: i.dtor_format.toVerbatimString(false), data: i.dtor_data.toVerbatimString(false) })),
    codeMeasurement: regs(o.dtor_codeMeasurement),
    enclaveMeasurement: regs(o.dtor_enclaveMeasurement),
    tlsKeyFingerprint: o.dtor_tlsKey.toBytes(),
    hpkeKey: o.dtor_hpkeKey.toBytes(),
    expiry: num(o.dtor_expiry),
  };
}

/**
 * Verifies a Tinfoil v3 attestation document (exact JSON bytes) fetched under the caller's 32-byte `nonce`, against `trust`
 * and `policy` (objects of SPEC 3.9, or their JSON bytes), at `now` seconds since the epoch (SPEC 3.7). Throws a VerifierError with the partial facts of the layers that passed.
 */
export async function verifyAttestation(document: Uint8Array, nonce: Uint8Array, trust: VerifierTrust | Uint8Array, policy: VerifierPolicy | Uint8Array, now: number): Promise<VerifierResult> {
  const r = await Verifier.__default.VerifyJson(native, new _dafny.Bytes(document), new _dafny.Bytes(nonce), jsonBytes(trust), jsonBytes(policy), int(now));
  if (r.is_Failure) throw fault(r.dtor_error.dtor_fault, partial(r.dtor_error.dtor_partial));
  return result(r.dtor_value);
}

/** One tinfoil-conformance stage over the core (its RunStage): the verified facts as `name=value;...`, or a VerifierError. For the harness. */
export async function verifierStage(stage: string, document: Uint8Array, nonce: Uint8Array | undefined, trust: VerifierTrust | Uint8Array, policy: VerifierPolicy | Uint8Array, now: number): Promise<string> {
  const n = nonce === undefined ? Option.create_None<Bytes>() : Option.create_Some(new _dafny.Bytes(nonce));
  const r = await Verifier.__default.RunStage(native, Seq.UnicodeFromString(stage), new _dafny.Bytes(document), n, jsonBytes(trust), jsonBytes(policy), int(now));
  if (r.is_Failure) throw fault(r.dtor_error);
  return r.dtor_value.toVerbatimString(false);
}
