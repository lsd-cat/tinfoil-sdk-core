// verifier: the Tinfoil attestation verifier (verifier/SPEC.md) through the
// Dafny core (docs/verifier.md): the trust material and the policy as JSON
// (SPEC 3.9) to the core's VerifyJson, awaited over the native object
// (build/patch-runtime.py makes the core's methods asynchronous), the Outcome
// back to native values. Every decision about the document, the quote and
// the policy is the core's; this file converts and throws.
import { type Bytes, type Verifier_LoadedTrust, type Verifier_Outcome, type Verifier_VerFault, Option, Seq, Sigstore, Verifier, _dafny, int, jsonBytes, num } from './bundle.js';
import { native } from './native/crypto.js';

/** The trust material of SPEC 3.9.2: the `trust` member of conformance/schema/verifier-fixture.schema.json with every anchor inline; an absent anchor is empty, `tinfoil` absent is the signing key of 4.4.1. */
export interface VerifierTrust {
  sigstore?: { trusted_root_json: string };
  amd?: { ask_pem: string; ark_pem: string }[];
  intel?: { root_pem: string };
  tinfoil?: { config_keys_pem: string[]; freshness_keys_pem: string[]; registry_roots_pem: string[] };
}
/** The policy of SPEC 3.9.1: `repo` or `project` (the pin text), `tag`, `digest` (hex), `max_age` (seconds), `pinned_launch` (hex), `registry_ids`. */
export interface VerifierPolicy { repo?: string; project?: string; tag?: string; digest?: string; max_age?: number; pinned_launch?: string; registry_ids?: string[] }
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

const regs = (rs: Iterable<Bytes>) => Array.from(rs, (r) => r.toBytes());
/** The core's VerFault as a VerifierError: the message is its FaultString. */
function fault(f: Verifier_VerFault): VerifierError {
  const cause = f.dtor_cause.is_Some ? Sigstore.__default.CodeString(f.dtor_cause.dtor_value).toVerbatimString(false) : undefined;
  return new VerifierError(Verifier.__default.CodeString(f.dtor_code).toVerbatimString(false), (cause === undefined ? '' : `${cause}: `) + f.dtor_message.toVerbatimString(false), cause);
}
function result(o: Verifier_Outcome): VerifierResult {
  const cfg = o.dtor_config.is_Some ? o.dtor_config.dtor_value : undefined;
  return {
    platform: o.dtor_platform.toVerbatimString(false),
    codeDigest: o.dtor_code.dtor_digest.toBytes(),
    code: { repo: o.dtor_code.dtor_repo.toVerbatimString(false), tag: o.dtor_code.dtor_tag.toVerbatimString(false), commit: o.dtor_code.dtor_commit.toVerbatimString(false), subjectName: o.dtor_code.dtor_subjectName.toVerbatimString(false) },
    config: cfg && { name: cfg.dtor_name.toVerbatimString(false), digest: cfg.dtor_digest.toBytes(), endorsementRef: cfg.dtor_endorsementRef.toVerbatimString(false), signingKeyHint: cfg.dtor_signingKeyHint.toVerbatimString(false), registryId: cfg.dtor_registryId.toVerbatimString(false), approvalTime: num(cfg.dtor_approvalTime) },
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
 * and `policy` (objects of SPEC 3.9, or their JSON bytes), at `now` seconds since the epoch (SPEC 3.7). Throws VerifierError.
 */
export async function verifyAttestation(document: Uint8Array, nonce: Uint8Array, trust: VerifierTrust | Uint8Array, policy: VerifierPolicy | Uint8Array, now: number): Promise<VerifierResult> {
  const r = await Verifier.__default.VerifyJson(native, new _dafny.Bytes(document), new _dafny.Bytes(nonce), jsonBytes(trust), jsonBytes(policy), int(now));
  if (r.is_Failure) throw fault(r.dtor_error);
  return result(r.dtor_value);
}

/** Trust material the core has read and derived once (SPEC 3.9.4), for many verifyWithTrust calls. */
export class Trust {
  /** @internal the core's LoadedTrust */
  constructor(readonly trust: Verifier_LoadedTrust) {}
}

/** Reads and derives the trust material (an object of SPEC 3.9.2, or its JSON bytes) once; throws VerifierError. */
export async function loadTrust(trust: VerifierTrust | Uint8Array): Promise<Trust> {
  const r = await Verifier.__default.LoadTrust(native, jsonBytes(trust));
  if (r.is_Err) throw fault(r.dtor_fault);
  return new Trust(r.dtor_value);
}

/** verifyAttestation over a trust loaded once by loadTrust (the core's VerifyWithTrust, SPEC 3.9.5). */
export async function verifyWithTrust(document: Uint8Array, nonce: Uint8Array, trust: Trust, policy: VerifierPolicy | Uint8Array, now: number): Promise<VerifierResult> {
  const r = await Verifier.__default.VerifyWithTrust(native, new _dafny.Bytes(document), new _dafny.Bytes(nonce), trust.trust, jsonBytes(policy), int(now));
  if (r.is_Failure) throw fault(r.dtor_error);
  return result(r.dtor_value);
}

/** One tinfoil-conformance stage over the core (its RunStage): the verified facts as `name=value;...`, or a VerifierError. For the harness. */
export async function verifierStage(stage: string, document: Uint8Array, nonce: Uint8Array | undefined, trust: VerifierTrust | Uint8Array, policy: VerifierPolicy | Uint8Array, now: number): Promise<string> {
  const n = nonce === undefined ? Option.create_None<Bytes>() : Option.create_Some(new _dafny.Bytes(nonce));
  const r = await Verifier.__default.RunStage(native, Seq.UnicodeFromString(stage), new _dafny.Bytes(document), n, jsonBytes(trust), jsonBytes(policy), int(now));
  if (r.is_Failure) throw fault(r.dtor_error);
  return r.dtor_value.toVerbatimString(false);
}
