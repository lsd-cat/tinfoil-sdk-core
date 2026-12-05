// sigstore: the Sigstore bundle verifier (sigstore/SPEC.md) through the
// Dafny core (docs/sigstore.md): the policy as JSON (SPEC 3.8) to the core's
// VerifyJson, awaited over the native object (build/patch-runtime.py makes
// the core's methods asynchronous), the Verified back to native values.
// Every decision about the bundle, the root and the policy is the core's;
// this file converts and throws.
import { type Sigstore_Root, type Sigstore_SigFault, type Sigstore_Verified, type Str, Option, Sigstore, _dafny, jsonBytes, num } from './bundle.js';
import { native } from './native/crypto.js';

/** The policy of sigstore/SPEC.md 3.8: the fixture shape of conformance/schema/sigstore-fixture.schema.json, `now` in seconds. */
export interface SigstorePolicy {
  identity?: { san?: string; san_pattern?: string; san_type: 'URI' | 'EMAIL' | 'OTHER_NAME'; issuer: string; extensions: { oid: string; value: string }[] };
  keys?: { hint?: string; spki_hex?: string; certificate_der_hex?: string; algorithm?: string; valid_for?: { start: string; end?: string } }[];
  tlog_threshold: number;
  sct_threshold: number;
  require_observer_time: boolean;
  subject_selector: string;
  now?: number;
}
/** The artifact (3.4): its bytes, or its SHA-256 digest. */
export type SigstoreArtifact = { digest: Uint8Array } | { bytes: Uint8Array };
/** What a verified bundle proves (the core's Verified): the signer, the observer times (seconds), the counted logs and the in-toto statement. */
export interface SigstoreResult {
  signer: { san: { type: string; value: string }; issuer?: string; extensions: [string, string][] } | { hint: string };
  observerTimes: number[];
  logs: number;
  ctlogs: number;
  statement?: Uint8Array;
}

/** A failed verification; `code` is a code of sigstore/SPEC.md section 6 and the message is `<CODE>: <detail>`. */
export class SigstoreError extends Error {
  readonly code: string;
  constructor(code: string, detail: string) {
    super(`${code}: ${detail}`);
    this.code = code;
    this.name = 'SigstoreError';
  }
}

const opt = <T>(v: T | undefined): Option<T> => (v === undefined ? Option.create_None<T>() : Option.create_Some(v));
const fault = (f: Sigstore_SigFault) => new SigstoreError(Sigstore.__default.CodeString(f.dtor_code).toVerbatimString(false), f.dtor_message.toVerbatimString(false));
function result(v: Sigstore_Verified): SigstoreResult {
  const s = v.dtor_signer;
  return {
    signer: s.is_KeyOut ? { hint: s.dtor_hint.toVerbatimString(false) } : {
      san: { type: s.dtor_san.dtor_sanType.is_URI ? 'URI' : s.dtor_san.dtor_sanType.is_EMAIL ? 'EMAIL' : 'OTHER_NAME', value: s.dtor_san.dtor_value.toVerbatimString(false) },
      issuer: s.dtor_issuer.is_Some ? s.dtor_issuer.dtor_value.toVerbatimString(false) : undefined,
      extensions: Array.from(s.dtor_fulcio as [unknown, unknown][], ([k, v]) => [(k as Str).toVerbatimString(false), (v as Str).toVerbatimString(false)]),
    },
    observerTimes: Array.from(v.dtor_observerTimes as unknown[], (t) => num((t as { dtor_sec: never }).dtor_sec)),
    logs: num(v.dtor_logs),
    ctlogs: num(v.dtor_ctlogs),
    statement: v.dtor_statement.is_Some ? v.dtor_statement.dtor_value.toBytes() : undefined,
  };
}

/** A trusted root the core has parsed and checked (section 4) once, for many verifyBundle calls. */
export class TrustedRoot {
  /** @internal the core's Root */
  constructor(readonly root: Sigstore_Root) {}
}

/** Parses and checks a trusted root (exact JSON bytes) once; throws SigstoreError (INVALID_TRUSTED_ROOT). */
export async function loadTrustedRoot(trustedRootJson: Uint8Array): Promise<TrustedRoot> {
  const r = await Sigstore.__default.LoadRoot(native, new _dafny.Bytes(trustedRootJson));
  if (r.is_Err) throw fault(r.dtor_fault);
  return new TrustedRoot(r.dtor_value);
}

/**
 * Verifies a Sigstore bundle (exact JSON bytes) against a trusted root (exact JSON bytes, or one loaded by loadTrustedRoot)
 * under `policy` (an object of SPEC 3.8, or its JSON bytes) for `artifact`. Throws SigstoreError.
 */
export async function verifyBundle(bundleJson: Uint8Array, trustedRoot: Uint8Array | TrustedRoot, policy: SigstorePolicy | Uint8Array, artifact: SigstoreArtifact): Promise<SigstoreResult> {
  const input = Sigstore.ArtifactInput.create_ArtifactInput(opt('bytes' in artifact ? new _dafny.Bytes(artifact.bytes) : undefined), opt('digest' in artifact ? new _dafny.Bytes(artifact.digest) : undefined));
  const r = await (trustedRoot instanceof TrustedRoot
    ? Sigstore.__default.VerifyJsonWithRoot(native, new _dafny.Bytes(bundleJson), trustedRoot.root, jsonBytes(policy), input)
    : Sigstore.__default.VerifyJson(native, new _dafny.Bytes(bundleJson), new _dafny.Bytes(trustedRoot), jsonBytes(policy), input));
  if (r.is_Failure) throw fault(r.dtor_error);
  return result(r.dtor_value);
}
