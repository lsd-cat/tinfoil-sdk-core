// sigstore: the Sigstore bundle verifier (sigstore/SPEC.md) through the
// Dafny core (docs/sigstore.md): the typed policy to the core's Policy,
// Verify awaited over the WebCrypto trait object (build/patch-runtime.py
// makes the core's methods asynchronous), the result back to native values. Every decision about the bundle, the root and the policy is the
// core's; this file converts and throws.
import { type Option as Opt, type Sigstore_Root, type Sigstore_SigFault, type Str, Option, Seq, Sigstore, Tuple, _dafny, int, kitHex, num } from './bundle.js';
import { sigstoreCrypto } from './native/crypto.js';

/** The policy of sigstore/SPEC.md 3.5, in the shape of the conformance fixtures (conformance/schema/sigstore-fixture.schema.json). */
export interface SigstorePolicy {
  identity?: { san?: string; san_pattern?: string; san_type: 'URI' | 'EMAIL' | 'OTHER_NAME'; issuer: string; extensions: { oid: string; value: string }[] };
  keys?: { hint?: string; spki_hex?: string; certificate_der_hex?: string; algorithm?: string; valid_for?: { start: string; end?: string } }[];
  tlog_threshold: number;
  sct_threshold: number;
  require_observer_time: boolean;
  subject_selector: string;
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

const invalid = (detail: string): never => { throw new SigstoreError('INVALID_POLICY', detail); };
const list = <T>(xs: T[]) => Seq.of(...xs);
const opt = <T>(v: T | undefined): Opt<T> => (v === undefined ? Option.create_None<T>() : Option.create_Some(v));
const hex = (h: string, what: string) => { const o = kitHex.DecodeHex(Seq.UnicodeFromString(h)); return o.is_Some ? o.dtor_value : invalid(`${what}: not hex`); };
const nat = (n: number, what: string) => (Number.isInteger(n) && n >= 0 ? int(n) : invalid(`${what}: not a natural number`));
const instant = (s: string, what: string) => { const o = Sigstore.__default.ParseTimestamp(Seq.UnicodeFromString(s)); return o.is_Some ? o.dtor_value : invalid(`${what}: not an RFC 3339 timestamp`); };

function policyOf(p: SigstorePolicy, now: number | undefined) {
  const S = Sigstore;
  let kind;
  if (p.identity) {
    const id = p.identity;
    if ((id.san === undefined) === (id.san_pattern === undefined)) invalid('exactly one of san and san_pattern');
    const sanType = S.SanType[`create_${id.san_type}`];
    if (!sanType) invalid('san_type: unknown');
    const exts = list(id.extensions.map((e) => Tuple.of(Seq.UnicodeFromString(e.oid), Seq.UnicodeFromString(e.value)) as [Str, Str]));
    kind = S.PolicyKind.create_CertIdentity(S.Identity.create_Identity(id.san !== undefined ? S.SanSpec.create_Exact(Seq.UnicodeFromString(id.san)) : S.SanSpec.create_Pat(Seq.UnicodeFromString(id.san_pattern!)), sanType(), Seq.UnicodeFromString(id.issuer), exts));
  } else {
    kind = S.PolicyKind.create_KeySet(list((p.keys ?? []).map((k) => {
      const hint = opt(k.hint === undefined ? undefined : Seq.UnicodeFromString(k.hint));
      const window = opt(k.valid_for && S.Window.create_Window(instant(k.valid_for.start, 'valid_for.start'), opt(k.valid_for.end === undefined ? undefined : instant(k.valid_for.end, 'valid_for.end'))));
      if (k.certificate_der_hex !== undefined) {
        if (k.spki_hex !== undefined) invalid('keys: both spki_hex and certificate_der_hex');
        return S.TrustedKey.create_PinnedCert(hex(k.certificate_der_hex, 'certificate_der_hex'), hint, window);
      }
      if (k.spki_hex === undefined || k.algorithm === undefined) invalid('keys: spki_hex and algorithm required');
      return S.TrustedKey.create_TrustedKey(hex(k.spki_hex!, 'spki_hex'), Seq.UnicodeFromString(k.algorithm!), hint, window);
    })));
  }
  const sel = p.subject_selector;
  const selector = sel === 'any' ? S.Selector.create_Any() : sel === 'first' ? S.Selector.create_First() : S.Selector.create_Named(Seq.UnicodeFromString(sel));
  return S.Policy.create_Policy(kind, nat(p.tlog_threshold, 'tlog_threshold'), nat(p.sct_threshold, 'sct_threshold'), selector, Boolean(p.require_observer_time),
    opt(now === undefined ? undefined : S.Instant.create_Instant(nat(now, 'now'), int(0))));
}

/** A trusted root the core has parsed and checked (section 4) once, for many verifyBundle calls. */
export class TrustedRoot {
  /** @internal the core's Root */
  constructor(readonly root: Sigstore_Root) {}
}

/** Parses and checks a trusted root (exact JSON bytes) once; throws SigstoreError (INVALID_TRUSTED_ROOT). */
export async function loadTrustedRoot(trustedRootJson: Uint8Array): Promise<TrustedRoot> {
  const r = await Sigstore.__default.LoadRoot(sigstoreCrypto, new _dafny.Bytes(trustedRootJson));
  if (r.is_Err) throw new SigstoreError(Sigstore.__default.CodeString(r.dtor_fault.dtor_code).toVerbatimString(false), r.dtor_fault.dtor_message.toVerbatimString(false));
  return new TrustedRoot(r.dtor_value);
}

/**
 * Verifies a Sigstore bundle (exact JSON bytes) against a trusted root (exact JSON bytes, or one loaded by loadTrustedRoot)
 * under `policy` for `artifact`; `now` is seconds since the epoch (3.6.2), absent when the policy relies on observer times
 * alone. Throws SigstoreError.
 */
export async function verifyBundle(bundleJson: Uint8Array, trustedRoot: Uint8Array | TrustedRoot, policy: SigstorePolicy, artifact: SigstoreArtifact, now?: number): Promise<SigstoreResult> {
  const input = Sigstore.ArtifactInput.create_ArtifactInput(opt('bytes' in artifact ? new _dafny.Bytes(artifact.bytes) : undefined), opt('digest' in artifact ? new _dafny.Bytes(artifact.digest) : undefined));
  const r = await (trustedRoot instanceof TrustedRoot
    ? Sigstore.__default.VerifyWithRoot(sigstoreCrypto, new _dafny.Bytes(bundleJson), trustedRoot.root, policyOf(policy, now), input)
    : Sigstore.__default.Verify(sigstoreCrypto, new _dafny.Bytes(bundleJson), new _dafny.Bytes(trustedRoot), policyOf(policy, now), input));
  // Verify answers a Result, VerifyWithRoot the core's Chk: Err carries the fault.
  const fault: Sigstore_SigFault | undefined = 'is_Err' in r ? (r.is_Err ? r.dtor_fault : undefined) : r.is_Failure ? r.dtor_error : undefined;
  if (fault) throw new SigstoreError(Sigstore.__default.CodeString(fault.dtor_code).toVerbatimString(false), fault.dtor_message.toVerbatimString(false));
  const v = r.dtor_value, s = v.dtor_signer;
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
