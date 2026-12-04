// pump: docs/ports.md section 2. The loop is the core's `Run` (asynchronous
// in this bundle: build/patch-runtime.py's asyncify); `feed` runs it on one
// caller event and records the outcome. Then the bodies handed to the caller,
// the conversions at the runtime boundary and the mapping of the core's
// codes. Nothing here decides anything about the protocol; the layout
// mirrors the Go reference (ports/go/internal/native/pump.go).
import {
  type Action, type Bytes, type Code as CoreCode, type Event as CoreEvent, type HeadersSeq,
  type Origin, type Result, type Str,
  EHBP, EMPTY, Event, Option, Seq, Std_Wrappers, Stream, Tuple, _dafny, core, ev, int, kitHex,
} from '../bundle.js';
import {
  type EhbpError, AeadDecryptFailedError, ChunkTooLargeError, Code, DuplicateResponseNonceError, FramingTruncatedError,
  HpkeSetupFailedError, InvalidEncapsulatedKeyError, InvalidInputError, InvalidKeyConfigError, InvalidResponseNonceError,
  InvalidTokenError, KeyConfigMismatchError, MissingResponseNonceError, SequenceOverflowError, UnexpectedRedirectError,
  UnsupportedSuiteError,
} from '../errors.js';
import { ehbpCrypto } from './crypto.js';
import { Http } from './http.js';
import { Session } from './session.js';

/** Runs the core's Run on one caller event (Start, DiscoverStart, CallerRead or CallerClose) and records its outcome; none means plaintext was emitted or the exchange closed. */
export async function feed(x: Http, e: CoreEvent): Promise<void> {
  let [state, outcome] = await ev.Run(ehbpCrypto, x, x.session, x.state, e);
  x.state = state;
  if (!x.handed) x.close(Stream.create_RequestBody()); // the core never asked for it
  if (outcome.is_None) return;
  let a: Action = outcome.dtor_value;
  if (a.is_Passthrough) { x.passthrough = true; x.prefix = bytes(a.dtor_prefix); }
  else if (a.is_Done) { x.done = true; x.headers = new Headers(headerPairs(a.dtor_headers)); }
  else if (a.is_Finished) x.finished = true;
  else if (a.is_Discovered) x.publicKey = bytes(a.dtor_publicKey);
  else if (a.is_Fail) x.failure = error(a.dtor_code, string(a.dtor_message), x.sendErr ?? x.respErr ?? x.bodyErr);
}

/** A pass-through body: the bytes the core read ahead, then the rest of the native body. */
export function prefixed(x: Http): ReadableStream<Uint8Array> {
  let prefix: Uint8Array | undefined = x.prefix;
  return new ReadableStream<Uint8Array>({
    async pull(c) {
      if (prefix) { c.enqueue(prefix); prefix = undefined; return; }
      let [chunk, eof, ok] = await x.read(Stream.create_ResponseBody());
      if (!ok) return c.error(new Error('response body failed'));
      if (chunk.length > 0) c.enqueue(chunk);
      if (eof) c.close();
    },
    cancel: () => x.close(Stream.create_ResponseBody()),
  });
}

/** The decrypted body after Done: each pull drives the core with CallerRead until it emits plaintext, finishes or fails; cancel releases it. */
export function decrypted(x: Http): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    async pull(c) {
      await feed(x, Event.create_CallerRead());
      for (let chunk of x.plain.splice(0)) c.enqueue(chunk);
      if (x.finished) c.close();
      if (!x.failure) return;
      c.error(x.failure);
      await feed(x, Event.create_CallerClose()); // an errored stream is never cancelled by its consumer: release the native body now
    },
    cancel: () => feed(x, Event.create_CallerClose()),
  });
}

// conversions: the runtime boundary only.

/** A copy of `b` as the runtime's byte-backed seq<uint8> (_dafny.Bytes): the caller may reuse its buffer. */
export function seq(b: Uint8Array): Bytes {
  return new _dafny.Bytes(b) as unknown as Bytes;
}
/** The bytes of `s`: a view when it is byte-backed (the core never writes a sequence), a copy of a boxed one. */
export function bytes(s: Bytes): Uint8Array {
  if (s instanceof Uint8Array) return new Uint8Array(s.buffer, s.byteOffset, s.length);
  let b = new Uint8Array(s.length);
  for (let i = 0; i < b.length; i++) b[i] = s[i];
  return b;
}
export const str = (s: string): Str => Seq.UnicodeFromString(s);
export const string = (s: Str): string => s.toVerbatimString(false);
/** Native headers to the core's seq<(string, string)>, one entry per value. */
export function headerSeq(h: Headers): HeadersSeq {
  let s = new Seq<[Str, Str]>();
  for (let [name, value] of h) s.push(Tuple.of(str(name), str(value)) as [Str, Str]);
  return s;
}
/** The core's header list back to name/value pairs (a `Headers` init). */
export function headerPairs(s: HeadersSeq): [string, string][] {
  return Array.from(s, ([name, value]) => [string(name), string(value)]);
}

export const hex = (b: Uint8Array): string => string(kitHex.EncodeHex(seq(b)));
/** The parsed parts of a URL for MakeOrigin; a URL the platform cannot parse is InvalidInput. */
export function originOf(url: string, base?: string): Result<Origin> {
  let u: URL;
  try { u = new URL(url, base); } catch { return Std_Wrappers.Result.create_Failure(EHBP.Fault.create_Fault(EHBP.Code.create_InvalidInput(), str(`invalid URL: ${url}`))); }
  return core.MakeOrigin(str(u.protocol.slice(0, -1)), str(u.hostname), u.port ? Option.create_Some(int(Number(u.port))) : Option.create_None(), Boolean(u.username || u.password));
}

// mapping: from the core's CodeString; no table of strings.

/** The canonical code of a core code; "" for Transport, which has none. */
export const code = (c: CoreCode): string => string(core.CodeString(c));
const classes: Record<string, new (detail: string, options?: { cause?: unknown }) => EhbpError> = {
  [Code.INVALID_KEY_CONFIG]: InvalidKeyConfigError,
  [Code.UNSUPPORTED_SUITE]: UnsupportedSuiteError,
  [Code.INVALID_ENCAPSULATED_KEY]: InvalidEncapsulatedKeyError,
  [Code.HPKE_SETUP_FAILED]: HpkeSetupFailedError,
  [Code.MISSING_RESPONSE_NONCE]: MissingResponseNonceError,
  [Code.UNEXPECTED_REDIRECT]: UnexpectedRedirectError,
  [Code.INVALID_RESPONSE_NONCE]: InvalidResponseNonceError,
  [Code.DUPLICATE_RESPONSE_NONCE]: DuplicateResponseNonceError,
  [Code.KEY_CONFIG_MISMATCH]: KeyConfigMismatchError,
  [Code.FRAMING_TRUNCATED]: FramingTruncatedError,
  [Code.CHUNK_TOO_LARGE]: ChunkTooLargeError,
  [Code.AEAD_DECRYPT_FAILED]: AeadDecryptFailedError,
  [Code.SEQUENCE_OVERFLOW]: SequenceOverflowError,
  [Code.INVALID_TOKEN]: InvalidTokenError,
  [Code.INVALID_INPUT]: InvalidInputError,
};
/** A coded error for `c`; a Transport failure is the native cause itself. */
export function error(c: CoreCode, message: string, cause?: unknown): Error {
  let cls = classes[code(c)];
  if (cls) return new cls(message, { cause });
  return cause instanceof Error ? cause : new Error(message, { cause });
}

export function unwrap<T>(r: Result<T>, cause?: unknown): T {
  if (r.is_Failure) throw error(r.dtor_error.dtor_code, string(r.dtor_error.dtor_message), cause);
  return r.dtor_value;
}

// Self-check: the core's primitive vectors through this port's crypto.

export async function selfCheck(): Promise<string[]> {
  let results: CoreEvent[] = [];
  for (let a of ev.SelfCheckActions) results.push((await ev.PerformCrypto(ehbpCrypto, a)).dtor_e);
  return Array.from(ev.SelfCheckJudge(Seq.of(...results)), string);
}
