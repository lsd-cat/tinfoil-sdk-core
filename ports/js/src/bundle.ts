// Typed view of the Dafny-generated bundle (ports/js/generated/ehbp.js, one
// program of both cores, copied to ./gen by the build, runtime patches
// included): the pure module `core` (EHBP), the event-driven module `ev`
// (EHBPEvents), the Sigstore verifier (`Sigstore`, driven by sigstore.ts), the
// attestation verifier (`Verifier`, driven by verifier.ts) and the kit modules `kit` (Kit_Bytes), `kitHex` (Kit_Hex) and `hkdf` (Kit_Hkdf).
// Every protocol decision is made there; the conversions between JS and Dafny
// values live in native/pump.ts.
// @ts-expect-error the generated CommonJS module has no declarations; the parts used are typed below.
import gen from './gen/ehbp.cjs';

export type Seq<T> = T[] & { toVerbatimString(asLiteral: boolean): string };
export type Bytes = Seq<number>;
export type Str = Seq<unknown>;
export type HeadersSeq = Seq<[Str, Str]>;
export interface Code { $tag: number }
export interface Option<T> { is_Some: boolean; is_None: boolean; dtor_value: T }
export interface Fault { dtor_code: Code; dtor_message: Str }
export interface Result<T> { is_Success: boolean; is_Failure: boolean; dtor_value: T; dtor_error: Fault }
export interface Origin { dtor_scheme: Str; dtor_host: Str; dtor_port: BigNumber }
export interface Token { dtor_exportedSecret: Bytes; dtor_requestEnc: Bytes }
/** A generated datatype value: `is_<Ctor>` tests and `dtor_<field>` accessors. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export interface Datatype { readonly [k: `is_${string}`]: boolean; readonly [k: `dtor_${string}`]: any }
export type Event = Datatype;
export type Action = Datatype;
export type State = Datatype;
export type Job = Datatype;
export interface SessionStore { dtor_generation: BigNumber; dtor_token: Option<Token> }

interface KitBytes { Ascii(s: Str): Bytes }
interface KitHex {
  DecodeHex(s: Str): Option<Bytes>;
  EncodeHex(b: Bytes): Str;
}
interface KitHkdf {
  Extract(salt: Bytes, ikm: Bytes): Job;
  Expand(prk: Bytes, info: Bytes, length: BigNumber): Job;
  JobStep(j: Job, mac: Bytes): Datatype;
}
interface Core {
  ComputeNonce(nonceBase: Bytes, seqNo: BigNumber): Bytes;
  NonceFor(nonceBase: Bytes, seqNo: BigNumber): Result<Bytes>;
  CheckPublicKey(b: Bytes): Result<Bytes>;
  ParseConfig(data: Bytes): Result<Bytes>;
  MarshalConfig(publicKey: Bytes): Result<Bytes>;
  ValidToken(t: Token): boolean;
  ValidateTokenFields(exportedSecretHex: Option<Str>, requestEncHex: Option<Str>): Result<Token>;
  MakeOrigin(scheme: Str, host: Str, port: Option<BigNumber>, hasUserinfo: boolean): Result<Origin>;
  ValidateRequest(origin: Origin, target: Result<Origin>, headers: HeadersSeq): Result<unknown>;
  OriginUrl(origin: Origin): Str;
  /** The canonical spelling of a code ("" for Transport) and every code that has one. */
  CodeString(c: Code): Str;
  Codes: Seq<Code>;
  KemX25519: number; KdfHkdfSha256: number; AeadAes256Gcm: number;
  PublicKeyLength: BigNumber; RequestEncLength: BigNumber; ExportLength: BigNumber; ResponseNonceLength: BigNumber;
  KeyLength: BigNumber; NonceLength: BigNumber; RequestFrameBytes: number;
  HpkeRequestInfo: Str; ExportLabel: Str; ResponseKeyLabel: Str; ResponseNonceLabel: Str;
  EncapsulatedKeyHeader: Str; ResponseNonceHeader: Str; KeysPath: Str;
  KeysMediaType: Str; ProblemJsonMediaType: Str; KeyConfigProblemType: Str;
}
interface Events {
  Initial(origin: Origin, publicKey: Bytes): State;
  Step(s: State, e: Event): [State, Seq<Action>];
  NewSession: SessionStore;
  SessionApply(store: SessionStore, action: Datatype): SessionStore;
  SelfCheckActions: Seq<Action>;
  SelfCheckJudge(results: Seq<Event>): Seq<Str>;
  /** The loop over Step and Perform (docs/ports.md section 2) and the crypto dispatch the self-check uses; both asynchronous (asyncify in build/patch-runtime.py), the trait objects are native/crypto.ts, native/http.ts and native/session.ts. */
  Run(c: unknown, h: unknown, s: unknown, state: State, e: Event): Promise<[State, Option<Action>]>;
  PerformCrypto(c: unknown, a: Action): Promise<{ is_Got: boolean; dtor_e: Event }>;
  JobAction(j: Job): Action;
  ParseToken(json: Str): [Option<Str>, Option<Str>];
  FormatToken(exportedSecretHex: Str, requestEncHex: Str): Str;
  BasePoint: Bytes;
  NoCtx: Datatype;
}
interface SeqClass {
  new <T>(length?: number): Seq<T>;
  of<T>(...items: T[]): Seq<T>;
  UnicodeFromString(s: string): Str;
  Concat<T>(a: Seq<T>, b: Seq<T>): Seq<T>;
  prototype: { slice(start?: unknown, end?: unknown): unknown };
}
/** The Sigstore core's entry point and the two parsers its native glue and shim reuse (docs/sigstore.md); the methods are asynchronous (asyncify in build/patch-runtime.py). */
interface SigstoreCore {
  Verify(c: unknown, bundle: Bytes, root: Bytes, policy: Datatype, artifact: Datatype): Promise<Result<Datatype>>;
  LoadRoot(c: unknown, root: Bytes): Promise<Datatype>;
  VerifyWithRoot(c: unknown, bundle: Bytes, root: Datatype, policy: Datatype, artifact: Datatype): Promise<Result<Datatype>>;
  CodeString(c: Code): Str;
  ParseSpki(der: Bytes): Datatype;
  ParseTimestamp(s: Str): Option<Datatype>;
}
/** The verifier core's entry point, the block entry points of the conformance stages and the code accessors (docs/verifier.md). */
interface VerifierCore {
  Verify(c: unknown, document: Bytes, nonce: Bytes, trust: Datatype, policy: Datatype, now: BigNumber): Promise<{ is_Failure: boolean; dtor_value: Datatype; dtor_error: Datatype }>;
  CheckEnvelope(c: unknown, raw: Bytes, nonce: Option<Bytes>): Promise<Datatype>;
  ParsePin(s: Str): Datatype;
  ParsePinOf(s: Str, project: boolean): Datatype;
  AuthenticateCode(c: unknown, doc: Datatype, pin: Datatype, root: Bytes): Promise<Datatype>;
  AuthenticatePlatform(c: unknown, doc: Datatype, root: Bytes): Promise<Datatype>;
  AuthenticateSev(c: unknown, doc: Datatype, trust: Datatype, now: BigNumber): Promise<Datatype>;
  AuthenticateTdx(c: unknown, doc: Datatype, trust: Datatype, now: BigNumber): Promise<Datatype>;
  Registers(q: Datatype): Seq<Bytes>;
  CodeString(c: Code): Str;
  SevFormat: Str; TdxFormat: Str; DefaultKeys: Seq<Bytes>;
}
type Ctors = Record<string, (...args: unknown[]) => Datatype>;
export const { EHBP, EHBPEvents, Sigstore, Verifier, Kit_Bytes, Kit_Hex, Kit_Hkdf, Std_Wrappers, _dafny } = gen as {
  Kit_Bytes: { __default: KitBytes };
  Kit_Hex: { __default: KitHex };
  Kit_Hkdf: { __default: KitHkdf };
  Std_Wrappers: {
    Result: { create_Failure(error: Fault): Result<never> };
    Option: { create_Some<T>(v: T): Option<T>; create_None<T>(): Option<T> };
  };
  EHBP: {
    __default: Core;
    Fault: { create_Fault(code: Code, message: Str): Fault };
    Token: { create_Token(exportedSecret: Bytes, requestEnc: Bytes): Token };
    Code: { create_InvalidInput(): Code; create_HpkeSetupFailed(): Code };
  };
  EHBPEvents: {
    __default: Events;
    Event: {
      create_Start(verb: Str, url: Str, scheme: Str, host: Str, port: BigNumber, hasPort: boolean, hasUserinfo: boolean, headers: HeadersSeq, hasBody: boolean): Event;
      create_DiscoverStart(): Event;
      create_SessionBegun(generation: BigNumber): Event;
      create_RandomResult(data: Bytes): Event;
      create_X25519Result(point: Bytes): Event;
      create_HmacResult(mac: Bytes): Event;
      create_AeadSealResult(ciphertext: Bytes): Event;
      create_AeadOpenResult(ok: boolean, plaintext: Bytes): Event;
      create_ResponseHead(status: BigNumber, headers: HeadersSeq, redirected: boolean): Event;
      create_Chunk(stream: Datatype, data: Bytes, eof: boolean): Event;
      create_StreamFailed(stream: Datatype): Event;
      create_CallerRead(): Event;
      create_CallerClose(): Event;
    };
    Stream: { create_RequestBody(): Datatype; create_ResponseBody(): Datatype };
    SessionAction: { create_Begin(): Datatype; create_Publish(generation: BigNumber, token: Token): Datatype; create_Clear(generation: BigNumber): Datatype };
    State: { create_State(phase: Datatype, origin: Origin, publicKey: Bytes, verb: Str, url: Str, headers: HeadersSeq, generation: BigNumber, published: boolean, token: Token, ctx: Datatype): State };
    Phase: Ctors; Upload: Ctors; Response: Ctors;
  };
  Sigstore: {
    __default: SigstoreCore;
    Policy: Ctors; PolicyKind: Ctors; Identity: Ctors; SanSpec: Ctors; SanType: Ctors; TrustedKey: Ctors;
    Selector: Ctors; Instant: Ctors; Window: Ctors; ArtifactInput: Ctors;
  };
  Verifier: { __default: VerifierCore; Pin: Ctors; Policy: Ctors; Trust: Ctors };
  _dafny: { Seq: SeqClass; Bytes: new (b: Uint8Array | number) => Uint8Array; Tuple: { of<T>(...items: T[]): T[] }; CodePoint: new (value: number) => unknown };
};
export const core = EHBP.__default;
export const ev = EHBPEvents.__default;
export const kit = Kit_Bytes.__default;
export const kitHex = Kit_Hex.__default;
export const hkdf = Kit_Hkdf.__default;
export const { Option } = Std_Wrappers;
export const { Token } = EHBP;
export const { Event, SessionAction, Stream } = EHBPEvents;
export const { Seq, Tuple } = _dafny;
/** The core's integer: the bigint-backed BigNumber that build/patch-runtime.py inlines into the generated module; the port only converts it with int() and num(). */
export interface BigNumber { toNumber(): number; toString(): string }
const Big = (core.NonceLength as BigNumber).constructor as new (v: number | string) => BigNumber;

export const EMPTY: Uint8Array = new Uint8Array(0);
export const int = (n: number | bigint): BigNumber => new Big(n.toString());
export const num = (n: BigNumber): number => n.toNumber();
