// Locals inside binding bodies are `let`: the checker's JS regex reads an
// indented `const` as a new declaration and would cut the binding's row.
import { type BigNumber, type Bytes, type Datatype, type HeadersSeq, type State, type Str, EMPTY, int } from '../bundle.js';
import { canStreamUpload, collect, spool } from '../spool.js';
import { bytes, error, headerPairs, headerSeq, seq, string } from './pump.js';
import { type Session } from './session.js';

// http: the only block holding native state. One Http per request or
// discovery; the bindings are its methods and the core's Run drives it. Native
// policy (redirects, browser spooling, cancellation via the caller's signal in
// `template`) lives in send.

const ReadChunkBytes = 64 << 10;
const WriteBatchBytes = 64 << 10; // frames are batched, as Go's bufio: a frame header rides with its ciphertext

export class Http {
  private frames?: ReadableStream<Uint8Array>; // the encrypted upload, fed by write
  private sink?: ReadableStreamDefaultController<Uint8Array>;
  private sinkDead = false;
  private wake?: () => void;
  private held: Uint8Array[] = []; // writes not yet enqueued
  private heldBytes = 0;
  private bodyReader?: ReadableStreamDefaultReader<Uint8Array>;
  private pending?: Uint8Array; // the rest of a native chunk beyond ReadChunkBytes
  private respReader?: ReadableStreamDefaultReader<Uint8Array>;
  private head?: Promise<[number, Headers, boolean] | undefined>; // the transaction send started; readHead awaits it
  private answered = false; // the head arrived (or the transaction failed): writes stop waiting for the stack's pull
  handed = false; // the transaction owns body
  sendErr?: unknown; respErr?: unknown; bodyErr?: unknown; // native causes behind a Transport failure
  /** Set when the browser spool failed before anything was sent; a replayable body may be retried in memory. */
  spoolFailed = false;

  // The outcome, written by the terminal actions and read by the shim.
  response?: Response; // the native response, every field the stack set
  failure?: Error;
  passthrough = false; done = false; finished = false;
  prefix = EMPTY; publicKey?: Uint8Array; headers?: Headers;
  plain: Uint8Array[] = []; // EmitPlaintext since the last Read

  /** Binds a core state to the native pieces: fetchImpl performs one transaction from template; body is the caller's body or null. */
  constructor(
    public state: State, readonly session: Session, private readonly fetchImpl: typeof fetch, private readonly template: RequestInit,
    private readonly body: ReadableStream<Uint8Array> | null, private readonly bodySize?: number, private readonly memoryOnly = false,
  ) {
    if (body) this.frames = new ReadableStream<Uint8Array>({ start: (c) => { this.sink = c; }, pull: () => this.wake?.(), cancel: (reason) => this.dropSink(reason) });
  }

  // http: the five performers over fetch (send, readHead, write, read, close), written by hand.
  /** Starts one transaction and returns at once: the fetch (streaming the frames, or spooling them first) runs unawaited until readHead. */
  send(verb: string, url: string, headers: [string, string][], hasBody: boolean): void {
    this.handed = hasBody;
    this.head = this.transact(verb, url, headers, hasBody);
  }

  /** The head of the transaction send started, or undefined once it failed (the cause in sendErr). */
  readHead(): Promise<[number, Headers, boolean] | undefined> {
    return this.head ?? Promise.resolve(undefined);
  }

  /** A redirect is never followed; a caller's 'error' mode stays. */
  private async transact(verb: string, url: string, headers: [string, string][], hasBody: boolean): Promise<[number, Headers, boolean] | undefined> {
    let init = { ...this.template, method: verb, headers: new Headers(headers), body: null as BodyInit | null, duplex: 'half' } as RequestInit;
    let cleanup: (() => Promise<void>) | undefined;
    try {
      if (hasBody && canStreamUpload()) init.body = this.frames!;
      else if (hasBody && this.memoryOnly) init.body = await collect(this.frames!);
      else if (hasBody) {
        try { ({ body: init.body, cleanup } = await spool(this.frames!, this.bodySize)); } catch (err) { this.spoolFailed = true; throw err; }
      }
      let request = new Request(url, init);
      let response = await this.fetchImpl(request, request.redirect === 'error' ? undefined : { redirect: 'manual' });
      this.response = response;
      // An opaqueredirect hides a 3xx the stack refused to follow; it is reported as one.
      return [response.status, response.headers, response.redirected || response.type === 'opaqueredirect'];
    } catch (err) {
      this.sendErr = err;
      this.dropSink(); // the transport gave up; unblock the writes
      return undefined;
    } finally {
      this.answered = true;
      this.wake?.();
      // Response headers mean the upload finished; a removal failure must neither fail the exchange nor mask an error.
      await cleanup?.().catch(() => {});
    }
  }

  /** Feeds one encrypted chunk; WriteBatchBytes are enqueued at a time and awaited by the stack's pull (the backpressure); once the transport is gone the data is dropped. Last closes the upload, Aborted errors it with the code. */
  async write(data: Uint8Array, end: Datatype): Promise<void> {
    if (data.length > 0) { this.held.push(data); this.heldBytes += data.length; }
    if (end.is_More) { if (this.heldBytes >= WriteBatchBytes) await this.flush(); return; }
    await this.flush();
    let reason = end.is_Aborted ? error(end.dtor_code, 'request body failed', this.bodyErr) : undefined;
    try { if (reason) this.sink?.error(reason); else this.sink?.close(); } catch { /* already gone */ }
    this.closeBody(reason);
  }

  /** Enqueues the held writes as one chunk and waits for the stack to pull it; false once the transport is gone. */
  private async flush(): Promise<boolean> {
    if (this.sinkDead) { this.held = []; this.heldBytes = 0; return false; }
    if (this.heldBytes === 0) return true;
    let chunk = this.held[0];
    if (this.held.length > 1) { chunk = new Uint8Array(this.heldBytes); let at = 0; for (let part of this.held) { chunk.set(part, at); at += part.length; } }
    this.held = []; this.heldBytes = 0;
    try { this.sink!.enqueue(chunk); } catch { this.closeBody(this.sendErr); return false; }
    // shortcut: once the head arrived the rest of the upload is buffered unbounded, since a stack (or a mock) that answered early may never pull again; bound it if a streamed upload after an early head matters.
    if ((this.sink!.desiredSize ?? 1) <= 0 && !this.answered) await new Promise<void>((r) => { this.wake = r; });
    return !this.sinkDead;
  }

  /** Reads once from the caller's body or the native response. The caller's body is read at most ReadChunkBytes at a time, as Go's readChunk: the core slices a chunk once per frame, so a 1 MiB native chunk would be copied 128 times. */
  async read(stream: Datatype): Promise<[Uint8Array, boolean, boolean]> {
    if (stream.is_ResponseBody) {
      let body = this.response?.body;
      if (!body) return [EMPTY, true, true];
      try {
        let { done, value } = await (this.respReader ??= body.getReader()).read();
        return [value ?? EMPTY, done, true];
      } catch (err) { this.respErr = err; return [EMPTY, false, false]; }
    }
    if (!this.body) return [EMPTY, true, true];
    if (this.heldBytes > 0 && !(await this.flush())) { this.bodyErr = this.sendErr; return [EMPTY, false, false]; } // nothing sealed is held while the lane waits for the caller
    try {
      let chunk = this.pending, eof = false;
      if (!chunk) ({ done: eof, value: chunk = EMPTY } = await (this.bodyReader ??= this.body.getReader()).read());
      this.pending = chunk.length > ReadChunkBytes ? chunk.subarray(ReadChunkBytes) : undefined;
      return [chunk.subarray(0, ReadChunkBytes), eof, true];
    } catch (err) { this.bodyErr = err; return [EMPTY, false, false]; }
  }

  /** Releases the native stream: the response body with the failure, if any, as the cancel reason; the caller's body. Idempotent. */
  close(stream: Datatype): void {
    if (stream.is_RequestBody) return this.closeBody();
    (this.respReader ??= this.response?.body?.getReader())?.cancel(this.failure).catch(() => {});
  }

  /** The stack stopped pulling the upload (cancelled with `reason`, or the transaction failed): the caller's body is released with the cause, which also ends a pending read of it. */
  private dropSink(reason?: unknown): void {
    this.sinkDead = true;
    this.sendErr ??= reason;
    this.wake?.();
    this.closeBody(this.sendErr);
  }

  /** Releases the caller's body; idempotent. */
  private closeBody(reason?: unknown): void {
    (this.bodyReader ??= this.body?.getReader())?.cancel(reason).catch(() => {});
  }

  // The core's Http (PerformHttp in ehbp/events.dfy): each method converts at the runtime boundary and calls one binding.
  Send(verb: Str, url: Str, headers: HeadersSeq, hasBody: boolean): void { this.send(string(verb), string(url), headerPairs(headers), hasBody); }
  async ReadHead(): Promise<[boolean, BigNumber, HeadersSeq, boolean]> {
    let head = await this.readHead();
    return head ? [true, int(head[0]), headerSeq(head[1]), head[2]] : [false, int(0), headerSeq(new Headers()), false];
  }
  Write(data: Bytes, end: Datatype): Promise<void> { return this.write(bytes(data), end); }
  async Read(stream: Datatype): Promise<[boolean, Bytes, boolean]> {
    let [data, eof, ok] = await this.read(stream);
    return [ok, seq(data), eof];
  }
  Close(stream: Datatype): void { this.close(stream); }
  EmitPlaintext(data: Bytes): void { this.plain.push(bytes(data)); }
}
