import EHBPCore
import Foundation

// http: the only block holding native state. One Http per request or
// discovery; the bindings are its methods, reached from the core's Run
// through `callback` below, so they block: `send` starts the
// URLSession task and returns, `readHead` waits for its head, `write` fills
// the bound stream pair URLSession reads as a chunked body, `read` pops what
// the per-task delegate collected. `feed` is the entry into Run
// (docs/ports.md section 2); then the bodies handed to the caller and the
// header conversions (bytes and strings cross the FFI as they are).

/// Pull-based request body: return the next plaintext chunk, or nil at end.
public typealias RequestBodySource = () throws -> Data?

typealias Chunks = AsyncThrowingStream<Data, Error>

/// What the trait methods write for the shim.
struct Outcome {
    var plain = Data()        // EmitPlaintext since the last Read
    var cause: Error?         // the native error behind a Transport failure
    var generation: UInt64?   // what beginSession handed out, for cancellation
}

final class Http: @unchecked Sendable {
    let state: CoreState
    let session: Session
    let urlSession: URLSession
    let lock = NSLock()
    var out = Outcome()
    private var body: RequestBodySource?          // the caller's request body, nil when absent
    private var output: OutputStream?             // the encrypted upload, fed by write
    private var task: URLSessionDataTask?         // the native transaction
    private var delegate: ResponseDelegate?       // its head and body
    private var supplied: [Data]?                 // a pre-supplied response body (the token-only path)

    /// Binds a core state to the native pieces: `urlSession` performs one HTTP
    /// transaction; `body` is the caller's body or nil; `response` is a
    /// pre-supplied body for the token-only path.
    init(state: CoreState, session: Session, urlSession: URLSession, body: RequestBodySource?, response: [Data]? = nil) {
        self.state = state; self.session = session; self.urlSession = urlSession; self.body = body
        supplied = response
    }

    /// Runs the core's Run on one caller event (Start, DiscoverStart, ResponseHead on the token-only path,
    /// CallerRead or CallerClose): the terminal action it reached, if any, read through its associated
    /// values; a Fail is thrown instead. Cancelling the caller's task cancels the transaction.
    func feed(_ e: Event) async throws -> Action? {
        let outcome = await withTaskCancellationHandler {
            await blocking { self.state.run(e, callback, Unmanaged.passUnretained(self).toOpaque()) }
        } onCancel: { cancel() }
        if case let .fail(code, message) = outcome {
            throw lock.withLock { defer { out.cause = nil }; return error(code, message, out.cause) }
        }
        return outcome
    }

    // http: the five performers over URLSession (send, readHead, write, read, close), written by hand.
    /// Starts the transaction and returns; a URL the platform cannot parse is the cause readHead reports.
    func send(_ verb: String, _ url: String, _ headers: Headers, _ hasBody: Bool) {
        guard let target = URL(string: url) else { return lock.withLock { out.cause = EHBPError.network("invalid URL: \(url)") } }
        var request = URLRequest(url: target)
        request.httpMethod = verb
        for (name, value) in headers { request.addValue(value, forHTTPHeaderField: name) }
        if hasBody {
            var input: InputStream?
            Foundation.Stream.getBoundStreams(withBufferSize: 64 * 1024, inputStream: &input, outputStream: &output)
            request.httpBodyStream = input
            output?.open()
        }
        let delegate = ResponseDelegate()
        let task = urlSession.dataTask(with: request)
        task.delegate = delegate
        lock.withLock { self.task = task; self.delegate = delegate }
        task.resume()
    }

    /// Waits for the response head. The task delegate refuses every redirect, so `redirected` is never true.
    func readHead() -> (Int64, Headers, Bool)? {
        let current: ResponseDelegate? = lock.withLock { delegate }
        guard let head = current?.head() else {
            let cause: Error? = current?.error
            lock.withLock { out.cause = out.cause ?? cause }
            return nil
        }
        return (Int64(head.statusCode), headerSeq(head), false)
    }

    /// Feeds one encrypted chunk and, by `end`, ends the upload: Last closes
    /// the stream, Aborted cancels the transaction with the code as the cause.
    /// Blocks on the bound buffer; once the stream is gone the data is dropped.
    func write(_ data: Data, _ end: BodyEnd) {
        if case .aborted(let code) = end {
            lock.withLock { out.cause = error(code, "request body failed", out.cause) }
            task?.cancel()
        }
        guard let output = lock.withLock({ output }) else { return }
        data.withUnsafeBytes { (buf: UnsafeRawBufferPointer) in
            var at = 0
            while at < buf.count {
                let n = output.write(buf.baseAddress!.advanced(by: at).assumingMemoryBound(to: UInt8.self), maxLength: buf.count - at)
                if n <= 0 { return }
                at += n
            }
        }
        if case .more = end { return }
        output.close()
        lock.withLock { self.output = nil; body = nil }
    }

    /// Reads once from the caller's body or the native response: the chunk and eof; nil on a failure, kept as the cause.
    func read(_ stream: Stream) -> (Data, Bool)? {
        do {
            if stream == .requestBody {
                guard let body else { return nil }
                return try body().map { ($0, false) } ?? (Data(), true)
            }
            if supplied != nil { return supplied!.isEmpty ? (Data(), true) : (supplied!.removeFirst(), false) }
            guard let delegate = lock.withLock({ delegate }) else { return nil }
            return try delegate.next().map { ($0, false) } ?? (Data(), true)
        } catch {
            lock.withLock { out.cause = error }
            return nil
        }
    }

    /// Releases the native stream.
    func close(_ stream: Stream) {
        lock.withLock {
            if stream == .requestBody { body = nil; output?.close(); output = nil } else { task?.cancel(); delegate = nil; supplied = nil }
        }
    }

    /// Cancellation: the transaction stops (which unblocks a waiting binding) and the token this exchange
    /// published, if still current, is cleared.
    func cancel() {
        let generation = lock.withLock { defer { out.generation = nil }; return out.generation }
        task?.cancel()
        if let generation { session.clearToken(generation) }
    }
}

/// The one tag table of the callback (docs/swift-ffi.md): EHBP's Crypto, Http and Session methods in
/// declaration order (ehbp/events.dfy), then the Sigstore and verifier methods of the Native trait (shared/native.dfy).
enum Method: UInt8 {
    case x25519, mlKem768Encaps, sha3, hmacSha256, aeadSeal, aeadOpen, randomBytes
    case send, readHead, write, read, close, emitPlaintext
    case beginSession, publishToken, clearToken
    case sha256, sha384, verifyEcdsa, verifyEd25519, verifyEcdsaSha256, verifyEcdsaSha384, verifyRsaPssSha384
}

/// The one callback of every entry point: decodes the call, performs it on the Http
/// behind `ctx` (nil for the crypto methods of a self-check), hands the encoded result back malloc'd (Rust frees it).
let callback: EhbpCallback = { ctx, method, input, len, out, outLen in
    let x = { Unmanaged<Http>.fromOpaque(ctx!).takeUnretainedValue() }
    var r = Reader(len == 0 ? Data() : Data(bytes: input!, count: len))
    var w = Writer()
    switch Method(rawValue: method) {
    case .x25519: let scalar = r.bytes(), point = r.bytes(); w.bytes(x25519(scalar, point))
    case .mlKem768Encaps: let (ss, ct) = mlKem768Encaps(r.bytes()); w.bytes(ss); w.bytes(ct)
    case .sha3: w.bytes(sha3(r.bytes()))
    case .hmacSha256: let key = r.bytes(), data = r.bytes(); w.bytes(hmacSha256(key, data))
    case .aeadSeal: let key = r.bytes(), nonce = r.bytes(), plaintext = r.bytes(); w.bytes(aeadSeal(key, nonce, plaintext))
    case .aeadOpen:
        let key = r.bytes(), nonce = r.bytes(), ciphertext = r.bytes()
        let (ok, plaintext) = aeadOpen(key, nonce, ciphertext)
        w.bool(ok); w.bytes(plaintext)
    case .randomBytes: w.bytes(randomBytes(Int(r.int())))
    case .send: let verb = r.str(), url = r.str(), headers = r.headers(); x().send(verb, url, headers, r.bool())
    case .readHead:
        if let (status, headers, redirected) = x().readHead() { w.bool(true); w.int(status); w.headers(headers); w.bool(redirected) }
        else { w.bool(false); w.int(0); w.headers([]); w.bool(false) }
    case .write: let data = r.bytes(); x().write(data, r.bodyEnd())
    case .read:
        if let (data, eof) = x().read(r.stream()) { w.bool(true); w.bytes(data); w.bool(eof) }
        else { w.bool(false); w.bytes(Data()); w.bool(false) }
    case .close: x().close(r.stream())
    case .emitPlaintext: let data = r.bytes(), x = x(); x.lock.withLock { x.out.plain.append(data) }
    case .beginSession:
        let x = x(), generation = x.session.beginSession()
        x.lock.withLock { x.out.generation = generation }
        w.u64(generation)
    case .publishToken: let generation = r.u64(), exportedSecret = r.bytes(); x().session.publishToken(generation, exportedSecret, r.bytes())
    case .clearToken: x().session.clearToken(r.u64())
    // The Sigstore and verifier cores' methods: stateless, ctx is nil.
    case .sha256: w.bytes(sha256(r.bytes()))
    case .sha384: w.bytes(sha384(r.bytes()))
    case .verifyEcdsa: let spki = r.bytes(), digest = r.bytes(); w.bool(verifyEcdsa(spki, digest, r.bytes()))
    case .verifyEd25519: let spki = r.bytes(), msg = r.bytes(); w.bool(verifyEd25519(spki, msg, r.bytes()))
    case .verifyEcdsaSha256: let spki = r.bytes(), msg = r.bytes(); w.bool(verifyEcdsaSha256(spki, msg, r.bytes()))
    case .verifyEcdsaSha384: let spki = r.bytes(), msg = r.bytes(); w.bool(verifyEcdsaSha384(spki, msg, r.bytes()))
    case .verifyRsaPssSha384: let spki = r.bytes(), msg = r.bytes(); w.bool(verifyRsaPssSha384(spki, msg, r.bytes()))
    case nil: return 1
    }
    precondition(r.atEnd, "core: trailing bytes")
    return handOut(w, out, outLen)
}

/// Runs `f` off the cooperative pool: the bindings block on the transport.
/// shortcut: a run holds a GCD worker thread; move to a dedicated Thread if many exchanges run at once.
private func blocking<T>(_ f: @escaping @Sendable () -> T) async -> T {
    await withCheckedContinuation { c in DispatchQueue.global().async { c.resume(returning: f()) } }
}

/// Keeps `onDrop` alive with the caller's stream; dropping the stream runs it.
private final class Lifetime { let onDrop: () -> Void; init(_ onDrop: @escaping () -> Void) { self.onDrop = onDrop }; deinit { onDrop() } }

/// The pass-through body: the bytes the core read ahead, then the rest of the native response.
func passthrough(_ x: Http, prefix: Data) -> Chunks {
    let lifetime = Lifetime { x.cancel() }
    var ahead: Data? = prefix.isEmpty ? nil : prefix
    return Chunks {
        _ = lifetime
        if let p = ahead { ahead = nil; return p }
        guard let (chunk, eof) = await blocking({ x.read(.responseBody) }) else { throw x.out.cause ?? EHBPError.network("response body failed") }
        return eof && chunk.isEmpty ? nil : chunk
    }
}

/// The decrypted body after Done: each pull drives the core with CallerRead until it emits plaintext, finishes or fails.
func plaintext(_ x: Http) -> Chunks {
    var ended = false
    let lifetime = Lifetime { if !ended { Task { _ = try? await x.feed(.callerClose) } } }
    return Chunks {
        _ = lifetime
        while !ended {
            let a: Action?
            do { a = try await x.feed(.callerRead) } catch { ended = true; throw error }
            let plain = x.lock.withLock { defer { x.out.plain = Data() }; return x.out.plain }
            if case .finished = a { ended = true }
            if !plain.isEmpty { return plain }
        }
        return nil
    }
}

// conversions: headers, the one shape that changes at the FFI.

/// The core's header list: URLSession coalesces repeated names into one value.
func headerSeq(_ response: HTTPURLResponse) -> Headers {
    response.allHeaderFields.compactMap { name, value in (name as? String).map { ($0, "\(value)") } }
}

/// The core's header list back as the native dictionary; repeated names join with ", ".
func headerPairs(_ headers: Headers) -> [String: String] {
    var map = [String: String]()
    for (name, value) in headers { map[name] = map[name].map { "\($0), \(value)" } ?? value }
    return map
}

/// One URLSession transaction: the head, then the body as chunks, handed to blocking readers.
private final class ResponseDelegate: NSObject, URLSessionDataDelegate {
    private let lock = NSLock()
    private var response: HTTPURLResponse?
    private var chunks: [Data] = []
    private(set) var error: Error?
    private let headReady = DispatchSemaphore(value: 0)
    private let items = DispatchSemaphore(value: 0)

    /// The head, or nil once the task completed without one.
    func head() -> HTTPURLResponse? {
        headReady.wait()
        return lock.withLock { response }
    }

    /// The next chunk, nil at the end, or the completion error.
    func next() throws -> Data? {
        items.wait()
        return try lock.withLock {
            if !chunks.isEmpty { return chunks.removeFirst() }
            items.signal() // completed: every later read returns at once
            if let error { throw error }
            return nil
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse, completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        lock.withLock { self.response = response as? HTTPURLResponse }
        headReady.signal()
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.withLock { chunks.append(data) }
        items.signal()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.withLock { self.error = error }
        headReady.signal()
        items.signal()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
