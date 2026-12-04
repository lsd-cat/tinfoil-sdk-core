import Foundation

// http: the only block holding native state. One Http per request or
// discovery; the bindings are its methods, reached from the core's Run
// through the callback in Pump.swift, so they block: `send` starts the
// URLSession task and returns, `readHead` waits for its head, `write` fills
// the bound stream pair URLSession reads as a chunked body, `read` pops what
// the per-task delegate collected.

/// Pull-based request body: return the next plaintext chunk, or nil at end.
public typealias RequestBodySource = () throws -> Data?

typealias Chunks = AsyncThrowingStream<Data, Error>

/// The outcome, written by the terminal actions and read by the shim.
struct Outcome {
    var failure: Error?
    var passthrough = false, done = false, finished = false
    var status: Int64 = 0
    var headers: Headers = []
    var prefix = Data(), publicKey = Data()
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
