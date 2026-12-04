// pump: what is left around the core's Run (docs/ports.md section 2): the
// C callback that is the three trait objects, `feed`, the bodies handed to
// the caller, the conversions at the runtime boundary and the mapping of the
// core's codes. Nothing here decides anything about the protocol; the files
// of this directory mirror Go's ports/go/internal/native.

import EHBPCore
import Foundation

/// The trait methods of ehbp/events.dfy in declaration order: the callback's method tag (docs/swift-ffi.md).
enum Method: UInt8 {
    case x25519, hmacSha256, aeadSeal, aeadOpen, randomBytes
    case send, readHead, write, read, close, emitPlaintext
    case beginSession, publishToken, clearToken
}

/// The one callback of `ehbp_run`: decodes the call, performs it on the Http
/// behind `ctx`, hands the encoded result back malloc'd (Rust frees it).
private let callback: EhbpCallback = { ctx, method, input, len, out, outLen in
    let x = Unmanaged<Http>.fromOpaque(ctx!).takeUnretainedValue()
    var r = Reader(len == 0 ? Data() : Data(bytes: input!, count: len))
    var w = Writer()
    switch Method(rawValue: method) {
    case .x25519: let scalar = r.bytes(), point = r.bytes(); w.bytes(x25519(scalar, point))
    case .hmacSha256: let key = r.bytes(), data = r.bytes(); w.bytes(hmacSha256(key, data))
    case .aeadSeal: let key = r.bytes(), nonce = r.bytes(), plaintext = r.bytes(); w.bytes(aeadSeal(key, nonce, plaintext))
    case .aeadOpen:
        let key = r.bytes(), nonce = r.bytes(), ciphertext = r.bytes()
        let (ok, plaintext) = aeadOpen(key, nonce, ciphertext)
        w.bool(ok); w.bytes(plaintext)
    case .randomBytes: w.bytes(randomBytes(Int(r.int())))
    case .send: let verb = r.str(), url = r.str(), headers = r.headers(); x.send(verb, url, headers, r.bool())
    case .readHead:
        if let (status, headers, redirected) = x.readHead() { w.bool(true); w.int(status); w.headers(headers); w.bool(redirected) }
        else { w.bool(false); w.int(0); w.headers([]); w.bool(false) }
    case .write: let data = r.bytes(); x.write(data, r.bodyEnd())
    case .read:
        if let (data, eof) = x.read(r.stream()) { w.bool(true); w.bytes(data); w.bool(eof) }
        else { w.bool(false); w.bytes(Data()); w.bool(false) }
    case .close: x.close(r.stream())
    case .emitPlaintext: let data = r.bytes(); x.lock.withLock { x.out.plain.append(data) }
    case .beginSession:
        let generation = x.session.beginSession()
        x.lock.withLock { x.out.generation = generation }
        w.u64(generation)
    case .publishToken: let generation = r.u64(), exportedSecret = r.bytes(); x.session.publishToken(generation, exportedSecret, r.bytes())
    case .clearToken: x.session.clearToken(r.u64())
    case nil: return 1
    }
    precondition(r.atEnd, "core: trailing bytes")
    let n = w.data.count
    let buf = malloc(max(n, 1))!.assumingMemoryBound(to: UInt8.self)
    w.data.copyBytes(to: buf, count: n)
    out!.pointee = buf
    outLen!.pointee = n
    return 0
}

/// Runs `f` off the cooperative pool: the bindings block on the transport.
/// shortcut: a run holds a GCD worker thread; move to a dedicated Thread if many exchanges run at once.
private func blocking<T>(_ f: @escaping @Sendable () -> T) async -> T {
    await withCheckedContinuation { c in DispatchQueue.global().async { c.resume(returning: f()) } }
}

extension Http {
    /// Runs the core on one caller event: Start, DiscoverStart, ResponseHead
    /// (the token-only path), CallerRead or CallerClose; the outcome is
    /// recorded, none when plaintext was emitted or the exchange closed.
    /// Cancelling the caller's task cancels the transaction.
    func feed(_ e: Event) async {
        await withTaskCancellationHandler {
            let outcome = await blocking { self.state.run(e, callback, Unmanaged.passUnretained(self).toOpaque()) }
            lock.withLock {
                switch outcome {
                case let .passthrough(status, headers, prefix): (out.passthrough, out.status, out.headers, out.prefix) = (true, status, headers, prefix)
                case let .done(status, headers): (out.done, out.status, out.headers) = (true, status, headers)
                case .finished: out.finished = true
                case let .discovered(publicKey): out.publicKey = publicKey
                case let .fail(code, message): out.failure = error(code, message, out.cause); out.cause = nil
                default: break
                }
            }
        } onCancel: { cancel() }
    }
}

/// Keeps `onDrop` alive with the caller's stream; dropping the stream runs it.
private final class Lifetime { let onDrop: () -> Void; init(_ onDrop: @escaping () -> Void) { self.onDrop = onDrop }; deinit { onDrop() } }

/// The pass-through body: the bytes the core read ahead, then the rest of the native response.
func passthrough(_ x: Http) -> Chunks {
    let lifetime = Lifetime { x.cancel() }
    var prefix: Data? = x.out.prefix.isEmpty ? nil : x.out.prefix
    return Chunks {
        _ = lifetime
        if let p = prefix { prefix = nil; return p }
        guard let (chunk, eof) = await blocking({ x.read(.responseBody) }) else { throw x.out.cause ?? EHBPError.network("response body failed") }
        return eof && chunk.isEmpty ? nil : chunk
    }
}

/// The decrypted body after Done: each pull drives the core with CallerRead until it emits plaintext, finishes or fails.
func plaintext(_ x: Http) -> Chunks {
    let lifetime = Lifetime { if !x.out.finished { Task { await x.feed(.callerClose) } } }
    return Chunks {
        _ = lifetime
        while true {
            if x.out.finished || x.out.failure != nil { return nil }
            await x.feed(.callerRead)
            let plain = x.lock.withLock { defer { x.out.plain = Data() }; return x.out.plain }
            if !plain.isEmpty { return plain }
            if let failure = x.out.failure { throw failure }
            if x.out.finished { return nil }
        }
    }
}

// conversions: the runtime boundary only. Bytes and strings cross the FFI as
// they are; only headers change shape.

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

// mapping: from the core's CodeString; no table of strings.

/// The canonical code of a core code; Transport has none.
func code(_ c: Code) -> EHBPErrorCode? {
    EHBPErrorCode(rawValue: Core.codeString(c))
}

/// A core failure as a Swift error: a coded protocol error, or the native
/// cause of a Transport failure.
func error(_ c: Code, _ message: String, _ cause: Error?) -> Error {
    switch (code(c), cause) {
    case (let code?, let cause?): return EHBPError(code, "\(message): \(cause.localizedDescription)")
    case (let code?, nil): return EHBPError(code, message)
    case (nil, let cause?): return cause
    case (nil, nil): return EHBPError.network(message)
    }
}

// Self-check: the core's primitive vectors through this port's crypto.

func selfCheck() -> [String] {
    var results: [Event] = []
    for a in Core.selfCheckActions() {
        switch a {
        case let .hmacSha256(key, data): results.append(.hmacResult(mac: hmacSha256(key, data)))
        case let .x25519(scalar, point): results.append(.x25519Result(point: x25519(scalar, point)))
        case let .aeadSeal(key, nonce, plaintext): results.append(.aeadSealResult(ciphertext: aeadSeal(key, nonce, plaintext)))
        case let .aeadOpen(key, nonce, ciphertext):
            let (ok, plaintext) = aeadOpen(key, nonce, ciphertext)
            results.append(.aeadOpenResult(ok: ok, plaintext: plaintext))
        case let .randomBytes(length): results.append(.randomResult(data: randomBytes(Int(length))))
        default: break
        }
    }
    return Core.selfCheckJudge(results)
}
