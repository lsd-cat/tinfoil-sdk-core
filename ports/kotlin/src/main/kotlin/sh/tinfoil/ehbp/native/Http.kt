package sh.tinfoil.ehbp.native

import EHBPEvents.Action
import EHBPEvents.BodyEnd
import EHBPEvents.Event
import EHBPEvents.State
import EHBPEvents.Stream
import Std.Wrappers.Option
import dafny.DafnySequence
import dafny.Tuple2
import dafny.Tuple3
import dafny.Tuple4
import dafny.TypeDescriptor
import okhttp3.Headers
import okhttp3.MediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okio.Buffer
import okio.BufferedSink
import okio.Pipe
import okio.Source
import okio.buffer
import sh.tinfoil.ehbp.Bytes
import sh.tinfoil.ehbp.HeaderSeq
import sh.tinfoil.ehbp.Str
import sh.tinfoil.ehbp.bytes
import sh.tinfoil.ehbp.protocol.error
import java.io.IOException
import java.io.InputStream
import java.math.BigInteger
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

// http: the only block holding native state. One Http per request or
// discovery; the bindings are its methods and feed is its entry into the
// core's Run (docs/ports.md section 2). Then the decrypted body and the
// header conversions, the one shape the runtime lacks.

/**
 * Http binds a core state to the native pieces: one OkHttp transaction on
 * [client] (built to never follow redirects) and the caller's request body, or
 * null.
 */
internal class Http(
    state: State = State.Default(),
    internal val session: Session = Session(),
    private val client: OkHttpClient = OkHttpClient(),
    private val body: RequestBody? = null,
) : EHBPEvents.Http {
    var state = state
        internal set
    private val upload = Pipe(256L * 1024) // the encrypted upload, fed by write
    private val producer = Pipe(64L * 1024) // the caller's body, pushed by its writeTo on its own thread
    private val worker by lazy {
        if (client.callTimeoutMillis > 0) producer.source.timeout().deadline(client.callTimeoutMillis.toLong(), TimeUnit.MILLISECONDS)
        thread(name = "EHBP request body", isDaemon = true) {
            val sink = producer.sink.buffer()
            try { body!!.writeTo(sink); sink.flush() } catch (e: Throwable) { bodyErr = e } finally { producer.sink.runCatching { close() } }
        }
    }
    internal var handed = false // Send took the body
    private val headReady = CountDownLatch(1) // counted down on the transaction's thread, with answer set (API 1: no CompletableFuture below API 24)
    @Volatile private var answer: Response? = null
    internal var sendErr: Throwable? = null
    internal var respErr: Throwable? = null
    @Volatile internal var bodyErr: Throwable? = null // native causes behind a Transport failure
    @Volatile private var abortErr: Throwable? = null
    private val bodyRequired = setOf("POST", "PUT", "PATCH", "PROPPATCH", "REPORT") // what OkHttp's HttpMethod.requiresRequestBody says

    var response: Response? = null // the native response, every field the stack set
    var plain = ByteArray(0) // EmitPlaintext since the last Read

    /**
     * feed runs the core's Run on one caller event (Start, DiscoverStart, ResponseHead, CallerRead or
     * CallerClose): the terminal action it reached, if any, read through its accessors; a Fail is thrown instead.
     */
    fun feed(e: Event): Action? {
        val a = synchronized(this) {
            val r = EHBPEvents.__default.Run(Crypto, this, session, state, e)
            state = r.dtor__0() as State
            @Suppress("UNCHECKED_CAST")
            (r.dtor__1() as Option<Action>).takeIf { it.is_Some }?.dtor_value()
        }
        if (!handed) close(Stream.create_RequestBody()) // the core never asked for the body
        if (a != null && a.is_Fail) throw error(a.dtor_code(), a.dtor_message().verbatimString(), sendErr ?: respErr ?: bodyErr)
        return a
    }

    // http: the performers over OkHttp (send, readHead, write, read, close), written by hand.
    /** send starts the transaction on its own thread and returns at once; the writes that follow feed the pipe it uploads. */
    fun send(verb: String, url: String, headers: List<Pair<String, String>>, hasBody: Boolean) {
        handed = hasBody
        // OkHttp insists on a body object for POST and friends; an empty one is bodyless on the wire.
        val native = if (hasBody) streaming() else if (verb in bodyRequired) ByteArray(0).toRequestBody() else null
        thread(name = "EHBP transaction", isDaemon = true) {
            try {
                answer = client.newCall(Request.Builder().url(url).headers(headersOf(headers)).method(verb, native).build()).execute()
            } catch (e: Throwable) {
                sendErr = e
                upload.source.close() // the transport gave up; a blocked write returns
            } finally {
                headReady.countDown()
            }
        }
    }

    /** readHead waits for the transaction's head: ok, status, headers. */
    fun readHead(): Triple<Boolean, Int, Headers?> {
        headReady.await()
        val resp = answer ?: return Triple(false, 0, null)
        response = resp
        return Triple(true, resp.code, resp.headers)
    }

    /** streaming is the unknown-length, one-shot upload: every chunk write feeds is flushed to the wire. */
    private fun streaming() = object : RequestBody() {
        override fun contentType(): MediaType? = null
        override fun contentLength() = -1L
        override fun isOneShot() = true
        override fun writeTo(sink: BufferedSink) {
            val buf = Buffer()
            while (upload.source.read(buf, 64L * 1024) >= 0) {
                sink.write(buf, buf.size)
                sink.flush()
            }
            abortErr?.let { throw it }
        }
    }

    /** write feeds one encrypted chunk, blocking while the pipe is full; a chunk the transport no longer reads is dropped. Last ends the upload, Aborted fails it with the code. */
    fun write(data: ByteArray, end: BodyEnd) {
        try {
            if (data.isNotEmpty()) upload.sink.write(Buffer().write(data), data.size.toLong())
        } catch (e: IOException) {
            close(Stream.create_RequestBody())
            return
        }
        if (end.is_More) return
        if (end.is_Aborted) abortErr = error(end.dtor_code(), "request body failed", bodyErr)
        upload.sink.close()
        close(Stream.create_RequestBody())
    }

    /** read reads once from the caller's body or the native response: chunk, eof, ok. */
    fun read(stream: Stream): Triple<ByteArray, Boolean, Boolean> {
        if (stream.is_RequestBody) worker
        val source = if (stream.is_RequestBody) producer.source else response!!.body!!.source()
        val (chunk, eof) = try { readChunk(source) } catch (e: IOException) {
            if (stream.is_RequestBody) bodyErr = e else respErr = e
            return Triple(ByteArray(0), false, false)
        }
        return Triple(chunk, eof, !(stream.is_RequestBody && eof && bodyErr != null))
    }

    /** close releases the native stream. */
    fun close(stream: Stream) {
        if (stream.is_RequestBody) producer.source.close() else response?.body?.close()
    }

    private fun readChunk(source: Source): Pair<ByteArray, Boolean> {
        val buf = Buffer()
        val n = source.read(buf, 64L * 1024)
        return buf.readByteArray() to (n < 0)
    }

    // The core's Http: each method converts at the runtime boundary and calls one binding.
    override fun Send(verb: Str, url: Str, headers: HeaderSeq, hasBody: Boolean) = send(verb.verbatimString(), url.verbatimString(), headerPairs(headers), hasBody)
    override fun ReadHead(): Tuple4<Boolean, BigInteger, HeaderSeq, Boolean> =
        readHead().let { (ok, status, head) -> Tuple4.create(ok, BigInteger.valueOf(status.toLong()), headerSeq(head ?: emptyList()), false) }
    override fun Write(data: Bytes, end: BodyEnd) = write(bytes(data), end)
    override fun Read(stream: Stream): Tuple3<Boolean, Bytes, Boolean> = read(stream).let { (data, eof, ok) -> Tuple3.create(ok, DafnySequence.fromBytes(data), eof) }
    override fun Close(stream: Stream) = close(stream)
    override fun EmitPlaintext(data: Bytes) { plain += bytes(data) }
}

/**
 * BodyReader is the decrypted response body after Done: each read drives the
 * core with CallerRead until it emits plaintext, finishes or fails; close releases it.
 */
internal class BodyReader(private val x: Http) : InputStream() {
    private var pending = ByteArray(0)
    private var pos = 0
    private var err: Throwable? = null // sticky: the failure feed threw
    private var eof = false

    override fun read(): Int = ByteArray(1).let { if (read(it, 0, 1) < 0) -1 else it[0].toInt() and 0xff }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        while (pos == pending.size) {
            err?.let { throw it }
            if (eof) return -1
            val a = try { x.feed(Event.create_CallerRead()) } catch (e: Throwable) { err = e; null }
            pending = x.plain
            x.plain = ByteArray(0)
            pos = 0
            eof = a?.is_Finished == true
        }
        val n = minOf(len, pending.size - pos)
        System.arraycopy(pending, pos, b, off, n)
        pos += n
        return n
    }

    override fun close() { x.feed(Event.create_CallerClose()) }
}

// conversions: headers, the one shape the runtime lacks (bytes and strings are
// its own: DafnySequence.fromBytes, bytes, asUnicodeString, verbatimString).

private val strTd: TypeDescriptor<Str> = DafnySequence._typeDescriptor(TypeDescriptor.UNICODE_CHAR)
private val headerTd: TypeDescriptor<Tuple2<Str, Str>> = Tuple2._typeDescriptor(strTd, strTd)

/** headerSeq converts headers to the core's seq<(string, string)>, one entry per value. */
internal fun headerSeq(h: Iterable<Pair<String, String>>): HeaderSeq = DafnySequence.fromList(headerTd, h.map { (n, v) -> Tuple2.create<Str, Str>(DafnySequence.asUnicodeString(n), DafnySequence.asUnicodeString(v)) })

/** headerPairs converts the core's header list back to name/value pairs. */
internal fun headerPairs(s: HeaderSeq): List<Pair<String, String>> = s.map { it.dtor__0().verbatimString() to it.dtor__1().verbatimString() }

internal fun headersOf(pairs: List<Pair<String, String>>): Headers = Headers.Builder().apply { for ((n, v) in pairs) addUnsafeNonAscii(n, v) }.build()
