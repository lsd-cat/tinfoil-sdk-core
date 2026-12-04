// pump: docs/ports.md section 2. The loop is the core's Run; feed runs it on
// one caller event and records the outcome. Then the conversions at the
// runtime boundary and the mapping of the core's codes. Nothing here decides
// anything about the protocol; the files of this package mirror
// ports/go/internal/native. (Older text called this the residue.)
package sh.tinfoil.ehbp.native

import EHBP.Code
import EHBPEvents.Action
import EHBPEvents.Event
import EHBPEvents.State
import EHBPEvents.Stream
import Std.Wrappers.Option
import Std.Wrappers.Result
import dafny.CodePoint
import dafny.DafnySequence
import dafny.Tuple2
import dafny.TypeDescriptor
import okhttp3.Headers
import sh.tinfoil.ehbp.protocol.ProtocolError
import java.io.IOException
import java.io.InputStream

/** feed runs the core's Run on one caller event (Start, DiscoverStart, ResponseHead, CallerRead or CallerClose) and records the outcome. */
internal fun Http.feed(e: Event) {
    synchronized(this) {
        val r = EHBPEvents.__default.Run(Crypto, this, session, state, e)
        state = r.dtor__0() as State
        @Suppress("UNCHECKED_CAST")
        val outcome = r.dtor__1() as Option<Action>
        val a = outcome.takeIf { it.is_Some }?.dtor_value()
        when {
            a == null -> {} // plaintext was emitted, or the exchange closed
            a.is_Passthrough -> { passthrough = true; prefix = bytes(a.dtor_prefix()) }
            a.is_Done -> { done = true; headers = headersOf(headerPairs(a.dtor_headers())) }
            a.is_Finished -> finished = true
            a.is_Discovered -> publicKey = bytes(a.dtor_publicKey())
            a.is_Fail -> failure = error(a.dtor_code(), string(a.dtor_message()), sendErr ?: respErr ?: bodyErr)
        }
    }
    if (!handed) close(Stream.create_RequestBody()) // the core never asked for the body
}

/**
 * BodyReader is the decrypted response body after Done: each read drives the
 * core with CallerRead until it emits plaintext, finishes or fails; close releases it.
 */
internal class BodyReader(private val x: Http) : InputStream() {
    private var pending = ByteArray(0)
    private var pos = 0
    private var err: Throwable? = null
    private var eof = false

    override fun read(): Int = ByteArray(1).let { if (read(it, 0, 1) < 0) -1 else it[0].toInt() and 0xff }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        while (pos == pending.size) {
            err?.let { throw it }
            if (eof) return -1
            x.feed(Event.create_CallerRead())
            pending = x.plain
            x.plain = ByteArray(0)
            pos = 0
            err = x.failure
            eof = x.finished
        }
        val n = minOf(len, pending.size - pos)
        System.arraycopy(pending, pos, b, off, n)
        pos += n
        return n
    }

    override fun close() = x.feed(Event.create_CallerClose())
}

// conversions: the runtime boundary only.

internal typealias Bytes = DafnySequence<out Byte>
internal typealias Str = DafnySequence<out CodePoint>
internal typealias HeaderSeq = DafnySequence<out Tuple2<Str, Str>>

private val strTd: TypeDescriptor<Str> = DafnySequence._typeDescriptor(TypeDescriptor.UNICODE_CHAR)
private val headerTd: TypeDescriptor<Tuple2<Str, Str>> = Tuple2._typeDescriptor(strTd, strTd)

internal fun seq(b: ByteArray): Bytes = DafnySequence.fromBytes(b)
@Suppress("UNCHECKED_CAST")
internal fun bytes(s: Bytes): ByteArray = DafnySequence.toByteArray(s as DafnySequence<Byte>)
internal fun str(s: String): Str = DafnySequence.asUnicodeString(s)
internal fun string(s: Str): String = s.verbatimString()

/** headerSeq converts headers to the core's seq<(string, string)>, one entry per value. */
internal fun headerSeq(h: Iterable<Pair<String, String>>): HeaderSeq = DafnySequence.fromList(headerTd, h.map { (n, v) -> Tuple2.create<Str, Str>(str(n), str(v)) })

/** headerPairs converts the core's header list back to name/value pairs. */
internal fun headerPairs(s: HeaderSeq): List<Pair<String, String>> = s.map { string(it.dtor__0()) to string(it.dtor__1()) }

internal fun headersOf(pairs: List<Pair<String, String>>): Headers = Headers.Builder().apply { for ((n, v) in pairs) addUnsafeNonAscii(n, v) }.build()

// mapping: from the core's CodeString; no table of strings.

/** code maps a core code to the canonical protocol code; Transport has none. */
internal fun code(c: Code): sh.tinfoil.ehbp.protocol.Code? = string(EHBP.__default.CodeString(c)).let { s -> sh.tinfoil.ehbp.protocol.Code.entries.firstOrNull { it.value == s } }

/** error turns a core failure into a Kotlin exception: a coded ProtocolError, or the native cause of a Transport failure. */
internal fun error(c: Code, message: String, cause: Throwable?): Throwable = code(c)?.let { ProtocolError(it, message, cause) } ?: cause ?: IOException(message)

/** unwrap returns a Success result's value or throws its Fault. */
internal fun <T> unwrap(r: Result<T, EHBP.Fault>): T {
    if (r.is_Failure) throw error(r.dtor_error().dtor_code(), string(r.dtor_error().dtor_message()), null)
    return r.dtor_value()
}

/** selfCheck runs the core's primitive vectors through this port's Crypto; empty means pass. */
internal fun selfCheck(): List<String> {
    val results = EHBPEvents.__default.SelfCheckActions().map { EHBPEvents.__default.PerformCrypto(Crypto, it).dtor_e() }
    return EHBPEvents.__default.SelfCheckJudge(DafnySequence.fromList(Event._typeDescriptor(), results)).map { string(it) }
}
