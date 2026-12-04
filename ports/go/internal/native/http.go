package native

import (
	"bufio"
	"cmp"
	"errors"
	"io"
	"net/http"
	neturl "net/url"
	"sync"

	ev "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/EHBPEvents"
	wrappers "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Std_Wrappers"
	_dafny "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/dafny"
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/protocol"
)

// http: the only block holding native state; one Http per request or
// discovery. Feed is its entry into the core's Run (docs/ports.md section 2).

type Http struct {
	mu                        sync.Mutex
	state                     ev.State
	session                   *Session
	do                        func(*http.Request) (*http.Response, error)
	tmpl                      *http.Request
	body                      io.ReadCloser  // the caller's request body, nil when absent
	pr                        *io.PipeReader // the encrypted upload, fed by Write
	pw                        *io.PipeWriter
	wbuf                      *bufio.Writer // frames are batched; a pipe write is a goroutine hand-off
	handed                    bool          // the transaction owns body
	head                      chan struct{} // closed once the transaction has its head or failed
	respBody                  io.ReadCloser // the native response body
	sendErr, respErr, bodyErr error         // native causes behind a Transport failure

	Response *http.Response // the native response, every field the stack set
	Plain    []byte         // EmitPlaintext since the last Read
}

// NewHttp binds a core state to the native pieces: send performs one HTTP transaction from template; body is the caller's body or nil.
func NewHttp(state ev.State, session *Session, send func(*http.Request) (*http.Response, error), template *http.Request, body io.ReadCloser) *Http {
	x := &Http{state: state, session: session, do: send, tmpl: template, body: body}
	if body != nil {
		x.pr, x.pw = io.Pipe()
		x.wbuf = bufio.NewWriterSize(x.pw, 256<<10)
	}
	return x
}

// ResponseHttp runs a token-only exchange (DeriveStart, DecryptStart: the
// state and first event) over body, which may be nil.
func ResponseHttp(body io.ReadCloser, start _dafny.Tuple) (*Http, ev.Action, error) {
	x := &Http{respBody: body, state: (*start.IndexInt(0)).(ev.State)}
	a, err := x.Feed((*start.IndexInt(1)).(ev.Event))
	return x, a, err
}

// Feed runs the core's Run on one caller event (Start, DiscoverStart,
// CallerRead or CallerClose): the terminal action it reached, if any, read
// through its accessors; a Fail is returned as the error instead.
func (x *Http) Feed(e ev.Event) (ev.Action, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	var out wrappers.Option
	x.state, out = ev.Companion_Default___.Run(Crypto{}, x, x.session, x.state, e)
	if !x.handed {
		x.close(requestBody) // the core never asked for it
	}
	if !out.Is_Some() {
		return ev.Action{}, nil
	}
	a := out.Dtor_value().(ev.Action)
	if a.Is_Fail() {
		return a, protocol.FromCore(a.Dtor_code(), a.Dtor_message().VerbatimString(false), cmp.Or(x.sendErr, x.respErr, x.bodyErr))
	}
	return a, nil
}

// State is the core's state, for KeysOf once the run emitted Done.
func (x *Http) State() ev.State { return x.state }

// BodyReader is the decrypted body after Done: each Read drives the core with
// CallerRead until it emits plaintext, finishes or fails; Close releases it.
type BodyReader struct {
	X       *Http
	pending []byte // Plain not yet handed to Read
	err     error  // sticky: io.EOF once Finished, else the failure
}

func (b *BodyReader) Read(p []byte) (int, error) {
	for len(b.pending) == 0 {
		if b.err != nil {
			return 0, b.err
		}
		a, err := b.X.Feed(ev.Companion_Event_.Create_CallerRead_())
		b.pending, b.X.Plain = b.X.Plain, nil
		if err != nil || a.Is_Finished() {
			b.err = cmp.Or(err, io.EOF)
		}
	}
	n := copy(p, b.pending)
	b.pending = b.pending[n:]
	return n, nil
}

func (b *BodyReader) Close() error {
	_, err := b.X.Feed(ev.Companion_Event_.Create_CallerClose_())
	return err
}

// http: the five performers over net/http (send, readHead, write, read, close), written by hand.

// send starts the transaction on its own goroutine and returns at once; with
// a body the goroutine reads the pipe that write feeds. A redirect is seen
// and never followed.
func (x *Http) send(verb, url string, headers http.Header, hasBody bool) {
	x.handed, x.head = hasBody, make(chan struct{})
	go func() {
		defer close(x.head)
		req := x.tmpl.Clone(x.tmpl.Context())
		target, err := neturl.Parse(url)
		if err == nil {
			req.Method, req.URL, req.Host, req.Header = verb, target, "", headers
			req.Body, req.ContentLength, req.GetBody = http.NoBody, 0, nil
			if hasBody {
				req.Body, req.ContentLength = x.pr, -1
			}
			x.Response, err = x.do(req)
		}
		if err != nil {
			x.sendErr = err
			if hasBody {
				_ = x.pr.Close() // the transport gave up; a blocked write returns
			}
			return
		}
		x.respBody = x.Response.Body
	}()
}

// readHead waits for the transaction's head: ok false when it failed before one.
func (x *Http) readHead() (bool, int, http.Header) {
	<-x.head
	if x.sendErr != nil {
		return false, 0, nil
	}
	return true, x.Response.StatusCode, x.Response.Header
}

// write feeds one encrypted chunk, blocking until the transport took it, and,
// by end, ends the upload: Last closes the pipe, Aborted fails it with the
// code. Once the transport is gone the data is dropped.
func (x *Http) write(data []byte, end ev.BodyEnd) {
	if _, err := x.wbuf.Write(data); err != nil {
		x.close(requestBody)
		return
	}
	if end.Is_More() {
		return
	}
	var reason error // CloseWithError(nil) is Close
	if end.Is_Aborted() {
		reason = protocol.FromCore(end.Dtor_code(), "request body failed", x.bodyErr)
	} else if err := x.wbuf.Flush(); err != nil {
		reason = err
	}
	_ = x.pw.CloseWithError(reason)
	x.close(requestBody)
}

// read reads once from the caller's body or the native response: the chunk, eof, ok; a failure is kept as the cause.
func (x *Http) read(stream ev.Stream) ([]byte, bool, bool) {
	if stream.Is_RequestBody() {
		// Nothing sealed is held while the run waits for the caller.
		if x.wbuf != nil && x.wbuf.Buffered() > 0 {
			if err := x.wbuf.Flush(); err != nil {
				x.bodyErr = err
				return nil, false, false
			}
		}
		return readChunk(x.body, &x.bodyErr)
	}
	return readChunk(x.respBody, &x.respErr)
}

// close releases the native stream, if it exists.
func (x *Http) close(stream ev.Stream) {
	r := x.body // set once; respBody is written by the transaction's goroutine
	if stream.Is_ResponseBody() {
		r = x.respBody
	}
	if r != nil {
		_ = r.Close()
	}
}

func readChunk(r io.Reader, cause *error) ([]byte, bool, bool) {
	buf := make([]byte, 128<<10)
	n, err := r.Read(buf)
	if errors.Is(err, io.EOF) {
		return buf[:n], true, true
	}
	*cause = err
	return buf[:n], false, err == nil
}

var requestBody = ev.Companion_Stream_.Create_RequestBody_()

// HeaderSeq converts headers to the core's seq<(string, string)>, one entry
// per value.
func HeaderSeq(h http.Header) _dafny.Sequence {
	var pairs []interface{}
	for name, values := range h {
		for _, v := range values {
			pairs = append(pairs, _dafny.TupleOf(_dafny.UnicodeSeqOfUtf8Bytes(name), _dafny.UnicodeSeqOfUtf8Bytes(v)))
		}
	}
	return _dafny.SeqOf(pairs...)
}

// HeaderPairs converts the core's header list to a native Header, one Add per entry.
func HeaderPairs(s _dafny.Sequence) http.Header {
	out := make(http.Header)
	for i := uint32(0); i < s.Cardinality(); i++ {
		t := s.Select(i).(_dafny.Tuple)
		out.Add((*t.IndexInt(0)).(_dafny.Sequence).VerbatimString(false), (*t.IndexInt(1)).(_dafny.Sequence).VerbatimString(false))
	}
	return out
}

// Http is the core's Http trait: each method converts at the runtime
// boundary and calls one binding.
func (x *Http) String() string { return "Http" }
func (x *Http) Send(verb, url, headers _dafny.Sequence, hasBody bool) {
	x.send(verb.VerbatimString(false), url.VerbatimString(false), HeaderPairs(headers), hasBody)
}
func (x *Http) ReadHead() (bool, _dafny.Int, _dafny.Sequence, bool) {
	ok, status, head := x.readHead()
	return ok, _dafny.IntOfInt(status), HeaderSeq(head), false
}
func (x *Http) Write(data _dafny.Sequence, end ev.BodyEnd) { x.write(_dafny.ToByteArray(data), end) }
func (x *Http) Read(stream ev.Stream) (bool, _dafny.Sequence, bool) {
	data, eof, ok := x.read(stream)
	return ok, _dafny.SeqOfBytes(data), eof
}
func (x *Http) Close(stream ev.Stream) { x.close(stream) }
func (x *Http) EmitPlaintext(data _dafny.Sequence) {
	x.Plain = append(x.Plain, _dafny.ToByteArray(data)...)
}
