"""http: one HTTP transaction over httpx, the only block holding native state,
Http, the core's trait over it, with ``feed``, its entry into the core's Run
(docs/ports.md section 2), the decrypted body and the header conversions."""

from __future__ import annotations

import queue
import threading
from collections.abc import Iterable, Iterator
from typing import Optional

import httpx

from .. import errors
from .._gen import EHBPEvents as ev
from .._gen import _dafny
from .crypto import Crypto
from .session import Session

CRYPTO = Crypto()  # stateless: one for every exchange

# http: the only block holding native state. One Http per request or
# discovery; the bindings are its methods.


class Http(ev.Http):
    def __init__(self, state: ev.State, session: Session, http: httpx.Client,
                 body: Optional[Iterator[bytes]]) -> None:
        self.state, self.session, self.http = state, session, http
        self.body = bounded(body) if body is not None else None  # the caller's request body, None when absent
        self.pipe: queue.Queue = queue.Queue(maxsize=1)  # the encrypted upload: fed by write, pulled by the transport
        self.thread: Optional[threading.Thread] = None  # the transaction, started by send
        self.response: Optional[httpx.Response] = None
        self.chunks: Optional[Iterator[bytes]] = None  # the native response body
        self.send_err = self.resp_err = self.body_err = None  # native causes behind Transport
        self.plain = bytearray()  # EmitPlaintext since the last Read

    def feed(self, e: ev.Event) -> Optional[ev.Action]:
        """Runs the core's Run on one caller event (Start, DiscoverStart,
        CallerRead, CallerClose): the terminal action it reached, if any, read
        through its accessors; a Fail is raised instead."""
        self.state, outcome = ev.default__.Run(CRYPTO, self, self.session, self.state, e)
        if outcome.is_None:
            return None
        a = outcome.value
        if a.is_Fail:
            raise errors.error(a.code, a.message.VerbatimString(False), self.send_err or self.resp_err or self.body_err)
        return a

    # http: the performers over httpx (send, read_head, write, read, close), written by hand.
    def send(self, verb: str, url: str, headers: list, has_body: bool) -> None:
        """Starts one transaction on its own thread, never following a redirect;
        with a body httpx pulls the pipe that write feeds."""
        def transact() -> None:
            try:
                request = self.http.build_request(verb, url, headers=headers, content=self.upload() if has_body else None)
                self.response = self.http.send(request, stream=True, follow_redirects=False)
            except Exception as err:  # noqa: BLE001 - the shim re-raises the cause
                self.send_err = err
        self.thread = threading.Thread(target=transact, name="EHBP request", daemon=True)
        self.thread.start()

    def upload(self) -> Iterator[bytes]:
        """The request content: the pipe until Last (None) or Aborted (an error, raised here)."""
        while (item := self.pipe.get()) is not None:
            if isinstance(item, BaseException):
                raise item
            yield item

    def read_head(self) -> tuple[bool, int, list]:
        """Waits for the transaction's head: ok, status, headers."""
        self.thread.join()
        if self.response is None:
            return False, 0, []
        self.chunks = self.response.iter_bytes()
        return True, self.response.status_code, self.response.headers.multi_items()

    def write(self, data: bytes, end: ev.BodyEnd) -> None:
        """Feeds one encrypted chunk, blocking until the transport took it; Last
        ends the upload, Aborted fails it with the code. Dropped once the
        transaction is over (the transport gave up)."""
        items = [data] if data else []
        if end.is_Last:
            items.append(None)
        elif end.is_Aborted:
            items.append(errors.error(end.code, "request body failed", self.body_err))
        for item in items:
            while self.thread.is_alive():
                try:
                    self.pipe.put(item, timeout=0.05)
                    break
                except queue.Full:
                    pass

    def read(self, stream: ev.Stream) -> tuple[bytes, bool, bool]:
        """Reads once from the caller's body or the native response: chunk, eof, ok."""
        if stream.is_RequestBody:
            chunk, eof, self.body_err = read_chunk(self.body)
            return chunk, eof, self.body_err is None
        chunk, eof, self.resp_err = read_chunk(self.chunks)
        return chunk, eof, self.resp_err is None

    def close(self, stream: ev.Stream) -> None:
        """Releases the native response; the caller's iterator is dropped with the exchange."""
        if stream.is_ResponseBody and self.response is not None:
            self.response.close()

    # The core's Http: each method converts at the runtime boundary and calls one binding.
    def Send(self, verb: _dafny.Seq, url: _dafny.Seq, headers: _dafny.Seq, has_body: bool) -> None:
        self.send(verb.VerbatimString(False), url.VerbatimString(False), header_pairs(headers), has_body)

    def ReadHead(self) -> tuple[bool, int, _dafny.Seq, bool]:
        ok, status, head = self.read_head()
        return ok, status, header_seq(head), False

    def Write(self, data: _dafny.Seq, end: ev.BodyEnd) -> None:
        self.write(bytes(data), end)

    def Read(self, stream: ev.Stream) -> tuple[bool, _dafny.Seq, bool]:
        data, eof, ok = self.read(stream)
        return ok, _dafny.Seq(data), eof

    def Close(self, stream: ev.Stream) -> None:
        self.close(stream)

    def EmitPlaintext(self, data: _dafny.Seq) -> None:
        self.plain += bytes(data)


def decrypted_body(x: Http) -> Iterator[bytes]:
    """The decrypted body after Done: each pull drives the core with CallerRead
    until it emits plaintext, finishes or fails."""
    while True:
        a = x.feed(ev.Event_CallerRead())
        if x.plain:
            yield bytes(x.plain)
            x.plain.clear()
        if a is not None and a.is_Finished:
            return


# conversions: headers, the one shape the runtime lacks (bytes and strings are
# its own: _dafny.Seq, bytes(), _dafny.SeqOfStr, VerbatimString).


def header_seq(pairs: Iterable[tuple[str, str]]) -> _dafny.Seq:
    return _dafny.Seq([(_dafny.SeqOfStr(k), _dafny.SeqOfStr(v)) for k, v in pairs])


def header_pairs(s: _dafny.Seq) -> list[tuple[str, str]]:
    return [(k.VerbatimString(False), v.VerbatimString(False)) for k, v in s.Elements]


def bounded(chunks: Iterator[bytes], limit: int = 64 * 1024) -> Iterator[bytes]:
    """Re-slices the caller's chunks to at most `limit` bytes: the runtime holds a
    chunk as a list of ints, so a 1 MiB chunk would cost ~40 MiB per copy."""
    for chunk in chunks:
        chunk = bytes(chunk)
        for offset in range(0, len(chunk), limit):
            yield chunk[offset:offset + limit]


def read_chunk(chunks: Iterator[bytes]) -> tuple[bytes, bool, Optional[BaseException]]:
    try:
        return bytes(next(chunks)), False, None
    except StopIteration:
        return b"", True, None
    except Exception as err:  # noqa: BLE001
        return b"", False, err
