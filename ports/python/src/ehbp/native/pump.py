"""pump: feed, the entry into the core's Run (docs/ports.md section 2), the
conversions at the runtime boundary and the mapping of the core's codes."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, Optional, Union

from .. import errors
from .._gen import EHBP, Std_Wrappers, _dafny
from .._gen import EHBPEvents as ev
from .crypto import Crypto
from .http import Http

CRYPTO = Crypto()  # stateless: one for every exchange


def feed(x: Http, e: ev.Event) -> None:
    """Runs the core's Run on one caller event (Start, DiscoverStart, CallerRead,
    CallerClose) and records the outcome; None means plaintext was emitted or
    the exchange closed."""
    x.state, outcome = ev.default__.Run(CRYPTO, x, x.session, x.state, e)
    if outcome.is_None:
        return
    a = outcome.value
    if a.is_Passthrough:
        x.passthrough, x.prefix = True, bytes_(a.prefix)
        x.status, x.headers = a.status, header_pairs(a.headers)
    elif a.is_Done:
        x.done, x.status, x.headers = True, a.status, header_pairs(a.headers)
    elif a.is_Finished:
        x.finished = True
    elif a.is_Discovered:
        x.public_key = bytes_(a.publicKey)
    elif a.is_Fail:
        x.failure = error(a.code, string(a.message), x.send_err or x.resp_err or x.body_err)

# conversions: the runtime boundary only.


def seq(items: Union[bytes, Iterable[Any]]) -> _dafny.Seq:
    return _dafny.Seq(items, isStr=None)


def bytes_(s: _dafny.Seq) -> bytes:
    return bytes(s.Elements)


def str_(s: str) -> _dafny.Seq:
    return _dafny.Seq(map(_dafny.CodePoint, s), isStr=None)


def string(s: _dafny.Seq) -> str:
    return "".join(s.Elements)


def header_seq(pairs: Iterable[tuple[str, str]]) -> _dafny.Seq:
    return seq([(str_(k), str_(v)) for k, v in pairs])


def header_pairs(s: _dafny.Seq) -> list[tuple[str, str]]:
    return [(string(k), string(v)) for k, v in s.Elements]

# mapping: from the core's CodeString; no table of strings.


def code(c: EHBP.Code) -> Optional[errors.Code]:
    """The canonical code of a core code; Transport has none."""
    name = string(EHBP.default__.CodeString(c))
    return errors.Code(name) if name else None


_BY_CODE = {cls.code: cls for cls in errors.EHBPError.__subclasses__()}


def error(c: EHBP.Code, message: str, cause: Optional[BaseException] = None) -> BaseException:
    """A coded failure becomes the protocol error; Transport the native cause."""
    cls = _BY_CODE.get(code(c))
    if cls is None:
        return cause or errors.EHBPError(message)
    err = cls(message)
    err.__cause__ = cause
    return err


def unwrap(result: Std_Wrappers.Result) -> Any:
    if result.is_Failure:
        raise error(result.error.code, string(result.error.message))
    return result.value

# Self-check: the core's primitive vectors through this port's Crypto.


def self_check() -> list[str]:
    results = seq([ev.default__.PerformCrypto(CRYPTO, a).e for a in ev.default__.SelfCheckActions.Elements])
    return [string(f) for f in ev.default__.SelfCheckJudge(results).Elements]
