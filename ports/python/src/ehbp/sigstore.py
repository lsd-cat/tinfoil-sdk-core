"""sigstore: the Sigstore bundle verifier (sigstore/SPEC.md) through the
Dafny core (docs/sigstore.md): the policy as JSON (SPEC 3.8) to the core's
VerifyJson over the native object, the Verified back to native values. Every
decision about the bundle, the root and the policy is the core's; this module
converts and raises."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Union

from ._gen import Sigstore, Std_Wrappers, _dafny
from .native.crypto import NATIVE

SigstorePolicy = Union[Mapping[str, Any], bytes]
"""The policy of sigstore/SPEC.md 3.8 (the fixture shape, ``now`` inside), or its JSON bytes."""


def json_bytes(v: Union[Mapping[str, Any], bytes]) -> Any:
    """A JSON input (docs/surface.md section 3) as the core's bytes: a mapping serialized, bytes as they are."""
    return _dafny.Seq(bytes(v) if isinstance(v, (bytes, bytearray)) else json.dumps(v).encode())


@dataclass(frozen=True)
class SigstoreArtifact:
    """The artifact (3.4): its bytes, or its SHA-256 digest."""

    data: Optional[bytes] = None
    digest: Optional[bytes] = None


@dataclass(frozen=True)
class SigstoreSigner:
    """The verified signer: a certificate identity (``san``) or a trusted key (``hint``)."""

    hint: Optional[str] = None
    san_type: Optional[str] = None
    san: Optional[str] = None
    issuer: Optional[str] = None
    extensions: list[tuple[str, str]] = field(default_factory=list)


@dataclass(frozen=True)
class SigstoreResult:
    """What a verified bundle proves (the core's Verified): the signer, the observer
    times (seconds), the counted logs and the in-toto statement."""

    signer: SigstoreSigner
    observer_times: list[int]
    logs: int
    ctlogs: int
    statement: Optional[bytes]


class SigstoreError(Exception):
    """A failed verification; ``code`` is a code of sigstore/SPEC.md section 6 and
    ``str(err)`` is ``<CODE>: <detail>``."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code


class TrustedRoot:
    """A trusted root the core has parsed and checked (section 4) once, for many verify calls."""

    def __init__(self, root: Any) -> None:
        self._root = root  # the core's Root


def _fault(f: Any) -> SigstoreError:
    return SigstoreError(Sigstore.default__.CodeString(f.code).VerbatimString(False), f.message.VerbatimString(False))


def _result(v: Any) -> SigstoreResult:
    s = v.signer
    if s.is_KeyOut:
        signer = SigstoreSigner(hint=s.hint.VerbatimString(False))
    else:
        san_type = "URI" if s.san.sanType.is_URI else "EMAIL" if s.san.sanType.is_EMAIL else "OTHER_NAME"
        signer = SigstoreSigner(san_type=san_type, san=s.san.value.VerbatimString(False), issuer=s.issuer.value.VerbatimString(False) if s.issuer.is_Some else None,
                                extensions=[(k.VerbatimString(False), x.VerbatimString(False)) for k, x in s.fulcio.Elements])
    return SigstoreResult(signer, [t.sec for t in v.observerTimes.Elements], v.logs, v.ctlogs,
                          bytes(v.statement.value) if v.statement.is_Some else None)


def _artifact(a: SigstoreArtifact) -> Any:
    opt = lambda v: Std_Wrappers.Option_None() if v is None else Std_Wrappers.Option_Some(_dafny.Seq(bytes(v)))  # noqa: E731
    return Sigstore.ArtifactInput_ArtifactInput(opt(a.data), opt(a.digest))


def load_trusted_root(root: bytes) -> TrustedRoot:
    """Parses and checks a trusted root (exact JSON bytes) once; raises SigstoreError (INVALID_TRUSTED_ROOT)."""
    c = Sigstore.default__.LoadRoot(NATIVE, _dafny.Seq(bytes(root)))
    if c.is_Err:
        raise _fault(c.fault)
    return TrustedRoot(c.value)


def verify_bundle(bundle: bytes, root: bytes, policy: SigstorePolicy, artifact: SigstoreArtifact) -> SigstoreResult:
    """Verifies a Sigstore bundle (exact JSON bytes) against a trusted root (exact
    JSON bytes) under ``policy`` (a mapping of SPEC 3.8, or its JSON bytes) for
    ``artifact``. Raises SigstoreError."""
    res = Sigstore.default__.VerifyJson(NATIVE, _dafny.Seq(bytes(bundle)), _dafny.Seq(bytes(root)), json_bytes(policy), _artifact(artifact))
    if res.is_Failure:
        raise _fault(res.error)
    return _result(res.value)


def verify_with_root(bundle: bytes, root: TrustedRoot, policy: SigstorePolicy, artifact: SigstoreArtifact) -> SigstoreResult:
    """verify_bundle over a root loaded once by load_trusted_root (the core's VerifyJsonWithRoot)."""
    res = Sigstore.default__.VerifyJsonWithRoot(NATIVE, _dafny.Seq(bytes(bundle)), root._root, json_bytes(policy), _artifact(artifact))
    if res.is_Failure:
        raise _fault(res.error)
    return _result(res.value)
