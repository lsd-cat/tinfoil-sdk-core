"""sigstore: the Sigstore bundle verifier (sigstore/SPEC.md) through the
Dafny core (docs/sigstore.md): the policy mapping to the core's Policy, Verify
over the cryptography trait object, the result back to native values. Every
decision about the bundle, the root and the policy is the core's; this module
converts and raises.

The policy is the mapping of sigstore/SPEC.md 3.5 in the shape of the
conformance fixtures (conformance/schema/sigstore-fixture.schema.json):
``identity`` (``san`` or ``san_pattern``, ``san_type``, ``issuer``,
``extensions``) or ``keys`` (``spki_hex`` and ``algorithm``, or
``certificate_der_hex``; optional ``hint`` and ``valid_for``),
``tlog_threshold``, ``sct_threshold``, ``require_observer_time``,
``subject_selector``."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from ._gen import Kit_Hex, Sigstore, Std_Wrappers, _dafny
from .native.crypto import SigstoreCrypto

SigstorePolicy = Mapping[str, Any]
_CRYPTO = SigstoreCrypto()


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


def _invalid(detail: str):
    raise SigstoreError("INVALID_POLICY", detail)


def _opt(v: Any) -> Any:
    return Std_Wrappers.Option_None() if v is None else Std_Wrappers.Option_Some(v)


def _hex(h: str, what: str) -> Any:
    o = Kit_Hex.default__.DecodeHex(_dafny.SeqOfStr(h))
    return o.value if o.is_Some else _invalid(f"{what}: not hex")


def _nat(n: Any, what: str) -> int:
    return n if isinstance(n, int) and not isinstance(n, bool) and n >= 0 else _invalid(f"{what}: not a natural number")


def _instant(s: str, what: str) -> Any:
    o = Sigstore.default__.ParseTimestamp(_dafny.SeqOfStr(s))
    return o.value if o.is_Some else _invalid(f"{what}: not an RFC 3339 timestamp")


def _san_type(name: str) -> Any:
    ctor = {"URI": Sigstore.SanType_URI, "EMAIL": Sigstore.SanType_EMAIL, "OTHER_NAME": Sigstore.SanType_OTHER__NAME}.get(name)
    return ctor() if ctor else _invalid("san_type: unknown")


def _key(k: Mapping[str, Any]) -> Any:
    hint = _opt(None if k.get("hint") is None else _dafny.SeqOfStr(k["hint"]))
    window = None
    if k.get("valid_for"):
        end = k["valid_for"].get("end")
        window = Sigstore.Window_Window(_instant(k["valid_for"]["start"], "valid_for.start"), _opt(None if end is None else _instant(end, "valid_for.end")))
    if k.get("certificate_der_hex") is not None:
        if k.get("spki_hex") is not None:
            _invalid("keys: both spki_hex and certificate_der_hex")
        return Sigstore.TrustedKey_PinnedCert(_hex(k["certificate_der_hex"], "certificate_der_hex"), hint, _opt(window))
    if k.get("spki_hex") is None or k.get("algorithm") is None:
        _invalid("keys: spki_hex and algorithm required")
    return Sigstore.TrustedKey_TrustedKey(_hex(k["spki_hex"], "spki_hex"), _dafny.SeqOfStr(k["algorithm"]), hint, _opt(window))


def _policy_of(p: SigstorePolicy, now: Optional[int]) -> Any:
    if p.get("identity"):
        ident = p["identity"]
        if (ident.get("san") is None) == (ident.get("san_pattern") is None):
            _invalid("exactly one of san and san_pattern")
        san = Sigstore.SanSpec_Exact(_dafny.SeqOfStr(ident["san"])) if ident.get("san") is not None else Sigstore.SanSpec_Pat(_dafny.SeqOfStr(ident["san_pattern"]))
        exts = _dafny.Seq([(_dafny.SeqOfStr(e["oid"]), _dafny.SeqOfStr(e["value"])) for e in ident["extensions"]])
        kind = Sigstore.PolicyKind_CertIdentity(Sigstore.Identity_Identity(san, _san_type(ident["san_type"]), _dafny.SeqOfStr(ident["issuer"]), exts))
    else:
        kind = Sigstore.PolicyKind_KeySet(_dafny.Seq([_key(k) for k in p.get("keys") or []]))
    sel = p["subject_selector"]
    selector = Sigstore.Selector_Any() if sel == "any" else Sigstore.Selector_First() if sel == "first" else Sigstore.Selector_Named(_dafny.SeqOfStr(sel))
    instant = None if now is None else Sigstore.Instant_Instant(_nat(now, "now"), 0)
    return Sigstore.Policy_Policy(kind, _nat(p["tlog_threshold"], "tlog_threshold"), _nat(p["sct_threshold"], "sct_threshold"), selector,
                                  bool(p["require_observer_time"]), _opt(instant))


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


def load_trusted_root(root: bytes) -> TrustedRoot:
    """Parses and checks a trusted root (exact JSON bytes) once; raises SigstoreError (INVALID_TRUSTED_ROOT)."""
    c = Sigstore.default__.LoadRoot(_CRYPTO, _dafny.Seq(bytes(root)))
    if c.is_Err:
        raise _fault(c.fault)
    return TrustedRoot(c.value)


def verify_bundle(bundle: bytes, root: bytes, policy: SigstorePolicy, artifact: SigstoreArtifact, now: Optional[int] = None) -> SigstoreResult:
    """Verifies a Sigstore bundle (exact JSON bytes) against a trusted root (exact
    JSON bytes) under ``policy`` for ``artifact``; ``now`` is seconds since the
    epoch (3.6.2), None when the policy relies on observer times alone. Raises SigstoreError."""
    res = Sigstore.default__.Verify(_CRYPTO, _dafny.Seq(bytes(bundle)), _dafny.Seq(bytes(root)), _policy_of(policy, now), _artifact(artifact))
    if res.is_Failure:
        raise _fault(res.error)
    return _result(res.value)


def verify_with_root(bundle: bytes, root: TrustedRoot, policy: SigstorePolicy, artifact: SigstoreArtifact, now: Optional[int] = None) -> SigstoreResult:
    """verify_bundle over a root loaded once by load_trusted_root (the core's VerifyWithRoot)."""
    res = Sigstore.default__.VerifyWithRoot(_CRYPTO, _dafny.Seq(bytes(bundle)), root._root, _policy_of(policy, now), _artifact(artifact))
    if res.is_Err:
        raise _fault(res.fault)
    return _result(res.value)


def _artifact(a: SigstoreArtifact) -> Any:
    return Sigstore.ArtifactInput_ArtifactInput(_opt(None if a.data is None else _dafny.Seq(bytes(a.data))), _opt(None if a.digest is None else _dafny.Seq(bytes(a.digest))))
