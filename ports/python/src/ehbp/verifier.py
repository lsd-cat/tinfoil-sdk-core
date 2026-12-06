"""verifier: the Tinfoil attestation verifier (verifier/SPEC.md) through the
Dafny core (docs/verifier.md): the trust material and the policy as JSON
(SPEC 3.9) to the core's VerifyJson over the native object, the Outcome back
to native values. Every decision about the document, the quote and the policy
is the core's; this module converts and raises."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional, Union

from ._gen import Sigstore, Std_Wrappers, Verifier, _dafny
from .native.crypto import NATIVE
from .sigstore import json_bytes

VerifierTrust = Union[Mapping[str, Any], bytes]
"""The trust material of SPEC 3.9.2: the ``trust`` member of the fixture schema with every anchor inline, or its JSON bytes."""
VerifierPolicy = Union[Mapping[str, Any], bytes]
"""The policy of SPEC 3.9.1: ``repo`` or ``project``, ``tag``, ``digest``, ``max_age``, ``pinned_launch``, ``registry_ids``; or its JSON bytes."""


@dataclass(frozen=True)
class VerifierConfig:
    """The config identity of SPEC 5.8.3 (config profile)."""

    name: str
    digest: bytes
    endorsement_ref: str
    signing_key_hint: str
    registry_id: str
    approval_time: int


@dataclass(frozen=True)
class VerifierCode:
    """The code or runtime artifact (5.8.3)."""

    repo: str
    tag: str
    commit: str
    subject_name: str


@dataclass(frozen=True)
class VerifierItem:
    """One crypto_material item as sent (5.6.4)."""

    id: str
    format: str
    data: str


@dataclass(frozen=True)
class VerifierResult:
    """What a verified document proves (SPEC 5.8): the platform, the artifact and its
    digest, the config identity and the verified container digests (config profile),
    the code and enclave registers (an unfixed code register empty), the items, the
    channel keys and the expiry (seconds since the epoch)."""

    platform: str
    code_digest: bytes
    code: VerifierCode
    config: Optional[VerifierConfig]
    containers: list[bytes]
    items: list[VerifierItem]
    code_measurement: list[bytes]
    enclave_measurement: list[bytes]
    tls_key_fingerprint: bytes
    hpke_key: bytes
    expiry: int


class VerifierError(Exception):
    """A failed verification; ``code`` is a code of verifier/SPEC.md section 6, ``cause``
    the nested Sigstore code under PROVENANCE_BUNDLE (6.1.3), and ``str(err)`` is ``<CODE>: <detail>``."""

    def __init__(self, code: str, detail: str, cause: Optional[str] = None) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.cause = cause


def _regs(rs: Any) -> list[bytes]:
    return [bytes(x) for x in rs.Elements]


def _fault(f: Any) -> VerifierError:
    """The core's VerFault as a VerifierError: the message is its FaultString."""
    cause = Sigstore.default__.CodeString(f.cause.value).VerbatimString(False) if f.cause.is_Some else None
    return VerifierError(Verifier.default__.CodeString(f.code).VerbatimString(False), ("" if cause is None else f"{cause}: ") + f.message.VerbatimString(False), cause)


def _result(o: Any) -> VerifierResult:
    cfg = o.config.value if o.config.is_Some else None
    return VerifierResult(
        platform=o.platform.VerbatimString(False),
        code_digest=bytes(o.code.digest),
        code=VerifierCode(o.code.repo.VerbatimString(False), o.code.tag.VerbatimString(False), o.code.commit.VerbatimString(False), o.code.subjectName.VerbatimString(False)),
        config=cfg and VerifierConfig(cfg.name.VerbatimString(False), bytes(cfg.digest), cfg.endorsementRef.VerbatimString(False), cfg.signingKeyHint.VerbatimString(False), cfg.registryId.VerbatimString(False), cfg.approvalTime),
        containers=_regs(o.containers),
        items=[VerifierItem(i.id_.VerbatimString(False), i.format_.VerbatimString(False), i.data.VerbatimString(False)) for i in o.items.Elements],
        code_measurement=_regs(o.codeMeasurement),
        enclave_measurement=_regs(o.enclaveMeasurement),
        tls_key_fingerprint=bytes(o.tlsKey),
        hpke_key=bytes(o.hpkeKey),
        expiry=o.expiry,
    )


def verify_attestation(document: bytes, nonce: bytes, trust: VerifierTrust, policy: VerifierPolicy, now: int) -> VerifierResult:
    """Verifies a Tinfoil v3 attestation document (exact JSON bytes) fetched under the
    caller's 32-byte ``nonce``, against ``trust`` and ``policy`` (mappings of SPEC 3.9,
    or their JSON bytes), at ``now`` seconds since the epoch (SPEC 3.7). Raises VerifierError."""
    res = Verifier.default__.VerifyJson(NATIVE, _dafny.Seq(bytes(document)), _dafny.Seq(bytes(nonce)), json_bytes(trust), json_bytes(policy), now)
    if res.is_Failure:
        raise _fault(res.error)
    return _result(res.value)


class Trust:
    """Trust material the core has read and derived once (SPEC 3.9.4), for many verify_with_trust calls."""

    def __init__(self, trust: Any) -> None:
        self._trust = trust  # the core's LoadedTrust


def load_trust(trust: VerifierTrust) -> Trust:
    """Reads and derives the trust material (a mapping of SPEC 3.9.2, or its JSON bytes) once; raises VerifierError."""
    c = Verifier.default__.LoadTrust(NATIVE, json_bytes(trust))
    if c.is_Err:
        raise _fault(c.fault)
    return Trust(c.value)


def verify_with_trust(document: bytes, nonce: bytes, trust: Trust, policy: VerifierPolicy, now: int) -> VerifierResult:
    """verify_attestation over a trust loaded once by load_trust (the core's VerifyWithTrust, SPEC 3.9.5)."""
    res = Verifier.default__.VerifyWithTrust(NATIVE, _dafny.Seq(bytes(document)), _dafny.Seq(bytes(nonce)), trust._trust, json_bytes(policy), now)
    if res.is_Failure:
        raise _fault(res.error)
    return _result(res.value)


def verifier_stage(stage: str, document: bytes, nonce: Optional[bytes], trust: VerifierTrust, policy: VerifierPolicy, now: int) -> str:
    """One tinfoil-conformance stage over the core (its RunStage): the verified facts as
    ``name=value;...``, or a VerifierError. For the harness."""
    n = Std_Wrappers.Option_None() if nonce is None else Std_Wrappers.Option_Some(_dafny.Seq(bytes(nonce)))
    res = Verifier.default__.RunStage(NATIVE, _dafny.SeqOfStr(stage), _dafny.Seq(bytes(document)), n, json_bytes(trust), json_bytes(policy), now)
    if res.is_Failure:
        raise _fault(res.error)
    return res.value.VerbatimString(False)
