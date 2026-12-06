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
"""The policy of SPEC 3.9.1: ``repo`` or ``project``, ``tag``, ``digest``, ``max_age``, the pinned registers (``pinned_launch``; ``pinned_mrtd``, ``pinned_rtmr0`` to ``pinned_rtmr3``), ``registry_ids``; or its JSON bytes."""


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
    """An artifact of 5.8.3: the code or runtime artifact, or the platform artifact."""

    repo: str
    tag: str
    commit: str
    subject_name: str
    digest: bytes


@dataclass(frozen=True)
class VerifierItem:
    """One crypto_material item as sent (5.6.4)."""

    id: str
    format: str
    data: str


@dataclass(frozen=True)
class VerifierResult:
    """What a verified document proves (SPEC 5.8): the platform, the artifact and its
    digest, the platform artifact, the config identity and the verified container digests
    (config profile), the code and enclave registers (an unfixed code register empty),
    the items, the channel keys and the expiry (seconds since the epoch)."""

    platform: str
    code_digest: bytes
    code: VerifierCode
    platform_artifact: VerifierCode
    config: Optional[VerifierConfig]
    containers: list[bytes]
    items: list[VerifierItem]
    code_measurement: list[bytes]
    enclave_measurement: list[bytes]
    tls_key_fingerprint: bytes
    hpke_key: bytes
    expiry: int


@dataclass(frozen=True)
class VerifierPartial:
    """What the layers before a rejection established (SPEC 5.8.5); a ``None`` member's
    layer did not pass. ``cpu_format`` is the envelope's; ``code``, ``config``,
    ``platform_artifact`` and ``code_measurement`` the provenance layer's;
    ``enclave_measurement`` the quote layer's; ``expected_measurement`` the policy
    assembly's. The fingerprints are unverified: ``tls_key_fingerprint`` as the document
    sent it, ``hpke_key_fingerprint`` the SHA-256 of the HPKE key."""

    cpu_format: Optional[str]
    code: Optional[VerifierCode]
    config: Optional[VerifierConfig]
    platform_artifact: Optional[VerifierCode]
    code_measurement: Optional[list[bytes]]
    enclave_measurement: Optional[list[bytes]]
    expected_measurement: Optional[list[bytes]]
    tls_key_fingerprint: Optional[bytes]
    hpke_key_fingerprint: Optional[bytes]


class VerifierError(Exception):
    """A failed verification; ``code`` is a code of verifier/SPEC.md section 6, ``cause``
    the nested Sigstore code under PROVENANCE_BUNDLE (6.1.3), ``partial`` the facts of the
    layers that passed (from verify_attestation; None from a stage), and ``str(err)`` is
    ``<CODE>: <detail>``."""

    def __init__(self, code: str, detail: str, cause: Optional[str] = None, partial: Optional[VerifierPartial] = None) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.cause = cause
        self.partial = partial


def _regs(rs: Any) -> list[bytes]:
    return [bytes(x) for x in rs.Elements]


def _fault(f: Any) -> VerifierError:
    """The core's VerFault as a VerifierError: the message is its FaultString."""
    cause = Sigstore.default__.CodeString(f.cause.value).VerbatimString(False) if f.cause.is_Some else None
    return VerifierError(Verifier.default__.CodeString(f.code).VerbatimString(False), ("" if cause is None else f"{cause}: ") + f.message.VerbatimString(False), cause)


def _artifact(a: Any) -> VerifierCode:
    return VerifierCode(a.repo.VerbatimString(False), a.tag.VerbatimString(False), a.commit.VerbatimString(False), a.subjectName.VerbatimString(False), bytes(a.digest))


def _config(c: Any) -> VerifierConfig:
    return VerifierConfig(c.name.VerbatimString(False), bytes(c.digest), c.endorsementRef.VerbatimString(False), c.signingKeyHint.VerbatimString(False), c.registryId.VerbatimString(False), c.approvalTime)


def _opt(o: Any, f: Any) -> Any:
    return f(o.value) if o.is_Some else None


def _partial(p: Any) -> VerifierPartial:
    """The core's Partial; an absent fact is None."""
    return VerifierPartial(
        cpu_format=_opt(p.cpuFormat, lambda s: s.VerbatimString(False)),
        code=_opt(p.code, _artifact),
        config=_opt(p.config, _config),
        platform_artifact=_opt(p.platformArtifact, _artifact),
        code_measurement=_opt(p.codeMeasurement, _regs),
        enclave_measurement=_opt(p.enclaveMeasurement, _regs),
        expected_measurement=_opt(p.expectedMeasurement, _regs),
        tls_key_fingerprint=_opt(p.tlsKey, bytes),
        hpke_key_fingerprint=_opt(p.hpkeKeyFp, bytes),
    )


def _result(o: Any) -> VerifierResult:
    return VerifierResult(
        platform=o.platform.VerbatimString(False),
        code_digest=bytes(o.code.digest),
        code=_artifact(o.code),
        platform_artifact=_artifact(o.platformArtifact),
        config=_opt(o.config, _config),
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
    or their JSON bytes), at ``now`` seconds since the epoch (SPEC 3.7). Raises a VerifierError
    with the partial facts of the layers that passed."""
    res = Verifier.default__.VerifyJson(NATIVE, _dafny.Seq(bytes(document)), _dafny.Seq(bytes(nonce)), json_bytes(trust), json_bytes(policy), now)
    if res.is_Failure:
        err = _fault(res.error.fault)
        err.partial = _partial(res.error.partial)
        raise err
    return _result(res.value)


def verifier_stage(stage: str, document: bytes, nonce: Optional[bytes], trust: VerifierTrust, policy: VerifierPolicy, now: int) -> str:
    """One tinfoil-conformance stage over the core (its RunStage): the verified facts as
    ``name=value;...``, or a VerifierError. For the harness."""
    n = Std_Wrappers.Option_None() if nonce is None else Std_Wrappers.Option_Some(_dafny.Seq(bytes(nonce)))
    res = Verifier.default__.RunStage(NATIVE, _dafny.SeqOfStr(stage), _dafny.Seq(bytes(document)), n, json_bytes(trust), json_bytes(policy), now)
    if res.is_Failure:
        raise _fault(res.error)
    return res.value.VerbatimString(False)
