"""verifier: the Tinfoil attestation verifier (verifier/SPEC.md) through the
Dafny core (docs/verifier.md): the typed trust and policy to the core's Trust
and Policy, Verify over the cryptography trait object, the Outcome back to
native values. Every decision about the document, the quote and the policy is
the core's; this module converts and raises."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional, Sequence

from ._gen import Sigstore, Std_Wrappers, Verifier, _dafny
from .native.crypto import VerifierCrypto

_CRYPTO = VerifierCrypto()


@dataclass(frozen=True)
class TinfoilKeys:
    """The Tinfoil key sets of SPEC 3.6.6 as SPKI DER (registry roots empty when the config keys are replaced)."""

    config_keys: list[bytes]
    freshness_keys: list[bytes]
    registry_roots: list[bytes]


@dataclass(frozen=True)
class VerifierTrust:
    """The trust material of verifier/SPEC.md section 4: the Sigstore trusted root
    (exact JSON bytes), the AMD KDS cert_chain PEM per product line (ASK then
    ARK), the Intel SGX root PEM and the Tinfoil keys (None: the signing key of 4.4.1 for each)."""

    sigstore_root: bytes
    amd_chains: list[bytes]
    intel_root_pem: bytes
    tinfoil_keys: Optional[TinfoilKeys] = None


@dataclass(frozen=True)
class VerifierPin:
    """The pin of SPEC 3.6: ``owner/name`` or, with ``project``, ``org/project``; optional tag and SHA-256 digest."""

    repo: str
    tag: Optional[str] = None
    digest: Optional[bytes] = None
    project: bool = False


@dataclass(frozen=True)
class VerifierPolicy:
    """The policy of SPEC 3.6: the pin, the freshness maximum age in seconds (0: 7 days),
    the pinned SEV-SNP launch register and the registry ids (3.6.5; empty: the public registry)."""

    pin: VerifierPin
    max_age: int = 0
    pinned_launch: Optional[bytes] = None
    registry_ids: Sequence[str] = ()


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


def _opt(v: Any) -> Any:
    return Std_Wrappers.Option_None() if v is None else Std_Wrappers.Option_Some(v)


def _regs(rs: Any) -> list[bytes]:
    return [bytes(x) for x in rs.Elements]


def _fault(f: Any) -> VerifierError:
    """The core's VerFault as a VerifierError: the message is its FaultString."""
    cause = Sigstore.default__.CodeString(f.cause.value).VerbatimString(False) if f.cause.is_Some else None
    return VerifierError(Verifier.default__.CodeString(f.code).VerbatimString(False), ("" if cause is None else f"{cause}: ") + f.message.VerbatimString(False), cause)


def _chk(c: Any) -> Any:
    """The value of a Chk, or its fault raised."""
    if c.is_Err:
        raise _fault(c.fault)
    return c.value


def _keys(k: Optional[list[bytes]]) -> Any:
    return Verifier.default__.DefaultKeys if k is None else _dafny.Seq([_dafny.Seq(bytes(x)) for x in k])


def _trust(t: VerifierTrust) -> Any:
    tk = t.tinfoil_keys
    return Verifier.Trust_Trust(_dafny.Seq(bytes(t.sigstore_root)), _dafny.Seq([_dafny.Seq(bytes(c)) for c in t.amd_chains]), _dafny.Seq(bytes(t.intel_root_pem)),
                                _keys(tk and tk.config_keys), _keys(tk and tk.freshness_keys), _keys(tk and tk.registry_roots))


def verify_attestation(document: bytes, nonce: bytes, trust: VerifierTrust, policy: VerifierPolicy, now: int) -> VerifierResult:
    """Verifies a Tinfoil v3 attestation document (exact JSON bytes) fetched under the
    caller's 32-byte ``nonce``, against ``trust`` and ``policy``, at ``now`` seconds
    since the epoch (SPEC 3.7). Raises VerifierError."""
    pin = policy.pin
    p = Verifier.Policy_Policy(
        Verifier.Pin_Pin(_dafny.SeqOfStr(pin.repo), _opt(None if pin.tag is None else _dafny.SeqOfStr(pin.tag)), _opt(None if pin.digest is None else _dafny.Seq(bytes(pin.digest))), pin.project),
        policy.max_age, _opt(None if policy.pinned_launch is None else _dafny.Seq(bytes(policy.pinned_launch))), _dafny.Seq([_dafny.SeqOfStr(i) for i in policy.registry_ids]))
    res = Verifier.default__.Verify(_CRYPTO, _dafny.Seq(bytes(document)), _dafny.Seq(bytes(nonce)), _trust(trust), p, now)
    if res.is_Failure:
        raise _fault(res.error)
    o = res.value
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


def verifier_stage(stage: str, document: bytes, nonce: Optional[bytes], repo: str, trust: VerifierTrust, now: int,
                   project: bool = False, registry_ids: Sequence[str] = ()) -> str:
    """One tinfoil-conformance stage over the core, as RunStage of verifier/fixtures.dfy:
    the verified facts as ``name=value;...`` (registers comma-separated, an unfixed one
    empty), or a VerifierError whose message is the outcome text. For the harness."""
    V, c, t = Verifier.default__, _CRYPTO, _trust(trust)
    lst = lambda rs: ",".join(x.hex() for x in rs)  # noqa: E731
    if stage == "verify-attestation-v3":
        if nonce is None or len(nonce) != 32:
            raise VerifierError("INVALID_INPUT", "nonce: not 32 bytes")
        pin = _chk(V.ParsePinOf(_dafny.SeqOfStr(repo), project))  # the pin text of the fixture, as RunStage parses it
        o = verify_attestation(document, nonce, trust, VerifierPolicy(
            VerifierPin(pin.repo.VerbatimString(False), pin.tag.value.VerbatimString(False) if pin.tag.is_Some else None, bytes(pin.digest.value) if pin.digest.is_Some else None, project),
            registry_ids=registry_ids), now)
        config = (f";config_digest={o.config.digest.hex()};config_name={o.config.name};registry_id={o.config.registry_id};runtime_tag={o.code.tag}"
                  f";container_digests={lst(o.containers)}") if o.config else ""
        return (f"code_digest={o.code_digest.hex()};code_measurement={lst(o.code_measurement)};enclave_measurement={lst(o.enclave_measurement)}"
                f";tls_public_key_fp={o.tls_key_fingerprint.hex()};hpke_public_key={o.hpke_key.hex()}" + config)
    if nonce is not None and len(nonce) != 32:
        raise VerifierError("INVALID_INPUT", "nonce: not 32 bytes")
    doc = _chk(V.CheckEnvelope(c, _dafny.Seq(bytes(document)), _opt(None if nonce is None else _dafny.Seq(bytes(nonce))))).doc
    fmt = doc.cpuFormat.VerbatimString(False)
    if stage == "v3-check-envelope":
        return f"cpu_evidence_format={fmt}"
    if stage == "v3-authenticate-provenance":
        out = _chk(V.AuthenticateCode(c, doc, _chk(V.ParsePin(_dafny.SeqOfStr(repo))), t.sigstoreRoot))
        v = out.values
        return f"code_digest={bytes(out.artifact.digest).hex()};code_measurement={lst([bytes(v.launch), bytes(v.rtmr1), bytes(v.rtmr2)])}"
    if stage == "v3-assemble-policy":
        _chk(V.AuthenticatePlatform(c, doc, t.sigstoreRoot))
        return ""
    if stage == "v3-authenticate-quote":
        if fmt == V.SevFormat.VerbatimString(False):
            return f"enclave_measurement={bytes(_chk(V.AuthenticateSev(c, doc, t, now)).report.measurement).hex()}"
        if fmt != V.TdxFormat.VerbatimString(False):
            raise VerifierError("INTERNAL", "cpu_evidence.format: not a known platform")
        return f"enclave_measurement={lst(_regs(V.Registers(_chk(V.AuthenticateTdx(c, doc, t, now)).quote)))}"
    raise VerifierError("INVALID_INPUT", f"unknown stage {stage}")
