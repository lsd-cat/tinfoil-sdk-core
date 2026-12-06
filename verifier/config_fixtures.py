#!/usr/bin/env python3
"""Mint the config-profile verifier fixtures (conformance/vectors/verifier/config.json).

The annex (verifier/SPEC.md 5.2.20 to 5.2.35) has no fixtures upstream, so this
generator builds them from synthetic material: the tinfoil-conformance v3
generators (the golden SEV-SNP document, its Fulcio/CT/Rekor stack with fixed
keys) plus, built here with fixed keys, a Tinfoil signing key, a registry root
and signing certificate, a TSA, key-signed and certificate-signed approvals
(hashedrekord 0.0.2 entries under the synthetic Rekor key, inner RFC 3161
TimeStampResp with policy 1.3.6.1.4.1.57264.2), a runtime manifest and a
container build. One happy path per signing path, one reject per annex rule;
the pinned codes are verifier/NOTES.md section 6.

    conformance/.venv/bin/python verifier/config_fixtures.py \
        --tinfoil-conformance ~/tinfoil/tinfoil-conformance [--check]
"""
from __future__ import annotations

import argparse
import base64
import copy
import datetime
import hashlib
import json
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "conformance/vectors/verifier"
SCHEMA = ROOT / "conformance/schema/verifier-fixture.schema.json"
GO_KEY_PEM = ("-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEcadRPBdmNf1LPWYcY9AZ2Crrqxsy\n"
              "nqzLE7k3kahjPxIM42bgZbze0GnT/EmGqe1w6So5AhmXci8By8Azt8gAhw==\n-----END PUBLIC KEY-----\n")  # verify/internal/endorsement/signing_keys.go

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
PROJECT = "acme/app"
IDENTITY = "/" + PROJECT
REVISION = "r7"
NAME = f"{IDENTITY}/{REVISION}"
PUBLIC = "https://registry.tinfoil.sh/scopes/public"
PRIVATE = "https://registry.tinfoil.sh/scopes/" + "ab" * 16
OTHER_SCOPE = "https://registry.tinfoil.sh/scopes/" + "cd" * 16
RUNTIME_TAG = "v1.2.3"
MANIFEST_NAME = f"tinfoil-inference-{RUNTIME_TAG}-manifest.json"
PLATFORM_TAG = "platform-v1.0.0"
PLATFORM_NAME = "platform-endorsements.json"
CVMIMAGE = "tinfoilsh/cvmimage"
CVMIMAGE_ID, TINFOIL_ORG = "902195777", "168487856"
COMMIT = hashlib.sha1(b"config-commit").hexdigest()
CONTAINER = {"repository": "acme/app-image", "repository_id": "4242", "workflow": "build.yml", "ref": "refs/heads/main", "commit": hashlib.sha1(b"image-commit").hexdigest()}
TSA_POLICY = "1.3.6.1.4.1.57264.2"
CONFIG_V1 = "https://tinfoil.sh/predicate/config-endorsement/v1"
CONFIG_V2 = "https://tinfoil.sh/predicate/config-endorsement/v2"
FRESHNESS = "https://tinfoil.sh/predicate/artifact-freshness/v1"
SLSA = "https://slsa.dev/provenance/v1"
IN_TOTO = "application/vnd.in-toto+json"
PLATFORM_V2 = "https://tinfoil.sh/predicate/platform-endorsements/v2"
COLL = "https://tinfoil.sh/collateral/"
OID_SOURCE_REPO_URI = ObjectIdentifier("1.3.6.1.4.1.57264.1.12")
MEASUREMENT = bytes([0x11] * 48)
CHIP_ID = bytes([0x22] * 64)

# Fixed scalars, distinct from tinfoil-conformance's.
SECRETS = {"tinfoil": 0x7A7A, "other": 0x7B7B, "registry-root": 0x7C7C, "registry-leaf": 0x7D7D, "tsa-root": 0x7E7E, "tsa-leaf": 0x7F7F, "other-tsa": 0x8080, "other-tsa-leaf": 0x8282, "other-root": 0x8181}


def key(name: str):
    return ec.derive_private_key(int.from_bytes(hashlib.sha256(b"ehbp config fixtures %d" % SECRETS[name]).digest(), "big") % (P256_ORDER - 1) + 1, ec.SECP256R1())


def spki(k) -> bytes:
    return k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def pem(k) -> str:
    return k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def jcs(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign(k, data: bytes) -> bytes:
    return k.sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))


def hint(k) -> str:
    return b64(sha(spki(k)))


# --- DER ------------------------------------------------------------------------
def tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + content


def der_int(n: int) -> bytes:
    b = n.to_bytes((n.bit_length() + 8) // 8, "big") if n else b"\x00"
    return tlv(0x02, b)


def der_oid(s: str) -> bytes:
    parts = [int(p) for p in s.split(".")]
    body = [parts[0] * 40 + parts[1]]
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.append(0x80 | (p & 0x7F))
            p >>= 7
        body += reversed(enc)
    return tlv(0x06, bytes(body))


def der_seq(*xs: bytes) -> bytes:
    return tlv(0x30, b"".join(xs))


def der_set(*xs: bytes) -> bytes:
    return tlv(0x31, b"".join(sorted(xs)))


def der_octets(b: bytes) -> bytes:
    return tlv(0x04, b)


def der_ctx(n: int, content: bytes) -> bytes:
    return tlv(0xA0 | n, content)


def der_gentime(t: datetime.datetime) -> bytes:
    return tlv(0x18, t.strftime("%Y%m%d%H%M%SZ").encode())


SHA256_ALG = der_seq(der_oid("2.16.840.1.101.3.4.2.1"), b"\x05\x00")


# --- Certificates and the TSA -------------------------------------------------------
BASE = datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc)
NOW = int(BASE.timestamp()) + 1          # 1735689601, the integrated time of the synthetic cert bundles too
AT = BASE + datetime.timedelta(seconds=1)  # every genTime


def ca_cert(k, cn: str, path_len=None, not_before=BASE - datetime.timedelta(days=1), not_after=BASE + datetime.timedelta(days=3650), eku=None):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(1)
         .not_valid_before(not_before).not_valid_after(not_after)
         .add_extension(x509.BasicConstraints(ca=True, path_length=path_len), critical=True)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True))
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    return b.sign(k, hashes.SHA256(), ecdsa_deterministic=True)


def registry_leaf(issuer, issuer_key, k, scope: str, *, seconds=600, start=AT - datetime.timedelta(seconds=60), san_critical=True):
    b = (x509.CertificateBuilder().subject_name(x509.Name([])).issuer_name(issuer.subject).public_key(k.public_key()).serial_number(7)
         .not_valid_before(start).not_valid_after(start + datetime.timedelta(seconds=seconds))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=True)
         .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(scope)]), critical=san_critical))
    return b.sign(issuer_key, hashes.SHA256(), ecdsa_deterministic=True)


def tsa_leaf(root, root_key, k, cn="ehbp config TSA"):
    return (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])).issuer_name(root.subject).public_key(k.public_key()).serial_number(2)
            .not_valid_before(BASE - datetime.timedelta(days=30)).not_valid_after(BASE + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
            .sign(root_key, hashes.SHA256(), ecdsa_deterministic=True))


def der(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


class Tsa:
    def __init__(self, root_name: str, leaf_name: str):
        self.root_key, self.leaf_key = key(root_name), key(leaf_name)
        self.root = ca_cert(self.root_key, "ehbp config TSA root", not_before=BASE - datetime.timedelta(days=30), eku=[ExtendedKeyUsageOID.TIME_STAMPING])
        self.leaf = tsa_leaf(self.root, self.root_key, self.leaf_key)

    def entry(self) -> dict:
        return {"subject": {"organization": "ehbp", "commonName": "ehbp config TSA"}, "uri": "https://tsa.config.synthetic",
                "certChain": {"certificates": [{"rawBytes": b64(der(self.leaf))}, {"rawBytes": b64(der(self.root))}]},
                "validFor": {"start": (BASE - datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")}}

    def timestamp(self, data: bytes, at: datetime.datetime = AT, policy: str = TSA_POLICY) -> bytes:
        """A granted TimeStampResp whose TSTInfo imprint is SHA-256 of data (sigstore/SPEC.md 5.4)."""
        tst = der_seq(der_int(1), der_oid(policy), der_seq(SHA256_ALG, der_octets(sha(data))), der_int(1), der_gentime(at))
        content = b"".join(sorted([der_seq(der_oid("1.2.840.113549.1.9.3"), der_set(der_oid("1.2.840.113549.1.9.16.1.4"))),
                                   der_seq(der_oid("1.2.840.113549.1.9.4"), der_set(der_octets(sha(tst))))]))
        sig = sign(self.leaf_key, tlv(0x31, content))  # signed as SET OF (sigstore/SPEC.md 5.4.7)
        sid = der_seq(self.leaf.issuer.public_bytes(), der_int(self.leaf.serial_number))
        signer = der_seq(der_int(1), sid, SHA256_ALG, der_ctx(0, content), der_seq(der_oid("1.2.840.10045.4.3.2")), der_octets(sig))
        signed = der_seq(der_int(3), der_set(SHA256_ALG), der_seq(der_oid("1.2.840.113549.1.9.16.1.4"), der_ctx(0, der_octets(tst))), der_set(signer))
        return der_seq(der_seq(der_int(0)), der_seq(der_oid("1.2.840.113549.1.7.2"), der_ctx(0, signed)))


# --- Approval bundles (5.2.21): hashedrekord 0.0.2 under the synthetic Rekor key ---------
def pae(payload: bytes) -> bytes:
    return b"DSSEv1 %d %s %d %s" % (len(IN_TOTO), IN_TOTO.encode(), len(payload), payload)


def approval_bundle(ss, payload: bytes, signer_key, cert=None, *, timestamps=(), keyid=None, promise=False, v1_entry=False, entries=1) -> dict:
    sig = sign(signer_key, pae(payload))
    verifier = {"keyDetails": "PKIX_ECDSA_P256_SHA_256", **({"x509Certificate": {"rawBytes": b64(der(cert))}} if cert is not None else {"publicKey": {"rawBytes": b64(spki(signer_key))}})}
    body = jcs({"apiVersion": "0.0.2", "kind": "hashedrekord", "spec": {"hashedRekordV002": {"data": {"algorithm": "SHA2_256", "digest": b64(sha(pae(payload)))}, "signature": {"content": b64(sig), "verifier": verifier}}}})
    rekor_id = sha(ss.spki_der(ss._key("rekor").public_key()))
    leaf = sha(b"\x00" + body)
    entry = {"logIndex": "0", "logId": {"keyId": b64(rekor_id)}, "kindVersion": {"kind": "hashedrekord", "version": "0.0.2"},
             "inclusionProof": {"logIndex": "0", "rootHash": b64(leaf), "treeSize": "1", "hashes": [], "checkpoint": {"envelope": ss._checkpoint_envelope(leaf)}},
             "canonicalizedBody": b64(body)}
    if v1_entry:
        entry["kindVersion"] = {"kind": "dsse", "version": "0.0.1"}
    if promise:
        entry["integratedTime"] = str(NOW)
        entry["inclusionPromise"] = {"signedEntryTimestamp": b64(ss._signed_entry_timestamp(body, rekor_id, NOW))}
    material = {"certificate": {"rawBytes": b64(der(cert))}} if cert is not None else {"publicKey": {"hint": hint(signer_key)}}
    material["tlogEntries"] = [entry] * entries
    if timestamps:
        material["timestampVerificationData"] = {"rfc3161Timestamps": [{"signedTimestamp": b64(t)} for t in timestamps]}
    signature = {"sig": b64(sig)}
    if keyid is not None:
        signature["keyid"] = keyid
    return {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": material,
            "dsseEnvelope": {"payload": b64(payload), "payloadType": IN_TOTO, "signatures": [signature]}}


def statement(pred_type: str, name: str, digest: bytes, predicate: dict) -> dict:
    return {"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": name, "digest": {"sha256": digest.hex()}}], "predicateType": pred_type, "predicate": predicate}


def with_freshness(stmt: dict, tsa: Tsa, domain: str, *, at=AT, policy=TSA_POLICY, over=None) -> bytes:
    """5.2.20: the inner timestamp over domain || NUL || JCS(core), then the completed statement bytes."""
    core = copy.deepcopy(stmt)
    core["predicate"].pop("freshness", None)
    inp = domain.encode() + b"\x00" + jcs(core) if over is None else over
    out = copy.deepcopy(stmt)
    out["predicate"]["freshness"] = {"rfc3161Timestamp": b64(tsa.timestamp(inp, at, policy))}
    return jcs(out)


class Material:
    """Everything the config-profile documents share: keys, certificates, the TSA, the Sigstore root with it."""

    def __init__(self, ss):
        self.ss = ss
        self.tinfoil, self.other = key("tinfoil"), key("other")
        self.reg_root_key, self.reg_leaf_key, self.other_root_key = key("registry-root"), key("registry-leaf"), key("other-root")
        self.reg_root = ca_cert(self.reg_root_key, "ehbp config registry root", eku=[ExtendedKeyUsageOID.CODE_SIGNING])
        self.other_root = ca_cert(self.other_root_key, "ehbp other root")
        self.tsa = Tsa("tsa-root", "tsa-leaf")
        self.other_tsa = Tsa("other-tsa", "other-tsa-leaf")
        root_cert, int_cert, _ = ss._build_ca()
        self.root = ss._trusted_root(root_cert, int_cert)
        self.root["timestampAuthorities"] = [self.tsa.entry()]

    def leaf(self, scope=PUBLIC, **kw):
        return registry_leaf(self.reg_root, self.reg_root_key, self.reg_leaf_key, scope, **kw)


def pin_fixtures() -> list[dict]:
    """Register pins over the committed accepts (SPEC 3.6.3, 5.5.6, 5.5.7; conformance/vectors/verifier/pins.json):
    the release profile on both platforms and the config profile, each register pinned to the quote's and to
    another value, a pin of the other platform, and the malformed pins of 3.6.3."""
    out = []
    for family, fid, platform in (("golden", "golden-happy", "sev"), ("golden-tdx", "tdx-golden-happy", "tdx"), ("config", "config-happy-key-signed", "sev")):
        base = next(f for f in json.loads((OUT / f"{family}.json").read_text()) if f["id"] == fid)
        regs = base["expect"]["outputs"]["enclave_measurement"]["registers"]
        names = ["pinned_launch"] if platform == "sev" else ["pinned_mrtd", "pinned_rtmr0", "pinned_rtmr1", "pinned_rtmr2", "pinned_rtmr3"]
        open_ = {"pinned_mrtd", "pinned_rtmr0", "pinned_rtmr3"} if family == "golden-tdx" else set()  # left to the platform by a TDX release (5.5.7)

        def add(suffix: str, rule: str, pins: dict, code=None, note=""):
            fx = copy.deepcopy(base)
            fx.pop("description", None)
            fx.update({"id": f"{fid}-{suffix}", "source": "synthetic:verifier/config_fixtures.py", "spec_ref": f"verifier/SPEC.md {rule}"})
            fx["inputs"].update(pins)
            fx["expect"] = {"outcome": "ok" if code is None else "error", "error_code": code,
                            "tinfoil_code": None if code is None else "MALFORMED_INPUT" if code == "INVALID_INPUT" else "POLICY_REJECTED", "note": note}
            if code is None:
                fx["expect"]["outputs"] = base["expect"]["outputs"]
            fx["tags"] = sorted({*base["tags"], "pins", "tinfoil-accept" if code is None else "tinfoil-reject"} - {"tinfoil-reject" if code is None else "tinfoil-accept"})
            out.append(fx)

        add("pinned-all", "5.5.6, 5.5.9", dict(zip(names, regs)), note="every register pinned to the quote's")
        for name, reg in zip(names, regs):
            short = name.removeprefix("pinned_")
            add(f"{short}-agrees", "5.5.6", {name: reg}, note=f"{short} pinned to the quote's register")
            if name in open_:
                add(f"{short}-differs", "5.5.6, 5.5.7, 5.5.28", {name: "ab" * 48}, code="POLICY_MEASUREMENT_MISMATCH", note=f"{short} is left open by the release; the pin fixes it and the quote differs")
            else:
                add(f"{short}-differs", "5.5.6", {name: "ab" * 48}, code="POLICY_PIN_CONFLICT", note=f"{short} is fixed by the release; the pin differs")
        add("other-platform-pin", "5.5.6", {"pinned_mrtd" if platform == "sev" else "pinned_launch": "ab" * 48}, code="POLICY_PIN_CONFLICT", note="a pin of the other platform")
        if family == "config":
            add("both-platform-pins", "3.6.3, 3.9.1", {"pinned_launch": regs[0], "pinned_mrtd": "ab" * 48}, code="INVALID_INPUT", note="pins for both platforms")
            add("short-pin", "3.6.3", {"pinned_launch": "ab" * 47}, code="INVALID_INPUT", note="a pinned register of 47 bytes")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tinfoil-conformance", type=Path, default=Path.home() / "tinfoil/tinfoil-conformance")
    ap.add_argument("--check", action="store_true", help="fail if the committed files differ")
    ap.add_argument("--pins", action="store_true", help="write only pins.json, the pin cases over the committed accepts")
    a = ap.parse_args()
    sys.path[:0] = [str(a.tinfoil_conformance / "fixturegen/v3"), str(a.tinfoil_conformance / "fixturegen")]
    import sigstore_synth as ss  # noqa: E402
    import sev_synth as sev  # noqa: E402
    import gen_envelope as env  # noqa: E402

    # The container leaf needs Fulcio .1.12; the stack has no knob for it, so its extension list is wrapped.
    orig = ss._leaf_extensions
    state = {"uri": None}

    def leaf_exts(*args, **kw):
        exts = orig(*args, **kw)
        if state["uri"]:
            exts.append((x509.UnrecognizedExtension(OID_SOURCE_REPO_URI, ss._der_utf8_string(state["uri"])), False))
        return exts
    ss._leaf_extensions = leaf_exts
    m = Material(ss)

    # --- the runtime, the platform and the container (certificate bundles of 5.2.1) ---
    manifest = jcs({"version": RUNTIME_TAG, "igvm": {"format_version": 1, "snp_launch": {"measurement": MEASUREMENT.hex()},
                                                       "tdx_launch": {"mrtd": "dd" * 48, "rtmr0": "0" * 96, "rtmr1": "0" * 96, "rtmr2": "0" * 96, "rtmr3": "0" * 96}}})
    image_digest = sha(b"acme app image")

    def config_bytes(*, cvm=f"{RUNTIME_TAG}@sha256:{sha(manifest).hex()}", containers=None, extra=None):
        c = {"cvm-version": cvm, "containers": [{"image": f"ghcr.io/acme/app@sha256:{image_digest.hex()}", "provenance": {"github": CONTAINER}}] if containers is None else containers}
        if cvm is None:
            del c["cvm-version"]
        if containers == "absent":
            del c["containers"]
        c.update(extra or {})
        return jcs(c)

    def runtime_bundle(*, tag=RUNTIME_TAG, name=MANIFEST_NAME, pred_type=SLSA, repo_id=CVMIMAGE_ID, digest=None):
        st = jcs(statement(pred_type, name, digest or sha(manifest), {"buildDefinition": {}}))
        b, _ = ss.build_bundle(f"https://github.com/{CVMIMAGE}/.github/workflows/release.yml@refs/tags/{tag}", st,
                               source_ref=f"refs/tags/{tag}", source_digest=COMMIT, source_repo_id=repo_id, source_owner_id=TINFOIL_ORG)
        return b

    def platform_artifact(*, fmt=PLATFORM_V2, host_data=None):
        tcb0 = {"bl_spl": 0, "tee_spl": 0, "snp_spl": 0, "ucode_spl": 0}
        policy = {"minimum_build": 0, "minimum_api_version": "1.0", "minimum_abi_version": "0.0", "minimum_guest_svn": 0, "minimum_tcb": dict(tcb0), "minimum_launch_tcb": dict(tcb0),
                  "guest_policy": {"debug": False, "smt": True, "migrate_ma": False, "single_socket": False},
                  "platform_info": {"smt_enabled": False, "tsme_enabled": False, "ecc_enabled": False, "rapl_disabled": False, "ciphertext_hiding_dram": False},
                  "permit_provisional_firmware": False, "vmpl": 0, "image_id": "00" * 16, "family_id": "00" * 16,
                  "minimum_launch_mitigation_vector": 0, "minimum_current_mitigation_vector": 0}
        if host_data is not None:
            policy["host_data"] = host_data
        return jcs({"format": fmt, "machines": {CHIP_ID.hex(): "sev-policy"}, "policies": {"sev-policy": {"platform": "sev-snp", "sev_snp": policy}}})

    def platform_bundle(*, artifact=None, name=PLATFORM_NAME, tag=PLATFORM_TAG):
        art = artifact if artifact is not None else platform_artifact()
        st = jcs(statement(json.loads(art)["format"], name, sha(art), json.loads(art)))
        b, _ = ss.build_bundle(f"https://github.com/{CVMIMAGE}/.github/workflows/platform-release.yml@refs/tags/{tag}", st,
                               source_ref=f"refs/tags/{tag}", source_digest=COMMIT, source_repo_id=CVMIMAGE_ID, source_owner_id=TINFOIL_ORG)
        return b, sha(art)

    def container_bundle(*, pred_type=SLSA, commit=CONTAINER["commit"]):
        state["uri"] = "https://github.com/" + CONTAINER["repository"]
        st = jcs(statement(pred_type, "ghcr.io/acme/app", image_digest, {"buildDefinition": {}}))
        b, _ = ss.build_bundle(f"https://github.com/{CONTAINER['repository']}/.github/workflows/{CONTAINER['workflow']}@{CONTAINER['ref']}", st,
                               source_ref=CONTAINER["ref"], source_digest=commit, source_repo_id=CONTAINER["repository_id"], source_owner_id="1")
        state["uri"] = None
        return b

    # --- the approvals ---
    def config_statement(config: bytes | None, digest: bytes | None = None, *, v2=False, scope=PUBLIC, runtime=None, name=NAME, pred_type=None, extra=None, subjects=None):
        d = digest or sha(config)
        pred = {}
        if v2:
            pred["scope"] = scope
            pred["runtime"] = runtime or {"repo": CVMIMAGE, "tag": RUNTIME_TAG, "digest": sha(manifest).hex()}
        pred.update(extra or {})
        st = statement(pred_type or (CONFIG_V2 if v2 else CONFIG_V1), name, d, pred)
        if subjects is not None:
            st["subject"] = subjects
        return st

    def key_approval(stmt: dict, *, signer=None, domain=None, at=AT, policy=TSA_POLICY, tsa=None, over=None, **bkw) -> dict:
        v2 = stmt["predicateType"] == CONFIG_V2
        dom = domain or ("tinfoil-config-freshness/v2" if v2 else "tinfoil-config-freshness/v1")
        payload = with_freshness(stmt, tsa or m.tsa, dom, at=at, policy=policy, over=over)
        return approval_bundle(ss, payload, signer or m.tinfoil, **bkw)

    def certified_approval(stmt: dict, *, leaf=None, at=AT, inner_at=AT, **bkw) -> dict:
        payload = with_freshness(stmt, m.tsa, "tinfoil-config-freshness/v2", at=inner_at)
        leaf = leaf or m.leaf()
        sig = sign(m.reg_leaf_key, pae(payload))
        return approval_bundle(ss, payload, m.reg_leaf_key, leaf, timestamps=[m.tsa.timestamp(sig, at)], **bkw)

    def freshness_approval(kind: str, tag: str, name: str, digest: bytes, *, signer=None, pred_extra=None, **bkw) -> dict:
        st = statement(FRESHNESS, name, digest, {"kind": kind, "repo": CVMIMAGE, "tag": tag, **(pred_extra or {})})
        payload = with_freshness(st, m.tsa, "tinfoil-artifact-freshness/v1")
        return approval_bundle(ss, payload, signer or m.tinfoil, **bkw)

    def endorsement_ref(bundle: dict) -> str:
        return "sha256:" + sha(pae(base64.b64decode(bundle["dsseEnvelope"]["payload"]))).hex()

    # --- the document ---
    def document(*, config: bytes | None, approval: dict, entry_format="config-endorsement/v1", issuer=None, ref=None, with_config=True,
                 runtime=None, runtime_entry=None, platform=None, platform_id="platform", containers=None, fresh_runtime=None, fresh_platform=None,
                 host_data=None, extra_entries=(), drop=()):
        doc = env.base_doc()
        doc["collateral_format"] = "https://tinfoil.sh/predicate/attestation-collaterals/v3"
        ladder = bytes.fromhex(doc["challenge"]["report_data"])
        art = sev.build_sev(measurement=MEASUREMENT, chip_id=CHIP_ID, host_data=host_data if host_data is not None else sha(config or b""), policy=0x30000, report_data=ladder)
        doc["cpu_evidence"]["report_base64"] = env.b64(art["report"])
        plat, plat_digest = platform or platform_bundle()
        cfg = {"config_base64": b64(config)} if entry_format == "config/v1" else {"endorsement_ref": ref or endorsement_ref(approval), "sigstore_bundle": approval}
        if with_config and config is not None and entry_format != "config/v1":
            cfg["config_base64"] = b64(config)
        if issuer is not None:
            cfg["issuer_certificate_der"] = b64(der(issuer))
        rt = runtime_entry or {"repo": CVMIMAGE, "tag": RUNTIME_TAG, "digest": sha(manifest).hex(), "manifest_base64": b64(manifest), "sigstore_bundle": runtime or runtime_bundle()}
        entries = [
            {"id": "tinfoil-config", "role": "reference-values", "format": COLL + entry_format, "data": cfg},
            {"id": "runtime", "role": "reference-values", "format": COLL + "igvm-runtime/v1", "data": rt},
            {"id": platform_id, "role": "reference-values", "format": COLL + "sigstore-platform/v1", "data": {"repo": CVMIMAGE, "tag": PLATFORM_TAG, "digest": plat_digest.hex(), "sigstore_bundle": plat}},
            {"id": "runtime-freshness", "role": "reference-values", "format": COLL + "artifact-freshness/v1", "data": {"sigstore_bundle": fresh_runtime or freshness_approval("runtime", RUNTIME_TAG, MANIFEST_NAME, sha(manifest))}},
            {"id": "platform-freshness", "role": "reference-values", "format": COLL + "artifact-freshness/v1", "data": {"sigstore_bundle": fresh_platform or freshness_approval("platform", PLATFORM_TAG, PLATFORM_NAME, plat_digest)}},
            {"id": "vcek", "role": "endorsement", "format": COLL + "amd-vcek/v1", "subjects": ["cpu"], "data": {"vcek_der_base64": env.b64(art["vcek_der"]), "cert_chain_pem": art["cert_chain_pem"]}},
            {"id": "crl", "role": "endorsement", "format": COLL + "amd-crl/v1", "subjects": ["cpu"], "data": {"crl_der_base64": env.b64(art["crl_der"])}},
        ]
        if containers != "none":
            entries.append({"id": "app-image", "role": "reference-values", "format": COLL + "container-provenance/v1", "data": {"digest": image_digest.hex(), "sigstore_bundle": containers or container_bundle()}})
        entries += list(extra_entries)
        doc["collateral"] = [e for e in entries if e["id"] not in drop]
        return env.canon(doc), art

    # --- trust anchors and fixtures ---
    synthetic_keys = {"config_keys_pem": [pem(m.tinfoil)], "freshness_keys_pem": [pem(m.tinfoil)], "registry_roots_pem": [pem(m.reg_root_key)]}
    production_keys = {"config_keys_pem": [GO_KEY_PEM], "freshness_keys_pem": [GO_KEY_PEM], "registry_roots_pem": [GO_KEY_PEM]}
    replaced_keys = {"config_keys_pem": [pem(m.other)], "freshness_keys_pem": [pem(m.tinfoil)], "registry_roots_pem": []}
    named = {"tinfoil-synthetic": synthetic_keys, "tinfoil-signing-key": production_keys, "sigstore-config": {"trusted_root_json": b64(json.dumps(m.root).encode())}}
    amd = {}
    fixtures = []
    happy_config = config_bytes()
    happy_outputs = {"code_digest": sha(manifest).hex(), "code_measurement": {"type": "https://tinfoil.sh/predicate/sev-snp-guest/v2", "registers": [MEASUREMENT.hex()]},
                     "enclave_measurement": {"type": "https://tinfoil.sh/predicate/sev-snp-guest/v2", "registers": [MEASUREMENT.hex()]},
                     "tls_public_key_fp": env.TLS_FP, "hpke_public_key": env.HPKE_KEY, "config_digest": sha(happy_config).hex(), "config_name": NAME, "runtime_tag": RUNTIME_TAG,
                     "container_digests": [image_digest.hex()]}

    def add(fid: str, rule: str, doc: bytes, art: dict, *, code=None, cause=None, outputs=None, stage="verify-attestation-v3", repo=PROJECT, pin_kind="project",
            registry_ids=None, keys="tinfoil-synthetic", root="sigstore-config", note="", tags=()):
        amd.setdefault("amd-config", {"ask_pem": art["ask_pem"], "ark_pem": art["ark_pem"]})
        trust = {"amd": [{"ref": "amd-config"}], "sigstore": root if isinstance(root, dict) else {"ref": root}, "tinfoil": keys if isinstance(keys, dict) else {"ref": keys}}
        inputs = {"document_json": b64(doc), "nonce_hex": env.NONCE.hex(), "repo": repo, "pin_kind": pin_kind, "trust": trust, "verification_time_unix": NOW}
        if registry_ids is not None:
            inputs["registry_ids"] = registry_ids
        coarse = {"PROVENANCE": "PROVENANCE_REJECTED", "FRESHNESS": "PROVENANCE_REJECTED", "POLICY_ARTIFACT": "PROVENANCE_REJECTED", "POLICY": "POLICY_REJECTED", "ENVELOPE": "ENVELOPE_REJECTED", "INVALID": "MALFORMED_INPUT"}
        expect = {"outcome": "ok" if code is None else "error", "error_code": code, "tinfoil_code": None if code is None else next(v for k, v in coarse.items() if code.startswith(k)),
                  "note": note or f"verifier/SPEC.md {rule}"}
        if cause:
            expect["cause"] = cause
        if outputs:
            expect["outputs"] = outputs
        fixtures.append({"id": "config-" + fid, "source": "synthetic:verifier/config_fixtures.py", "operation": stage, "spec_ref": f"verifier/SPEC.md {rule}",
                         "inputs": inputs, "expect": expect, "tags": sorted({"config-profile", "sev", "synthetic", "full" if stage == "verify-attestation-v3" else "envelope", "tinfoil-accept" if code is None else "tinfoil-reject", *tags})})

    # accepts
    st1 = config_statement(happy_config)
    doc, art = document(config=happy_config, approval=key_approval(st1))
    add("happy-key-signed", "5.2.24 to 5.2.35", doc, art, outputs=happy_outputs, note="a v1 key-signed config approval under the default registry roots; the public registry id")
    add("envelope", "3.2.8, 3.4.5, 3.4.6", doc, art, stage="v3-check-envelope", note="the config-profile document at the envelope stage")
    st2 = config_statement(happy_config, v2=True)
    doc, art = document(config=happy_config, approval=certified_approval(st2), entry_format="config-endorsement/v2", issuer=m.reg_root)
    add("happy-certified", "5.2.3, 5.2.25, 5.2.29", doc, art, outputs=happy_outputs, note="a v2 certificate-signed approval: the registry signing certificate under the registry root, the outer timestamp the signature time")
    doc, art = document(config=happy_config, approval=certified_approval(st2), entry_format="config-endorsement/v2", issuer=m.reg_root, with_config=False, containers="none")
    add("happy-no-config-bytes", "5.2.24.1, 5.2.26.3, 5.2.32", doc, art, outputs={**happy_outputs, "container_digests": []}, note="a v2 entry without config bytes: the predicate's runtime, no container checked")
    doc, art = document(config=happy_config, approval=key_approval(st1, signer=m.other))
    add("happy-replaced-keys", "3.6.6, 5.2.29.1", doc, art, keys=replaced_keys, outputs={**happy_outputs, "registry_id": ""}, note="the config keys replaced by the caller: no registry root, the registry id empty and unchecked")
    doc, art = document(config=happy_config, approval=key_approval(st1))
    add("happy-registry-ids", "3.6.5", doc, art, registry_ids=[PRIVATE, PUBLIC], outputs={**happy_outputs, "registry_id": PUBLIC}, note="the public registry listed among the accepted registry ids")
    st_private = config_statement(happy_config, v2=True, scope=PRIVATE)
    doc, art = document(config=happy_config, approval=certified_approval(st_private, leaf=m.leaf(PRIVATE)), entry_format="config-endorsement/v2", issuer=m.reg_root)
    add("happy-private-registry", "5.2.29.1", doc, art, registry_ids=[PRIVATE], outputs={**happy_outputs, "registry_id": PRIVATE}, note="a private registry id in the certificate, the predicate's scope and the caller's list")

    # usage errors
    add("registry-id-invalid", "3.6.5", doc, art, code="INVALID_INPUT", registry_ids=["https://registry.tinfoil.sh/scopes/nope"])
    add("registry-id-repeated", "3.6.5", doc, art, code="INVALID_INPUT", registry_ids=[PUBLIC, PUBLIC])
    add("keys-empty", "3.6.6", doc, art, code="INVALID_INPUT", keys={"config_keys_pem": [], "freshness_keys_pem": [pem(m.tinfoil)], "registry_roots_pem": []})
    add("pin-not-project", "3.6.1", doc, art, code="INVALID_INPUT", repo="Acme/app")
    root_no_tlog = copy.deepcopy(m.root); root_no_tlog["tlogs"] = []
    add("root-no-tlog", "4.1.3", doc, art, code="INVALID_INPUT", root={"trusted_root_json": b64(json.dumps(root_no_tlog).encode())})

    # 3.6.2, 5.2.24
    doc, art = document(config=happy_config, approval=key_approval(st1))
    add("repo-pin", "3.6.2", doc, art, code="PROVENANCE_PIN_MISMATCH", pin_kind="repo", note="a repository pin with the config profile")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), drop=("tinfoil-config",))
    add("no-config-entry", "5.2.24.1", doc2, art, code="PROVENANCE_COLLATERAL_MISSING")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), entry_format="config/v1")
    add("unsigned-config", "5.2.24.2", doc2, art, code="PROVENANCE_APPROVAL", note="a config/v1 entry needs a caller authorizer, which is out of scope")
    big = config_bytes(extra={"pad": "x" * (1 << 20)})
    doc2, art2 = document(config=big, approval=key_approval(config_statement(big)))
    add("config-too-large", "3.1.1, 5.2.24.2", doc2, art2, code="ENVELOPE_INVALID", note="a config above 1 MiB cannot reach 5.2.24.2 through a document: its base64 exceeds the reader's 1 MiB string bound (sigstore/SPEC.md 3.1.1) at the envelope")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), ref="sha256:" + "ZZ" * 32)
    add("endorsement-ref-malformed", "5.2.24.2", doc2, art, code="PROVENANCE_APPROVAL")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), with_config=False)
    add("v1-entry-without-config", "5.2.24.2", doc2, art, code="PROVENANCE_APPROVAL", note="a config-endorsement/v1 entry carries the config bytes (tinfoil-go decodeConfigEndorsement)")
    doc2, _ = document(config=happy_config, approval=key_approval(st2), entry_format="config-endorsement/v2")
    add("v2-key-signed-default-roots", "5.2.24.2", doc2, art, code="PROVENANCE_APPROVAL", note="a /v2 predicate under the default registry roots needs an issuer certificate")
    # 5.2.21
    doc2, _ = document(config=happy_config, approval=key_approval(st1, promise=True))
    add("layout-promise", "5.2.21", doc2, art, code="PROVENANCE_APPROVAL")
    doc2, _ = document(config=happy_config, approval=key_approval(st1, v1_entry=True))
    add("layout-v1-entry", "5.2.21", doc2, art, code="PROVENANCE_APPROVAL")
    doc2, _ = document(config=happy_config, approval=key_approval(st1, timestamps=[m.tsa.timestamp(b"x")]))
    add("layout-timestamp-on-key-signed", "5.2.21", doc2, art, code="PROVENANCE_APPROVAL")
    doc2, _ = document(config=happy_config, approval=key_approval(st1, entries=9))
    add("layout-nine-entries", "5.2.21", doc2, art, code="PROVENANCE_APPROVAL")
    doc2, _ = document(config=happy_config, approval=key_approval(st1, keyid="other"))
    add("layout-keyid", "5.2.21", doc2, art, code="PROVENANCE_BUNDLE", cause="INVALID_BUNDLE", note="a keyid that is neither empty nor the hint, refused by the Sigstore core (5.1.3) under 5.2.2")
    # 5.2.26
    doc2, _ = document(config=happy_config, approval=key_approval(config_statement(happy_config, pred_type="https://tinfoil.sh/predicate/config-endorsement/v3"), domain="tinfoil-config-freshness/v1"))
    add("statement-predicate-type", "5.2.26.1", doc2, art, code="PROVENANCE_STATEMENT")
    two = config_statement(happy_config); two["subject"] = two["subject"] * 2
    doc2, _ = document(config=happy_config, approval=key_approval(two))
    add("statement-two-subjects", "5.2.26.1", doc2, art, code="PROVENANCE_STATEMENT")
    doc2, _ = document(config=happy_config, approval=key_approval(config_statement(happy_config, name=f"{PROJECT}/{REVISION}")))
    add("statement-name-not-identity", "5.2.26.1", doc2, art, code="PROVENANCE_STATEMENT", note="the identity lacks its leading slash")
    doc2, _ = document(config=happy_config, approval=key_approval(config_statement(happy_config, extra={"scope": PUBLIC})))
    add("statement-v1-scope", "5.2.26.1", doc2, art, code="PROVENANCE_STATEMENT")
    nofresh = approval_bundle(ss, jcs(st1), m.tinfoil)
    doc2, _ = document(config=happy_config, approval=nofresh)
    add("statement-no-freshness", "5.2.26.1", doc2, art, code="PROVENANCE_STATEMENT")
    doc2, _ = document(config=happy_config, approval=key_approval(config_statement(happy_config, v2=True, runtime={"repo": CVMIMAGE, "tag": "1.2.3", "digest": sha(manifest).hex()})), entry_format="config-endorsement/v2")
    add("statement-runtime-tag", "5.2.26.1, 5.2.28", doc2, art, code="PROVENANCE_STATEMENT", note="the predicate's runtime tag is not a canonical semver tag")
    doc, art = document(config=happy_config, approval=key_approval(st1))
    add("pin-identity", "5.2.26.2", doc, art, code="PROVENANCE_PIN_MISMATCH", repo="acme/other")
    add("pin-revision", "5.2.26.2", doc, art, code="PROVENANCE_PIN_MISMATCH", repo=f"{PROJECT}@r8")
    add("pin-digest", "5.2.26.2", doc, art, code="PROVENANCE_PIN_MISMATCH", repo=f"{PROJECT}@sha256:" + "00" * 32)
    add("pin-digest-only", "3.6.1, 5.2.26.2", doc, art, outputs=happy_outputs, repo=f"{PROJECT}@{REVISION}@sha256:{sha(happy_config).hex()}", note="the full project reference: identity, revision and digest pinned")
    doc2, _ = document(config=config_bytes(extra={"note": "altered"}), approval=key_approval(st1))
    add("config-digest", "5.2.26.3", doc2, art, code="PROVENANCE_APPROVAL", note="the carried config bytes do not hash to the endorsed digest")
    # 5.2.2, 5.2.3
    doc2, _ = document(config=happy_config, approval=key_approval(st1, signer=m.other))
    add("wrong-key", "5.2.2", doc2, art, code="PROVENANCE_BUNDLE", cause="KEY_NOT_TRUSTED")
    add("production-key", "4.4.1, 5.2.2", doc, art, code="PROVENANCE_BUNDLE", cause="KEY_NOT_TRUSTED", keys="tinfoil-signing-key", note="the production signing key rejects the synthetic approval", tags=("embedded-roots",))
    doc2, _ = document(config=happy_config, approval=certified_approval(st2, leaf=m.leaf(seconds=601)), entry_format="config-endorsement/v2", issuer=m.reg_root)
    add("registry-leaf-validity", "5.2.25", doc2, art, code="PROVENANCE_REGISTRY_CERTIFICATE")
    doc2, _ = document(config=happy_config, approval=certified_approval(st2), entry_format="config-endorsement/v2", issuer=m.other_root)
    add("registry-root-untrusted", "5.2.25", doc2, art, code="PROVENANCE_REGISTRY_CERTIFICATE", note="the issuer is not a registry root (and did not sign the leaf)")
    doc2, _ = document(config=happy_config, approval=certified_approval(st2, leaf=m.leaf(san_critical=False)), entry_format="config-endorsement/v2", issuer=m.reg_root)
    add("registry-san-not-critical", "5.2.25", doc2, art, code="PROVENANCE_REGISTRY_CERTIFICATE")
    doc2, _ = document(config=happy_config, approval=certified_approval(st2, leaf=m.leaf(OTHER_SCOPE)), entry_format="config-endorsement/v2", issuer=m.reg_root)
    add("registry-scope-mismatch", "5.2.29.1", doc2, art, code="PROVENANCE_APPROVAL", note="the certificate's registry id differs from the predicate's scope")
    doc2, _ = document(config=happy_config, approval=certified_approval(st2, at=AT - datetime.timedelta(seconds=120)), entry_format="config-endorsement/v2", issuer=m.reg_root)
    add("registry-signature-before-leaf", "5.2.25", doc2, art, code="PROVENANCE_REGISTRY_CERTIFICATE", note="the signature time precedes the leaf's notBefore")
    doc2, _ = document(config=happy_config, approval=certified_approval(st2, inner_at=AT + datetime.timedelta(seconds=61)), entry_format="config-endorsement/v2", issuer=m.reg_root)
    add("certified-approval-late", "5.2.29.2", doc2, art, code="PROVENANCE_TIMESTAMP", note="the approval time follows the signature time by more than 60 s")
    # 5.2.29.1
    add("registry-not-accepted", "5.2.29.1", doc, art, code="PROVENANCE_APPROVAL", registry_ids=[PRIVATE], note="the public registry is not in the caller's list")
    # 5.2.22, 5.7.3
    doc2, _ = document(config=happy_config, approval=key_approval(st1, policy="1.3.6.1.4.1.57264.3"))
    add("timestamp-policy", "5.2.22", doc2, art, code="PROVENANCE_TIMESTAMP")
    doc2, _ = document(config=happy_config, approval=key_approval(st1, over=b"not the timestamp input"))
    add("timestamp-imprint", "5.2.20, 5.2.22", doc2, art, code="PROVENANCE_TIMESTAMP")
    doc2, _ = document(config=happy_config, approval=key_approval(st1, tsa=m.other_tsa))
    add("timestamp-untrusted-tsa", "5.2.22", doc2, art, code="PROVENANCE_TIMESTAMP")
    doc2, _ = document(config=happy_config, approval=key_approval(st1, at=AT + datetime.timedelta(seconds=301)))
    add("approval-future", "5.7.3.1", doc2, art, code="FRESHNESS_FUTURE")
    doc2, _ = document(config=happy_config, approval=key_approval(st1, at=AT - datetime.timedelta(days=7, seconds=1)))
    add("approval-stale", "5.7.3.2", doc2, art, code="FRESHNESS_STALE")
    # 5.2.29.3, 5.2.27
    doc2, _ = document(config=happy_config, approval=key_approval(st1), ref="sha256:" + "ab" * 32)
    add("endorsement-ref-mismatch", "5.2.29.3", doc2, art, code="PROVENANCE_ARTIFACT_MISMATCH")
    nocvm = config_bytes(cvm=None)
    doc2, art2 = document(config=nocvm, approval=key_approval(config_statement(nocvm)))
    add("cvm-version-missing", "5.2.27", doc2, art2, code="PROVENANCE_APPROVAL")
    badtag = config_bytes(cvm=f"1.2@sha256:{sha(manifest).hex()}")
    doc2, art2 = document(config=badtag, approval=key_approval(config_statement(badtag)))
    add("cvm-version-not-semver", "5.2.27, 5.2.28", doc2, art2, code="PROVENANCE_APPROVAL")
    doc2, _ = document(config=happy_config, approval=certified_approval(config_statement(happy_config, v2=True, runtime={"repo": CVMIMAGE, "tag": "v1.2.4", "digest": sha(manifest).hex()})), entry_format="config-endorsement/v2", issuer=m.reg_root)
    add("runtime-disagrees", "5.2.27", doc2, art, code="PROVENANCE_APPROVAL", note="the predicate's runtime differs from the config's cvm-version")
    # 5.2.30, 5.2.31
    doc2, _ = document(config=happy_config, approval=key_approval(st1), drop=("runtime",))
    add("no-runtime-entry", "5.2.30.1", doc2, art, code="PROVENANCE_COLLATERAL_MISSING")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), runtime_entry={"repo": CVMIMAGE, "tag": "v9.9.9", "digest": sha(manifest).hex(), "manifest_base64": b64(manifest), "sigstore_bundle": runtime_bundle()})
    add("runtime-entry-mismatch", "5.2.30.2", doc2, art, code="PROVENANCE_ARTIFACT_MISMATCH")
    altered = manifest + b" "
    doc2, _ = document(config=happy_config, approval=key_approval(st1), runtime_entry={"repo": CVMIMAGE, "tag": RUNTIME_TAG, "digest": sha(manifest).hex(), "manifest_base64": b64(altered), "sigstore_bundle": runtime_bundle()})
    add("manifest-digest", "5.2.30.2", doc2, art, code="PROVENANCE_ARTIFACT_MISMATCH")
    bad_manifest = jcs({**json.loads(manifest), "igvm": {**json.loads(manifest)["igvm"], "tdx_launch": {**json.loads(manifest)["igvm"]["tdx_launch"], "rtmr1": "11" * 48}}})
    bm_config = config_bytes(cvm=f"{RUNTIME_TAG}@sha256:{sha(bad_manifest).hex()}")
    doc2, art2 = document(config=bm_config, approval=key_approval(config_statement(bm_config)),
                          runtime_entry={"repo": CVMIMAGE, "tag": RUNTIME_TAG, "digest": sha(bad_manifest).hex(), "manifest_base64": b64(bad_manifest), "sigstore_bundle": runtime_bundle(digest=sha(bad_manifest))})
    add("manifest-rtmr-nonzero", "5.2.30.2", doc2, art2, code="PROVENANCE_ARTIFACT_MISMATCH")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), runtime=runtime_bundle(tag="v1.2.4"))
    add("runtime-identity", "4.5.5, 5.2.31.1", doc2, art, code="PROVENANCE_BUNDLE", cause="IDENTITY_MISMATCH", note="the runtime bundle was signed at another tag")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), runtime=runtime_bundle(pred_type="https://slsa.dev/provenance/v0.2"))
    add("runtime-predicate-type", "5.2.31.1", doc2, art, code="PROVENANCE_STATEMENT")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), runtime=runtime_bundle(name="other.json"))
    add("runtime-subject-name", "5.2.31.1", doc2, art, code="PROVENANCE_BUNDLE", cause="DIGEST_MISMATCH", note="the statement does not name the manifest subject")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), runtime=runtime_bundle(repo_id="1"))
    add("runtime-repository-id", "4.5.7, 5.2.31.2", doc2, art, code="PROVENANCE_IDENTITY")
    # 5.2.32
    doc2, _ = document(config=happy_config, approval=key_approval(st1), containers="none")
    add("container-missing", "5.2.32.2", doc2, art, code="PROVENANCE_COLLATERAL_MISSING")
    empty = config_bytes(containers=[{"image": f"ghcr.io/acme/app@sha256:{image_digest.hex()}", "provenance": {}}])
    doc2, art2 = document(config=empty, approval=key_approval(config_statement(empty)))
    add("container-empty-provenance", "5.2.32.1", doc2, art2, code="PROVENANCE_APPROVAL", note="a present provenance member must be the full github object (tinfoil-go ContainerProvenanceFromConfig)")
    unpinned = config_bytes(containers=[{"image": "ghcr.io/acme/app:latest", "provenance": {"github": CONTAINER}}])
    doc2, art2 = document(config=unpinned, approval=key_approval(config_statement(unpinned)))
    add("container-image-unpinned", "5.2.32.1", doc2, art2, code="PROVENANCE_APPROVAL")
    noprov = config_bytes(containers=[{"image": "ghcr.io/acme/app:latest"}])
    doc2, art2 = document(config=noprov, approval=key_approval(config_statement(noprov)), containers="none")
    add("container-without-provenance", "5.2.32.1", doc2, art2, outputs={**happy_outputs, "config_digest": sha(noprov).hex(), "container_digests": []}, note="an element without a provenance member needs no entry")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), containers=container_bundle(commit=hashlib.sha1(b"other").hexdigest()))
    add("container-commit", "5.2.32.4", doc2, art, code="PROVENANCE_IDENTITY")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), containers=container_bundle(pred_type="https://slsa.dev/provenance/v0.2"))
    add("container-predicate-type", "5.2.32.3", doc2, art, code="PROVENANCE_STATEMENT")
    # 5.2.33
    doc2, _ = document(config=happy_config, approval=key_approval(st1), platform_id="sigstore-platform")
    add("no-platform-entry", "5.2.33.1", doc2, art, code="PROVENANCE_COLLATERAL_MISSING", note="a sigstore-platform/v1 entry without the id platform")
    second = {"id": "platform-2", "role": "reference-values", "format": COLL + "sigstore-platform/v1", "data": {"repo": CVMIMAGE, "tag": PLATFORM_TAG, "digest": "ab" * 32, "sigstore_bundle": {}}}
    doc2, _ = document(config=happy_config, approval=key_approval(st1), extra_entries=[second])
    add("two-platform-entries", "5.2.33.1", doc2, art, code="PROVENANCE_COLLATERAL_MISSING", note="a second sigstore-platform/v1 entry (tinfoil-go ConfigPlatform)")
    v1art = platform_artifact(fmt="https://tinfoil.sh/predicate/platform-endorsements/v1", host_data="00" * 32)
    doc2, _ = document(config=happy_config, approval=key_approval(st1), platform=platform_bundle(artifact=v1art))
    add("platform-v1-format", "5.2.13.1, 5.2.33.1", doc2, art, code="PROVENANCE_STATEMENT")
    hd = platform_artifact(host_data="00" * 32)
    doc2, _ = document(config=happy_config, approval=key_approval(st1), platform=platform_bundle(artifact=hd))
    add("platform-v2-host-data", "5.2.15", doc2, art, code="POLICY_ARTIFACT_INVALID", note="host_data under the /v2 artifact format")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), platform=platform_bundle(name="platform-endorsements-classic.json"))
    add("platform-subject-name", "5.2.33.2", doc2, art, code="PROVENANCE_ARTIFACT_MISMATCH")
    # 5.2.34
    doc2, _ = document(config=happy_config, approval=key_approval(st1), drop=("runtime-freshness",))
    add("no-runtime-freshness", "5.2.34.1", doc2, art, code="PROVENANCE_COLLATERAL_MISSING")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), fresh_runtime=freshness_approval("platform", RUNTIME_TAG, MANIFEST_NAME, sha(manifest)))
    add("freshness-kind", "5.2.34.3", doc2, art, code="PROVENANCE_ARTIFACT_MISMATCH")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), fresh_platform=freshness_approval("platform", "platform-1.0.0", PLATFORM_NAME, sha(platform_artifact())))
    add("freshness-platform-tag", "5.2.34.2", doc2, art, code="PROVENANCE_STATEMENT", note="platform-<v> carries the v of its semver tag (tinfoil-go freshness.Artifact.Validate)")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), fresh_runtime=freshness_approval("runtime", RUNTIME_TAG, MANIFEST_NAME, sha(manifest), pred_extra={"extra": 1}))
    add("freshness-predicate-shape", "5.2.34.2", doc2, art, code="PROVENANCE_STATEMENT")
    doc2, _ = document(config=happy_config, approval=key_approval(st1), fresh_platform=freshness_approval("platform", PLATFORM_TAG, PLATFORM_NAME, sha(platform_artifact()), signer=m.other))
    add("freshness-wrong-key", "5.2.34.3", doc2, art, code="PROVENANCE_BUNDLE", cause="KEY_NOT_TRUSTED")
    # 5.5.8
    doc2, _ = document(config=happy_config, approval=key_approval(st1), host_data=b"\x00" * 32)
    add("host-data-mismatch", "5.5.8, 5.5.15", doc2, art, code="POLICY_FIELD_MISMATCH", note="the report's HOST_DATA is not the config digest")
    # --- write ---
    named.update(amd)
    files = {OUT / "config.json": json.dumps(fixtures, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
             OUT / "pins.json": json.dumps(pin_fixtures(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"}
    for name, item in named.items():
        files[OUT / "trust" / f"{name}.json"] = json.dumps(item, indent=2, sort_keys=True) + "\n"
    import jsonschema  # conformance/.venv
    schema = json.loads(SCHEMA.read_text())
    for f in fixtures + pin_fixtures():
        jsonschema.validate(f, schema)
    if a.pins:  # the pin cases only, derived from the committed accepts; the config material is minted afresh each run
        files = {p: text for p, text in files.items() if p.name == "pins.json"}
    if a.check:
        bad = [str(p) for p, text in files.items() if not p.exists() or p.read_text() != text]
        print("drift: " + ", ".join(bad) if bad else "config fixtures up to date")
        return 1 if bad else 0
    for p, text in files.items():
        p.write_text(text)
    print(json.dumps({"fixtures": len(fixtures), "accepts": sum(f["expect"]["outcome"] == "ok" for f in fixtures),
                      "codes": dict(sorted(__import__("collections").Counter(str(f["expect"]["error_code"]) for f in fixtures).items()))}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
