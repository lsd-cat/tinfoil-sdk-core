#!/usr/bin/env python3
"""Runs every verifier fixture (conformance/vectors/verifier/*.json) through the Dafny
core: verifier/fixtures.dfy is translated to Python (cached under
verifier/fixtures-py, rebuilt when a source is newer), the Crypto trait is
implemented here with `cryptography` (NOTES section 5: SHA-256/384, ECDSA over
a digest, Ed25519, RSASSA-PSS SHA-384 salt 48), and RunStage's outcome is
compared with the fixture's expectation: the pinned `error_code` and `cause`,
else the layer of `tinfoil_code`, and the pinned outputs. TDX quote and full
cases are skipped in stage 1. Exit 1 on any divergence.

    conformance/.venv/bin/python conformance/tools/verifier_run.py [--only id-substring] [-v]
"""
from __future__ import annotations

import argparse
import base64
import collections
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "verifier/fixtures-py"
VECTORS = ROOT / "conformance/vectors" / "verifier"
NEEDS_CLOCK_NOW = 1768435200  # NOTES section 6: inside every synthetic window of the needs-clock cases
LAYER = {"ENVELOPE_REJECTED": "envelope", "PROVENANCE_REJECTED": "provenance", "QUOTE_REJECTED": "quote", "POLICY_REJECTED": "policy"}
FACT_KEYS = {"code_digest": "code_digest", "tls_public_key_fp": "tls_public_key_fp", "hpke_public_key": "hpke_public_key",
             "code_measurement": "code_measurement", "enclave_measurement": "enclave_measurement"}


def translate() -> None:
    sources = [ROOT / "verifier/fixtures.dfy", ROOT / "verifier/core.dfy", ROOT / "sigstore/core.dfy", *ROOT.glob("shared/kit/*.dfy"), *ROOT.glob("shared/std/**/*.dfy")]
    stamp = OUT / "VerifierMain.py"
    if stamp.exists() and stamp.stat().st_mtime > max(p.stat().st_mtime for p in sources):
        return
    subprocess.run(["dafny", "translate", "py", "--no-verify", "--include-runtime", "--output", str(ROOT / "verifier/fixtures"), str(ROOT / "verifier/fixtures.dfy")],
                   check=True, cwd=ROOT, stdout=subprocess.DEVNULL)


def load():
    translate()
    sys.path.insert(0, str(OUT))
    sys.setrecursionlimit(100000)
    import _dafny  # noqa: E402
    import Verifier  # noqa: E402
    import VerifierMain  # noqa: E402
    import Std_Wrappers  # noqa: E402
    return _dafny, Verifier, VerifierMain, Std_Wrappers


def make_crypto(_dafny, Verifier):
    def seq(b: bytes):
        return _dafny.Seq(b)

    class PyCrypto(Verifier.Crypto):
        def Sha256(self, b):
            return seq(hashlib.sha256(bytes(b)).digest())

        def Sha384(self, b):
            return seq(hashlib.sha384(bytes(b)).digest())

        def VerifyEcdsa(self, spki, digest, sig):
            try:
                key = serialization.load_der_public_key(bytes(spki))
                if not isinstance(key, ec.EllipticCurvePublicKey):
                    return False
                h = {32: hashes.SHA256(), 48: hashes.SHA384()}[len(digest)]
                key.verify(bytes(sig), bytes(digest), ec.ECDSA(Prehashed(h)))
                return True
            except (InvalidSignature, ValueError, KeyError, TypeError):
                return False

        def VerifyEd25519(self, spki, msg, sig):
            try:
                key = serialization.load_der_public_key(bytes(spki))
                if not isinstance(key, ed25519.Ed25519PublicKey) or len(sig) != 64:
                    return False
                key.verify(bytes(sig), bytes(msg))
                return True
            except (InvalidSignature, ValueError, TypeError):
                return False

        def VerifyRsaPss(self, spki, digest, sig):
            try:
                key = serialization.load_der_public_key(bytes(spki))
                if not isinstance(key, rsa.RSAPublicKey) or len(digest) != 48:
                    return False
                key.verify(bytes(sig), bytes(digest), padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48), Prehashed(hashes.SHA384()))
                return True
            except (InvalidSignature, ValueError, TypeError):
                return False

    return PyCrypto()


def fixtures() -> list[dict]:
    out = []
    for path in sorted(VECTORS.glob("*.json")):
        out += json.loads(path.read_text())
    return out


def anchor(a: dict) -> dict:
    return json.loads((VECTORS / "trust" / f"{a['ref']}.json").read_text()) if "ref" in a else a


def skip_reason(fx: dict) -> str | None:
    if "tdx" in fx["tags"] and fx["operation"] in ("v3-authenticate-quote", "verify-attestation-v3"):
        return "TDX quote verification is stage 2"
    return None


def run_one(fx: dict, crypto, _dafny, VerifierMain, Std_Wrappers) -> tuple[str, dict]:
    inp = fx["inputs"]
    document = base64.b64decode(inp["document_json"])
    none = Std_Wrappers.Option_None()
    nonce = Std_Wrappers.Option_Some(_dafny.Seq(bytes.fromhex(inp["nonce_hex"]))) if inp["nonce_hex"] else none
    trust = inp["trust"]
    chains = [anchor(a) for a in trust.get("amd", [])]
    amd = _dafny.Seq([_dafny.Seq((c["ask_pem"].strip() + "\n" + c["ark_pem"].strip() + "\n").encode()) for c in chains])
    intel = _dafny.Seq(anchor(trust["intel"])["root_pem"].encode()) if "intel" in trust else _dafny.Seq(b"")
    sigstore = _dafny.Seq(base64.b64decode(anchor(trust["sigstore"])["trusted_root_json"])) if "sigstore" in trust else _dafny.Seq(b"")
    import Verifier  # noqa: E402
    t = Verifier.Trust_Trust(sigstore, amd, intel)
    now = inp.get("verification_time_unix", NEEDS_CLOCK_NOW)
    outcome, facts = VerifierMain.default__.RunStage(crypto, _dafny.Seq(fx["operation"]), _dafny.Seq(document), nonce, _dafny.Seq(inp["repo"]), t, now)
    text = "".join(str(ch) for ch in outcome)
    got = {}
    for kv in "".join(str(ch) for ch in facts).split(";"):
        if "=" in kv:
            k, v = kv.split("=", 1)
            got[k] = v.split(",") if k.endswith("_measurement") else v
    return text, got


def check(fx: dict, got: str, facts: dict) -> list[str]:
    """The divergences of one run from the fixture's expectation."""
    exp = fx["expect"]
    parts = got.split(": ")
    code = parts[0]
    problems = []
    if exp["outcome"] == "ok":
        if code != "ok":
            return [f"expected ok, got {got}"]
        for key, name in FACT_KEYS.items():
            if key in exp.get("outputs", {}):
                want = exp["outputs"][key]
                want = want["registers"] if isinstance(want, dict) else want
                have = facts.get(name)
                if key == "code_measurement" and fx["operation"] == "verify-attestation-v3":
                    have = have[:1] if have else have  # the full stage reports the expected register of the platform
                if have != want:
                    problems.append(f"{key}: expected {want}, got {have}")
        return problems
    if code == "ok":
        return [f"expected {exp.get('error_code') or exp['tinfoil_code']}, got ok"]
    if exp.get("error_code"):
        if code != exp["error_code"]:
            problems.append(f"expected {exp['error_code']}, got {got}")
        elif exp.get("cause") and (len(parts) < 3 or parts[1] != exp["cause"]):
            problems.append(f"expected cause {exp['cause']}, got {got}")
    elif exp["tinfoil_code"] in LAYER:
        import Verifier  # noqa: E402
        layer = "".join(str(ch) for ch in Verifier.default__.Layer(code_of(code))) if code_of(code) is not None else ""
        if layer != LAYER[exp["tinfoil_code"]]:
            problems.append(f"expected layer {LAYER[exp['tinfoil_code']]}, got {got}")
    return problems


def code_of(name: str):
    import Verifier  # noqa: E402
    for c in Verifier.default__.Codes:
        if "".join(str(ch) for ch in Verifier.default__.CodeString(c)) == name:
            return c
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", default="")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    _dafny, Verifier, VerifierMain, Std_Wrappers = load()
    crypto = make_crypto(_dafny, Verifier)
    per_stage: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    bad = []
    for fx in fixtures():
        if a.only not in fx["id"]:
            continue
        stage = per_stage[fx["operation"]]
        if (why := skip_reason(fx)):
            stage["skipped"] += 1
            if a.verbose:
                print(f"skip {fx['id']}: {why}")
            continue
        got, facts = run_one(fx, crypto, _dafny, VerifierMain, Std_Wrappers)
        problems = check(fx, got, facts)
        stage["run"] += 1
        if problems:
            stage["divergences"] += 1
            bad.append(f"{fx['id']}: " + "; ".join(problems))
        if a.verbose or problems:
            print(f"{'ok  ' if not problems else 'FAIL'} {fx['id']}: {got}")
    for op, c in sorted(per_stage.items()):
        print(f"{op:28} run {c['run']:3} divergences {c['divergences']:3} skipped {c['skipped']:3}")
    print(f"{sum(c['run'] for c in per_stage.values())} fixtures run, {len(bad)} divergences, {sum(c['skipped'] for c in per_stage.values())} skipped")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
