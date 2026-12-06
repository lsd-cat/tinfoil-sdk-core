#!/usr/bin/env python3
"""Runs every verifier fixture (conformance/vectors/verifier/*.json) through the Dafny
core: verifier/core.dfy is translated to Python (cached under
verifier/fixtures-py, rebuilt when a source is newer), the native object is the
Python port's (ports/python/src/ehbp/native/crypto.py: `cryptography`, NOTES
section 5), and RunStage's outcome (the trust anchors inlined and the pin
as the policy, verifier/SPEC.md 3.9) is
compared with the fixture's expectation: the pinned `error_code` and `cause`,
else the layer of `tinfoil_code`, and the pinned outputs. Every verification
fixture also runs through VerifyJson and through LoadTrust then
VerifyWithTrust (SPEC 3.9.4, 3.9.5), whose outcomes must be one. Exit 1 on
any divergence.

    conformance/.venv/bin/python conformance/tools/verifier_run.py [--only id-substring] [-v]
"""
from __future__ import annotations

import argparse
import base64
import collections
import json
import subprocess
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("patch_runtime", ROOT / "build/patch-runtime.py")
patch_runtime = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(patch_runtime)
OUT = ROOT / "verifier/fixtures-py"
VECTORS = ROOT / "conformance/vectors" / "verifier"
NEEDS_CLOCK_NOW = 1768435200  # NOTES section 6: inside every synthetic window of the needs-clock cases
LAYER = {"ENVELOPE_REJECTED": "envelope", "PROVENANCE_REJECTED": "provenance", "QUOTE_REJECTED": "quote", "POLICY_REJECTED": "policy"}
FACT_KEYS = {"code_digest": "code_digest", "tls_public_key_fp": "tls_public_key_fp", "hpke_public_key": "hpke_public_key",
             "code_measurement": "code_measurement", "enclave_measurement": "enclave_measurement",
             "config_digest": "config_digest", "config_name": "config_name", "registry_id": "registry_id", "runtime_tag": "runtime_tag", "container_digests": "container_digests"}
LIST_FACTS = ("code_measurement", "enclave_measurement", "container_digests")


def translate() -> None:
    sources = [ROOT / "verifier/core.dfy", ROOT / "sigstore/core.dfy", *ROOT.glob("shared/kit/*.dfy"), *ROOT.glob("shared/std/**/*.dfy")]
    stamp = OUT / "Verifier.py"
    if stamp.exists() and stamp.stat().st_mtime > max(p.stat().st_mtime for p in sources):
        return
    subprocess.run(["dafny", "translate", "py", "--no-verify", "--include-runtime", "--output", str(ROOT / "verifier/fixtures"), str(ROOT / "verifier/core.dfy")],
                   check=True, cwd=ROOT, stdout=subprocess.DEVNULL)


def load():
    translate()
    # The port's crypto imports ehbp, whose core needs the patched runtime (SeqOfStr); patch this copy the same way.
    patch_runtime.patch(OUT / "_dafny/__init__.py", patch_runtime.PY)
    sys.path.insert(0, str(OUT))
    sys.setrecursionlimit(100000)
    import _dafny  # noqa: E402
    import Verifier  # noqa: E402
    import Std_Wrappers  # noqa: E402
    return _dafny, Verifier, Std_Wrappers


def make_crypto():
    """The port's native object (ports/python/src/ehbp/native/crypto.py): the same cryptography bindings the SDK ships."""
    from ehbp.native.crypto import Native
    return Native()


def fixtures() -> list[dict]:
    out = []
    for path in sorted(VECTORS.glob("*.json")):
        out += json.loads(path.read_text())
    return out


def anchor(a: dict) -> dict:
    return json.loads((VECTORS / "trust" / f"{a['ref']}.json").read_text()) if "ref" in a else a


def run_one(fx: dict, crypto, _dafny, Verifier, Std_Wrappers) -> tuple[str, dict]:
    inp = fx["inputs"]
    document = base64.b64decode(inp["document_json"])
    nonce = Std_Wrappers.Option_Some(_dafny.Seq(bytes.fromhex(inp["nonce_hex"]))) if inp["nonce_hex"] else Std_Wrappers.Option_None()
    trust = {k: [anchor(a) for a in v] if isinstance(v, list) else anchor(v) for k, v in inp["trust"].items()}
    policy = {inp.get("pin_kind", "repo"): inp["repo"], **({"registry_ids": inp["registry_ids"]} if "registry_ids" in inp else {})}
    now = inp.get("verification_time_unix", NEEDS_CLOCK_NOW)
    r = Verifier.default__.RunStage(crypto, _dafny.SeqOfStr(fx["operation"]), _dafny.Seq(document), nonce, _dafny.Seq(json.dumps(trust).encode()), _dafny.Seq(json.dumps(policy).encode()), now)
    if r.is_Failure:
        return "".join(str(ch) for ch in Verifier.default__.FaultString(r.error)), {}
    got = {}
    for kv in "".join(str(ch) for ch in r.value).split(";"):
        if "=" in kv:
            k, v = kv.split("=", 1)
            got[k] = ([x for x in v.split(",") if x] if k == "container_digests" else v.split(",")) if k in LIST_FACTS else v
    return "ok", got


def outcome(r, Verifier) -> str:
    return "".join(str(ch) for ch in (Verifier.default__.OutcomeJson(r.value) if r.is_Success else Verifier.default__.FaultString(r.error)))


def parity(fx: dict, crypto, _dafny, Verifier) -> list[str]:
    """VerifyJson against LoadTrust then VerifyWithTrust over the same inputs (3.9.5): the outcomes are one."""
    inp = fx["inputs"]
    if fx["operation"] != "verify-attestation-v3" or len(inp["nonce_hex"]) != 64:
        return []
    document, nonce = _dafny.Seq(base64.b64decode(inp["document_json"])), _dafny.Seq(bytes.fromhex(inp["nonce_hex"]))
    trust = _dafny.Seq(json.dumps({k: [anchor(a) for a in v] if isinstance(v, list) else anchor(v) for k, v in inp["trust"].items()}).encode())
    policy = _dafny.Seq(json.dumps({inp.get("pin_kind", "repo"): inp["repo"], **({"registry_ids": inp["registry_ids"]} if "registry_ids" in inp else {})}).encode())
    now = inp.get("verification_time_unix", NEEDS_CLOCK_NOW)
    direct = outcome(Verifier.default__.VerifyJson(crypto, document, nonce, trust, policy, now), Verifier)
    lt = Verifier.default__.LoadTrust(crypto, trust)
    loaded = "".join(str(ch) for ch in Verifier.default__.FaultString(lt.fault)) if lt.is_Err else outcome(Verifier.default__.VerifyWithTrust(crypto, document, nonce, lt.value, policy, now), Verifier)
    return [] if direct == loaded else [f"VerifyJson {direct} != LoadTrust+VerifyWithTrust {loaded}"]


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
    _dafny, Verifier, Std_Wrappers = load()
    crypto = make_crypto()
    per_stage: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    bad = []
    for fx in fixtures():
        if a.only not in fx["id"]:
            continue
        stage = per_stage[fx["operation"]]
        got, facts = run_one(fx, crypto, _dafny, Verifier, Std_Wrappers)
        problems = check(fx, got, facts) + parity(fx, crypto, _dafny, Verifier)
        stage["run"] += 1
        if problems:
            stage["divergences"] += 1
            bad.append(f"{fx['id']}: " + "; ".join(problems))
        if a.verbose or problems:
            print(f"{'ok  ' if not problems else 'FAIL'} {fx['id']}: {got}")
    for op, c in sorted(per_stage.items()):
        print(f"{op:28} run {c['run']:3} divergences {c['divergences']:3}")
    print(f"{sum(c['run'] for c in per_stage.values())} fixtures run, {len(bad)} divergences")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
