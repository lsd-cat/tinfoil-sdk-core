#!/usr/bin/env python3
"""Runs every Sigstore fixture (conformance/vectors/sigstore/*.json) through the Dafny
core: sigstore/core.dfy is translated to Python (cached under
sigstore/fixtures-py, rebuilt when a source is newer), the native object is the
Python port's (ports/python/src/ehbp/native/crypto.py: `cryptography`, NOTES
section 5), and VerifyJson's outcome is compared with the fixture's
expectation. Exit 1 on any divergence.

    conformance/.venv/bin/python conformance/tools/sigstore_run.py [--only id-substring] [-v]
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
OUT = ROOT / "sigstore/fixtures-py"
VECTORS = ROOT / "conformance/vectors" / "sigstore"


def translate() -> None:
    sources = [ROOT / "sigstore/core.dfy", *ROOT.glob("shared/kit/*.dfy"), *ROOT.glob("shared/std/**/*.dfy")]
    stamp = OUT / "Sigstore.py"
    if stamp.exists() and stamp.stat().st_mtime > max(p.stat().st_mtime for p in sources):
        return
    subprocess.run(["dafny", "translate", "py", "--no-verify", "--include-runtime", "--output", str(ROOT / "sigstore/fixtures"), str(ROOT / "sigstore/core.dfy")],
                   check=True, cwd=ROOT, stdout=subprocess.DEVNULL)


def load(native_codecs=False):
    translate()
    # The port's crypto imports ehbp, whose core needs the patched runtime (SeqOfStr); patch this copy the same way.
    patch_runtime.patch(OUT / "_dafny/__init__.py", patch_runtime.PY)
    if native_codecs:  # the experimental --native-codecs substitution (docs/generated.md)
        patch_runtime.native_codecs_py(OUT)
    sys.path.insert(0, str(OUT))
    sys.setrecursionlimit(100000)
    import _dafny  # noqa: E402
    import Sigstore  # noqa: E402
    import Std_Wrappers  # noqa: E402
    return _dafny, Sigstore, Std_Wrappers


def make_crypto():
    """The port's native object (ports/python/src/ehbp/native/crypto.py): the same cryptography bindings the SDK ships."""
    from ehbp.native.crypto import Native
    return Native()


def fixtures() -> list[dict]:
    out = []
    for path in sorted(VECTORS.glob("*.json")):
        out += json.loads(path.read_text())
    return out


def run_one(fx: dict, crypto, _dafny, Sigstore, Std_Wrappers) -> str:
    inp = fx["inputs"]
    bundle = base64.b64decode(inp["bundle_json"])
    root = base64.b64decode(inp["trusted_root_json"]) if "trusted_root_json" in inp else (VECTORS / "roots" / f"{inp['trusted_root_ref']}.json").read_bytes()
    none = Std_Wrappers.Option_None()
    artifact = Std_Wrappers.Option_Some(_dafny.Seq(bytes.fromhex(inp["artifact_hex"]))) if "artifact_hex" in inp else none
    digest = Std_Wrappers.Option_Some(_dafny.Seq(bytes.fromhex(inp["digest_hex"]))) if "digest_hex" in inp else none
    policy = json.dumps(inp["policy"]).encode()
    r = Sigstore.default__.VerifyJson(crypto, _dafny.Seq(bundle), _dafny.Seq(root), _dafny.Seq(policy), Sigstore.ArtifactInput_ArtifactInput(artifact, digest))
    return "ok" if r.is_Success else "".join(str(ch) for ch in Sigstore.default__.FaultString(r.error))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", default="")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--native-codecs", action="store_true", help="run the translation with the native codec substitution (experimental)")
    a = ap.parse_args()
    _dafny, Sigstore, Std_Wrappers = load(a.native_codecs)
    crypto = make_crypto()
    counts, bad = collections.Counter(), []
    for fx in fixtures():
        if a.only not in fx["id"]:
            continue
        got = run_one(fx, crypto, _dafny, Sigstore, Std_Wrappers)
        code = got.split(":", 1)[0]
        want = "ok" if fx["expect"]["outcome"] == "ok" else fx["expect"]["error_code"]
        counts[code] += 1
        ok = code == want
        if not ok:
            bad.append(f"{fx['id']}: expected {want}, got {got}")
        if a.verbose or not ok:
            print(f"{'ok  ' if ok else 'FAIL'} {fx['id']}: {got}")
    print(json.dumps(dict(sorted(counts.items())), indent=1))
    print(f"{sum(counts.values())} fixtures, {len(bad)} divergences")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
