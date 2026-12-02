#!/usr/bin/env python3
"""Times the JavaScript port's verifyBundle over the Sigstore fixtures
(ports/js/scripts/bench-sigstore.mjs: N rounds in one Node process, per-fixture
medians) and prints total, median, p90 and the slowest fixture as one JSON line.
Build the port first (`npm run build` in ports/js). --cpu-prof writes a V8
profile next to the script for `node --cpu-prof` analysis.

    python3 conformance/tools/bench_sigstore.py [--rounds 3] [--handle] [--cpu-prof DIR] [--label x]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ports/js/scripts/bench-sigstore.mjs"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--handle", action="store_true", help="parse each trusted root once (loadTrustedRoot)")
    ap.add_argument("--cpu-prof", default=None, help="directory for a V8 .cpuprofile of the run")
    ap.add_argument("--label", default=None)
    args = ap.parse_args()
    if not (ROOT / "ports/js/dist/esm/index.js").exists():
        print("build the port first: cd ports/js && npm run build", file=sys.stderr)
        return 2
    argv = ["node"] + (["--cpu-prof", "--cpu-prof-dir", args.cpu_prof] if args.cpu_prof else []) + [str(SCRIPT), "--rounds", str(args.rounds)] + (["--handle"] if args.handle else [])
    out = subprocess.run(argv, capture_output=True, text=True, cwd=ROOT)
    if out.returncode != 0:
        print(out.stderr, file=sys.stderr)
        return out.returncode
    row = json.loads(out.stdout.strip().splitlines()[-1])
    print(json.dumps({**({"label": args.label} if args.label else {}), **row}))
    return row["mismatches"] != 0


if __name__ == "__main__":
    sys.exit(main())
