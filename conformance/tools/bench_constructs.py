#!/usr/bin/env python3
"""Times the kernels of shared/bench/constructs.dfy on every Dafny backend, on the stock runtime
and on the patched one (build/patch-runtime.py applied to the translated output, the input
sequence built from native bytes as a port builds it), and writes shared/bench/results.json and
the table region of docs/constructs.md.

    python3 conformance/tools/bench_constructs.py [--backend go ...] [--stock|--patched] [--n 1000000] [--runs 5]

Dafny has no clock: a cell is the median wall time of the process minus the `noop` process (same
input, no work), over reps repetitions of the kernel, in ns per element or operation. A kernel
that fails at n is retried at n/10 down to 10,000 and the cell says so; one that fails at every
size reports the error. Rust and Java have no performance patch: one column each."""
from __future__ import annotations

import argparse
import importlib.util
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "shared/bench/constructs.dfy"
RESULTS = ROOT / "shared/bench/results.json"
DOC = ROOT / "docs/constructs.md"
BACKENDS = ["go", "js", "py", "rs", "java"]
PATCHED = {"go", "js", "py"}  # the backends build/patch-runtime.py patches for speed
# Kernel -> (operations per repetition for n elements, unit).
KERNELS = {
    "seqRead": ("n", "element"), "arrayRead": ("n", "element"), "seqToArrayRoundTrip": ("n", "element"),
    "stringCompare": (100_000, "compare"), "stringMember": (100_000, "lookup"), "bytesCompare": (100_000, "compare"),
    "concatPerStep": ("n", "element"), "arrayBuild": ("n", "element"), "sliceLoop": ("n", "slice"),
    "comprehension": ("n", "element"), "uintLoop": ("n", "step"), "intLoop": ("n", "step"),
    "recursion": (10_000, "call"), "loop": (10_000, "step"), "optionPerStep": ("n", "element"),
    "datatypeMatch": ("n", "element"), "utf8Decode": ("n", "byte"), "base64Decode": ("n", "char"),
}
# The patched configuration also builds the input from native bytes, as a port does: one anchor per backend.
INPUT = {
    "go": ("\ts = _dafny.ArrayRangeToSeq(_0_a, _dafny.NilInt, _dafny.NilInt)\n",
           "\ts = func() _dafny.Sequence { b := make([]byte, n); for i := range b { b[i] = _0_a.ArrayGet1Byte(i) }; return _dafny.SeqOfBytes(b) }()\n"),
    "js": ("      s = _dafny.Seq.of(...(_0_a).slice());\n", "      s = new _dafny.Bytes(_0_a);\n"),
    "py": ("        s = _dafny.SeqWithoutIsStrInference((d_0_a_)[::])\n", "        s = _dafny.Seq(bytes((d_0_a_)[::]))\n"),
}
CARGO = """[package]
name = "constructs"
version = "0.0.0"
edition = "2021"
[[bin]]
name = "constructs"
path = "src/constructs.rs"
[dependencies]
dafny_runtime = { path = "runtime", features = ["sync"] }
[profile.release]
debug = false
"""


def patch_runtime():
    spec = importlib.util.spec_from_file_location("patch_runtime", ROOT / "build/patch-runtime.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sh(argv: list[str], cwd: Path | None = None, env: dict | None = None) -> str:
    done = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True)
    if done.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, argv))} failed:\n{(done.stderr or done.stdout)[-3000:]}")
    return done.stdout


def translate(backend: str, work: Path) -> Path:
    """The translated tree (or file) of the bench program, the flags of build/generate-events.sh."""
    flags = {"go": ["--go-module-name", "constructs"], "rs": ["--enforce-determinism", "--rust-sync"]}.get(backend, [])
    out = work / f"stock-{backend}"
    out.mkdir(parents=True, exist_ok=True)
    if backend == "java":  # no patch for Java: build the jar directly
        sh(["dafny", "build", "-t", "java", "--no-verify", "--output", str(out / "constructs"), str(SOURCE)])
        return out
    sh(["dafny", "translate", backend, "--no-verify", "--include-runtime", *flags, "--output", str(out / "constructs"), str(SOURCE)])
    return out


def configure(backend: str, stock: Path, config: str, work: Path) -> Path:
    """A copy of the translation for one configuration, patched when asked."""
    out = work / f"{config}-{backend}"
    if config == "stock":
        return stock
    shutil.rmtree(out, ignore_errors=True)
    shutil.copytree(stock, out)
    pr = patch_runtime()
    program = {"go": out / "constructs-go/Constructs/Constructs.go", "js": out / "constructs.js", "py": out / "constructs-py/Constructs.py"}[backend]
    pr.patch(program, [INPUT[backend]])
    if backend == "js":
        pr.patch(out / "constructs.js", pr.JS)
        pr.unspread(out / "constructs.js")
    elif backend == "py":
        pr.patch(out / "constructs-py/_dafny/__init__.py", pr.PY)
    elif backend == "go":
        pr.patch(out / "constructs-go/dafny/dafny.go", pr.GO)
        pr.patch(out / "constructs-go/dafny/dafnyFromDafny.go", pr.GO_FROM_DAFNY)
    return out


def build(backend: str, tree: Path, work: Path) -> tuple[list[str], dict]:
    """(argv prefix, environment) that runs the program of `tree`."""
    env = dict(os.environ)
    if backend == "go":
        (tree / "constructs-go/go.mod").write_text("module constructs\n\ngo 1.21\n")
        system = tree / "constructs-go/System_/System_.go"  # the runtime's own import, as build/generate.sh rewrites it
        system.write_text(system.read_text().replace('_dafny "dafny"', '_dafny "constructs/dafny"'))
        sh(["go", "build", "-o", "constructs.bin", "."], cwd=tree / "constructs-go")
        return [str(tree / "constructs-go/constructs.bin")], env
    if backend == "js":
        if "require('bignumber.js')" in (tree / "constructs.js").read_text():  # the stock runtime's integers
            modules = work / "npm/node_modules"
            if not (modules / "bignumber.js").exists():
                sh(["npm", "install", "--no-save", "--prefix", str(work / "npm"), "bignumber.js"])
            env["NODE_PATH"] = str(modules)
        return ["node", str(tree / "constructs.js")], env
    if backend == "py":
        return [sys.executable, str(tree / "constructs-py")], env
    if backend == "rs":
        (tree / "constructs-rust/Cargo.toml").write_text(CARGO)
        sh(["cargo", "build", "--release", "--quiet"], cwd=tree / "constructs-rust")
        return [str(tree / "constructs-rust/target/release/constructs")], env
    return ["java", "-jar", str(tree / "constructs.jar")], env


def parse_output(stdout: str) -> dict:
    """`kernel reps n checksum`, the program's last line."""
    kernel, reps, n, checksum = stdout.strip().splitlines()[-1].split()
    return {"kernel": kernel, "reps": int(reps), "n": int(n), "checksum": int(checksum)}


def run_once(cmd: list[str], env: dict, kernel: str, reps: int, n: int, timeout: float) -> tuple[float, dict]:
    """(wall seconds, parsed output); raises on a failure or a timeout."""
    start = time.perf_counter()
    done = subprocess.run([*cmd, kernel, str(reps), str(n)], env=env, capture_output=True, text=True, timeout=timeout)
    elapsed = time.perf_counter() - start
    if done.returncode != 0:
        lines = (done.stderr or done.stdout).strip().splitlines() or [f"exit {done.returncode}"]
        raise RuntimeError(next((l.strip() for l in lines if re.search(r"Error|error|panic|Exception", l)), lines[-1])[:200])
    return elapsed, parse_output(done.stdout)


def ops(kernel: str, n: int) -> int:
    count = KERNELS[kernel][0]
    return n if count == "n" else count


def measure(cmd: list[str], env: dict, kernel: str, n: int, runs: int, timeout: float) -> dict:
    """The cell: median ns per operation over `runs` processes, the baseline subtracted."""
    size, note = n, None
    while True:
        try:
            base = statistics.median(run_once(cmd, env, "noop", 1, size, timeout)[0] for _ in range(runs))
            first, out = run_once(cmd, env, kernel, 1, size, timeout)
            reps = max(1, min(5000, math.ceil(0.5 / max(first - base, 1e-4))))  # about half a second of kernel time
            times = [run_once(cmd, env, kernel, reps, size, timeout)[0] for _ in range(runs)]
            ns = (statistics.median(times) - base) / (reps * ops(kernel, size)) * 1e9
            cell = {"ns": round(max(ns, 0.0), 3), "n": size, "reps": reps, "checksum": out["checksum"]}
            return cell | {"note": note} if note else cell
        except (RuntimeError, subprocess.TimeoutExpired) as e:
            error = f"timeout {timeout:.0f}s" if isinstance(e, subprocess.TimeoutExpired) else str(e)
            if size // 10 < 10_000:
                return {"ns": None, "n": size, "error": error}
            note, size = note or f"{error} at n={size:,}", size // 10


def columns(results: dict) -> list[tuple[str, str]]:
    return [(b, c) for b in BACKENDS for c in ("stock", "patched") if c in results.get(b, {})]


def fmt(cell: dict | None, n: int) -> str:
    if cell is None:
        return "–"
    if cell["ns"] is None:
        return f"fail ({cell['error']})"
    return f"{cell['ns']:g}" + (f" (n={cell['n']:,}: {cell['note']})" if cell["n"] != n else "")


def table(results: dict, n: int) -> str:
    """The Markdown table: rows = kernels, columns = backend x configuration, then stock/patched per patched backend."""
    cols = columns(results)
    ratio = [b for b in BACKENDS if "stock" in results.get(b, {}) and "patched" in results.get(b, {})]
    head = ["Kernel", "Unit", *[f"{b} {c}" for b, c in cols], *[f"{b} stock/patched" for b in ratio]]
    rows = ["| " + " | ".join(head) + " |", "|" + " --- |" * len(head)]
    for kernel, (_, unit) in KERNELS.items():
        cells = [fmt(results[b][c].get(kernel), n) for b, c in cols]
        for b in ratio:
            s, p = results[b]["stock"].get(kernel), results[b]["patched"].get(kernel)
            cells.append(f"{s['ns'] / p['ns']:.1f}x" if s and p and s["ns"] and p["ns"] else "–")
        rows.append(f"| {kernel} | ns/{unit} | " + " | ".join(cells) + " |")
    return "\n".join(rows)


def checksum_mismatches(results: dict) -> list[str]:
    """Kernels whose checksum differs between two cells of the same n: a patch or a backend computes something else."""
    out = []
    for kernel in KERNELS:
        cells = {(b, c): results[b][c][kernel] for b, c in columns(results) if results[b][c].get(kernel, {}).get("ns") is not None}
        for n in {c["n"] for c in cells.values()}:
            sums = {k: c["checksum"] for k, c in cells.items() if c["n"] == n}
            if len(set(sums.values())) > 1:
                out.append(f"{kernel}: {sums}")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--backend", action="append", choices=BACKENDS, help="default: all five")
    ap.add_argument("--stock", action="store_true")
    ap.add_argument("--patched", action="store_true")
    ap.add_argument("--n", type=int, default=1_000_000)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--timeout", type=float, default=300)
    ap.add_argument("--work", type=Path, help="the build directory (default: a temporary one, kept)")
    ap.add_argument("--json", type=Path, default=RESULTS)
    ap.add_argument("--doc", type=Path, default=DOC, help="the document whose constructs:begin/end region takes the table")
    args = ap.parse_args(argv)
    configs = [c for c, on in (("stock", args.stock), ("patched", args.patched)) if on] or ["stock", "patched"]
    work = args.work or Path(tempfile.mkdtemp(prefix="constructs-"))
    results = json.loads(args.json.read_text()) if args.json.exists() else {}
    for backend in args.backend or BACKENDS:
        stock = translate(backend, work)
        for config in configs:
            if config == "patched" and backend not in PATCHED:
                continue
            cmd, env = build(backend, configure(backend, stock, config, work), work)
            cells = results.setdefault(backend, {}).setdefault(config, {})
            for kernel in KERNELS:
                cells[kernel] = measure(cmd, env, kernel, args.n, args.runs, args.timeout)
                print(f"{backend} {config} {kernel}: {fmt(cells[kernel], args.n)}", flush=True)
            args.json.write_text(json.dumps(results, indent=1) + "\n")
    for m in checksum_mismatches(results):
        print(f"checksum mismatch {m}", file=sys.stderr)
    if args.doc.exists():  # the table between the two markers of the document
        region = re.compile(r"(<!-- constructs:begin -->\n).*?(<!-- constructs:end -->)", re.S)
        args.doc.write_text(region.sub(lambda m: m.group(1) + table(results, args.n) + "\n" + m.group(2), args.doc.read_text(), count=1))
    print(table(results, args.n))
    return 0


if __name__ == "__main__":
    sys.exit(main())
