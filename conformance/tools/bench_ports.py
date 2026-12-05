#!/usr/bin/env python3
"""Runs one port's benchmarks and writes conformance/bench/<lang>.json in the shape of
conformance/schema/bench.schema.json: the artifact size, the verifier on golden-happy, Sigstore
over the accepting fixtures with the port's root handle (the median per bundle and the two named
bundles), one EHBP exchange and the full flow (verifier, then key discovery and an exchange) in
process against the oracle, and EHBP through bench.py against the oracle (a 64 KiB echo, uploads
of 16 and 128 MiB with the adapter's peak RSS). The in-process benches are the ports' own:
ports/<lang>/scripts, `go test -bench`, the Kotlin `bench` task, the Rust examples, the Swift
`ehbp-bench` target of the adapter package. Swift's verifier and Sigstore rows time the
conformance adapter, one process per call (note `whole process`). The artifact is what the port
ships, built here: the minified gzipped browser bundle, the wheel, the stripped Go adapter, the
release rlibs, the jar, the macOS slice of the xcframework.

    conformance/.venv/bin/python conformance/tools/bench_ports.py --lang js [--rounds 5] [--out conformance/bench]

A benchmark that fails to run is an error (exit 1). There is no threshold: noise never fails a run.
The adapters are built as harness/run.py builds them; build the port first (npm run build, cargo
build --release, the venv with the ehbp package)."""
from __future__ import annotations

import argparse
import gzip
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import time
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "conformance/harness"))
import run as harness  # noqa: E402  (build_adapters, load_sigstore, load_verifier)
sys.path.insert(0, str(ROOT / "conformance/tools"))
import bench  # noqa: E402  (start_oracle)

VENV = ROOT / "conformance/.venv/bin/python"
NAMED = ["tinfoil-001-happy-path-snp-tdx-multiplatform", "upstream-happy-path-intoto-in-dsse-v3"]
FLOWS = [("exchange", "exchange-1KiB", 50), ("full", "full-flow", 20)]  # mode, workload, rounds
GO_BENCH = re.compile(r"^Benchmark\w+(?:/(\S+?))?-\d+\s+\d+\s+(\d+(?:\.\d+)?) ns/op", re.M)


def env() -> dict[str, str]:
    e = dict(os.environ)
    if e.get("JAVA_HOME"):
        e["PATH"] = f"{e['JAVA_HOME']}/bin:" + e["PATH"]
    return e


def json_line(argv: list[str], cwd: Path) -> dict:
    """The last stdout line of a bench script, as JSON; stderr goes to the caller's on failure."""
    done = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, env=env())
    if done.returncode != 0:
        raise RuntimeError(f"{' '.join(argv)} failed:\n{done.stderr[-2000:]}")
    return json.loads(done.stdout.strip().splitlines()[-1])


def go_bench(pattern: str, pkg: str, rounds: int) -> dict[str, float]:
    """{sub-benchmark name (or '' for a flat one): mean ms} of `go test -bench`."""
    out = subprocess.run(["go", "test", "-run", "^$", "-bench", pattern, "-benchtime", f"{rounds}x", pkg], cwd=ROOT / "ports/go", capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"go test -bench {pattern} failed:\n{(out.stderr or out.stdout)[-2000:]}")
    return {m.group(1) or "": float(m.group(2)) / 1e6 for m in GO_BENCH.finditer(out.stdout)}


def whole_process(argv: list[str], fixture: dict, rounds: int) -> float:
    """Median wall time (ms) of the adapter over one harness-shaped fixture, one process per round."""
    times = []
    for _ in range(rounds):
        t0 = time.perf_counter()
        done = subprocess.run(argv, input=json.dumps(fixture), capture_output=True, text=True)
        times.append((time.perf_counter() - t0) * 1000)
        result = json.loads(done.stdout.strip().splitlines()[-1]) if done.stdout.strip() else {}
        if result.get("outcome") != "ok":
            raise RuntimeError(f"{fixture['id']}: {result.get('native_error') or done.stderr[-500:]}")
    return statistics.median(times)


def fixtures(family: str) -> list[dict]:
    return [fx for p in sorted((ROOT / "conformance/vectors" / family).glob("*.json")) for fx in json.loads(p.read_text())]


def shaped(family: str, fx: dict) -> dict:
    """The fixture as the harness feeds an adapter (roots and anchors inlined); the loaders read the family directory from a global."""
    harness.FIXTURE_DIR = ROOT / "conformance/vectors" / family
    return harness.load_sigstore(fx) if family == "sigstore" else harness.load_verifier(fx)


def row(core: str, workload: str, metric: str, value: float, unit: str, rounds: int, note: str = "") -> dict:
    r = {"core": core, "workload": workload, "metric": metric, "value": round(value, 2), "unit": unit, "rounds": rounds}
    return {**r, "note": note} if note else r


def verifier(lang: str, rounds: int, adapter: list[str] | None) -> dict:
    r = str(rounds)
    if lang == "js":
        return row("verifier", "golden-happy", "median", json_line(["node", "ports/js/scripts/bench-verifier.mjs", "--rounds", r], ROOT)["median_ms"], "ms", rounds)
    if lang == "python":
        return row("verifier", "golden-happy", "median", json_line([str(VENV), "ports/python/scripts/bench_verifier.py", "--rounds", r], ROOT)["median_ms"], "ms", rounds)
    if lang == "go":
        return row("verifier", "golden-happy", "mean", go_bench("^BenchmarkGoldenHappy$", "./verifier", rounds)[""], "ms", rounds, "go test -bench")
    if lang == "rust":
        return row("verifier", "golden-happy", "median", json_line(["cargo", "run", "--release", "-q", "--example", "bench_verifier", "--", r], ROOT / "ports/rust")["median_ms"], "ms", rounds)
    if lang == "kotlin":
        return row("verifier", "golden-happy", "median", json_line(["./gradlew", "-q", "-PnoAndroid", "bench", f"-Prounds={r}"], ROOT / "ports/kotlin")["median_ms"], "ms", rounds)
    fx = next(f for f in fixtures("verifier") if f["id"] == "golden-happy")
    return row("verifier", "golden-happy", "median", whole_process(adapter, shaped("verifier", fx), rounds), "ms", rounds, "whole process")


def sigstore(lang: str, rounds: int, adapter: list[str] | None) -> list[dict]:
    r, note, metric = str(rounds), "", "median"
    if lang == "js":
        per = json_line(["node", "ports/js/scripts/bench-sigstore.mjs", "--rounds", r, "--handle"], ROOT)["per_fixture"]
    elif lang == "python":
        per = json_line([str(VENV), "ports/python/scripts/bench_sigstore.py", "--rounds", r], ROOT)["per_fixture"]
    elif lang == "go":
        per, note, metric = go_bench("^BenchmarkAccepting/", "./sigstore", rounds), "go test -bench", "mean"
    elif lang == "rust":
        per = json_line(["cargo", "run", "--release", "-q", "--example", "bench_sigstore", "--", r], ROOT / "ports/rust")["per_fixture"]
    elif lang == "kotlin":
        per = json_line(["./gradlew", "-q", "-PnoAndroid", "bench", f"-Prounds={r}", "-Pbench=sigstore"], ROOT / "ports/kotlin")["per_fixture"]
    else:
        per, note = {fx["id"]: whole_process(adapter, shaped("sigstore", fx), rounds) for fx in fixtures("sigstore") if fx["expect"]["outcome"] == "ok"}, "whole process"
    accepting = {fx["id"] for fx in fixtures("sigstore") if fx["expect"]["outcome"] == "ok"}
    missing = accepting - set(per)
    if missing:
        raise RuntimeError(f"sigstore bench of {lang} reported no time for {sorted(missing)}")
    return [row("sigstore", "accepting bundles", metric, statistics.median(per[i] for i in accepting), "ms", rounds, note)] + [row("sigstore", i, metric, per[i], "ms", rounds, note) for i in NAMED]


def flow(lang: str, mode: str, workload: str, rounds: int) -> dict:
    """One in-process EHBP flow against the oracle (ORACLE_URL is set by main): `exchange`, one encrypted
    1 KiB echo on a warm client; `full`, the verifier then a new client (discovery) and one exchange."""
    r = str(rounds)
    if lang == "js":
        v = json_line(["node", "ports/js/scripts/bench-verifier.mjs", "--rounds", r, "--mode", mode], ROOT)["median_ms"]
    elif lang == "python":
        v = json_line([str(VENV), "ports/python/scripts/bench_verifier.py", "--rounds", r, "--mode", mode], ROOT)["median_ms"]
    elif lang == "go":
        return row("ehbp", workload, "mean", go_bench("^BenchmarkExchange$" if mode == "exchange" else "^BenchmarkFullFlow$", "./verifier", rounds)[""], "ms", rounds, "go test -bench")
    elif lang == "rust":
        v = json_line(["cargo", "run", "--release", "-q", "--example", "bench_verifier", "--", r, mode], ROOT / "ports/rust")["median_ms"]
    elif lang == "kotlin":
        v = json_line(["./gradlew", "-q", "-PnoAndroid", "bench", f"-Prounds={r}", f"-Pbench={mode}"], ROOT / "ports/kotlin")["median_ms"]
    else:
        v = json_line([str(ROOT / "conformance/adapters/swift/.build/release/ehbp-bench"), mode, r], ROOT)["median_ms"]
    return row("ehbp", workload, "median", v, "ms", rounds)


def newest(paths: list[Path]) -> Path:
    return max(paths, key=lambda p: p.stat().st_mtime)


def artifact(lang: str) -> dict:
    """The size of what the port ships, built here (KiB); the note says what was measured."""
    quiet = dict(capture_output=True, text=True, check=True, env=env())
    if lang == "js":
        esbuild = ROOT / "ports/js/node_modules/.bin/esbuild"
        out = subprocess.run(([str(esbuild)] if esbuild.exists() else ["npx", "esbuild"]) + ["dist/browser.js", "--minify"], cwd=ROOT / "ports/js", **quiet).stdout
        size, note = len(gzip.compress(out.encode())), "dist/browser.js minified and gzipped"
    elif lang == "python":
        try:
            subprocess.run([str(VENV), "-m", "build", "--wheel", "--outdir", "build/bench", "."], cwd=ROOT / "ports/python", **quiet)
            size, note = newest(list((ROOT / "ports/python/build/bench").glob("*.whl"))).stat().st_size, "the wheel"
        except subprocess.CalledProcessError:
            size, note = sum(p.stat().st_size for p in (ROOT / "ports/python/generated").rglob("*") if p.is_file()), "the generated package on disk (python -m build failed)"
    elif lang == "go":
        out = ROOT / "conformance/.bin/go-adapter-stripped"
        subprocess.run(["go", "build", "-ldflags=-s -w", "-o", str(out), "./internal/conformance/adapter"], cwd=ROOT / "ports/go", **quiet)
        size, note = out.stat().st_size, "the conformance adapter binary, stripped"
    elif lang == "rust":
        subprocess.run(["cargo", "build", "--release"], cwd=ROOT / "ports/rust", **quiet)
        rel = ROOT / "ports/rust/target/release"
        size, note = (rel / "libtinfoil_ehbp.rlib").stat().st_size + newest(list(rel.rglob("libehbp_events_core-*.rlib"))).stat().st_size, "the release rlibs of tinfoil-ehbp and the generated crate"  # deps/ or build/<crate>/<hash>/out/, by cargo version
    elif lang == "kotlin":
        subprocess.run(["./gradlew", "-q", "-PnoAndroid", "jar"], cwd=ROOT / "ports/kotlin", **quiet)
        size, note = newest([p for p in (ROOT / "ports/kotlin/build/libs").glob("*.jar") if not p.name.endswith("-sources.jar")]).stat().st_size, "the jar"
    else:
        size, note = newest(list((ROOT / "ports/swift/EHBPCore.xcframework").glob("macos-*/libehbp_ffi.a"))).stat().st_size, "the macOS slice of EHBPCore.xcframework"
    return row("artifact", "bundle", "size", size / 1024, "KiB", 1, note)


def ehbp(lang: str, rounds: int) -> list[dict]:
    out = ROOT / "conformance/bench" / f".{lang}-ehbp.json"
    argv = [sys.executable, str(ROOT / "conformance/tools/bench.py"), "--tree", str(ROOT), "--label", lang, "--adapter", lang,
            "--sizes", "16,128", "--echo-iterations", str(rounds), "--out", str(out)]
    done = subprocess.run(argv, capture_output=True, text=True, env=env())
    if done.returncode != 0:
        raise RuntimeError(f"bench.py failed:\n{done.stderr[-2000:]}")
    rows, got = [], json.loads(out.read_text())["rows"]
    out.unlink()
    if not got:
        raise RuntimeError(f"bench.py found no built {lang} adapter")
    for r in got:
        if r.get("error"):
            raise RuntimeError(f"{r['workload']}: {r['error']}")
        if r["workload"] == "echo-64KiB":
            rows.append(row("ehbp", r["workload"], "median", r["median_s"] * 1000, "ms", r["iterations"]))
        else:
            rows.append(row("ehbp", r["workload"], "throughput", r["mib_per_s"], "MiB/s", 1))
            if r.get("peak_rss_mib"):
                rows.append(row("ehbp", r["workload"], "peak_rss", r["peak_rss_mib"], "MiB", 1))
    return rows


def document(lang: str, rows: list[dict]) -> dict:
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    return {"lang": lang, "commit": commit, "date": date.today().isoformat(),
            "runner": {"os": platform.platform(), "cpus": os.cpu_count() or 1, "load": round(os.getloadavg()[0], 2)}, "rows": rows}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--lang", required=True, choices=["go", "python", "js", "rust", "kotlin", "swift"])
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--out", default=str(ROOT / "conformance/bench"))
    args = ap.parse_args()
    adapter = harness.build_adapters([args.lang]).get(args.lang)
    if not adapter:
        print(f"bench_ports.py: no {args.lang} adapter could be built (see harness/run.py build_adapters)", file=sys.stderr)
        return 1
    oracle, os.environ["ORACLE_URL"] = bench.start_oracle(ROOT)  # the in-process flows; bench.py starts its own
    try:
        rows = [artifact(args.lang), verifier(args.lang, args.rounds, adapter)] + sigstore(args.lang, args.rounds, adapter)
        rows += [flow(args.lang, mode, workload, n) for mode, workload, n in FLOWS] + ehbp(args.lang, args.rounds)
    except (RuntimeError, subprocess.CalledProcessError) as e:
        print(f"bench_ports.py: {e}" + (f"\n{e.stderr[-2000:]}" if getattr(e, "stderr", None) else ""), file=sys.stderr)
        return 1
    finally:
        oracle.terminate()
    out = Path(args.out) / f"{args.lang}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document(args.lang, rows), indent=1) + "\n")
    print(out.read_text())
    return 0


if __name__ == "__main__":
    sys.exit(main())
