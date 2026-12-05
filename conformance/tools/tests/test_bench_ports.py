"""conformance/tools/bench_ports.py: the `go test -bench` parser and the document it writes, which must
match conformance/schema/bench.schema.json (what check.py `bench` validates)."""
import json
from pathlib import Path

import jsonschema

import bench_ports

ROOT = Path(__file__).resolve().parents[3]
GO_OUTPUT = """goos: linux
BenchmarkGoldenHappy-4   	       5	 183000000 ns/op
BenchmarkAccepting/tinfoil-001-happy-path-snp-tdx-multiplatform-4         	       3	  12345678 ns/op
BenchmarkAccepting/upstream-happy-path-intoto-in-dsse-v3-4                	       3	   9876543.5 ns/op
BenchmarkExchange-4   	      50	    860000 ns/op
PASS
"""


def test_go_bench_lines_parse_to_ms_per_sub_benchmark():
    got = {m.group(1) or "": float(m.group(2)) / 1e6 for m in bench_ports.GO_BENCH.finditer(GO_OUTPUT)}
    assert got == {"": 0.86, "tinfoil-001-happy-path-snp-tdx-multiplatform": 12.345678, "upstream-happy-path-intoto-in-dsse-v3": 9.8765435}  # a flat bench after another: the last wins


def test_document_matches_the_schema():
    rows = [bench_ports.row("artifact", "bundle", "size", 153.4, "KiB", 1, "dist/browser.js (minified by build:browser) gzipped"),
            bench_ports.row("verifier", "golden-happy", "median", 62.04, "ms", 5),
            bench_ports.row("sigstore", "accepting bundles", "mean", 17.5, "ms", 3, "go test -bench"),
            bench_ports.row("ehbp", "exchange-1KiB", "median", 4.5, "ms", 50),
            bench_ports.row("ehbp", "full-flow", "median", 68.5, "ms", 20),
            bench_ports.row("ehbp", "upload-128MiB", "throughput", 512.3, "MiB/s", 1),
            bench_ports.row("ehbp", "upload-128MiB", "peak_rss", 80.1, "MiB", 1)]
    doc = bench_ports.document("js", rows)
    schema = json.loads((ROOT / "conformance/schema/bench.schema.json").read_text())
    jsonschema.validate(doc, schema, format_checker=jsonschema.FormatChecker())
    assert "note" not in rows[1] and rows[2]["note"] == "go test -bench"


def test_the_flows_and_the_artifact_are_rows_of_every_language():
    assert [w for _, w, _ in bench_ports.FLOWS] == ["exchange-1KiB", "full-flow"] and [n for *_, n in bench_ports.FLOWS] == [50, 20]
    schema = json.loads((ROOT / "conformance/schema/bench.schema.json").read_text())["properties"]["rows"]["items"]["properties"]
    assert "artifact" in schema["core"]["enum"] and "size" in schema["metric"]["enum"] and "KiB" in schema["unit"]["enum"]
