"""docs/site/build.py renders the site from the tree: nothing leaks from the
templates (a `None`, a stray brace outside code), every local link and anchor
resolves, every numbered rule of every specification has a panel, and the
search index is valid JSON whose every URL resolves. Built twice: without
benchmark results (every benchmark section says so) and with one port's
result (its tiles, table and the home charts against docs/benchmarks.md)."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
TILES = ["Bundle size", "Verifier", "Sigstore, tinfoil bundle", "EHBP exchange", "Full flow", "Upload, 128 MiB", "Peak RSS, 128 MiB upload"]  # build.GLANCE, in order
SPECS = {"ehbp": "ehbp/SPEC.md", "sigstore": "sigstore/SPEC.md", "verifier": "verifier/SPEC.md"}
LANGS = ("go", "python", "kotlin", "rust", "js", "swift")
BENCH = {"lang": "js", "commit": "abc1234", "date": "2026-12-04", "runner": {"os": "Linux-6.8", "cpus": 4, "load": 1.5}, "rows": [
    {"core": "artifact", "workload": "bundle", "metric": "size", "value": 153.4, "unit": "KiB", "rounds": 1, "note": "dist/browser.js minified and gzipped"},
    {"core": "verifier", "workload": "golden-happy", "metric": "median", "value": 62.0, "unit": "ms", "rounds": 5},
    {"core": "ehbp", "workload": "exchange-1KiB", "metric": "median", "value": 4.5, "unit": "ms", "rounds": 50},
    {"core": "ehbp", "workload": "full-flow", "metric": "median", "value": 68.5, "unit": "ms", "rounds": 20},
    {"core": "sigstore", "workload": "accepting bundles", "metric": "median", "value": 18.0, "unit": "ms", "rounds": 3},
    {"core": "sigstore", "workload": "tinfoil-001-happy-path-snp-tdx-multiplatform", "metric": "median", "value": 16.5, "unit": "ms", "rounds": 3},
    {"core": "sigstore", "workload": "upstream-happy-path-intoto-in-dsse-v3", "metric": "median", "value": 20.0, "unit": "ms", "rounds": 3},
    {"core": "ehbp", "workload": "echo-64KiB", "metric": "median", "value": 310.0, "unit": "ms", "rounds": 5},
    {"core": "ehbp", "workload": "upload-128MiB", "metric": "throughput", "value": 240.0, "unit": "MiB/s", "rounds": 1},
    {"core": "ehbp", "workload": "upload-128MiB", "metric": "peak_rss", "value": 90.0, "unit": "MiB", "rounds": 1, "note": "whole process"}]}


def build(out: Path, bench_dir: Path | None = None) -> dict:
    env = dict(os.environ, BENCH_DIR=str(bench_dir)) if bench_dir else {k: v for k, v in os.environ.items() if k != "BENCH_DIR"}
    subprocess.run([sys.executable, str(ROOT / "docs/site/build.py"), "--out", str(out)], check=True, cwd=ROOT, env=env)
    return {p.stem: p.read_text() for p in out.glob("*.html")} | {"search.json": (out / "search.json").read_text()}


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    return build(tmp_path_factory.mktemp("site"), tmp_path_factory.mktemp("no-bench"))


@pytest.fixture(scope="module")
def site_bench(tmp_path_factory):
    bench = tmp_path_factory.mktemp("bench")
    (bench / "js.json").write_text(json.dumps(BENCH))
    (bench / "python.json").write_text(json.dumps({**BENCH, "lang": "python", "rows": [{**BENCH["rows"][1], "value": 355.0}, {**BENCH["rows"][0], "value": 2048.0, "note": "the wheel"}]}))  # widens the verifier spread past 20x; a MiB-sized artifact
    return build(tmp_path_factory.mktemp("site-bench"), bench)


def ids_of(site):
    return {p: set(re.findall(r'id="([^"]+)"', t)) for p, t in site.items() if p != "search.json"}


def test_no_template_leaks(site):
    for name, text in site.items():
        if name == "search.json":
            continue
        outside_code = re.sub(r'<div class="ruletext">.*?</div>', "", text, flags=re.S)  # a rule's own text: spec prose, braces and all
        outside_code = re.sub(r"<(pre|code|blockquote|q|script)\b.*?</\1>", "", outside_code, flags=re.S)  # quoted spec or source text; the inline theme script
        assert not re.search(r"\bNone\b|[{}]", outside_code), name


def test_local_links_resolve(site):
    ids = ids_of(site)
    for name, text in site.items():
        if name == "search.json":
            continue
        for href in re.findall(r'href="([^"]+)"', text):
            if href.startswith(("http", "file:")):
                continue
            target, _, anchor = href.partition("#")
            page = target.removesuffix(".html") or name
            assert page in ids or target in ("site.css", "site.js", "pygments.css"), f"{name}: {href}"
            assert not anchor or anchor in ids[page], f"{name}: {href}"


def test_every_rule_has_a_panel(site):
    ids = ids_of(site)
    core = (ROOT / "docs/core.md").read_text()
    rows = core[core.index("| SPEC | Rule | Proof |"):].split("\n\n")[0].splitlines()[2:]
    assert len(rows) == len([i for i in ids["spec-ehbp"] if i.startswith("rule-")])
    for key, spec in SPECS.items():
        if key == "ehbp":
            continue
        numbers = re.findall(r"(?:^|\n\n)(\d+\.\d+\.\d+(?:\.\d+)?) ", (ROOT / spec).read_text())
        missing = [n for n in numbers if f"rule-{n}" not in ids[f"spec-{key}"]]
        assert not missing, f"{key}: {missing[:10]}"


def test_search_index(site):
    ids = ids_of(site)
    index = json.loads(site["search.json"])
    assert index and all({"kind", "id", "title", "text", "url"} <= set(e) for e in index)
    for e in index:
        page, _, anchor = e["url"].partition("#")
        assert anchor in ids[page.removesuffix(".html")], e["url"]


def test_charts_present(site):
    charts = {"index": ["chart-rules", "chart-residue", "chart-lines"], "conformance": ["chart-fixtures"]}
    charts |= {f"core-{k}": ["chart-rules"] for k in SPECS} | {f"port-{l}": ["chart-residue"] for l in ("go", "python", "kotlin", "rust", "js", "swift")}
    for page, ids in charts.items():
        for i in ids:
            assert re.search(rf'<figure class="fig" id="{i}">.*?<svg class="chart".*?</svg>.*?</figure>', site[page], re.S), f"{page}: {i}"
        assert '<div class="stat">' in site[page] or not page.startswith("port-"), page


def test_self_contained(site):
    for name, text in site.items():
        if name == "search.json":
            continue
        assert 'localStorage.getItem("theme")' in text and 'id="theme"' in text, name  # the dark-mode toggle and its pre-paint script
        for tag in re.findall(r"<(?:link|script)\b[^>]*>", text):
            assert not re.search(r"(?:href|src)=\"(?:https?:)?//", tag), f"{name}: {tag}"


def test_benchmarks_absent_say_so(site):
    for page in ["index"] + [f"port-{l}" for l in LANGS]:
        assert "Not measured in this build" in site[page] and 'id="benchmarks"' in site[page], page
        assert "chart-bench-" not in site[page], page


def test_benchmarks_present_render_tiles_table_and_home_charts(site_bench):
    port = site_bench["port-js"]
    assert "Not measured" not in port and port.count('<div class="stat">') == 2 + len(TILES)  # lines and bundle at the top, then one tile per GLANCE entry
    assert port.count("153 KiB") == 3 and port.count("dist/browser.js minified and gzipped") == 3  # the artifact row: both bundle tiles and the table
    assert [m.group(1) for m in re.finditer(r'<span class="label">([^<]+)</span>', port.split('id="benchmarks"')[1])] == TILES
    assert "62 ms" in port and "8.5 ms (tinfoil-js)" in port and "7.3&times; slower" in port  # golden-happy against docs/benchmarks.md
    assert "no reference" in port and "whole process" in port  # accepting bundles has no hand-written row; the note travels
    assert "<td>4.5 ms</td><td>no reference</td>" in port and "<td>68.5 ms</td><td>no reference</td>" in port  # the flows: pending references
    assert "Not measured in this build" in site_bench["port-go"]
    assert "2.0 MiB" in site_bench["port-python"]
    home = site_bench["index"]
    glance = home.split("Every language at a glance")[1].split("<h3>")[0]
    assert glance.count("<tr>") == 1 + len(LANGS) and glance.count("not measured in this build") == 4 * len(TILES) + 5  # four languages without a result; python has two rows of seven
    assert "<td>153 KiB</td><td>62 <small>(8.5)</small></td><td>16.5 <small>(4.71)</small></td><td>4.5</td><td>68.5</td><td>240 <small>(253)</small></td><td>90</td>" in glance
    assert "<td>2.0 MiB</td><td>355 <small>(13.7)</small></td>" in glance
    assert home.index("Every language at a glance") < home.index('id="chart-bench-verifier"')
    for core in ("verifier", "sigstore", "ehbp"):
        assert re.search(rf'<figure class="fig" id="chart-bench-{core}">.*?<svg class="chart".*?</svg>.*?</figure>', home, re.S), core
    assert "7.3x: 62 ms vs 8.5 ms" in home and "25.9x: 355 ms vs 13.7 ms" in home  # the ratio form: 355 against 8.5 is a spread over 20x
    assert "<ul class=legend>" in home.split('id="chart-bench-ehbp"')[1].split("</figure>")[0]  # js alone: the paired form, with its legend
    for name, text in site_bench.items():
        if name != "search.json":
            outside = re.sub(r"<(pre|code|blockquote|q|script)\b.*?</\1>", "", re.sub(r'<div class="ruletext">.*?</div>', "", text, flags=re.S), flags=re.S)
            assert not re.search(r"\bNone\b", outside), name
