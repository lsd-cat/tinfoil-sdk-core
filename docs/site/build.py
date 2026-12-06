#!/usr/bin/env python3
"""Render the documentation site from the tree, so it cannot drift:

    build.py [--out DIR] [--serve]      default DIR docs/site/_build

One page per component (the vendored std, every kit module, every core), each
specification as a page with the path (code -> lemma -> residual -> fixtures) folded
under every numbered rule, one page per port, the conformance page and the home
page with the bill of trust. Every excerpt is copied from the sources at build
time through prune.py's parser; every table comes from the specifications, the
documents under docs/ or conformance/tools/check.py. Plain HTML, site.css,
site.js (search over search.json, deep links, j/k between rule panels)."""
from __future__ import annotations

import functools
import html
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import date
from pathlib import Path

import markdown
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import get_lexer_by_name

ROOT = Path(__file__).resolve().parents[2]
BENCH_DIR = Path(os.environ.get("BENCH_DIR", ROOT / "conformance/bench"))  # bench_ports.py results, CI artifacts; absent in a local build
sys.path.insert(0, str(ROOT / "conformance/tools"))
import check  # noqa: E402  (NATIVE, ROLES, LANGS, spec_rows: the gate's own tables)
from gen import prune  # noqa: E402  (the Dafny declaration parser and its reference resolution)

REPO = "lsd-cat/tinfoil-sdk-core"
GH = f"https://github.com/{REPO}/blob/" + subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
LEXER_OF = {"go": "go", "python": "python", "js": "typescript", "rust": "rust", "kotlin": "kotlin", "swift": "swift"}
BUNDLE_OF = {"go": "ports/go/generated", "python": "ports/python/generated", "js": "ports/js/generated", "rust": "ports/rust/generated", "kotlin": "ports/kotlin/generated", "swift": "ports/rust/generated"}
KIT = [rel.rsplit("/", 1)[1][:-4] for rel in prune.KIT]
# One entry per specification. A core whose Dafny files do not exist yet is a spec-only component:
# its rules all read "not yet proved" until the lemma file appears.
SPECS = [
    {"key": "ehbp", "title": "EHBP", "spec": "ehbp/SPEC.md", "doc": "docs/core.md", "lemmas": "ehbp/rules.dfy", "prefix": "Spec_",
     "fixtures": "conformance/vectors/conformance", "modules": ["EHBP", "EHBPEvents", "EHBPServer"], "tests": "ehbp/tests.dfy",
     "entry": [("ehbp/events.dfy", "Step"), ("ehbp/server.dfy", "ServerStep")]},
    {"key": "sigstore", "title": "Sigstore", "spec": "sigstore/SPEC.md", "doc": "docs/sigstore.md", "lemmas": "sigstore/rules.dfy", "prefix": "Sig_",
     "fixtures": "conformance/vectors/sigstore", "modules": ["Sigstore"], "tests": "sigstore/tests.dfy", "entry": [("sigstore/core.dfy", "Verify")]},
    {"key": "verifier", "title": "Verifier", "spec": "verifier/SPEC.md", "doc": "docs/verifier.md", "lemmas": "verifier/rules.dfy", "prefix": "Ver_",
     "fixtures": "conformance/vectors/verifier", "modules": ["Verifier"], "tests": "verifier/tests.dfy", "entry": [("verifier/core.dfy", "Verify")]},
]
# Where a natively enforced rule lives in each port: (pattern over the rule text, {lang: (file, line pattern)}).
# Only what a pattern locates gets a line link; every other native rule says "checked by fixture".
NATIVE_HTTP = {l: check.native_path(l, "http") for l in check.LANGS}
RESIDUAL = [
    (r"3xx|redirect", {"go": ("ports/go/client/client.go", r"ErrUseLastResponse"), "python": (NATIVE_HTTP["python"], r"follow_redirects=False"),
                       "js": (NATIVE_HTTP["js"], r"redirect: 'manual'"), "rust": ("ports/rust/src/client.rs", r"redirect::Policy::none"),
                       "kotlin": (check.ROLES["kotlin"]["client"], r"followRedirects\(false\)"), "swift": (NATIVE_HTTP["swift"], r"willPerformHTTPRedirection")}),
    (r"AES-256-GCM", {l: (check.native_path(l, "crypto"), r"GCM|Gcm|gcm") for l in check.LANGS}),
    (r"chunked or `Content-Length`", {l: (NATIVE_HTTP[l], r"(?i)content-length|chunked") for l in check.LANGS}),
]
SURFACE = "| Entry point | Go |"  # the per-language entry point table of docs/surface.md section 4
RULE_NUM = re.compile(r"(?:^|\n\n)(\d+\.\d+\.\d+(?:\.\d+)?) ")
SHA, TODAY = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip(), date.today().isoformat()
P = prune.load()
USERS: dict[str, set[str]] = {}  # declaration key -> keys of the declarations that reference it
for _d in P.decls:
    for _r in P.refs(_d):
        if _r.key != _d.key:
            USERS.setdefault(_r.key, set()).add(_d.key)


# --- readers ------------------------------------------------------------------

@functools.cache
def read(rel: str) -> str:
    return (ROOT / rel).read_text()


def lines(rel: str) -> list[str]:
    return read(rel).split("\n")


def exists(rel: str) -> bool:
    return (ROOT / rel).exists()


def table(text: str, header: str) -> list[list[str]]:
    """The rows (cells, pipe-split) of the markdown table whose header line starts with `header`; none if absent."""
    if header not in text:
        return []
    block = text[text.index(header):].split("\n\n")[0].splitlines()[2:]
    return [[c.strip() for c in re.split(r"(?<!\\)\|", row)[1:-1]] for row in block]


def header(text: str, key: str) -> list[str]:
    """The column names of the markdown table whose header line starts with `key`."""
    return [c.strip() for c in re.split(r"(?<!\\)\|", text[text.index(key):].splitlines()[0])[1:-1]]


def section(text: str, heading: str) -> str:
    level = heading.split(" ")[0]
    m = re.search(rf"^{re.escape(heading)}[^\n]*\n(.*?)(?=^#{{1,{len(level)}}} |\Z)", text, re.M | re.S)
    return m.group(1).strip() if m else ""


def fenced(text: str) -> list[str]:
    return re.findall(r"^```\w*\n(.*?)^```", text, re.M | re.S)


def paragraphs(text: str) -> list[str]:
    return [p.strip() for p in re.split(r"\n\s*\n|\n(?=\s*(?:[-*]|\d+\.)\s)", text) if p.strip()]


def links(md: str, base: str) -> str:
    """Relative links of a document point at the GitHub tree, resolved against the document's directory."""
    def fix(m):
        target = m.group(1)
        parts = (base.split("/") if base else []) + target.split("/")
        out: list[str] = []
        for p in parts:
            out.pop() if p == ".." and out else out.append(p) if p not in ("", ".", "..") else None
        return f"]({GH}/{'/'.join(out)})"
    return re.sub(r"\]\((?!https?:|#)([^)]+)\)", fix, md)


def prose(md: str, base: str = "docs") -> str:
    return markdown.markdown(links(md, base), extensions=["fenced_code", "tables"])


def wrap_tables(html: str) -> str:
    """Every table scrolls inside its box: the Markdown renderer emits bare tables, rows() wraps its own."""
    return re.sub(r'(?<!<div class="tw">)<table\b', '<div class="tw"><table', html).replace("</table>", "</table></div>") if "<table" in html else html


def inline(md: str, base: str = "docs") -> str:
    return re.sub(r"^<p>|</p>$", "", prose(md.replace("\\|", "|"), base).strip())


def rows(cells: list[list[str]], head: list[str] | None = None, cell=inline, cls: str = "") -> str:
    h = "".join(f"<th>{c}</th>" for c in head or [])
    body = "".join("<tr>" + "".join(f"<td>{cell(c)}</td>" for c in r) + "</tr>" for r in cells)
    return f"<div class=tw><table{' class=' + cls if cls else ''}>{'<tr>' + h + '</tr>' if h else ''}{body}</table></div>"


def esc(s: str) -> str:
    return html.escape(s, quote=False)


# --- excerpts -----------------------------------------------------------------

DAFNY = re.compile(r"(?P<c>//[^\n]*|/\*[\s\S]*?\*/)|(?P<s>\"(?:\\.|[^\"\\\n])*\")|(?P<a>\{:\w+[^}\n]*\})|"
                   r"(?P<k>\b(?:lemma|predicate|function|method|datatype|trait|module|import|opened|ensures|requires|decreases|reads|modifies|"
                   r"ghost|match|case|if|then|else|forall|exists|var|const|type|newtype|returns|assert|while|return|true|false|by|include|opaque|twostate)\b)")
CLASS = {"c": "c1", "s": "s", "a": "nd", "k": "k"}


def dafny_html(text: str, start: int) -> str:
    """Dafny with the classes Pygments uses, in one pass (Pygments has no Dafny lexer and is slow on a thousand excerpts)."""
    out = DAFNY.sub(lambda m: f'<span class="{CLASS[m.lastgroup]}">{esc(m.group())}</span>' if m.lastgroup != "c" else f'<span class="c1">{esc(m.group())}</span>',
                    esc(text).replace("&quot;", '"'))
    body = "".join(f'<span class="linenos">{start + i:4}</span>{l}\n' for i, l in enumerate(out.split("\n")))
    return f'<div class="hl"><pre>{body}</pre></div>'


def code(rel: str, start: int, end: int, lang: str = "dafny") -> str:
    text = "\n".join(lines(rel)[start - 1:end])
    if lang == "dafny":
        return dafny_html(text, start)
    return highlight(text, get_lexer_by_name(lang), HtmlFormatter(linenos="inline", linenostart=start, cssclass="hl"))


def excerpt(rel: str, start: int, end: int, lang: str = "dafny", body: tuple[int, int] | None = None, open_: bool = True, id_: str = "", title: str = "") -> str:
    """A source excerpt with line numbers and a link to the commit; `body` (start, end) is collapsed."""
    where = f"{rel}#L{start}-L{end}"
    head = f'<div class="src"><a href="{GH}/{rel}#L{start}-L{end}">{where}</a></div>'
    main = code(rel, start, body[0] - 1 if body else end, lang)
    if body and body[0] <= body[1]:
        main += f"<details><summary>body, L{body[0]}-L{body[1]}</summary>{code(rel, body[0], body[1], lang)}</details>"
    ident = f' id="{id_}"' if id_ else ""
    if not open_:
        return f'<details class="excerpt"{ident}><summary>{title or where}</summary>{head}{main}</details>'
    return f'<div class="excerpt"{ident}>{head}{main}</div>'


def is_comment(line: str) -> bool:
    s = line.strip()
    return s.startswith(("//", "/*", "*", "@")) or not s


def header_line(d: prune.Decl) -> int:
    """0-based line of the declaration keyword (its doc comment lies above)."""
    return next(i for i in range(d.start, d.end + 1) if not is_comment(lines(d.file)[i]))


def doc_of(d: prune.Decl) -> str:
    """The doc comment above a declaration, as plain words."""
    ls = lines(d.file)[d.start:header_line(d)]
    return " ".join(re.sub(r"\s*\*/\s*$", "", re.sub(r"^\s*(//|/\*+|\*+/?)\s?", "", l)).strip() for l in ls if not l.strip().startswith("@")).strip()


def decl_excerpt(d: prune.Decl, open_: bool = False, body: bool = True, id_: str | None = None) -> str:
    hdr, ls = header_line(d), lines(d.file)
    brace = next((i for i in range(hdr, d.end + 1) if ls[i].strip().startswith("{") and not ls[i].strip().startswith("{:")), None)
    collapse = (brace, d.end + 1) if body and brace is not None and brace > hdr and d.kind in ("lemma", "function", "predicate", "method") else None
    end = d.end + 1 if body or brace is None else max(hdr + 1, brace)
    return excerpt(d.file, hdr + 1, end, body=(collapse[0] + 1, collapse[1]) if collapse else None, open_=open_,
                   id_=f"decl-{d.key}" if id_ is None else id_, title=f"{d.kind} {d.name}")


def decl_by_name(rel: str, name: str) -> prune.Decl:
    return next(d for d in P.decls if d.file == rel and d.name == name and not d.parent)


# --- pages and anchors ----------------------------------------------------------

def page_of(module: str) -> str | None:
    if module.startswith("Kit."):
        return f"kit-{module[4:]}.html"
    if module.startswith("Std."):
        return "std.html"
    return next((f"core-{s['key']}.html" for s in SPECS if module in s["modules"]), None)


def decl_link(d: prune.Decl) -> str:
    """A link to the declaration's excerpt on its component page (a member links to its datatype), else to GitHub."""
    top = d if not d.parent else P.by_key.get(f"{d.module}.{d.parent}", d)
    page = page_of(top.module)
    label = f"{d.module}.{d.name}" if not d.parent else f"{d.module}.{d.parent}.{d.name}"
    href = f"{page}#decl-{top.key}" if page else f"{GH}/{d.file}#L{d.start + 1}"
    return f'<a href="{href}"><code>{label}</code></a>'


def module_decls(module: str) -> list[prune.Decl]:
    return [d for d in P.decls if d.module == module and not d.parent]


def resolve(name: str, modules: list[str]) -> prune.Decl | None:
    """A declaration named by a bare identifier in the given modules, then the kit."""
    for m in modules + [f"Kit.{k}" for k in KIT]:
        if hits := [d for d in P.named.get((m, name), []) if not d.parent]:
            return hits[0]
    return None


# --- rules ----------------------------------------------------------------------

def spec_sections(rel: str) -> dict[str, tuple[str, int]]:
    """Numbered headings of a specification: number -> (title, line)."""
    out, text = {}, read(rel)
    for m in re.finditer(r"^#{2,4} (\d[\d.]*?)\.?\s+(.+?)$", text, re.M):
        out[m.group(1)] = (m.group(2), text[:m.start()].count("\n") + 1)
    return out


def spec_rules(rel: str) -> list[tuple[str, str, int]]:
    """The numbered rule paragraphs of a specification: (number, text with its unnumbered continuation, line)."""
    text, out = read(rel), []
    for m in re.finditer(r"(?:^|\n\n)((\d+\.\d+\.\d+(?:\.\d+)?) .*?)(?=\n\n(?:\d+\.\d+\.\d+(?:\.\d+)? |#)|\Z)", text, re.S):
        out.append((m.group(2), m.group(1), text[:m.start(1)].count("\n") + 1))
    return out


def fixtures_of(spec: dict) -> dict[str, list[dict]]:
    return {p.stem: json.loads(p.read_text()) for p in sorted((ROOT / spec["fixtures"]).glob("*.json"))} if exists(spec["fixtures"]) else {}


def lemmas_of(spec: dict) -> dict[str, prune.Decl]:
    return {d.name: d for d in P.decls if d.file == spec["lemmas"] and d.name.startswith(spec["prefix"])} if exists(spec["lemmas"]) else {}


def tests_of(spec: dict) -> dict[str, prune.Decl]:
    return {d.name: d for d in P.decls if d.file == spec["tests"] and d.test} if exists(spec["tests"]) else {}


def rules_of(spec: dict) -> list[dict]:
    """Every numbered rule of a specification with its proof cell: for EHBP the rows of core.md's table numbered
    `<section>.<k>` in table order (ehbp/SPEC.md numbers sections, not rules); for the others the `S.T.N` paragraphs."""
    doc = read(spec["doc"]) if exists(spec["doc"]) else ""
    proofs: dict[str, list[str]] = {}
    texts: dict[str, str] = {}
    for r in table(doc, "| SPEC | Rule | Proof |"):
        if len(r) == 3 and re.fullmatch(r"\d+(\.\d+)+", r[0]):
            proofs.setdefault(r[0], []).append(r[2])
            texts.setdefault(r[0], r[1])
    out = []
    if spec["key"] == "ehbp":
        secs, count = spec_sections(spec["spec"]), {}
        for r in table(doc, "| SPEC | Rule | Proof |"):
            count[r[0]] = count.get(r[0], 0) + 1
            out.append({"number": f"{r[0]}.{count[r[0]]}", "section": r[0], "text": r[1], "proof": r[2],
                        "line": secs.get(r[0], ("", 1))[1], "title": secs.get(r[0], ("", 1))[0]})
    else:
        secs = spec_sections(spec["spec"])
        for number, text, line in spec_rules(spec["spec"]):
            sec = number.rsplit(".", 1)[0]
            title = next((secs[s][0] for s in (sec, sec.rsplit(".", 1)[0]) if s in secs), "")  # a rule under a section with no subsection
            out.append({"number": number, "section": sec, "text": text, "proof": "; ".join(proofs.get(number, [])), "line": line, "title": title, "short": texts.get(number, "")})
    return out


def analyse(spec: dict, rule: dict, lemmas: dict, tests: dict, fixtures: dict, walk_table: dict) -> dict:
    """The rule's path: lemmas, the code they reach, residual locations, fixtures citing it, and its status."""
    names = re.findall(r"`([^`]+)`", rule["proof"])
    fam_of = {f["id"]: fam for fam, fs in fixtures.items() for f in fs}
    rule["lemmas"] = [lemmas[n] for n in names if n in lemmas]
    rule["missing_lemmas"] = [n for n in names if n.startswith(spec["prefix"]) and n not in lemmas]
    rule["tests"] = [tests[n] for n in names if n in tests]
    rule["cited"] = [n for n in names if n in fam_of]
    # (b) the code: what the lemma references outside the rules module; else what the proof cell or the section table names
    code_decls: dict[str, prune.Decl] = {}
    for lm in rule["lemmas"]:
        for r in P.refs(lm):
            if r.module != lm.module and not r.module.startswith("Std.") and page_of(r.module) and r.key not in code_decls:
                code_decls[r.key] = r
    rule["code_from"] = "lemma" if code_decls else ""
    if not code_decls:
        for n in names:
            if (d := resolve(n.split(".")[0], spec["modules"])) and n.split(".")[0] not in lemmas:
                code_decls[d.key] = d
        rule["code_from"] = "proof cell" if code_decls else ""
    if not code_decls and spec["key"] == "ehbp" and rule["section"] in walk_table:
        for n in re.findall(r"`(?:EHBP\.|EHBPEvents\.|EHBPServer\.|Kit\.\w+\.)?(\w+)`", walk_table[rule["section"]]):
            if d := resolve(n, spec["modules"]):
                code_decls[d.key] = d
        rule["code_from"] = "section table" if code_decls else ""
    rule["code"] = list(code_decls.values())
    # (d) residual: fixtures the proof cell names natively, and the native lines a pattern locates
    rule["native"] = "native:" in rule["proof"]
    rule["located"] = []
    if rule["native"]:
        for pat, where in RESIDUAL:
            if re.search(pat, rule["text"]):
                for lang, (rel, line_pat) in where.items():
                    if exists(rel) and (hit := next((i for i, l in enumerate(lines(rel)) if re.search(line_pat, l)), None)) is not None:
                        rule["located"].append((lang, rel, hit + 1))
    # (e) fixtures citing the rule number in their id, description, spec_ref, note or tags
    num = re.compile(rf"(?<![\d.]){re.escape(rule['number'])}(?![\d.])")
    rule["citing"] = [(fam, f["id"]) for fam, fs in fixtures.items() for f in fs
                      if num.search(" ".join(str(f.get(k, "")) for k in ("id", "description", "spec_ref", "tags")) + str(f.get("expect", {}).get("note", "")))]
    kind = "informative" if rule["proof"].startswith(("informative:", "deployment:")) else ""
    rule["status"] = ("proved" if rule["lemmas"] else "tested" if rule["tests"] else "native" if rule["native"] or rule["cited"] else kind or "not yet proved")
    return rule


def fixture_link(spec: dict, fam: str, fid: str) -> str:
    return f'<a href="{GH}/{spec["fixtures"]}/{fam}.json"><code>{esc(fid)}</code></a>'


def rule_block(spec: dict, r: dict, fixtures: dict, base: str, chunks: list[str]) -> str:
    """The rule as it reads in the specification (its paragraph and continuations rendered as markdown; for EHBP the
    table row, since ehbp/SPEC.md numbers sections) with an inline status badge, then its path collapsed under <details>."""
    fam_of = {f["id"]: fam for fam, fs in fixtures.items() for f in fs}
    n = r["number"]
    badge = f'<a class="rulenum" href="#rule-{n}">{n}</a> <span class="status {r["status"].replace(" ", "-")}">{r["status"]}</span>'
    if spec["key"] == "ehbp":
        text = f'<p>{badge} <b>{inline(r["text"])}</b> <small class="muted">(core.md rule table, SPEC &sect;{r["section"]})</small></p>'
    else:
        text = re.sub(r"^<p>" + re.escape(n) + " ", f"<p>{badge} ", prose(chunks[0], base), count=1) + "".join(prose(c, base) for c in chunks[1:])
    path = [f'<dl class="path">']
    path.append("<dt>code</dt><dd>" + (", ".join(decl_link(d) for d in r["code"]) + f' <small class="muted">(from the {r["code_from"]})</small>' if r["code"] else '<span class="muted">none linked</span>') + "</dd>")
    lem = ""
    for d in r["lemmas"]:
        lem += f'<div class="lemma" id="{d.name}"><p><code>{d.name}</code>' + (f" <q>{esc(doc_of(d))}</q>" if doc_of(d) else "") + "</p>" + decl_excerpt(d, open_=True, id_="") + "</div>"
    for name in r["missing_lemmas"]:
        lem += f'<p class="muted">the table names <code>{esc(name)}</code>, which is not in {spec["lemmas"]}</p>'
    for d in r["tests"]:
        lem += f'<p>test <a href="{GH}/{d.file}#L{header_line(d) + 1}"><code>{d.name}</code></a> in <code>{d.file}</code></p>'
    path.append("<dt>lemma</dt><dd>" + (lem or '<span class="muted">none</span>') + "</dd>")
    res = []
    if r["native"] or r["cited"]:
        res.append("checked by fixture " + ", ".join(fixture_link(spec, fam_of[f], f) for f in r["cited"]) if r["cited"] else "the table marks it native but names no fixture")
    for lang, rel, line in r["located"]:
        res.append(f'{lang}: <a href="{GH}/{rel}#L{line}"><code>{rel}#L{line}</code></a>')
    if r["status"] == "informative":
        res.append(inline(r["proof"]))
    path.append("<dt>residual</dt><dd>" + ("; ".join(res) if res else '<span class="muted">none: the core decides it</span>' if r["lemmas"] else '<span class="muted">none</span>') + "</dd>")
    cites = [(fam, fid) for fam, fid in r["citing"] if fid not in r["cited"]]
    path.append("<dt>fixtures</dt><dd>" + (", ".join(fixture_link(spec, fam, fid) for fam, fid in cites) if cites else '<span class="muted">none cite this rule</span>') + "</dd></dl>")
    if r["status"] == "not yet proved":
        path.append('<p class="notyet">Not yet proved: no lemma, test or fixture is recorded for this rule.</p>')
    summary = " &middot; ".join(x for x in [f"{len(r['code'])} declarations" if r["code"] else "", ", ".join(d.name for d in r["lemmas"]), "residual" if res else "", f"{len(cites)} fixtures" if cites else ""] if x) or "no path yet"
    return f'<div class="rule" id="rule-{n}" tabindex="-1"><div class="ruletext">{text}</div><details class="rulepath"><summary>{summary}</summary>{"".join(path)}</details></div>'


def chunks_of(text: str) -> list[str]:
    """Blank-line separated blocks of a markdown document, a fenced block kept whole."""
    out: list[str] = []
    for c in re.split(r"\n\s*\n", text):
        if out and out[-1].count("```") % 2 == 1:
            out[-1] += "\n\n" + c
        elif c.strip():
            out.append(c)
    return out


# --- charts -----------------------------------------------------------------------
# Inline SVG from the counts the pages already show; the table beside each chart is its table view.
# Colors are the categorical slots of site.css (s1..s8, validated light and dark); `gray` names the one
# series that is absence or a folded tail and wears the de-emphasis gray.

DARK_TEXT = {4}  # the slot whose in-fill label is near-black (yellow)


def nice_step(top: int) -> int:
    raw = max(top, 1) / 4
    mag = 10 ** len(str(int(raw))) // 10 or 1
    return next(m * mag for m in (1, 2, 5, 10) if m * mag >= raw)


def seg(x: float, y: float, w: float, h: float, cls: str, last: bool, title: str) -> str:
    """One bar segment; the data end is rounded (r 4), the baseline end square."""
    t = f"<title>{esc(title)}</title>"
    if not last or w < 4:
        return f'<rect class="{cls}" x="{x:.1f}" y="{y}" width="{w:.1f}" height="{h}">{t}</rect>'
    r, x2 = 4, x + w
    return (f'<path class="{cls}" d="M{x:.1f} {y}H{x2 - r:.1f}a{r} {r} 0 0 1 {r} {r}V{y + h - r}a{r} {r} 0 0 1 -{r} {r}H{x:.1f}Z">{t}</path>')


def hbars(id_: str, caption: str, rows_: list[tuple[str, list[int]]], series: list[str], gray: str = "", unit: str = "") -> str:
    """Horizontal stacked bars, one row per label, one shared axis, a legend for two or more series, the row
    total at the tip, a segment's value inside it where it fits and in its <title> always."""
    lw, cw, bh, pitch, top = max(80, 7 * max((len(l) for l, _ in rows_), default=0) + 16), 400, 20, 30, 6  # 7px per character at 12px
    totals = [sum(v) for _, v in rows_]
    step = nice_step(max(totals, default=1))
    ticks = list(range(0, (max(totals, default=0) // step + 1) * step + 1, step))
    scale = cw / max(ticks[-1], 1)
    h = top + pitch * len(rows_) + 26
    out = [f'<svg class="chart" viewBox="0 0 {lw + cw + 64} {h}" width="{lw + cw + 64}" height="{h}" role="img" aria-label="{esc(caption)}">']
    for t in ticks:
        x = lw + t * scale
        out.append(f'<line class="grid" x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{h - 24}"/><text class="tick" x="{x:.1f}" y="{h - 8}" text-anchor="middle">{t:,}</text>')
    for i, (label, vals) in enumerate(rows_):
        y, x = top + pitch * i + (pitch - bh) // 2, float(lw)
        out.append(f'<text class="lbl" x="{lw - 8}" y="{y + bh / 2 + 4}" text-anchor="end">{esc(label)}</text>')
        last = max((j for j, v in enumerate(vals) if v), default=-1)
        for j, (name, v) in enumerate(zip(series, vals)):
            if not v:
                continue
            w = max(v * scale - (2 if j < last else 0), 1)  # the 2px surface gap between segments
            cls = "s0" if name == gray else f"s{j + 1}"
            out.append(seg(x, y, w, bh, cls, j == last, f"{label}: {name} {v:,}{unit} ({100 * v / totals[i]:.0f}%)"))
            if w >= 7 * len(f"{v:,}") + 12 and len(series) > 1:
                out.append(f'<text class="in{" dark" if cls == "s4" and j + 1 in DARK_TEXT else ""}" x="{x + w / 2:.1f}" y="{y + bh / 2 + 4}" text-anchor="middle">{v:,}</text>')
            x += v * scale
        out.append(f'<text class="lbl" x="{lw + totals[i] * scale + 6:.1f}" y="{y + bh / 2 + 4}">{totals[i]:,}{unit}</text>')
    out.append(f'<line class="axis" x1="{lw}" y1="{top}" x2="{lw}" y2="{h - 24}"/></svg>')
    legend = ("<ul class=legend>" + "".join(f'<li><i class="sw {"s0" if n == gray else f"s{j + 1}"}"></i>{esc(n)}</li>' for j, n in enumerate(series)) + "</ul>") if len(series) > 1 else ""
    return f'<figure class="fig" id="{id_}"><figcaption>{caption}</figcaption><div class="scroll">{"".join(out)}</div>{legend}</figure>'


def gbars(id_: str, caption: str, rows_: list[tuple[str, list[float], list[str]]], series: list[str]) -> str:
    """Grouped horizontal bars of floats: per row one bar per series on one shared linear axis, the bar's own
    label at its tip and in its <title>; a legend for two or more series. A row's label list has one entry per bar."""
    lw, cw, bh, gap, top, right = max(80, 7 * max((len(l) for l, *_ in rows_), default=0) + 16), 400, 14, 2, 6, 7 * max((len(t) for _, _, ts in rows_ for t in ts), default=0) + 16
    pitch = len(series) * (bh + gap) + 10
    vmax = max((v for _, vs, _ in rows_ for v in vs), default=1.0)
    step = nice_step(int(vmax) + 1)
    ticks = list(range(0, (int(vmax) // step + 1) * step + 1, step))
    scale = cw / max(ticks[-1], 1)
    h = top + pitch * len(rows_) + 26
    out = [f'<svg class="chart" viewBox="0 0 {lw + cw + right} {h}" width="{lw + cw + right}" height="{h}" role="img" aria-label="{esc(caption)}">']
    for t in ticks:
        x = lw + t * scale
        out.append(f'<line class="grid" x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{h - 24}"/><text class="tick" x="{x:.1f}" y="{h - 8}" text-anchor="middle">{t:,}</text>')
    for i, (label, vals, tips) in enumerate(rows_):
        y0 = top + pitch * i + 5
        out.append(f'<text class="lbl" x="{lw - 8}" y="{y0 + (pitch - 10) / 2 + 4:.1f}" text-anchor="end">{esc(label)}</text>')
        for j, (name, v, tip) in enumerate(zip(series, vals, tips)):
            y, w = y0 + j * (bh + gap), max(v * scale, 1)
            out.append(seg(lw, y, w, bh, f"s{j + 1}", True, f"{label}: {name} {tip}") + f'<text class="lbl" x="{lw + w + 6:.1f}" y="{y + bh / 2 + 4}">{esc(tip)}</text>')
    out.append(f'<line class="axis" x1="{lw}" y1="{top}" x2="{lw}" y2="{h - 24}"/></svg>')
    legend = ("<ul class=legend>" + "".join(f'<li><i class="sw s{j + 1}"></i>{esc(n)}</li>' for j, n in enumerate(series)) + "</ul>") if len(series) > 1 else ""
    return f'<figure class="fig" id="{id_}"><figcaption>{caption}</figcaption><div class="scroll">{"".join(out)}</div>{legend}</figure>'


def stat(label: str, value: str, note: str) -> str:
    return f'<div class="stat"><span class="label">{label}</span><b class="value">{value}</b><small>{note}</small></div>'


def fmt_bytes(n: int) -> str:
    return f"{n / 1e6:.1f} MB" if n >= 1e6 else f"{n / 1e3:.0f} kB" if n >= 1e3 else f"{n} B"


# --- benchmarks ---------------------------------------------------------------------
# conformance/bench/<lang>.json (bench_ports.py, conformance/schema/bench.schema.json) against the hand-written
# reference table of docs/benchmarks.md; a port with no result says so instead of failing the build.

HEADLINE = [("verifier", "golden-happy", ("median", "mean")), ("sigstore", "tinfoil-001-happy-path-snp-tdx-multiplatform", ("median", "mean")), ("ehbp", "upload-128MiB", ("throughput",))]
TIMED = ("median", "mean")
# The port page's tiles and the home table's columns, in order: label, core, workload, metrics.
GLANCE = [("Bundle size", "artifact", "bundle", ("size",)), ("Verifier", "verifier", "golden-happy", TIMED), ("Sigstore", "sigstore", "tinfoil-001-happy-path-snp-tdx-multiplatform", TIMED),
          ("EHBP exchange", "ehbp", "exchange-1KiB", TIMED), ("Full flow", "ehbp", "full-flow", TIMED), ("Upload", "ehbp", "upload-128MiB", ("throughput",)), ("Peak RSS", "ehbp", "upload-128MiB", ("peak_rss",))]
GLANCE_UNITS = ["", "ms", "ms", "ms", "ms", "MiB/s", "MiB"]  # the home table's column units; a size cell carries its own
UNIT = {"ms": " ms", "MiB/s": " MiB/s", "MiB": " MiB", "KiB": " KiB"}
UNREFERENCED = ("peak_rss", "size")  # metrics docs/benchmarks.md carries no hand-written row for


@functools.cache
def bench_of(lang: str) -> dict | None:
    path = BENCH_DIR / f"{lang}.json"
    return json.loads(path.read_text()) if path.exists() else None


@functools.cache
def reference() -> dict[tuple[str, str, str], tuple[float, str, str]]:
    """(lang, core, workload) -> (value, unit, measured with) of the hand-written SDKs; `pending` rows are absent."""
    out = {}
    for r in table(read("docs/benchmarks.md"), "| Port | Core | Workload | Metric | Value | Unit | Measured with |"):
        if len(r) == 7 and re.fullmatch(r"[\d.]+", r[4]):
            out[(r[0], r[1], r[2])] = (float(r[4]), r[5], r[6])
    return out


def bench_row(lang: str, core: str, workload: str, metrics: tuple[str, ...]) -> dict | None:
    b = bench_of(lang)
    return next((r for r in (b["rows"] if b else []) if r["core"] == core and r["workload"] == workload and r["metric"] in metrics), None)


def num(v: float) -> str:
    return f"{v:,.0f}" if v >= 100 else f"{v:,.3g}"


def value(r: dict) -> str:
    """A row's value with its unit; KiB sizes past a MiB read in MiB."""
    return f"{r['value'] / 1024:,.1f} MiB" if r["unit"] == "KiB" and r["value"] >= 1024 else f"{num(r['value'])}{UNIT[r['unit']]}"


def ratio(port: dict, ref: tuple[float, str, str] | None) -> float | None:
    """How many times slower the Dafny port is than the hand-written SDK (ms: port / ref; MiB/s: ref / port)."""
    if not ref or not ref[0] or not port["value"]:
        return None
    return port["value"] / ref[0] if port["unit"] == "ms" else ref[0] / port["value"]


STATUSES = ["proved", "tested", "native", "informative", "not yet proved"]
ROLE_SERIES = ["crypto", "http", "session", "client", "core", "errors", "sigstore", "verifier", "other"]  # eight hues and the gray


def residue(lang: str) -> list[int]:
    """Hand-written lines per role: the three native files, then client, core, errors, the Sigstore and verifier shims; protocol and the Go server glue folded into other."""
    counts = {f: len(lines(check.native_path(lang, f))) for f in check.FILES}
    for role, rel in check.ROLES[lang].items():
        counts[role if role in ROLE_SERIES else "other"] = counts.get(role if role in ROLE_SERIES else "other", 0) + len(lines(rel))
    return [counts.get(r, 0) for r in ROLE_SERIES]


def dafny_lines() -> list[tuple[str, list[int]]]:
    """Lines inside top-level declarations per layer: executable (compiled), proofs (lemmas and ghost), tests (the test, fixture and reference programs)."""
    layers = [("std", lambda f: f.startswith("shared/std/")), ("kit", lambda f: f.startswith("shared/kit/"))] + [(s["title"], (lambda f, k=s["key"]: f.startswith(k + "/"))) for s in SPECS]
    out = []
    for name, mine in layers:
        c = {"executable": 0, "proofs": 0, "tests": 0}
        for d in P.decls:
            if d.parent or not mine(d.file):
                continue
            kind = "tests" if d.test or (d.file in prune.PROGRAMS and not d.file.endswith("rules.dfy")) else "executable" if d.compiled else "proofs"
            c[kind] += d.end - d.start + 1
        out.append((name, list(c.values())))
    return out


# --- the site ---------------------------------------------------------------------

def pygments_css() -> str:
    """The light and dark highlighting styles, the dark one under the media query and the toggle's data-theme (site.css scopes the same way)."""
    def defs(style: str) -> list[str]:
        return [l for l in HtmlFormatter(style=style).get_style_defs(".hl").splitlines() if l.startswith(".hl ")]  # token rules only: the box is site.css's
    dark = "\n".join(defs("github-dark"))
    return ("\n".join(defs("default")) + "\n:root[data-theme=dark] " + dark.replace("\n", "\n:root[data-theme=dark] ")
            + "\n@media (prefers-color-scheme: dark) {\n:root:not([data-theme=light]) " + dark.replace("\n", "\n:root:not([data-theme=light]) ") + "\n}\n")


class Site:
    def __init__(self) -> None:
        self.pages: dict[str, tuple[str, str]] = {}  # name -> (title, body)
        self.index: list[dict] = []
        self.report: dict[str, dict] = {}
        self.walk = read("docs/WALKTHROUGH.md")
        self.walk_table = {r[0].split(" ")[0]: r[1] for r in table(self.walk, "| SPEC | Dafny |")}
        self.rules: dict[str, list[dict]] = {}
        for spec in SPECS:
            lemmas, tests, fixtures = lemmas_of(spec), tests_of(spec), fixtures_of(spec)
            self.rules[spec["key"]] = [analyse(spec, r, lemmas, tests, fixtures, self.walk_table) for r in rules_of(spec)]

    def add(self, name: str, title: str, body: str) -> None:
        self.pages[name] = (title, body)

    def nav(self, current: str) -> str:
        def a(name: str, label: str) -> str:
            return f'<a href="{name}.html"{" class=active" if name == current else ""}>{label}</a>'
        groups = [("", [a("index", "Home")]),
                  ("Components", [a("std", "std (vendored)")] + [a(f"kit-{k}", f"Kit.{k}") for k in KIT] + [a(f"core-{s['key']}", f"{s['title']} core") for s in SPECS]),
                  ("Spec", [a(f"spec-{s['key']}", s["title"]) for s in SPECS]),
                  ("Ports", [a(f"port-{l}", l) for l in check.LANGS]),
                  ("", [a("conformance", "Conformance")])]
        return "".join((f"<b>{g}</b>" if g else "") + "".join(items) for g, items in groups)

    def html(self, name: str) -> str:
        title, body = self.pages[name]
        body = wrap_tables(body)
        return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
                f'<title>{esc(title)}</title><link rel="stylesheet" href="site.css"><link rel="stylesheet" href="pygments.css">'
                '<script>try{var t=localStorage.getItem("theme");if(t)document.documentElement.dataset.theme=t}catch(e){}</script></head><body>'  # before paint, so no flash
                '<header class="top"><button id="menu" aria-label="menu" aria-expanded="false" aria-controls="nav">&#9776;</button><a class="brand" href="index.html">Tinfoil SDK core</a>'
                '<div class="search"><input id="q" type="search" placeholder="search (/)" autocomplete="off"><div id="hits"></div></div>'
                '<button id="theme" aria-label="toggle dark mode" title="dark mode">&#9680;</button></header>'
                f'<div class="wrap"><nav id="nav">{self.nav(name)}</nav>'
                f'<main><p class="stamp">generated from commit <a href="https://github.com/{REPO}/commit/{SHA}">{SHA}</a> on {TODAY}; <code>python3 docs/site/build.py</code>'
                f' <button data-toggle="open">expand all</button> <button data-toggle="close">collapse all</button></p>'
                f'<h1>{title}</h1>{body}<footer>The long form is <a href="{GH}/docs/WALKTHROUGH.md">docs/WALKTHROUGH.md</a>; keys: <kbd>j</kbd>/<kbd>k</kbd> next and previous rule, <kbd>/</kbd> search.</footer></main></div>'
                f'<script src="site.js"></script></body></html>')

    # -- components --

    def decl_list(self, decls: list[prune.Decl], page: str) -> str:
        out = []
        for d in decls:
            self.index.append({"kind": d.kind, "id": f"decl-{d.key}", "title": d.key, "text": doc_of(d)[:200], "url": f"{page}#decl-{d.key}"})
            doc = f"<p><q>{esc(doc_of(d))}</q></p>" if doc_of(d) else ""  # a doc comment is source text, quoted as is
            users = sorted(k for k in USERS.get(d.key, ()) if P.by_key[k].module != d.module and not P.by_key[k].parent)
            used = ("<p class=muted>used by " + ", ".join(decl_link(P.by_key[k]) for k in users[:12]) + (f" and {len(users) - 12} more" if len(users) > 12 else "") + "</p>") if users else ""
            out.append(f'<details class="decl" id="decl-{d.key}"><summary><span class=kind>{"ghost " if d.ghost and d.kind != "lemma" else ""}{d.kind}</span> <code>{d.name}</code>'
                       f' <small class=muted>{d.file}#L{header_line(d) + 1}</small></summary>{doc}{decl_excerpt(d, open_=True, id_="")}{used}</details>')
        return "".join(out)

    def tests_covering(self, module: str) -> list[prune.Decl]:
        keys = {u for d in P.decls if d.module == module for u in USERS.get(d.key, ()) if P.by_key[u].test}
        return [P.by_key[k] for k in sorted(keys)]

    def users_of_module(self, module: str) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for d in P.decls:
            if d.module == module:
                for u in USERS.get(d.key, ()):
                    ud = P.by_key[u]
                    if ud.module != module and page_of(ud.module) and not ud.module.startswith("Std."):
                        out.setdefault(ud.module, set()).add(u)
        return out

    def kit_page(self, k: str) -> None:
        module, page, readme = f"Kit.{k}", f"kit-{k}.html", read("shared/kit/README.md")
        purpose = next((p for p in paragraphs(readme) if p.startswith(f"`{module}`")), "")
        decls = module_decls(module)
        api = [d for d in decls if d.compiled]
        ghost = [d for d in decls if not d.compiled]
        tests = self.tests_covering(module)
        users = self.users_of_module(module)
        body = [prose(purpose, "shared/kit"), f"<p><a href=\"{GH}/shared/kit/{k}.dfy\">shared/kit/{k}.dfy</a>: {len(lines(f'shared/kit/{k}.dfy'))} lines, {len(api)} compiled declarations, {len(ghost)} lemmas and ghost declarations.</p>",
                "<h2>Public API</h2>", self.decl_list(api, page), "<h2>Lemmas and ghost declarations</h2>", self.decl_list(ghost, page) or "<p class=muted>none</p>",
                "<h2>Tests that cover it</h2>", ("<ul>" + "".join(f'<li><a href="{GH}/{d.file}#L{header_line(d) + 1}"><code>{d.name}</code></a> ({d.file})</li>' for d in tests) + "</ul>") if tests else "<p class=muted>no test references this module directly</p>",
                "<h2>Who uses it</h2>", ("<ul>" + "".join(f"<li><b>{m}</b>: " + ", ".join(decl_link(P.by_key[u]) for u in sorted(us)[:15]) + (f" and {len(us) - 15} more" if len(us) > 15 else "") + "</li>" for m, us in sorted(users.items())) + "</ul>") if users else "<p class=muted>nothing outside the kit references it yet</p>"]
        self.add(page[:-5], f"Kit.{k}", "".join(body))

    def std_page(self) -> None:
        readme = read("shared/std/README.md")
        obligations = sum(int(n) for n in re.findall(r"finished with (\d+) verified", readme))
        keep = len(read("shared/std/KEEP").split())
        mods = sorted({d.module for d in P.decls if d.module.startswith("Std.")})
        body = [prose(readme.split("\n", 1)[1], "shared/std"), f"<p><b>{keep}</b> declarations kept (<code>shared/std/KEEP</code>), <b>{obligations}</b> verification obligations recorded in the README.</p>"]
        for m in mods:
            body.append(f"<h2>{m}</h2>" + self.decl_list(module_decls(m), "std.html"))
        self.add("std", "The vendored standard library", "".join(body))

    def core_page(self, spec: dict) -> None:
        key, page = spec["key"], f"core-{spec['key']}.html"
        doc = read(spec["doc"]) if exists(spec["doc"]) else ""
        present = [m for m in spec["modules"] if any(d.module == m for d in P.decls)]
        rules = self.rules[key]
        body = [f'<p>Specification: <a href="{GH}/{spec["spec"]}">{spec["spec"]}</a>' + (f'; document: <a href="{GH}/{spec["doc"]}">{spec["doc"]}</a>' if doc else "") + f'; rules: <a href="spec-{key}.html">spec-{key}.html</a>.</p>']
        if not present:
            secs = spec_sections(spec["spec"])
            body.append(f'<p class="notyet">Spec-only component: no Dafny core yet ({", ".join(spec["modules"])} not found). Every rule of its specification is listed on the rules page as not yet proved.</p>')
            body.append("<h2>Sections</h2><ul>" + "".join(f'<li><a href="{GH}/{spec["spec"]}#L{line}">{n}</a> {esc(t)}</li>' for n, (t, line) in secs.items()) + "</ul>")
        if t := table(doc, "| File | Role |"):
            body.append("<h2>Files</h2>" + rows([r[:2] for r in t], ["File", "Role"]))
        if present:
            ev = "ehbp/events.dfy"
            if key == "ehbp":
                a, b = decl_by_name(ev, "Stream"), decl_by_name(ev, "Action")
                body.append("<h2>Events and actions</h2>" + excerpt(ev, header_line(a) + 1, b.end + 1))
            body.append("<h2>Entry point and contract</h2>")
            for rel, name in spec["entry"]:
                if exists(rel):
                    body.append(decl_excerpt(decl_by_name(rel, name), open_=True, body=False, id_=""))
            if key == "ehbp":
                body.append("<h2>The contracts</h2>" + decl_excerpt(decl_by_name(ev, "Contract"), open_=True, id_="") + decl_excerpt(decl_by_name("ehbp/server.dfy", "Contract"), open_=True, id_=""))
                body.append("<h2>The ten properties</h2>" + self.properties(doc))
            else:
                body.append("<h2>What Verify proves</h2>" + prose(section(doc, "## 2. What `Verify` proves")))
            if (s := section(doc, "### What is not proven")):
                body.append("<h2>What is not proven</h2>" + prose(s))
        counts = self.counts(key)
        body.append("<h2>Rules</h2><p>" + ", ".join(f"{v} {k}" for k, v in counts.items()) + f' of {len(rules)}; each rule path is folded under its rule on <a href="spec-{key}.html">the specification page</a>.</p>'
                    + hbars("chart-rules", f"Rules of {spec['title']} by status", [(spec["title"], [counts.get(st, 0) for st in STATUSES])], STATUSES, gray="not yet proved"))
        body.append(rows([[f'<a href="spec-{key}.html#rule-{r["number"]}">{r["number"]}</a>', inline(r.get("short") or r["text"].split("\n")[0][:160], spec["spec"].rsplit("/", 1)[0] if "/" in spec["spec"] else ""),
                           f'<span class="status {r["status"].replace(" ", "-")}">{r["status"]}</span>'] for r in rules], ["Rule", "Text", "Status"], cell=str, cls="rules"))
        if present:
            body.append("<h2>Datatypes, verbatim</h2>")
            for m in present:
                body.append(f"<h3>{m}</h3>" + self.decl_list([d for d in module_decls(m) if d.kind in ("datatype", "codatatype", "type", "newtype")], page))
            body.append("<h2>Every other declaration</h2>")
            for m in present:
                body.append(f"<h3>{m}</h3>" + self.decl_list([d for d in module_decls(m) if d.kind not in ("datatype", "codatatype", "type", "newtype")], page))
        self.add(page[:-5], f"The {spec['title']} core", "".join(body))

    def properties(self, doc: str) -> str:
        out, ev, sv = [], "ehbp/events.dfy", "ehbp/server.dfy"
        for p in paragraphs(section(doc, "### The ten properties, in plain words")):
            if not (m := re.match(r"\*\*(\d+)\. (.+?)\*\*\s*(.*)", p, re.S)):
                continue
            n, title, rest = m.groups()
            shown = []
            for x in [x for x in dict.fromkeys(re.findall(r"`(\w+)`", rest)) if not x.startswith("Spec_")]:
                for rel in (ev, sv):
                    if (d := next((d for d in P.decls if d.file == rel and d.name == x and not d.parent and d.kind in ("lemma", "predicate")), None)):
                        shown.append(decl_link(d))
            rest = re.sub(r"<code>(Spec_\w+)</code>", r'<a href="spec-ehbp.html#\1"><code>\1</code></a>', inline(rest))
            out.append(f'<div class="prop" id="prop-{n}"><h3>{n}. {inline(title)}</h3><p>{rest}</p>' + (f"<p class=muted>declarations: {', '.join(dict.fromkeys(shown))}</p>" if shown else "") + "</div>")
        return "".join(out)

    def counts(self, key: str) -> dict[str, int]:
        out = {st: sum(r["status"] == st for r in self.rules[key]) for st in STATUSES}
        return {k: v for k, v in out.items() if v}

    def spec_page(self, spec: dict) -> None:
        """The specification itself, chunk by chunk in document order; a numbered rule paragraph (with its unnumbered
        continuations) becomes a rule block; EHBP's table rows go under the paragraph their lemma quotes, else at the end
        of their section. Every `##` heading gets expand / collapse buttons for its section."""
        key, fixtures = spec["key"], fixtures_of(spec)
        base = spec["spec"].rsplit("/", 1)[0] if "/" in spec["spec"] else ""
        rules, by_number = self.rules[key], {r["number"]: r for r in self.rules[key]}
        rep = {"rules": len(rules), "code": sum(bool(r["code"]) for r in rules), "lemma": sum(bool(r["lemmas"]) for r in rules),
               "residual": sum(bool(r["cited"] or r["located"]) for r in rules), "fixture": sum(bool(r["citing"]) for r in rules), "located": sum(len(r["located"]) for r in rules)}
        rep.update(self.counts(key))
        self.report[key] = rep
        for r in rules:
            self.index.append({"kind": "rule", "id": f"rule-{r['number']}", "title": f"{spec['title']} {r['number']}", "text": re.sub(r"\s+", " ", r.get("short") or r["text"])[:240], "url": f"spec-{key}.html#rule-{r['number']}"})
        chunks = chunks_of(read(spec["spec"]))
        # EHBP: which chunk each rule goes under (the first chunk of its section containing the start of the lemma's quote; else the section's last)
        at: dict[int, list[dict]] = {}
        if key == "ehbp":
            sec_of, cur = [], ""
            for c in chunks:
                if m := re.match(r"#{2,4} (\d[\d.]*?)\.?\s", c):
                    cur = m.group(1)
                sec_of.append(cur)
            for r in rules:
                mine = [i for i, sec in enumerate(sec_of) if sec == r["section"]]
                quote = re.sub(r"^[\d.]+\s*\"", "", doc_of(r["lemmas"][0])).split("...")[0][:40] if r["lemmas"] else ""
                flat = lambda t: re.sub(r"[\s`*]+", " ", t)
                hit = next((i for i in mine if quote and flat(quote) in flat(chunks[i])), mine[-1] if mine else len(chunks) - 1)
                at.setdefault(hit, []).append(r)
        body = [f"<p>The specification as committed, with every numbered rule's path folded under it: {rep['rules']} rules, {rep['lemma']} with a lemma, {rep['code']} with code links, "
                f"{rep['residual']} with a residual, {rep['fixture']} cited by a fixture; " + ", ".join(f"{v} {k}" for k, v in self.counts(key).items())
                + (". EHBP rules are the rows of core.md's rule table, numbered section.k in table order, placed under the paragraph their lemma quotes." if key == "ehbp" else ".") + "</p>"]
        i = 0
        while i < len(chunks):
            c = chunks[i]
            if key != "ehbp" and (m := re.match(r"(\d+\.\d+\.\d+(?:\.\d+)?) ", c)) and m.group(1) in by_number:
                j = i + 1
                while j < len(chunks) and not re.match(r"\d+\.\d+\.\d+(?:\.\d+)? |#", chunks[j]):
                    j += 1
                body.append(rule_block(spec, by_number[m.group(1)], fixtures, base, chunks[i:j]))
                i = j
                continue
            h = prose(c, base)
            if c.startswith("## "):
                h = re.sub(r"</h2>$", ' <span class="secbtn"><button data-section="open">expand</button><button data-section="close">collapse</button></span></h2>', h.strip())
            body.append(h)
            for r in at.get(i, []):
                body.append(rule_block(spec, r, fixtures, base, []))
            i += 1
        self.add(f"spec-{key}", f"{spec['title']} specification", "".join(body))

    # -- ports --

    def port_page(self, lang: str) -> None:
        ports, gen, surf = read("docs/ports.md"), read("docs/generated.md"), read("docs/surface.md")
        bundle = sum(p.stat().st_size for p in (ROOT / BUNDLE_OF[lang]).rglob("*") if p.is_file())
        body = ['<div class="stats">' + stat("Hand-written lines", f"{sum(residue(lang)):,}", "native files, shims and role files") + self.bundle_tile(lang, bundle) + "</div>",
                hbars("chart-residue", f"Hand-written lines of the {lang} port by role", [(lang, residue(lang))], ROLE_SERIES, gray="other"),
                "<h2>Native files</h2>" + rows([[f"`{check.native_path(lang, f)}`", str(len(lines(check.native_path(lang, f))))] for f in check.FILES], ["File", "Lines"])]
        for f in check.FILES:
            rel = check.native_path(lang, f)
            body.append(excerpt(rel, 1, len(lines(rel)), LEXER_OF[lang], open_=f == "crypto", title=f"{f}: {rel}"))
        methods = {check.norm(n): i + 1 for i, l in enumerate(lines(check.native_path(lang, "crypto"))) for n in [m.group(1) for m in [re.match(check.PATTERNS[lang], l)] if m and m.group(1)]}
        traits = [d for d in P.decls if d.parent == "Crypto" and d.kind == "method" and page_of(d.module)]
        body.append("<h2>Crypto, method by method</h2><p>The fourteen methods of the one <code>Native</code> object (shared/native.dfy, the three cores' <code>Crypto</code> traits) against what this port's crypto file declares.</p>"
                    + rows([[decl_link(P.by_key[f"{d.module}.Crypto"]), f"`{d.name}`", f'<a href="{GH}/{check.native_path(lang, "crypto")}#L{methods[check.norm(d.name)]}">line {methods[check.norm(d.name)]}</a>' if check.norm(d.name) in methods else '<span class="muted">not present</span>']
                            for d in traits], ["Core trait", "Method", f"In {check.native_path(lang, 'crypto')}"], cell=lambda c: inline(c) if c.startswith("`") else c))
        body.append("<h2>Shims and role files</h2>" + rows([[role, f"[`{rel}`]({GH}/{rel})", str(len(lines(rel)))] for role, rel in check.ROLES[lang].items()], ["Role", "File", "Lines"]))
        column = lambda head: next(i for i, h in enumerate(head) if h.lower().startswith(lang if lang != "js" else "javascript"))  # noqa: E731
        head, col = header(surf, SURFACE), column(header(surf, SURFACE))
        body.append("<h3>API surface</h3><p>The entry points of the three cores in this language (docs/surface.md section 4).</p>" + rows([[r[0], r[col]] for r in table(surf, SURFACE)], ["Entry point", head[col]]))
        head, col = header(ports, "| Member |"), column(header(ports, "| Member |"))
        body.append("<h3>EHBP members</h3>" + rows([[r[0], r[col]] for r in table(ports, "| Member |")], ["Member", head[col]]))
        body.append(self.benchmarks(lang))
        regions = [[r[0], r[2]] for r in table(gen, "| Target | Source |") if lang in r[3] or "all" in r[3]]
        body.append(f'<h2>Generated</h2><p>Bundle: <a href="{GH}/{BUNDLE_OF[lang]}">{BUNDLE_OF[lang]}</a>, {bundle:,} bytes' + (" (reached through the C ABI of ports/rust/ffi)" if lang == "swift" else "") + ".</p>" + rows(regions, ["Target", "Output"]))
        self.add(f"port-{lang}", f"Port: {lang}", "".join(body))

    def bundle_tile(self, lang: str, bundle: int) -> str:
        """The artifact the port ships, measured by bench_ports.py when its result is present; else the generated bundle on disk."""
        if r := bench_row(lang, "artifact", "bundle", ("size",)):
            return stat("Bundle size", value(r), r.get("note", "bench_ports.py"))
        return stat("Bundle size", fmt_bytes(bundle) if bundle else "not built", f"{BUNDLE_OF[lang]}" + ("" if bundle else ", absent from this checkout"))

    def benchmarks(self, lang: str) -> str:
        """A tile per GLANCE entry, the bundle first, then every row of the port's result beside the hand-written reference and the ratio."""
        b = bench_of(lang)
        if not b:
            return f'<h2 id="benchmarks">Benchmarks</h2><p class="muted">Not measured in this build: <code>conformance/bench/{lang}.json</code> is absent. CI writes it with <code>conformance/tools/bench_ports.py --lang {lang}</code>; the reference numbers are in <a href="{GH}/docs/benchmarks.md">docs/benchmarks.md</a>.</p>'
        tiles = ""
        for label, core, workload, metrics in GLANCE:
            if r := bench_row(lang, core, workload, metrics):
                tiles += stat(label, value(r), (r["note"] if r["core"] == "artifact" else f"{core}: {workload}, {r['metric']}" + (", " + r["note"] if r.get("note") else "") + f", {r['rounds']} round" + ("s" if r["rounds"] != 1 else "")))
        table_ = []
        for r in b["rows"]:
            ref = reference().get((lang, r["core"], r["workload"])) if r["metric"] not in UNREFERENCED else None
            q = ratio(r, ref)
            table_.append([r["core"], f"`{r['workload']}`", r["metric"] + (f" ({r['note']})" if r.get("note") else ""), value(r),
                           f"{num(ref[0])}{UNIT[ref[1]]} ({ref[2]})" if ref else "no reference" if r["metric"] not in UNREFERENCED else "",
                           f"{q:.1f}&times; slower" if q and q >= 1 else f"{1 / q:.1f}&times; faster" if q else ""])
        run = b["runner"]
        return (f'<h2 id="benchmarks">Benchmarks</h2><p>Commit {b["commit"]} on {b["date"]}: {esc(run["os"])}, {run["cpus"]} cores, load {run["load"]} at the start; a shared CI runner, so read the ratio, not the milliseconds. '
                f'How each row is measured and the reference numbers: <a href="{GH}/docs/benchmarks.md">docs/benchmarks.md</a>.</p><div class="stats">{tiles}</div>'
                + rows(table_, ["Core", "Workload", "Metric", "Dafny port", "Hand-written SDK", "Ratio"], cell=lambda c: inline(c) if c.startswith("`") else c))

    def glance_cell(self, lang: str, core: str, workload: str, metrics: tuple[str, ...]) -> str:
        """The live number, the hand-written reference small beside it; the header carries the unit."""
        r = bench_row(lang, core, workload, metrics)
        if not r:
            return '<small class="muted">not measured in this build</small>'
        if r["unit"] == "KiB":
            return value(r)
        ref = reference().get((lang, core, workload)) if r["metric"] not in UNREFERENCED else None
        return num(r["value"]) + (f" <small>({num(ref[0])})</small>" if ref else "")

    def bench_charts(self) -> str:
        """One chart per core over the six languages, the Dafny port against the hand-written SDK: paired bars on one
        linear axis when every value fits (spread under 20x); else the ratio as the bar, the two numbers as its label."""
        if not any(bench_of(l) for l in check.LANGS):
            return '<h2 id="benchmarks">Benchmarks</h2><p class="muted">Not measured in this build: no <code>conformance/bench/&lt;lang&gt;.json</code> (CI runs <code>bench_ports.py</code> per port and the site job collects the results).</p>'
        out = [f'<h2 id="benchmarks">Benchmarks</h2><h3>Every language at a glance</h3><p>One row per language: the artifact it ships and the CI results of this build, the hand-written SDK\'s number in parentheses where <a href="{GH}/docs/benchmarks.md">docs/benchmarks.md</a> has one. Verifier: golden-happy; Sigstore: the tinfoil-001 bundle; EHBP exchange: one 1 KiB echo on a warm client; full flow: verifier, key discovery and one exchange; upload and peak RSS: 128 MiB. A shared runner, so read the ratio, not the milliseconds.</p>'
               + rows([[f'<a href="port-{l}.html">{l}</a>'] + [self.glance_cell(l, core, workload, metrics) for _, core, workload, metrics in GLANCE] for l in check.LANGS],
                      ["Language"] + [label + (f" ({unit})" if unit else "") for (label, *_), unit in zip(GLANCE, GLANCE_UNITS)], cell=str),
               f'<h3>Per core, against the hand-written SDK</h3><p>The Dafny port of each core against the hand-written SDK it replaces, one workload per core (<a href="{GH}/docs/benchmarks.md">docs/benchmarks.md</a>: what is measured, the reference numbers and their date). The port numbers are the CI results of this build; a shared runner, so the ratio is the figure to read.</p>']
        for core, workload, metrics in HEADLINE:
            pairs = [(l, bench_row(l, core, workload, metrics), reference().get((l, core, workload))) for l in check.LANGS]
            pairs = [(l, r, ref) for l, r, ref in pairs if r]
            if not pairs:
                out.append(f'<p class="muted">{core}: no port measured <code>{workload}</code> in this build.</p>')
                continue
            unit = UNIT[pairs[0][1]["unit"]]
            values = [r["value"] for _, r, _ in pairs] + [ref[0] for _, _, ref in pairs if ref]
            paired = max(values) / max(min(values), 1e-9) < 20
            if paired:
                fig = gbars(f"chart-bench-{core}", f"{core}: {workload}, Dafny port and hand-written SDK ({unit.strip()})",
                            [(l, [r["value"], ref[0] if ref else 0], [num(r["value"]) + unit, num(ref[0]) + unit if ref else "no reference"]) for l, r, ref in pairs], ["Dafny port", "hand-written SDK"])
            else:
                fig = gbars(f"chart-bench-{core}", f"{core}: {workload}, how many times slower the Dafny port is than the hand-written SDK",
                            [(l, [ratio(r, ref) or 0], [f"{ratio(r, ref):.1f}x: {num(r['value'])}{unit} vs {num(ref[0])}{unit}" if ratio(r, ref) else f"{num(r['value'])}{unit}, no reference"]) for l, r, ref in pairs], ["slower than the hand-written SDK"])
            out.append(fig + rows([[l, f"{num(r['value'])}{unit}" + (f" ({r['note']})" if r.get("note") else ""), f"{num(ref[0])}{unit} ({ref[2]})" if ref else "pending", f"{ratio(r, ref):.1f}&times;" if ratio(r, ref) else ""] for l, r, ref in pairs],
                                   ["Language", "Dafny port", "Hand-written SDK", "Slower by"], cell=str))
        return "".join(out)

    # -- home and conformance --

    def bill(self) -> str:
        rs = []
        std_doc = read("shared/std/README.md")
        rs.append(['[std](std.html)', "library", "the Dafny standard library, vendored and pruned", f"`dafny verify`: {sum(int(n) for n in re.findall(r'finished with (\\d+) verified', std_doc))} obligations (std/README.md)", f"`check.py dead`: KEEP lists {len(read('shared/std/KEEP').split())} declarations"])
        for k in KIT:
            m, rel = f"Kit.{k}", f"shared/kit/{k}.dfy"
            decls = module_decls(m)
            rs.append([f"[{m}](kit-{k}.html)", "kit", f"ours, Dafny, {len(lines(rel))} lines", f"`dafny verify`: {sum(d.kind == 'lemma' for d in decls)} lemmas, {sum(d.compiled for d in decls)} compiled declarations",
                       f"{len(self.tests_covering(m))} tests; used by {', '.join(sorted(self.users_of_module(m))) or 'nothing yet'}"])
        for s in SPECS:
            c, present = self.counts(s["key"]), any(d.module in s["modules"] for d in P.decls)
            fams = fixtures_of(s)
            rs.append([f"[{s['title']} core](core-{s['key']}.html)", "core", "ours, Dafny" if present else "not yet written (spec only)",
                       f"[rules](spec-{s['key']}.html): {len(self.rules[s['key']])} total, " + ", ".join(f"{v} {k}" for k, v in c.items()) + "; obligations not recorded",
                       f"{sum(map(len, fams.values()))} fixtures in {len(fams)} families; {len(tests_of(s))} Dafny tests"])
        for lang in check.LANGS:
            size = sum(p.stat().st_size for p in (ROOT / BUNDLE_OF[lang]).rglob("*") if p.is_file())
            rs.append([f"[bundle: {lang}](port-{lang}.html)", "bundle", f"the Dafny backend, `{BUNDLE_OF[lang]}`, {size:,} bytes", "not verified: trusted", "the `generate` CI job, `fixture_check.py`"])
        for lang in check.LANGS:
            rs.append([f"[native: {lang}](port-{lang}.html)", "native glue", "hand-written: " + ", ".join(f"{f} {len(lines(check.native_path(lang, f)))}" for f in check.FILES) + " lines", "not verified: trusted", "`check.py` layout, bindings, budgets, actions; the harness"])
        for lang in check.LANGS:
            shims = [r for role, r in check.ROLES[lang].items() if role in ("client", "core", "server")]
            rs.append([f"[shim: {lang}](port-{lang}.html)", "shim", "hand-written: " + ", ".join(f"`{r}` {len(lines(r))}" for r in shims), "not verified: trusted", "`check.py api`, the port's unit tests, the adapters"])
        return rows(rs, ["Component", "Layer", "Written by", "Verified how", "Checked by"], cls="bill")

    def home(self) -> None:
        core = read("docs/core.md")
        props = re.findall(r"\*\*(\d+)\. (.+?)\*\*", section(core, "### The ten properties, in plain words"))
        langs = "".join(f'<a href="port-{l}.html">{l}</a>' for l in check.LANGS)
        cores = "".join(f'<a href="core-{s["key"]}.html">{s["title"]}</a>' for s in SPECS)
        diagram = f"""<div class="diagram">
<div class="box"><b>specifications</b><small>{", ".join(s["spec"] for s in SPECS)}<br>{sum(len(r) for r in self.rules.values())} numbered rules</small></div><span class="arrow">&rarr;</span>
<div class="box"><b>verified cores</b><small>Dafny over the kit and std<br>every rule a lemma, a test or a fixture</small><div class="langs">{cores}</div></div><span class="arrow">&harr;</span>
<div class="box"><b>actions / events</b><small>tags, ints, bytes, strings, header lists</small></div><span class="arrow">&harr;</span>
<div class="box"><b>native glue, per language</b><small>Crypto, Http, Session; a shim</small><div class="langs">{langs}</div></div>
</div>"""
        plist = "".join(f'<li><a href="core-ehbp.html#prop-{n}">{re.sub(r"</?a\b[^>]*>", "", inline(t))}</a></li>' for n, t in props)
        proves = ""
        for key, title in (("sigstore", "Sigstore"), ("verifier", "the verifier")):
            items = [re.sub(r"^\d+\. ", "", p) for p in paragraphs(section(self.walk, f"### What {title}'s `Verify` proves")) if re.match(r"\d+\. ", p)]
            proves += f'<h3>What {title}\'s <code>Verify</code> proves</h3><ol>' + "".join(f"<li>{inline(i)}</li>" for i in items) + f'</ol><p>Each clause with its predicate: <a href="core-{key}.html">the {title} core</a>.</p>'
        surf = read("docs/surface.md")
        cards = '<div class="cards">'
        for s in SPECS:
            c, fams, present = self.counts(s["key"]), fixtures_of(s), any(d.module in s["modules"] for d in P.decls)
            cards += (f'<a class="card" href="core-{s["key"]}.html"><b>{s["title"]} core</b><span>{"Dafny, verified" if present else "spec only, not yet written"}</span>'
                      f'<span>{len(self.rules[s["key"]])} rules: ' + ", ".join(f"{v} {k}" for k, v in c.items()) + f'</span><span>{sum(map(len, fams.values()))} fixtures in {len(fams)} families, {len(tests_of(s))} Dafny tests</span></a>')
        cards += "</div>"
        charts = (hbars("chart-rules", "Rules per core by status", [(s["title"], [self.counts(s["key"]).get(st, 0) for st in STATUSES]) for s in SPECS], STATUSES, gray="not yet proved")
                  + hbars("chart-residue", "Hand-written lines per language by role", [(l, residue(l)) for l in check.LANGS], ROLE_SERIES, gray="other")
                  + hbars("chart-lines", "Dafny lines per layer, inside top-level declarations", dafny_lines(), ["executable", "proofs", "tests"]))
        self.add("index", "The Tinfoil SDK core: the bill of trust", prose(section(self.walk, "## 1. What the core is")) + diagram + cards + "<h2>Bill of trust</h2><p>Computed from the tree at every build: what each layer is, who wrote it, whether it is proved and what gate checks it.</p>"
                 + charts + '<div class="card">' + self.bill() + "</div>" + self.bench_charts() + "<h2>The surface per language</h2><p>The entry points of the three cores, spelled per language (docs/surface.md section 4).</p>" + rows(table(surf, SURFACE), header(surf, SURFACE))
                 + "<h2>What is proved</h2><h3>The ten properties of the EHBP core</h3><ol>" + plist + "</ol>" + proves)

    def conformance(self) -> None:
        conf = read("docs/conformance.md")
        fams = [[s["title"], f"[`{fam}.json`]({GH}/{s['fixtures']}/{fam}.json)", str(len(fs))] for s in SPECS for fam, fs in fixtures_of(s).items()]
        sections = re.findall(r"^(\w+)\s{2,}(.+?)(?=^\w+\s{2,}|\Z)", check.__doc__.split("\n\n", 1)[1], re.M | re.S)
        self.add("conformance", "Conformance", "<h2>The oracle and the harness</h2>" + prose(section(self.walk, "## 7. Conformance"))
                 + "<h2>Fixture families</h2>" + hbars("chart-fixtures", "Fixtures per family", [(f"{s['title']} {fam}", [len(fs)]) for s in SPECS for fam, fs in fixtures_of(s).items()], ["fixtures"])
                 + rows(fams, ["Core", "Family", "Fixtures"])
                 + f"<h2>How to run</h2><pre>{esc(fenced(section(conf, '## Running'))[0])}</pre><p>The Sigstore family runs through the Dafny core translated to Python: <code>python3 conformance/tools/sigstore_run.py</code>.</p>"
                 + "<h2>check.py</h2>" + rows([[f"`{n}`", " ".join(d.split())] for n, d in sections], ["Section", "Checks"])
                 + "<h2>How to review a change</h2>" + prose(section(self.walk, "## 8. How to review a change")))

    def build(self, out: Path) -> None:
        self.std_page()
        for k in KIT:
            self.kit_page(k)
        for s in SPECS:
            self.core_page(s)
            self.spec_page(s)
        for l in check.LANGS:
            self.port_page(l)
        self.conformance()
        self.home()
        out.mkdir(parents=True, exist_ok=True)
        for f in ("site.css", "site.js"):
            shutil.copy(Path(__file__).with_name(f), out / f)
        (out / "pygments.css").write_text(pygments_css())
        for name in self.pages:
            (out / f"{name}.html").write_text(self.html(name))
        (out / "search.json").write_text(json.dumps(self.index, separators=(",", ":")))
        (out / "report.json").write_text(json.dumps(self.report, indent=1))


if __name__ == "__main__":
    argv = sys.argv[1:]
    out = Path(argv[argv.index("--out") + 1]) if "--out" in argv else Path(__file__).with_name("_build")
    t0 = time.time()
    site = Site()
    site.build(out)
    print(f"built {len(site.pages)} pages into {out} in {time.time() - t0:.1f}s; {json.dumps(site.report)}")
    if "--serve" in argv:
        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(out))
        try:
            server = http.server.HTTPServer(("127.0.0.1", 8765), handler)
        except OSError:
            server = http.server.HTTPServer(("127.0.0.1", 0), handler)
        print(f"serving on http://127.0.0.1:{server.server_port}/", flush=True)
        server.serve_forever()
