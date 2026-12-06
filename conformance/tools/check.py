#!/usr/bin/env python3
"""The gate over every port's committed code, one section per rule of
docs/ports.md, docs/generated.md and docs/conformance.md:

    check.py [section ...]        every section by default; exit 1 on any failure

layout      the role files of every port (ROLES) and its three native files
            (NATIVE: crypto, http, session) exist
bindings    each native file declares the canonical names of ports.md section 1
            in order (names up to case and underscores)
budgets     each native file within its line budget
actions     every action tag handled by a method of the port's Crypto, Http
            or Session (the core's traits; Swift: a case of its callback dispatch)
operations  every operation of the conformance.md table named in every
            adapter's dispatch
api         every member of the ports.md section 3 table spelled in the port's
            shim files
generated   `gen.py --check` of errors, core, ffi and bundle (what is rendered)
docs        every path the documents under docs/ name exists
rules       the SPEC tables of core.md section 3, sigstore.md section 3 and
            verifier.md section 3 name lemmas, fixtures and tests that exist,
            and list every `Spec_*` / `Sig_*` / `Ver_*` lemma
dead        every compiled declaration of the core is reachable from what the
            ports call or from the test and fixture programs (gen/prune.py),
            and shared/std/KEEP is current
bench       every result in conformance/bench/ (bench_ports.py, a CI artifact)
            matches conformance/schema/bench.schema.json"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

from gen import bundle, core, errors, ffi, operations_md, prune

ROOT = Path(__file__).resolve().parents[2]
DOCS_DIR = ROOT / "docs"
LANGS = ["go", "python", "kotlin", "rust", "js", "swift"]

FILES = ["crypto", "http", "session"]
CANONICAL = {
    "crypto": ["x25519", "mlKem768Encaps", "sha3", "hmacSha256", "aeadSeal", "aeadOpen", "randomBytes"],
    "http": ["feed", "send", "readHead", "write", "read", "close", "headerSeq", "headerPairs"],
    "session": ["beginSession", "publishToken", "clearToken", "token"],
}
ACTION_TAGS = ["BeginSession", "PublishToken", "ClearToken", "RandomBytes", "X25519", "MlKem768Encaps", "Sha3", "HmacSha256",
               "AeadSeal", "AeadOpen", "Send", "ReadHead", "Write", "Read", "Close", "EmitPlaintext"]

# declaration regex per language (group 1 = name)
PATTERNS = {
    "go": r"^(?:type|func(?: \([^)]*\))?) (\w+)",
    "python": r"^\s*(?:class|def) (\w+)",
    "kotlin": r"^\s*(?:internal |private |override |open )*(?:class|object|fun) (?:\w+\.)?(\w+)",
    "rust": r"^\s*(?:pub(?:\(\w+\))? )?(?:struct|enum|trait|fn|impl(?: [\w:]+ for)?) (\w+)",
    "js": r"^\s*(?:export )?(?:(?:class|function|async function|const) (\w+)|(?:async |static |private |readonly )*(\w+)\([^)]*\)(?:: [^{]+)? \{)",
    "swift": r"^\s*(?:public |private |internal |fileprivate |static |final |mutating |override )*(?:func|class|struct|enum|typealias) (\w+)",
}
# The native directory of every port (its file names are `FILES`, cased as
# the language does) and the line budget per file. The http file holds the
# trait, `feed` (the call into Run), the bodies and the header conversions.
NATIVE = {
    "go": ("ports/go/internal/native/{}.go", {"crypto": 220, "http": 260, "session": 60}),  # crypto: as js
    "python": ("ports/python/src/ehbp/native/{}.py", {"crypto": 205, "http": 180, "session": 55}),  # crypto: as js
    "kotlin": ("ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/native/{}.kt", {"crypto": 150, "http": 230, "session": 40}),  # crypto: EHBP's five, the Sigstore trait's six and the verifier's RSASSA-PSS
    "rust": ("ports/rust/src/native/{}.rs", {"crypto": 180, "http": 290, "session": 60}),  # crypto: as js
    "js": ("ports/js/src/native/{}.ts", {"crypto": 200, "http": 230, "session": 40}),  # crypto: EHBP's five, the Sigstore trait's six and the verifier's RSASSA-PSS
    "swift": ("ports/swift/Sources/EHBP/Native/{}.swift", {"crypto": 150, "http": 300, "session": 35}),  # http: the C callback that is the three traits; crypto: as js, plus the callback of the two cores
}
CAPITALIZED = {"kotlin", "swift"}  # Crypto.kt, Crypto.swift


def native_path(lang: str, file: str) -> str:
    return NATIVE[lang][0].format(file.capitalize() if lang in CAPITALIZED else file)


# The role files of every port besides the native ones (ports.md section 4):
# client (the shim), core (the test accessor), errors and protocol
# (generated). Go adds the server. `layout` fails on a missing one.
ROLES = {
    "go": {"client": "ports/go/client/client.go", "core": "ports/go/client/core.go",
           "errors": "ports/go/protocol/errors.go", "protocol": "ports/go/protocol/protocol.go",
           "server": "ports/go/internal/native/server.go",
           "sigstore": "ports/go/sigstore/sigstore.go", "verifier": "ports/go/verifier/verifier.go"},
    "python": {"client": "ports/python/src/ehbp/client.py", "core": "ports/python/src/ehbp/core.py",
               "errors": "ports/python/src/ehbp/errors.py", "protocol": "ports/python/src/ehbp/protocol.py",
               "sigstore": "ports/python/src/ehbp/sigstore.py", "verifier": "ports/python/src/ehbp/verifier.py"},
    "js": {"client": "ports/js/src/client.ts", "core": "ports/js/src/core.ts",
           "errors": "ports/js/src/errors.ts", "protocol": "ports/js/src/protocol.ts",
           "sigstore": "ports/js/src/sigstore.ts", "verifier": "ports/js/src/verifier.ts"},  # the Sigstore and attestation verifier shims (ports.md section 4): JavaScript, Python, Rust and Swift
    "rust": {"client": "ports/rust/src/client.rs", "core": "ports/rust/src/core.rs",
             "errors": "ports/rust/src/error.rs", "protocol": "ports/rust/src/protocol.rs",
             "sigstore": "ports/rust/src/sigstore.rs", "verifier": "ports/rust/src/verifier.rs"},
    "kotlin": {"client": "ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/client/Client.kt",
               "core": "ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Core.kt", "errors": "ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/protocol/Errors.kt",
               "protocol": "ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/protocol/Protocol.kt",
               "sigstore": "ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Sigstore.kt", "verifier": "ports/kotlin/src/main/kotlin/sh/tinfoil/ehbp/Verifier.kt"},
    "swift": {"client": "ports/swift/Sources/EHBP/Client.swift", "core": "ports/swift/Sources/EHBP/Core.swift",
              "errors": "ports/swift/Sources/EHBP/Errors.swift", "protocol": "ports/swift/Sources/EHBP/Protocol.swift",
              "sigstore": "ports/swift/Sources/EHBP/Sigstore.swift", "verifier": "ports/swift/Sources/EHBP/Verifier.swift"},
}
# the files of the ports.md section 3 table's column per port, in column order
SHIMS = {lang: [r["client"], r["core"]] + (["ports/rust/src/lib.rs"] if lang == "rust" else []) for lang, r in ROLES.items()}
ADAPTERS = {
    "go": "ports/go/internal/conformance/adapter/main.go",
    "python": "conformance/adapters/python/adapter.py",
    "js": "conformance/adapters/js/adapter.mjs",
    "rust": "conformance/adapters/rust/src/main.rs",
    "kotlin": "conformance/adapters/kotlin/src/main/kotlin/Adapter.kt",
    "swift": "conformance/adapters/swift/Sources/ehbp-adapter/main.swift",
}
SERVER_OPS = {"decrypt_request", "middleware_request"}  # Go only: the other SDKs have no server


def norm(name: str) -> str:
    return name.replace("_", "").lower()


def declarations(path: Path, pattern: str) -> list[str]:
    names = []
    for line in path.read_text().splitlines():
        m = re.match(pattern, line)
        if m:
            name = next((g for g in m.groups() if g), None)
            if name:
                names.append(name)
    return names


def report(section: str, lang: str, problems: list[str], note: str = "") -> bool:
    print(f"{section:11}{lang:13}{'ok  ' if not problems else 'FAIL'}  {note}{'; '.join(problems)}")
    return not problems


# --- sections ---------------------------------------------------------------

def layout() -> bool:
    ok = True
    for lang in LANGS:
        files = {**{f: native_path(lang, f) for f in FILES}, **ROLES[lang]}
        problems = [f"no {role} file {path}" for role, path in files.items() if not (ROOT / path).is_file()]
        ok &= report("layout", lang, problems, f"{len(files)} files; ")
    return ok


def bindings() -> bool:
    ok = True
    for lang in LANGS:
        missing = []
        for file, names in CANONICAL.items():
            found = [norm(n) for n in declarations(ROOT / native_path(lang, file), PATTERNS[lang])]
            cursor = 0
            for want in names:
                try:
                    cursor = found.index(norm(want), cursor) + 1
                except ValueError:
                    missing.append(f"{file}.{want}")
        ok &= report("bindings", lang, [f"missing or misordered {missing}"] if missing else [])
    return ok


def budgets() -> bool:
    ok = True
    for lang in LANGS:
        _, budget = NATIVE[lang]
        counts = {f: sum(1 for _ in (ROOT / native_path(lang, f)).open()) for f in FILES}
        over = [f for f in FILES if counts[f] > budget[f]]
        ok &= report("budgets", lang, [f"over budget {over}"] if over else [], " ".join(f"{f} {counts[f]}/{budget[f]}" for f in FILES) + " lines")
    return ok


def actions() -> bool:
    ok = True
    for lang in LANGS:
        methods = {n for f in ("crypto", "http", "session") for n in declarations(ROOT / native_path(lang, f), PATTERNS[lang])}
        text = (ROOT / native_path(lang, "http")).read_text().lower() if lang == "swift" else ""  # the callback dispatch's cases are lowerCamel
        missing = [t for t in ACTION_TAGS if t not in methods and t.lower() not in text]
        ok &= report("actions", lang, [f"unhandled {missing}"] if missing else [], f"{len(ACTION_TAGS) - len(missing)} by trait methods; ")
    return ok


def operations_table() -> dict[str, list[str]]:
    return operations_md.parse((DOCS_DIR / "conformance.md").read_text())


def operations() -> bool:
    ok = True
    ops = operations_table()
    for lang, rel in ADAPTERS.items():
        text = (ROOT / rel).read_text()
        missing = [op for op in ops if op not in text and (lang == "go" or op not in SERVER_OPS)]
        ok &= report("operations", lang, [f"not dispatched {missing}"] if missing else [], f"{len(ops) - len(missing)} operations; ")
    return ok


def api_table() -> dict[str, dict[str, list[str]]]:
    """port -> {member row: spelled names}, from the ports.md section 3 table (column order = SHIMS order)."""
    doc = (DOCS_DIR / "ports.md").read_text()
    table = doc[doc.index("| Member |"):].split("\n\n")[0].splitlines()
    out = {lang: {} for lang in SHIMS}
    for row in table[2:]:
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", row)[1:-1]]
        for lang, cell in zip(SHIMS, cells[1:]):
            names = []
            for span in re.findall(r"`([^`]+)`", cell):
                span = re.sub(r"\([^()]*\)", "", span).replace(".await", "")
                names += re.findall(r"[A-Za-z_]\w*", span)
            out[lang][cells[0]] = names
    return out


def api() -> bool:
    ok = True
    for lang, rows in api_table().items():
        text = "".join((ROOT / rel).read_text() for rel in SHIMS[lang])
        missing = [f"{row}: {n}" for row, names in rows.items() for n in names if n not in text]
        ok &= report("api", lang, [f"not spelled {missing}"] if missing else [], f"{sum(map(len, rows.values()))} names; ")
    return ok


def generated() -> bool:
    ok = True
    for target in (errors, core, ffi, bundle):
        ok &= report("generated", target.__name__.split(".")[-1], [] if target.main(["--check"]) == 0 else ["drift: python3 conformance/tools/gen.py " + target.__name__.split(".")[-1]])
    return ok


DOCS = ["WALKTHROUGH.md", "core.md", "ports.md", "surface.md", "generated.md", "swift-ffi.md", "conformance.md", "errors.md", "sigstore.md", "verifier.md", "benchmarks.md", "constructs.md"]
BASES = ["", "conformance/tools", "conformance", "docs", "build", "shared", "ehbp", "sigstore", "verifier", "ports"]
EXT = re.compile(r"\.(dfy|py|go|rs|swift|kt|ts|j2|sh|yml|md|json|js|mjs|h|toml)$")
SKIP = {"ports/swift/EHBPCore.xcframework", "ports/js/dist", "conformance/.venv/bin/python", "application/problem+json"}


def tracked() -> set[str]:
    return set(subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split())


def missing_paths(doc: str, files: set[str]) -> list[str]:
    """The backticked path-like names of a spec document that are not tracked files or directories."""
    basenames = {p.rsplit("/", 1)[-1] for p in files}

    def pathlike(token: str) -> bool:
        if token in SKIP or any(c in token for c in " <>{}*") or "..." in token or token.startswith(("/", ".", "github.com/")) or re.search(r"ports/\w+/generated", token):  # github.com/: a module path
            return False
        return "/" in token or bool(EXT.search(token))

    def exists(token: str) -> bool:
        for base in BASES:
            path = f"{base}/{token}" if base else token
            if path in files or any(p.startswith(path.rstrip("/") + "/") for p in files):
                return True
        return token.rsplit("/", 1)[-1] in basenames

    tokens = {t.split("#")[0] for t in re.findall(r"`([^`\n]+)`", (DOCS_DIR / doc).read_text()) if pathlike(t)}  # `file#L12` names the file
    return sorted(t for t in tokens if not exists(t))


ANCHOR = re.compile(r"\[([^\]]*)\]\(([^)#\s]+)#L(\d+)\)")
IDENT = re.compile(r"`([A-Za-z_][A-Za-z0-9_.]*)`")


def stale_anchors(doc: str) -> list[str]:
    """Line links of a document whose target line (plus or minus two) does not mention an identifier named near the link."""
    text = (DOCS_DIR / doc).read_text()
    out = []
    for m in ANCHOR.finditer(text):
        label, path, line = m.group(1), m.group(2), int(m.group(3))
        target = (DOCS_DIR / path).resolve()
        if not target.is_file():
            out.append(f"{path}#L{line}: no such file")
            continue
        lines = target.read_text().split("\n")
        if line > len(lines):
            out.append(f"{path}#L{line}: past the end of the file")
            continue
        near = text[max(0, m.start() - 160):m.end() + 160] + "`" + label + "`"
        idents = set()
        for span in re.findall(r"`([^`\n]+)`", near):
            if span.startswith("#") or span.endswith((".dfy", ".md")):
                continue
            idents |= {t for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", span) if len(t) > 2}
        words = {w.lower() for w in re.findall(r"[A-Za-z]{4,}", text[max(0, m.start() - 60):m.end() + 60])}
        window = "\n".join(lines[max(0, line - 3):line + 2])
        if not any(i in window for i in idents) and not any(w in window.lower() for w in words):
            out.append(f"{path}#L{line}: none of {sorted(idents)[:6]} within two lines")
    return out


def docs() -> bool:
    files = tracked()
    ok = True
    for doc in DOCS:
        problems = [f"names files that do not exist: {m}"] if (m := missing_paths(doc, files)) else []
        problems += [f"stale line link {a}" for a in stale_anchors(doc)]
        ok = report("docs", doc, problems) and ok
    return ok


# (document, lemma file and prefix, fixture directory): the EHBP table and the Sigstore table.
TABLES = [("core.md", "ehbp/rules.dfy", "Spec_", "conformance/vectors/conformance"),
          ("sigstore.md", "sigstore/rules.dfy", "Sig_", "conformance/vectors/sigstore"),
          ("verifier.md", "verifier/rules.dfy", "Ver_", "conformance/vectors/verifier")]


def spec_rows(doc: str = "core.md") -> list[str]:
    text = (DOCS_DIR / doc).read_text()
    return text[text.index("| SPEC | Rule | Proof |"):].split("\n\n")[0].splitlines()[2:]


def rule_problems(doc: str = "core.md") -> list[str]:
    _, lemma_file, prefix, vectors = next(t for t in TABLES if t[0] == doc)
    lemmas = set(re.findall(rf"^\s*lemma\s+(?:\{{:[^}}]*\}}\s*)*({prefix}\w+)", (ROOT / lemma_file).read_text(), re.M))
    fixtures = {f["id"] for path in (ROOT / vectors).glob("*.json") for f in json.loads(path.read_text())}
    tests = set(re.findall(r"method \{:test\}(?: \{:[^}]*\})* (\w+)", "".join(p.read_text() for p in [*(ROOT / "ehbp").glob("*.dfy"), *(ROOT / "sigstore").glob("*.dfy"), *(ROOT / "verifier").glob("*.dfy"), *(ROOT / "shared/kit").glob("*.dfy")])))
    problems, listed = [], set()
    for row in spec_rows(doc):
        proof = row.split("|")[3].strip()
        if proof.startswith(("deployment:", "informative:", "not yet proved:")):
            listed |= {n for n in re.findall(r"`([^`]+)`", proof) if n.startswith(prefix)}
            continue
        names = re.findall(r"`([^`]+)`", proof)
        for name in names:
            if name.startswith(prefix):
                listed.add(name)
                if name not in lemmas:
                    problems.append(f"no lemma {name}")
            elif "/" in name:
                if not (ROOT / name).exists():
                    problems.append(f"no file {name}")
            elif proof.startswith("test:") and name not in fixtures:
                if name not in tests:
                    problems.append(f"no Dafny test {name}")
            elif name not in fixtures and name not in tests:
                problems.append(f"no fixture {name}")
        if "native:" in proof and not any(n in fixtures for n in names):
            problems.append(f"no fixture in {proof!r}")
    problems += [f"lemma {name} not in the table" for name in sorted(lemmas - listed)]
    return problems


def rules() -> bool:
    ok = True
    for doc, *_ in TABLES:
        ok &= report("rules", doc, rule_problems(doc), f"{len(spec_rows(doc))} rows; ")
    return ok


def dead() -> bool:
    p = prune.load()
    lines, unreachable = prune.report(p, prune.OURS)
    ok = report("dead", "core", [f"unreachable from the ports and the tests: {unreachable}"] if unreachable else [],
                "; ".join("/".join(line.split()[0].split("/")[-2:]) + " " + line.split()[1] for line in lines[1:]) + " compiled; ")
    want, have = prune.keep_list(p), prune.KEEP.read_text().split()
    return report("dead", "std/KEEP", [] if want == have else [f"stale (+{sorted(set(want) - set(have))} -{sorted(set(have) - set(want))}): run build/prune.py --keep && shared/std/sync.sh"], f"{len(have)} kept; ") and ok


def bench() -> bool:
    results = sorted((ROOT / "conformance/bench").glob("*.json"))
    if not results:
        return report("bench", "results", [], "none in the tree (CI artifacts); ")
    try:
        import jsonschema
    except ImportError:
        return report("bench", "results", ["pip install jsonschema to validate them"])
    schema = json.loads((ROOT / "conformance/schema/bench.schema.json").read_text())
    ok = True
    for path in results:
        doc = json.loads(path.read_text())
        problems = [f"{e.json_path}: {e.message}" for e in jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker()).iter_errors(doc)]
        problems += [f"lang {doc.get('lang')!r} is not the file name"] if doc.get("lang") != path.stem else []
        ok &= report("bench", path.stem, problems, f"{len(doc.get('rows', []))} rows; ")
    return ok


# The hot-path style of docs/constructs.md, as a gauge: what the compiled declarations of the kit and the cores
# still do per step. Warnings only; counts per file.
HOT = {"concat in a loop (`+ [`)": r"\+ \[", "slice in a loop (`[i..`)": r"\[[^\]\[]*\.\.[^\]]*\]"}


def hot_spots(text: str) -> dict[str, int]:
    """The style warnings of one compiled declaration's text; the ghost lines (invariants, asserts) do not count."""
    out: dict[str, int] = {}
    text = "\n".join(l for l in text.split("\n") if not l.lstrip().startswith(("invariant", "assert", "ghost", "decreases", "calc", "modifies")))
    for m in re.finditer(r"\bwhile\b", text):
        body = text[text.index("{", m.end()):]  # the loop body, to its closing brace
        depth, end = 0, 0
        for end, ch in enumerate(body):
            depth += (ch == "{") - (ch == "}")
            if depth == 0:
                break
        for name, pattern in HOT.items():
            out[name] = out.get(name, 0) + len(re.findall(pattern, body[:end]))
    if "by method" in text:
        body = text[text.index("by method"):]
        out["seq comprehension in a by-method body"] = out.get("seq comprehension in a by-method body", 0) + body.count("seq(|")
        unbounded = set(re.findall(r"(\w+): (?:nat|int)\b", body))
        out["int or nat loop index in a by-method body"] = out.get("int or nat loop index in a by-method body", 0) + sum(1 for i in re.findall(r"while (\w+)", body) if i in unbounded)
    return {k: v for k, v in out.items() if v}


def constructs() -> bool:
    from gen import prune
    for rel in prune.OURS:
        counts: dict[str, int] = {}
        for d in prune.parse(ROOT / rel, rel, {}):
            if d.compiled and d.kind in ("function", "predicate", "method"):
                for k, v in hot_spots(d.text).items():
                    counts[k] = counts.get(k, 0) + v
        report("constructs", rel, [], "warning: " + ", ".join(f"{v} {k}" for k, v in sorted(counts.items())) + "; " if counts else "")
    return True


CHECKS = {"layout": layout, "bindings": bindings, "budgets": budgets, "actions": actions, "operations": operations,
          "api": api, "generated": generated, "docs": docs, "rules": rules, "dead": dead, "bench": bench, "constructs": constructs}


def main(argv: list[str]) -> int:
    names = argv or list(CHECKS)
    unknown = [n for n in names if n not in CHECKS]
    if unknown:
        print(f"check.py: unknown section {', '.join(unknown)}; one of {', '.join(CHECKS)}", file=sys.stderr)
        return 2
    results = [CHECKS[n]() for n in names]
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
