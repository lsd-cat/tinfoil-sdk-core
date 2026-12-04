# docs/site

A static site generated from the tree, so it cannot drift: `python3 docs/site/build.py`
renders into `docs/site/_build/` (gitignored) and `--serve` serves it on 127.0.0.1. Plain
HTML, `site.css`, `site.js`, `pygments.css` (no framework, no external font, script or
stylesheet): the search box reads `search.json`, a deep link (`#rule-5.3.2`,
`#decl-EHBPEvents.Step`) opens its collapsed ancestors, `j`/`k` move between rule panels, `/`
focuses the search. Dark mode follows `prefers-color-scheme`; the top-bar toggle overrides it
and persists in `localStorage`. Every color is a custom property of `site.css`; `pygments.css`
is written by `build.py` from two Pygments styles (`default`, `github-dark`). Under 900 px the
nav folds into the menu button; tables and excerpts scroll inside their box.

Charts are inline SVG that `build.py` renders from the counts the pages already show, with a
`<title>` tooltip per segment and the table beside each as its table view: on the home page
rules per core by status, hand-written lines per language by role and Dafny lines per layer;
on each core page its rule status bar; on each port page its lines by role and a bundle-size
tile; on the conformance page fixtures per family. The series colors are the categorical
palette of the dataviz method (`s1`..`s8` in `site.css`, light and dark steps validated with
its `validate_palette.js`); the de-emphasis gray `s0` is "not yet proved" and "other".

Pages: the home page with the bill of trust (every layer, who wrote it, how it is verified,
what checks it; computed at build time); one page per component (`std`, every `Kit.*`
module, every core: a core whose Dafny files do not exist yet is listed as spec-only); one
rules page per specification, with a panel per numbered rule: the rule text, the Dafny the
lemma references (resolved with `conformance/tools/gen/prune.py`'s parser), the lemma with
its body collapsed, the residual (the fixture the rule table names, plus native lines that
the `RESIDUAL` patterns in `build.py` locate) and the fixtures citing the rule number; one
page per port; conformance. EHBP's rules are the rows of `docs/core.md`'s rule table,
numbered `section.k` in table order (`ehbp/SPEC.md` numbers sections, not rules); the Sigstore
and verifier rules are the `S.T.N` paragraphs of their specifications. A rule with no lemma,
test or fixture says "not yet proved". Source links pin the commit the site was built from.

Needs `markdown` and `pygments` (the conformance venv: `conformance/.venv/bin/python
docs/site/build.py`); `conformance/tools/tests/test_site.py` builds it and checks that no
template leaks, every local link and anchor resolves, every rule has a panel and the search
index is valid. `build.py` also writes `report.json` with the per-spec link counts.

GitHub Pages: the `site` job of `.github/workflows/ci.yml` builds the site with the six
`bench-<lang>` artifacts in `conformance/bench/` and deploys it on every push to `main`.
Enable it once in the repository settings, Pages, with "GitHub Actions" as the source; the
site is then at `https://<owner>.github.io/<repo>/`. Without the artifacts (a local build)
the benchmark sections say "not measured in this build"; `BENCH_DIR` points `build.py` at
another results directory.
