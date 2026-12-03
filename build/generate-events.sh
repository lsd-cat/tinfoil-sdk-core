#!/bin/sh
# Regenerates the event bundles under generated/: the Go output of
# ehbp/server.dfy (modules EHBPEvents and EHBPServer; Go is the only
# server) into ports/go/generated next to the EHBP module and the patched runtime
# from build/generate.sh (the included EHBP, Kit_Bytes/Kit_Hex and
# Std_Wrappers/Std_BoundedInts modules and the runtime are not copied again:
# the imports are rewritten to them),
# and the client core alone (ehbp/events.dfy: EHBP, EHBPEvents and the kit
# and Std modules they include, no server, no tests) for Python
# (ports/python/generated), Rust (ports/rust/generated, crate ehbp-events-core)
# and Java (ports/kotlin/generated). JavaScript (ports/js/generated) gets
# build/program.dfy: the client core, the Sigstore core (sigstore/core.dfy)
# and the verifier core (verifier/core.dfy) in one bundle. Tests live in ehbp/tests.dfy and are never translated. Pass
# --no-verify to skip verification.
set -eu
cd "$(dirname "$0")/.."
export PATH="$PATH:$(go env GOPATH)/bin"
MOD=github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated
OUT=ports
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# ehbp/rules.dfy is ghost only: verified with the core, never translated.
[ "${1:-}" = "--no-verify" ] || dafny verify ehbp/server.dfy ehbp/rules.dfy

dafny translate go --no-verify --go-module-name "$MOD" --output "$TMP/ehbp_server" ehbp/server.dfy
# The event modules and the kit and Std modules ehbp/events.dfy adds
# (Kit_Utf8, Kit_Json, Kit_Hkdf, Std_Math, Std_Relations, Std_Collections_Seq).
for m in EHBPEvents EHBPServer $(cd "$TMP/ehbp_server-go" && ls -d Kit_* Std_* | grep -v -e Kit_Bytes -e Kit_Hex -e Std_Wrappers -e Std_BoundedInts); do
  mkdir -p "$OUT/go/generated/$m"
  sed -E -e "s#github.com/dafny-lang/DafnyRuntimeGo/v4/(dafny|System_)\"#$MOD/\\1\"#" "$TMP/ehbp_server-go/$m/$m.go" > "$OUT/go/generated/$m/$m.go"
  gofmt -w "$OUT/go/generated/$m"
done

dafny translate js --no-verify --include-runtime --output "$TMP/program" build/program.dfy
mkdir -p "$OUT/js/generated"
{ cat "$TMP/program.js"; echo 'module.exports = { EHBP, EHBPEvents, Sigstore, Verifier, Kit_Bytes, Kit_Hex, Kit_Hkdf, Std_Wrappers, _dafny };'; } > "$OUT/js/generated/ehbp.js"
cat > "$OUT/js/generated/package.json" <<'JSON'
{
  "name": "ehbp-dafny-gen",
  "private": true,
  "description": "Dafny-generated EHBP, Sigstore and verifier cores for JavaScript (integers over the native bigint shim of build/bigint-shim.js); regenerate with build/generate-events.sh"
}
JSON

dafny translate py --no-verify --include-runtime --output "$TMP/ehbp_events" ehbp/events.dfy
rm -rf "$OUT/python/generated" && mkdir -p "$OUT/python/generated"
cp -R "$TMP/ehbp_events-py/." "$OUT/python/generated/"
rm -f "$OUT/python/generated/__main__.py"

dafny translate rs --no-verify --enforce-determinism --rust-sync --include-runtime --output "$TMP/ehbp_events" ehbp/events.dfy
rm -rf "$OUT/rust/generated" && mkdir -p "$OUT/rust/generated"
cp -R "$TMP/ehbp_events-rust/src" "$OUT/rust/generated/"
cat > "$OUT/rust/generated/Cargo.toml" <<'TOML'
[package]
name = "ehbp-events-core"
version = "0.0.0"
edition = "2021"
publish = false

[lib]
path = "src/ehbp_events.rs"

[dependencies]
dafny_runtime = { package = "dafny-runtime", version = "=0.3.1", features = ["small-int", "sync"] }
TOML

dafny translate java --no-verify --output "$TMP/ehbp_events" ehbp/events.dfy
rm -rf "$OUT/kotlin/generated" && mkdir -p "$OUT/kotlin/generated"
cp -R "$TMP/ehbp_events-java/." "$OUT/kotlin/generated/"

# The JS and Python runtimes get the performance patches the SDKs rely on
# (see build/patch-runtime.py); it fails if the Dafny runtime no longer matches.
python3 build/patch-runtime.py
