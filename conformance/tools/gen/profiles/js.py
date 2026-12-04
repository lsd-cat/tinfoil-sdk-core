"""JavaScript: the native spellings of every generated region, the files they
live in, and the forms the generators fill (`$name` holes; `$$` is a dollar)."""

casing = "camel"  # a core name as a member: parseConfig
comment = "//"
end_gap = ""
files = dict(
    bundle="ports/js/src/bundle.ts",
    core="ports/js/src/core.ts",
    errors="ports/js/src/errors.ts",
    protocol="ports/js/src/protocol.ts",
)
region_indent = {"core": "  "}

# errors: the spelling the SDK already exposes for a Dafny code name.
error_native = {}

# core: the test accessor (docs/ports.md section 3); see the Go profile for the keys.
core = dict(
    returns={"Result<bytes, Fault>": "Uint8Array", "string": "string", "Option<bytes>": "Uint8Array | undefined", "Result<Token, Fault>": "SessionRecoveryToken"},
    ret={
        "Result<bytes, Fault>": "return unwrap($expr).toBytes();",
        "string": "return $expr.toVerbatimString(false);",
        "Option<bytes>": "let o = $expr;\nreturn o.is_Some ? o.dtor_value.toBytes() : undefined;",
        "Result<Token, Fault>": "let t = unwrap($expr);\nreturn { exportedSecret: t.dtor_exportedSecret.toBytes(), requestEnc: t.dtor_requestEnc.toBytes() };",
    },
    wrap={"bytes": "new _dafny.Bytes($x)", "string": "Seq.UnicodeFromString($x)", "uint64": "uint64($x)"},
    call={"EHBP": "pure.$fn($args)", "EHBPEvents": "ev.$fn($args)", "Kit.Hex": "kitHex.$fn($args)"},
    param="$name: $type",
    overrides={"ParseToken": ("", "pure.ValidateTokenFields(...ev.ParseToken($json))")},
)

types = {"bytes": "Uint8Array", "nat": "number", "string": "string", "uint64": 'bigint | number'}
