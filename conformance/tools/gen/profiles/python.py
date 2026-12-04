"""Python: the native spellings of every generated region, the files they
live in, and the forms the generators fill (`$name` holes; `$$` is a dollar)."""

casing = "snake"  # a core name as a member: parse_config
comment = "#"
end_gap = ""
files = dict(
    core="ports/python/src/ehbp/core.py",
    errors="ports/python/src/ehbp/errors.py",
    protocol="ports/python/src/ehbp/protocol.py",
)
region_indent = {}

# errors: the spelling the SDK already exposes for a Dafny code name.
error_native = {"HpkeSetupFailed": "HPKESetupFailed", "AeadDecryptFailed": "AEADDecryptFailed"}

# core: the test accessor (docs/ports.md section 3); see the Go profile for the keys.
core = dict(
    returns={"Result<bytes, Fault>": "bytes", "string": "str", "Option<bytes>": "Optional[bytes]", "Result<Token, Fault>": "SessionRecoveryToken"},
    ret={
        "Result<bytes, Fault>": "return bytes(unwrap($expr))",
        "string": "return $expr.VerbatimString(False)",
        "Option<bytes>": "o = $expr\nreturn bytes(o.value) if o.is_Some else None",
        "Result<Token, Fault>": "t = unwrap($expr)\nreturn SessionRecoveryToken(bytes(t.exportedSecret), bytes(t.requestEnc))",
    },
    wrap={"bytes": "_dafny.Seq(bytes($x))", "string": "_dafny.SeqOfStr($x)", "uint64": "_uint64($x)"},
    call={"EHBP": "EHBP.default__.$fn($args)", "EHBPEvents": "ev.default__.$fn($args)", "Kit.Hex": "Kit_Hex.default__.$fn($args)"},
    param="$name: $type",
    overrides={"ParseToken": ("fields = ev.default__.ParseToken($json)", "EHBP.default__.ValidateTokenFields(*fields)")},
)


def _wrap_line(line: str) -> str:
    """A line over 100 columns breaks after the first paren when the line is
    one call: the way ruff's E501 and the hand-written code want it."""
    i = line.find("(")
    if len(line) <= 100 or i < 0 or not line.endswith(")"):
        return line
    depth = 0
    for j, ch in enumerate(line[i:], i):
        depth += (ch == "(") - (ch == ")")
        if depth == 0 and j < len(line) - 1:
            return line  # the first call ends before the line does
    indent = line[:len(line) - len(line.lstrip())]
    return f"{line[:i + 1]}\n{indent}    {line[i + 1:-1]}\n{indent})"


types = {"bytes": "bytes", "nat": "int", "string": "str", "uint64": "int"}
