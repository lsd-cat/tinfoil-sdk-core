"""Cross-checks the --native-codecs substitutions of build/patch-runtime.py against the Dafny translations
they replace (kept as <Name>__dafny): every string and byte sequence of the fixtures plus adversarial inputs
(overlongs, surrogates, past U+10FFFF, truncation, non-canonical padding, whitespace, uppercase hex) must
give the same value. Skipped when the bundle was patched without the flag."""
import base64
import json
from pathlib import Path

import pytest

import ehbp._gen  # noqa: F401  puts ports/python/generated on sys.path

import _dafny
import Kit_Base64
import Kit_Hex
import Kit_Json
import Kit_Utf8Strict
import Sigstore

ROOT = Path(__file__).resolve().parents[3]
BAD_UTF8 = [b"\xc0\x80", b"\xe0\x80\x80", b"\xed\xa0\x80", b"\xed\xbf\xbf", b"\xf4\x90\x80\x80", b"\xf5\x80\x80\x80", b"\xe2\x82", b"\x80",
            b"\xc3", b"\xf0\x80\x80\x80", b"\xf0\x8f\xbf\xbf", b"\xff", b"\xc1\xbf", b"a\xc2", b"\xef\xbb\xbfx", b"\xf4\x8f\xbf\xbf", b"", b"\x00"]
BAD_TEXT = ["Zg", "Zg===", "Zg=", "Zh==", "Zm9=", "Zm8=\n", "Zm 8=", "-_8=", " Zm8=", "Zm8=Zm8=", "QQ==QQ==", "====", "Zm8é", "ab", "AB", "aB0F",
            "0x10", "a b", "ab\n", "é", "\U0001f600", "a\"b", "a\\b", "\t \n\rx", "   ", " x", "line\nline\n", "\n", "a\x00b"]


def corpus():
    strings = set()

    def walk(v):
        if isinstance(v, str):
            strings.add(v)
        elif isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
    for path in sorted((ROOT / "conformance/vectors").rglob("*.json")):
        walk(json.loads(path.read_text()))
    blobs = {s.encode("utf-8") for s in strings} | set(BAD_UTF8)
    for s in strings:
        try:
            blobs.add(base64.b64decode(s, validate=True))
        except ValueError:
            pass
        try:
            blobs.add(bytes.fromhex(s))
        except ValueError:
            pass
    return sorted(strings | set(BAD_TEXT)), sorted(blobs)


def same(native, dafny, *args):
    a, b = native(*args), dafny(*args)
    assert a == b, (native.__name__, args[0] if len(str(args[0])) < 80 else str(args[0])[:80] + "...", a, b)


@pytest.mark.skipif(not hasattr(Kit_Utf8Strict.default__, "DecodeStrict__dafny"), reason="bundle patched without --native-codecs")
def test_native_codecs_match_dafny():
    strings, blobs = corpus()
    u, b64, hx, js, sg = Kit_Utf8Strict.default__, Kit_Base64.default__, Kit_Hex.default__, Kit_Json.default__, Sigstore.default__
    for blob in blobs:
        for form in (_dafny.Seq(blob), _dafny.Seq(list(blob))) if len(blob) < 64 else (_dafny.Seq(blob),):
            same(u.DecodeStrict, u.DecodeStrict__dafny, form)
            same(b64.Encode, b64.Encode__dafny, form)
            same(hx.EncodeHex, hx.EncodeHex__dafny, form)
    for text in strings:
        s = _dafny.SeqOfStr(text)
        same(u.Encode, u.Encode__dafny, s)
        same(b64.DecodeStrict, b64.DecodeStrict__dafny, s)
        same(hx.DecodeHex, hx.DecodeHex__dafny, s)
        same(sg.AsciiBytes, sg.AsciiBytes__dafny, s)
        same(sg.Lines, sg.Lines__dafny, s)
        for i in sorted({0, 1, len(text) // 2, len(text)} if text else {0}):
            same(js.LiteralEnd, js.LiteralEnd__dafny, s, i)
            same(js.SkipWs, js.SkipWs__dafny, s, i)
