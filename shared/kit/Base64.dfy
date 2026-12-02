// Kit.Base64: strict base64 (RFC 4648 section 4) and unpadded base64url
// (section 5), four digits to three bytes by the alphabet's arithmetic. Strict
// means the standard alphabet, padding present and the bits under it zero, so
// a string decodes to at most one byte sequence; whitespace and the URL-safe
// alphabet are rejected. The base64url form serves checkpoint signatures and
// cache salts. Encode and DecodeStrict are specified block by block and run as
// one loop over a preallocated array each (`by method`), so nothing here is
// recursive at run time.
include "../std/Wrappers.dfy"
include "../std/BoundedInts.dfy"

module Kit.Base64 {
  import opened Std.Wrappers
  import opened Std.BoundedInts

  /** Holds for a character of the standard alphabet. */
  predicate IsBase64Char(c: char) { c == '+' || c == '/' || '0' <= c <= '9' || 'A' <= c <= 'Z' || 'a' <= c <= 'z' }

  /** The six-bit value of a standard-alphabet digit. */
  function Sextet(c: char): nat
    requires IsBase64Char(c)
    ensures Sextet(c) < 64
  {
    if 'A' <= c <= 'Z' then c as int - 'A' as int
    else if 'a' <= c <= 'z' then 26 + c as int - 'a' as int
    else if '0' <= c <= '9' then 52 + c as int - '0' as int
    else if c == '+' then 62 else 63
  }

  /** The digit of a six-bit value; Sextet inverts it. */
  function Digit(v: nat): char
    requires v < 64
    ensures IsBase64Char(Digit(v)) && Sextet(Digit(v)) == v
  {
    if v < 26 then ('A' as int + v) as char
    else if v < 52 then ('a' as int + v - 26) as char
    else if v < 62 then ('0' as int + v - 52) as char
    else if v == 62 then '+' else '/'
  }

  /** Holds for four standard-alphabet digits. */
  predicate IsBlock(t: string) { |t| == 4 && forall i :: 0 <= i < 4 ==> IsBase64Char(t[i]) }

  /** The four digits of three bytes. */
  function EncodeBlock(a: uint8, b: uint8, c: uint8): string
    ensures IsBlock(EncodeBlock(a, b, c))
  {
    var x, y, z := a as int, b as int, c as int;
    [Digit(x / 4), Digit(x % 4 * 16 + y / 16), Digit(y % 16 * 4 + z / 64), Digit(z % 64)]
  }

  /** The three bytes of four digits. */
  function DecodeBlock(t: string): bytes
    requires IsBlock(t)
    ensures |DecodeBlock(t)| == 3
  {
    var w, x, y, z := Sextet(t[0]), Sextet(t[1]), Sextet(t[2]), Sextet(t[3]);
    [(w * 4 + x / 16) as uint8, (x % 16 * 16 + y / 4) as uint8, (y % 4 * 64 + z) as uint8]
  }

  /** Holds for a whole number of digit blocks. */
  predicate IsBody(s: string) { |s| % 4 == 0 && forall i :: 0 <= i < |s| ==> IsBase64Char(s[i]) }

  /** The digits of whole blocks of bytes. */
  function EncodeBody(b: bytes): string
    requires |b| % 3 == 0
    ensures |EncodeBody(b)| == |b| / 3 * 4 && IsBody(EncodeBody(b))
  {
    if |b| == 0 then "" else EncodeBlock(b[0], b[1], b[2]) + EncodeBody(b[3..])
  }

  /** The bytes of whole blocks of digits. */
  function DecodeBody(s: string): bytes
    requires IsBody(s)
    ensures |DecodeBody(s)| == |s| / 4 * 3
  {
    if |s| == 0 then [] else DecodeBlock(s[..4]) + DecodeBody(s[4..])
  }

  /** The padded final block of one or two bytes. */
  function EncodeTail(t: bytes): string
    requires 1 <= |t| <= 2
    ensures |EncodeTail(t)| == 4
  {
    var x := t[0] as int;
    if |t| == 1 then [Digit(x / 4), Digit(x % 4 * 16), '=', '=']
    else var y := t[1] as int; [Digit(x / 4), Digit(x % 4 * 16 + y / 16), Digit(y % 16 * 4), '=']
  }

  /** Holds for a canonical final block: digits, then '=' over zero bits. */
  predicate IsTail(t: string)
    requires |t| == 4
  {
    IsBase64Char(t[0]) && IsBase64Char(t[1]) && t[3] == '='
    && ((t[2] == '=' && Sextet(t[1]) % 16 == 0) || (IsBase64Char(t[2]) && Sextet(t[2]) % 4 == 0))
  }

  /** The one or two bytes under a canonical final block. */
  function DecodeTail(t: string): bytes
    requires |t| == 4 && IsTail(t)
    ensures 1 <= |DecodeTail(t)| <= 2
  {
    var w, x := Sextet(t[0]), Sextet(t[1]);
    if t[2] == '=' then [(w * 4 + x / 16) as uint8] else [(w * 4 + x / 16) as uint8, (x % 16 * 16 + Sextet(t[2]) / 4) as uint8]
  }

  /** Holds for canonical padded standard base64. */
  predicate IsStrict(s: string) {
    |s| % 4 == 0 && (IsBody(s) || (|s| >= 4 && IsBody(s[..|s| - 4]) && IsTail(s[|s| - 4..])))
  }

  /** How many '=' Encode appends for n bytes: 0, 2 or 1 by n mod 3. */
  function Padding(n: nat): nat { if n % 3 == 0 then 0 else if n % 3 == 1 then 2 else 1 }

  /** Encodes bytes as padded standard base64 (RFC 4648 section 4). */
  function Encode(b: bytes): string
    ensures |Encode(b)| == (|b| + 2) / 3 * 4
  {
    var n := |b| - |b| % 3;
    EncodeBody(b[..n]) + (if n == |b| then "" else EncodeTail(b[n..]))
  } by method {
    var n := |b| - |b| % 3;
    var out := new char[(|b| + 2) / 3 * 4](_ => 'A');
    var i := 0;
    while i < n
      invariant i % 3 == 0 && i <= n
      invariant out[..i / 3 * 4] == EncodeBody(b[..i])
    {
      EncodeBodyAppend(b[..i], b[i..i + 3]);
      assert b[..i] + b[i..i + 3] == b[..i + 3];
      var t := EncodeBlock(b[i], b[i + 1], b[i + 2]);
      var j := i / 3 * 4;
      out[j], out[j + 1], out[j + 2], out[j + 3] := t[0], t[1], t[2], t[3];
      assert out[..j + 4] == out[..j] + t;
      i := i + 3;
    }
    if n < |b| {
      var t := EncodeTail(b[n..]);
      var j := n / 3 * 4;
      assert out.Length == j + 4;
      out[j], out[j + 1], out[j + 2], out[j + 3] := t[0], t[1], t[2], t[3];
      assert out[..] == out[..n / 3 * 4] + t;
    } else {
      assert out[..] == out[..n / 3 * 4];
    }
    return out[..];
  }

  /** Decodes canonical padded standard base64; None for anything else (whitespace, the URL alphabet, missing
      padding, non-zero bits under the padding). */
  function DecodeStrict(s: string): Option<bytes> {
    if !IsStrict(s) then None
    else if IsBody(s) then Some(DecodeBody(s))
    else Some(DecodeBody(s[..|s| - 4]) + DecodeTail(s[|s| - 4..]))
  } by method {
    var n := |s|;
    if n % 4 != 0 { return None; }
    if n == 0 { return Some([]); }
    var out := new uint8[n / 4 * 3](_ => 0);
    var i := 0;
    while i < n - 4
      invariant i % 4 == 0 && i <= n - 4
      invariant IsBody(s[..i]) && out[..i / 4 * 3] == DecodeBody(s[..i])
    {
      if !IsBlock(s[i..i + 4]) {
        assert exists k :: i <= k < i + 4 && !IsBase64Char(s[k]);
        return None;
      }
      DecodeBodyAppend(s[..i], s[i..i + 4]);
      assert s[..i] + s[i..i + 4] == s[..i + 4];
      var t := DecodeBlock(s[i..i + 4]);
      var j := i / 4 * 3;
      out[j], out[j + 1], out[j + 2] := t[0], t[1], t[2];
      assert out[..j + 3] == out[..j] + t;
      i := i + 4;
    }
    var last := s[i..];
    var j := i / 4 * 3;
    if IsBlock(last) {
      DecodeBodyAppend(s[..i], last);
      assert s[..i] + last == s;
      var t := DecodeBlock(last);
      out[j], out[j + 1], out[j + 2] := t[0], t[1], t[2];
      assert out.Length == j + 3 && out[..] == out[..j] + t;
      assert IsBody(s) && out[..] == DecodeBody(s);
      return Some(out[..]);
    }
    if !IsTail(last) {
      assert exists k :: i <= k < n && !IsBase64Char(s[k]);
      return None;
    }
    var t := DecodeTail(last);
    out[j] := t[0];
    if |t| == 2 { out[j + 1] := t[1]; }
    assert out[..j + |t|] == out[..j] + t;
    return Some(out[..j + |t|]);
  }

  /** Holds for a character of the base64url alphabet. */
  predicate IsUrlChar(c: char) { c == '-' || c == '_' || '0' <= c <= '9' || 'A' <= c <= 'Z' || 'a' <= c <= 'z' }

  /** Maps a standard-alphabet character to its base64url one ('+' to '-', '/' to '_'). */
  function ToUrl(c: char): char { if c == '+' then '-' else if c == '/' then '_' else c }

  /** Maps a base64url character back to the standard alphabet. */
  function FromUrl(c: char): char { if c == '-' then '+' else if c == '_' then '/' else c }

  /** Encodes bytes as base64url without padding (RFC 4648 section 5), for checkpoint signatures and cache salts. */
  function EncodeUrl(b: bytes): string
    ensures |EncodeUrl(b)| == |Encode(b)| - Padding(|b|)
    ensures forall i :: 0 <= i < |EncodeUrl(b)| ==> IsUrlChar(EncodeUrl(b)[i])
  {
    EncodeShape(b);
    var e := Encode(b);
    seq(|e| - Padding(|b|), i requires 0 <= i < |e| - Padding(|b|) => ToUrl(e[i]))
  }

  /** Decodes unpadded base64url; None on a '=', a length of 1 mod 4, a character outside the alphabet, or
      non-canonical bits. */
  function DecodeUrlStrict(s: string): Option<bytes> {
    if |s| % 4 == 1 || !(forall i :: 0 <= i < |s| ==> IsUrlChar(s[i])) then None
    else DecodeStrict(seq(|s|, i requires 0 <= i < |s| => FromUrl(s[i])) + seq((4 - |s| % 4) % 4, _ => '='))
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only).

  /** EncodeBody distributes over concatenation at a block boundary. */
  lemma EncodeBodyAppend(x: bytes, y: bytes)
    requires |x| % 3 == 0 && |y| % 3 == 0
    ensures EncodeBody(x + y) == EncodeBody(x) + EncodeBody(y)
  {
    if |x| == 0 { assert x + y == y; }
    else {
      assert (x + y)[3..] == x[3..] + y;
      EncodeBodyAppend(x[3..], y);
    }
  }

  /** DecodeBody distributes over concatenation at a block boundary. */
  lemma DecodeBodyAppend(x: string, y: string)
    requires IsBody(x) && IsBody(y)
    ensures IsBody(x + y) && DecodeBody(x + y) == DecodeBody(x) + DecodeBody(y)
  {
    if |x| == 0 { assert x + y == y; }
    else {
      assert (x + y)[..4] == x[..4] && (x + y)[4..] == x[4..] + y;
      DecodeBodyAppend(x[4..], y);
    }
  }

  /** A block decodes to the bytes it encoded. */
  lemma DecodeEncodeBlock(a: uint8, b: uint8, c: uint8)
    ensures DecodeBlock(EncodeBlock(a, b, c)) == [a, b, c]
  {
    var x, y, z := a as int, b as int, c as int;
    assert (x % 4 * 16 + y / 16) / 16 == x % 4 && (x % 4 * 16 + y / 16) % 16 == y / 16;
    assert (y % 16 * 4 + z / 64) / 4 == y % 16 && (y % 16 * 4 + z / 64) % 4 == z / 64;
  }

  /** Whole blocks decode to the bytes they encoded. */
  lemma DecodeEncodeBody(b: bytes)
    requires |b| % 3 == 0
    ensures DecodeBody(EncodeBody(b)) == b
  {
    if |b| > 0 {
      var e := EncodeBody(b);
      assert e[..4] == EncodeBlock(b[0], b[1], b[2]) && e[4..] == EncodeBody(b[3..]);
      DecodeEncodeBlock(b[0], b[1], b[2]);
      DecodeEncodeBody(b[3..]);
      assert b == [b[0], b[1], b[2]] + b[3..];
    }
  }

  /** A final block is canonical and decodes to the bytes it encoded. */
  lemma DecodeEncodeTail(t: bytes)
    requires 1 <= |t| <= 2
    ensures IsTail(EncodeTail(t)) && DecodeTail(EncodeTail(t)) == t
  {
    if |t| == 2 {
      var x, y := t[0] as int, t[1] as int;
      assert (x % 4 * 16 + y / 16) / 16 == x % 4 && (x % 4 * 16 + y / 16) % 16 == y / 16;
    }
  }

  /** Decoding inverts encoding: DecodeStrict(Encode(b)) == Some(b). */
  lemma DecodeStrictEncode(b: bytes)
    ensures DecodeStrict(Encode(b)) == Some(b)
  {
    var n := |b| - |b| % 3;
    var e := Encode(b);
    DecodeEncodeBody(b[..n]);
    if n == |b| {
      assert e == EncodeBody(b[..n]) && b[..n] == b;
    } else {
      DecodeEncodeTail(b[n..]);
      assert e[..|e| - 4] == EncodeBody(b[..n]) && e[|e| - 4..] == EncodeTail(b[n..]);
      assert !IsBody(e) by { assert e[|e| - 1] == '='; }
      assert b == b[..n] + b[n..];
    }
  }

  /** Encode(b) is a multiple of four characters: base64 digits, then exactly Padding(|b|) '='. */
  lemma EncodeShape(b: bytes)
    ensures var e := Encode(b); var p := Padding(|b|);
            |e| % 4 == 0 && p <= |e|
            && (forall i :: 0 <= i < |e| - p ==> IsBase64Char(e[i]))
            && (forall i :: |e| - p <= i < |e| ==> e[i] == '=')
  {
    var n := |b| - |b| % 3;
    var e := Encode(b);
    if n < |b| {
      assert e[..|e| - 4] == EncodeBody(b[..n]) && e[|e| - 4..] == EncodeTail(b[n..]);
    }
  }

  /** Decoding inverts encoding for base64url: DecodeUrlStrict(EncodeUrl(b)) == Some(b). */
  lemma DecodeUrlStrictEncodeUrl(b: bytes)
    ensures DecodeUrlStrict(EncodeUrl(b)) == Some(b)
  {
    EncodeShape(b);
    var e, p := Encode(b), Padding(|b|);
    var s := EncodeUrl(b);
    assert |s| == |e| - p;
    assert (4 - |s| % 4) % 4 == p by {
      if p > 0 { assert |s| == 4 * (|e| / 4 - 1) + (4 - p); }
    }
    var t := seq(|s|, i requires 0 <= i < |s| => FromUrl(s[i])) + seq(p, _ => '=');
    assert t == e by {
      forall i | 0 <= i < |e| ensures t[i] == e[i] {
        if i < |s| { assert IsBase64Char(e[i]); }
      }
    }
    DecodeStrictEncode(b);
  }
}
