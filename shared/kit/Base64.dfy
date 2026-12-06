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
  by method {
    return Digit8(v as uint8);
  }

  /** Digit over a byte: what the encoder's loop calls, a byte-to-char cast every backend compiles natively. */
  function Digit8(v: uint8): (c: char)
    requires v < 64
    ensures c == Digit(v as nat)
  {
    Digit(v as nat)
  }
  by method {
    return (if v < 26 then 65 + v else if v < 52 then 71 + v else if v < 62 then v - 4 else if v == 62 then 43 else 47) as char;
  }

  /** The six-bit value of a standard-alphabet digit as a byte, 64 for any other character; what the decoder's
      loop reads, one comparison chain per character. */
  function Val(c: char): (v: uint8)
    ensures v <= 64 && (v < 64 <==> IsBase64Char(c)) && (v < 64 ==> v as nat == Sextet(c))
  {
    var x := c as uint32;
    if 65 <= x <= 90 then (x - 65) as uint8 else if 97 <= x <= 122 then (x - 71) as uint8
    else if 48 <= x <= 57 then (x + 4) as uint8 else if x == 43 then 62 else if x == 47 then 63 else 64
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

  /** Encodes bytes as padded standard base64 (RFC 4648 section 4); compiled as one loop over a preallocated
      array that reads three bytes and writes four digits per block, proved equal to the block-by-block spec (an
      input of 2^30 bytes or more takes the spec). */
  function Encode(b: bytes): string
    ensures |Encode(b)| == (|b| + 2) / 3 * 4
  {
    var n := |b| - |b| % 3;
    EncodeBody(b[..n]) + (if n == |b| then "" else EncodeTail(b[n..]))
  } by method {
    if |b| >= 0x4000_0000 {
      var n := |b| - |b| % 3;
      return EncodeBody(b[..n]) + (if n == |b| then "" else EncodeTail(b[n..]));
    }
    var m: uint32 := |b| as uint32;
    var n: uint32 := m - m % 3;
    var out := new char[(|b| + 2) / 3 * 4];
    var i: uint32, j: uint32 := 0, 0;
    while i < n
      invariant i % 3 == 0 && i <= n && j == i / 3 * 4
      invariant out[..j] == EncodeBody(b[..i])
    {
      EncodeBodyAppend(b[..i], b[i..i + 3]);
      assert b[..i] + b[i..i + 3] == b[..i + 3];
      var x, y, z := b[i], b[i + 1], b[i + 2];
      out[j], out[j + 1], out[j + 2], out[j + 3] := Digit8(x / 4), Digit8(x % 4 * 16 + y / 16), Digit8(y % 16 * 4 + z / 64), Digit8(z % 64);
      assert out[..j + 4] == out[..j] + EncodeBlock(x, y, z);
      i, j := i + 3, j + 4;
    }
    if n < m {
      var t := EncodeTail(b[n..]);
      assert out.Length == j as int + 4;
      out[j], out[j + 1], out[j + 2], out[j + 3] := t[0], t[1], t[2], t[3];
      assert out[..] == out[..j] + t;
    } else {
      assert out[..] == out[..j];
    }
    return out[..];
  }

  /** Decodes canonical padded standard base64; None for anything else (whitespace, the URL alphabet, missing
      padding, non-zero bits under the padding). Compiled as one loop over a preallocated array that reads four
      characters and writes three bytes per block, proved equal to the block-by-block spec (an input of 4 GiB or
      more takes the spec). */
  function DecodeStrict(s: string): Option<bytes> {
    if !IsStrict(s) then None
    else if IsBody(s) then Some(DecodeBody(s))
    else Some(DecodeBody(s[..|s| - 4]) + DecodeTail(s[|s| - 4..]))
  } by method {
    var n := |s|;
    if n % 4 != 0 { return None; }
    if n == 0 { return Some([]); }
    if n >= 0x1_0000_0000 {
      return if !IsStrict(s) then None else if IsBody(s) then Some(DecodeBody(s)) else Some(DecodeBody(s[..n - 4]) + DecodeTail(s[n - 4..]));
    }
    var m: uint32 := n as uint32;
    var out := new uint8[n / 4 * 3];
    var i: uint32, j: uint32 := 0, 0;
    while i < m - 4
      invariant i % 4 == 0 && i <= m - 4 && j == i / 4 * 3
      invariant IsBody(s[..i]) && out[..j] == DecodeBody(s[..i])
    {
      var w, x, y, z := Val(s[i]), Val(s[i + 1]), Val(s[i + 2]), Val(s[i + 3]);
      if w == 64 || x == 64 || y == 64 || z == 64 {
        ghost var k: nat := if w == 64 then i as nat else if x == 64 then i as nat + 1 else if y == 64 then i as nat + 2 else i as nat + 3;
        assert !IsBase64Char(s[k]) && k < n - 4;
        NotBody(s, n, k);
        NotBody(s, n - 4, k);
        assert s[..n] == s;
        return None;
      }
      DecodeBodyStep(s, i as nat, s[i], s[i + 1], s[i + 2], s[i + 3]);
      ghost var block := DecodeBlock([s[i], s[i + 1], s[i + 2], s[i + 3]]);
      assert block == [w * 4 + x / 16, x % 16 * 16 + y / 4, y % 4 * 64 + z];
      out[j], out[j + 1], out[j + 2] := w * 4 + x / 16, x % 16 * 16 + y / 4, y % 4 * 64 + z;
      assert out[..j + 3] == out[..j] + [out[j], out[j + 1], out[j + 2]] == out[..j] + block;
      i, j := i + 4, j + 3;
    }
    ghost var last := s[i..];
    assert s[..i] + last == s && |last| == 4;
    var w, x := Val(s[i]), Val(s[i + 1]);
    if w == 64 || x == 64 {
      assert !IsBody(s) && !IsTail(last);
      return None;
    }
    var y, z := Val(s[i + 2]), Val(s[i + 3]);
    if z < 64 {
      if y == 64 {
        assert !IsBody(s) && !IsTail(last);
        return None;
      }
      DecodeBodyAppend(s[..i], last);
      assert last[..4] == last && last[4..] == [] && DecodeBody(last) == DecodeBlock(last);
      out[j], out[j + 1], out[j + 2] := w * 4 + x / 16, x % 16 * 16 + y / 4, y % 4 * 64 + z;
      assert out.Length == j as int + 3 && out[..] == out[..j] + DecodeBlock(last);
      assert IsBody(s) && out[..] == DecodeBody(s);
      return Some(out[..]);
    }
    assert !IsBody(s);
    if s[i + 3] != '=' { return None; }
    if s[i + 2] == '=' {
      if x % 16 != 0 { return None; }
      out[j] := w * 4 + x / 16;
      assert out[..j + 1] == out[..j] + DecodeTail(last);
      return Some(out[..j + 1]);
    }
    if y == 64 || y % 4 != 0 { return None; }
    out[j], out[j + 1] := w * 4 + x / 16, x % 16 * 16 + y / 4;
    assert out[..j + 2] == out[..j] + DecodeTail(last);
    return Some(out[..j + 2]);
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

  /** Proof helper for DecodeStrict: a character outside the alphabet at k rules out a body of any length past k. */
  lemma NotBody(s: string, n: nat, k: nat)
    requires k < n <= |s| && !IsBase64Char(s[k])
    ensures !IsBody(s[..n])
  {
    assert s[..n][k] == s[k];
  }

  /** Proof helper for DecodeStrict: four more digits extend the body by one block. */
  lemma DecodeBodyStep(s: string, i: nat, a: char, b: char, c: char, d: char)
    requires i + 4 <= |s| && IsBody(s[..i]) && s[i] == a && s[i + 1] == b && s[i + 2] == c && s[i + 3] == d
    requires IsBase64Char(a) && IsBase64Char(b) && IsBase64Char(c) && IsBase64Char(d)
    ensures IsBody(s[..i + 4]) && DecodeBody(s[..i + 4]) == DecodeBody(s[..i]) + DecodeBlock([a, b, c, d])
  {
    var t := [a, b, c, d];
    DecodeBodyAppend(s[..i], t);
    assert s[..i] + t == s[..i + 4];
    assert t[..4] == t && t[4..] == [];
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
