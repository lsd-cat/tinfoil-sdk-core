// Kit.Utf8Strict: strict UTF-8 (Unicode 15 table 3-7: no overlong form, no
// surrogate, nothing past U+10FFFF, no truncated sequence). Std.Unicode has a
// strict decoder, but its closure drags Std.Strings, Std.Arithmetic and more
// of Std.Collections.Seq into the vendored files every bundle compiles, and
// its loop takes a subsequence per code point and appends to its result
// (quadratic, and the `acc + [x]` chain that overflowed a Rust stack in
// Kit.Json), so the kit keeps its own: SeqLen classifies one sequence,
// IsValidUtf8 is a tail-recursive scan, DecodeFrom the recursive spec and
// DecodeStrict a loop over a preallocated array proved equal to it.
include "../std/Wrappers.dfy"
include "../std/BoundedInts.dfy"

module Kit.Utf8Strict {
  import opened Std.Wrappers
  import opened Std.BoundedInts

  /** Holds for a UTF-8 continuation byte (10xxxxxx). */
  predicate Cont(b: uint8) { 0x80 <= b <= 0xBF }

  /** The length (1..4) of the well-formed UTF-8 sequence at b[i], or 0 when there is none (Unicode table 3-7). */
  function SeqLen(b: bytes, i: nat): (n: nat)
    requires i < |b|
    ensures n <= 4 && i + n <= |b|
  {
    var c := b[i];
    if c < 0x80 then 1
    else if 0xC2 <= c <= 0xDF && i + 2 <= |b| && Cont(b[i + 1]) then 2
    else if 0xE0 <= c <= 0xEF && i + 3 <= |b| && Cont(b[i + 1]) && Cont(b[i + 2])
            && (c != 0xE0 || b[i + 1] >= 0xA0) && (c != 0xED || b[i + 1] <= 0x9F) then 3
    else if 0xF0 <= c <= 0xF4 && i + 4 <= |b| && Cont(b[i + 1]) && Cont(b[i + 2]) && Cont(b[i + 3])
            && (c != 0xF0 || b[i + 1] >= 0x90) && (c != 0xF4 || b[i + 1] <= 0x8F) then 4
    else 0
  }

  /** The code point of the well-formed sequence at b[i]; never a surrogate or above U+10FFFF. */
  function CodePoint(b: bytes, i: nat): (cp: int)
    requires i < |b| && SeqLen(b, i) > 0
    ensures 0 <= cp < 0xD800 || 0xE000 <= cp < 0x11_0000
  {
    var n := SeqLen(b, i);
    if n == 1 then b[i] as int
    else if n == 2 then (b[i] as int - 0xC0) * 0x40 + (b[i + 1] as int - 0x80)
    else if n == 3 then (b[i] as int - 0xE0) * 0x1000 + (b[i + 1] as int - 0x80) * 0x40 + (b[i + 2] as int - 0x80)
    else (b[i] as int - 0xF0) * 0x40000 + (b[i + 1] as int - 0x80) * 0x1000 + (b[i + 2] as int - 0x80) * 0x40 + (b[i + 3] as int - 0x80)
  }

  /** Holds when b from i on is a run of well-formed sequences; an if-chain so every backend compiles the
      recursion as a loop (under `&&` the JavaScript backend does not, and overflowed on a 10 KiB input). */
  predicate ValidFrom(b: bytes, i: nat)
    requires i <= |b|
    decreases |b| - i
  {
    if i == |b| then true else if SeqLen(b, i) == 0 then false else ValidFrom(b, i + SeqLen(b, i))
  }

  /** Holds when b is well-formed UTF-8: no overlong form, no surrogate, nothing past U+10FFFF, no truncation. */
  predicate IsValidUtf8(b: bytes) { ValidFrom(b, 0) }

  /** The recursive spec of DecodeStrict from offset i. */
  function DecodeFrom(b: bytes, i: nat): string
    requires i <= |b| && ValidFrom(b, i)
    decreases |b| - i
  {
    if i == |b| then [] else [CodePoint(b, i) as char] + DecodeFrom(b, i + SeqLen(b, i))
  }

  /** Decodes well-formed UTF-8, else None; compiled as one pass over a preallocated array that classifies and
      decodes each sequence in place, proved equal to DecodeFrom (an input of 4 GiB or more takes the recursive
      spec). */
  function {:isolate_assertions} DecodeStrict(b: bytes): Option<string> {
    if IsValidUtf8(b) then Some(DecodeFrom(b, 0)) else None
  }
  by method {
    if |b| >= 0x1_0000_0000 { return if IsValidUtf8(b) then Some(DecodeFrom(b, 0)) else None; }
    var m: uint32 := |b| as uint32;
    var a := new char[|b|];
    var i: uint32, n: uint32 := 0, 0;
    while i < m
      invariant i <= m && n <= i && ValidFrom(b, 0) == ValidFrom(b, i as nat)
      invariant ValidFrom(b, i as nat) ==> DecodeFrom(b, 0) == a[..n] + DecodeFrom(b, i as nat)
    {
      var c := b[i];
      var cp: uint32, w: uint32;
      if c < 0x80 {
        cp, w := c as uint32, 1;
      } else if c < 0xC2 || c > 0xF4 || m - i < 2 {
        return None;
      } else {
        var c1 := b[i + 1];
        if !Cont(c1) { return None; }
        if c <= 0xDF {
          cp, w := (c as uint32 - 0xC0) * 0x40 + (c1 as uint32 - 0x80), 2;
        } else if c <= 0xEF {
          if m - i < 3 { return None; }
          var c2 := b[i + 2];
          if !Cont(c2) || (c == 0xE0 && c1 < 0xA0) || (c == 0xED && c1 > 0x9F) { return None; }
          cp, w := (c as uint32 - 0xE0) * 0x1000 + (c1 as uint32 - 0x80) * 0x40 + (c2 as uint32 - 0x80), 3;
        } else {
          if m - i < 4 { return None; }
          var c2, c3 := b[i + 2], b[i + 3];
          if !Cont(c2) || !Cont(c3) || (c == 0xF0 && c1 < 0x90) || (c == 0xF4 && c1 > 0x8F) { return None; }
          cp, w := (c as uint32 - 0xF0) * 0x40000 + (c1 as uint32 - 0x80) * 0x1000 + (c2 as uint32 - 0x80) * 0x40 + (c3 as uint32 - 0x80), 4;
        }
      }
      assert SeqLen(b, i as nat) == w as nat && CodePoint(b, i as nat) == cp as int;
      ghost var pre := a[..n];
      // ASCII stores the byte as a char, a native cast on every backend; the int form is for the rest (the Rust
      // backend emits `cp as char` for a uint32, invalid Rust, and every backend allocates an integer for the int form).
      if w == 1 { a[n] := c as char; } else { a[n] := (cp as int) as char; }
      assert a[..n + 1] == pre + [(cp as int) as char];
      i, n := i + w, n + 1;
    }
    assert a[..n] + DecodeFrom(b, i as nat) == a[..n];
    return Some(a[..n]);
  }

  /** The one to four UTF-8 bytes of c. */
  function EncodeChar(c: char): (e: bytes)
    ensures 1 <= |e| <= 4
  {
    var cp := c as int;
    if cp < 0x80 then [cp as uint8]
    else if cp < 0x800 then [(0xC0 + cp / 0x40) as uint8, (0x80 + cp % 0x40) as uint8]
    else if cp < 0x10000 then [(0xE0 + cp / 0x1000) as uint8, (0x80 + cp / 0x40 % 0x40) as uint8, (0x80 + cp % 0x40) as uint8]
    else [(0xF0 + cp / 0x40000) as uint8, (0x80 + cp / 0x1000 % 0x40) as uint8, (0x80 + cp / 0x40 % 0x40) as uint8, (0x80 + cp % 0x40) as uint8]
  }

  /** The recursive spec of Encode from index i. */
  function EncodeFrom(s: string, i: nat): bytes
    requires i <= |s|
    decreases |s| - i
  {
    if i == |s| then [] else EncodeChar(s[i]) + EncodeFrom(s, i + 1)
  }

  /** The UTF-8 of s; compiled as one pass over a preallocated array of one byte per character, grown once to four
      per character at the first character above ASCII, writing each character's bytes in place, proved equal to
      EncodeFrom (an input of 2^30 characters or more takes the recursive spec). */
  function Encode(s: string): bytes { EncodeFrom(s, 0) }
  by method {
    if |s| >= 0x4000_0000 { return EncodeFrom(s, 0); }
    var m: uint32 := |s| as uint32;
    var a := new uint8[|s|];
    var i: uint32, n: uint32 := 0, 0;
    while i < m
      invariant i <= m && n <= 4 * i && fresh(a) && a.Length <= 4 * m as int && n as int + (m - i) as int <= a.Length
      invariant EncodeFrom(s, 0) == a[..n] + EncodeFrom(s, i as nat)
    {
      var cp := s[i] as uint32;
      if cp >= 0x80 && a.Length < 4 * m as int {
        a := Grown(a, n, 4 * |s|);
      }
      ghost var pre := a[..n];
      ghost var e := EncodeChar(s[i]);
      if cp < 0x80 {
        a[n] := cp as uint8;
        n := n + 1;
      } else if cp < 0x800 {
        a[n], a[n + 1] := (0xC0 + cp / 0x40) as uint8, (0x80 + cp % 0x40) as uint8;
        n := n + 2;
      } else if cp < 0x10000 {
        a[n], a[n + 1], a[n + 2] := (0xE0 + cp / 0x1000) as uint8, (0x80 + cp / 0x40 % 0x40) as uint8, (0x80 + cp % 0x40) as uint8;
        n := n + 3;
      } else {
        a[n], a[n + 1], a[n + 2], a[n + 3] := (0xF0 + cp / 0x40000) as uint8, (0x80 + cp / 0x1000 % 0x40) as uint8, (0x80 + cp / 0x40 % 0x40) as uint8, (0x80 + cp % 0x40) as uint8;
        n := n + 4;
      }
      assert a[..n] == pre + e;
      i := i + 1;
    }
    assert a[..n] + EncodeFrom(s, i as nat) == a[..n];
    return a[..n];
  }

  /** A fresh array of size holding a's first n elements, copied by a loop (an initializer lambda runs per element
      with a boxed index on most backends). */
  method Grown(a: array<uint8>, n: uint32, size: nat) returns (b: array<uint8>)
    requires n as nat <= a.Length <= size
    ensures fresh(b) && b.Length == size && b[..n] == a[..n]
  {
    b := new uint8[size];
    var k: uint32 := 0;
    while k < n
      invariant k <= n && b[..k] == a[..k]
    {
      b[k] := a[k];
      k := k + 1;
    }
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only).

  /** The bytes of a character are one well-formed sequence that decodes to it. */
  lemma EncodeCharDecodes(b: bytes, j: nat, c: char)
    requires j + |EncodeChar(c)| <= |b| && b[j .. j + |EncodeChar(c)|] == EncodeChar(c)
    ensures SeqLen(b, j) == |EncodeChar(c)| && CodePoint(b, j) == c as int
  {
    var cp, e := c as int, EncodeChar(c);
    if cp < 0x80 {
    } else if cp < 0x800 {
      assert b[j] == e[0] && b[j + 1] == e[1];
    } else if cp < 0x10000 {
      assert b[j] == e[0] && b[j + 1] == e[1] && b[j + 2] == e[2];
      assert cp == cp / 0x1000 * 0x1000 + cp / 0x40 % 0x40 * 0x40 + cp % 0x40;
    } else {
      assert b[j] == e[0] && b[j + 1] == e[1] && b[j + 2] == e[2] && b[j + 3] == e[3];
      assert cp == cp / 0x40000 * 0x40000 + cp / 0x1000 % 0x40 * 0x1000 + cp / 0x40 % 0x40 * 0x40 + cp % 0x40;
    }
  }

  /** Proof helper for DecodeEncode. */
  lemma DecodeEncodeFrom(s: string, i: nat, b: bytes, j: nat)
    requires i <= |s| && j <= |b| && b[j..] == EncodeFrom(s, i)
    ensures ValidFrom(b, j) && DecodeFrom(b, j) == s[i..]
    decreases |s| - i
  {
    if i < |s| {
      var e := EncodeChar(s[i]);
      assert b[j .. j + |e|] == e;
      EncodeCharDecodes(b, j, s[i]);
      assert b[j + |e|..] == EncodeFrom(s, i + 1);
      DecodeEncodeFrom(s, i + 1, b, j + |e|);
    }
  }

  /** Decoding inverts encoding: DecodeStrict(Encode(s)) == Some(s). */
  lemma DecodeEncode(s: string)
    ensures DecodeStrict(Encode(s)) == Some(s)
  {
    DecodeEncodeFrom(s, 0, Encode(s), 0);
  }

  /** ASCII bytes decode to the same characters. */
  lemma DecodeAscii(b: bytes)
    requires forall i :: 0 <= i < |b| ==> b[i] < 0x80
    ensures DecodeStrict(b) == Some(seq(|b|, i requires 0 <= i < |b| => b[i] as char))
  {
    AsciiFrom(b, 0);
    var d, e := DecodeFrom(b, 0), seq(|b|, i requires 0 <= i < |b| => b[i] as char);
    assert d == e by { forall k | 0 <= k < |b| ensures d[k] == e[k] {} }
  }

  /** Proof helper for DecodeAscii. */
  lemma AsciiFrom(b: bytes, i: nat)
    requires i <= |b| && forall k :: 0 <= k < |b| ==> b[k] < 0x80
    ensures ValidFrom(b, i) && DecodeFrom(b, i) == seq(|b| - i, k requires 0 <= k < |b| - i => b[i + k] as char)
    decreases |b| - i
  {
    if i < |b| { AsciiFrom(b, i + 1); }
  }

  /** A well-formed input decodes to at most one character per byte. */
  lemma DecodeLength(b: bytes, i: nat)
    requires i <= |b| && ValidFrom(b, i)
    ensures |DecodeFrom(b, i)| <= |b| - i
    decreases |b| - i
  {
    if i < |b| { DecodeLength(b, i + SeqLen(b, i)); }
  }
}
