// Constructs: one kernel per Dafny construct, each a compiled method over an
// input of n bytes (a string of that size for the codecs), returning a checksum
// so nothing is dead code. `Main kernel reps n` runs a kernel reps times and
// prints `kernel reps n checksum`; conformance/tools/bench_constructs.py times
// the process on every backend minus the `noop` baseline (Dafny has no clock).
// Never part of a port bundle (build/program.dfy does not include it).
include "../std/Wrappers.dfy"
include "../std/BoundedInts.dfy"
include "../kit/Base64.dfy"
include "../kit/Utf8Strict.dfy"

module Constructs {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import Kit.Base64
  import Kit.Utf8Strict

  type bytes = seq<uint8>
  datatype Shape = A(v: uint8) | B(v: uint8) | C(v: uint8) | D(v: uint8) | E(v: uint8)
  const NAMES := ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet"]

  /** The input: n printable ASCII bytes (valid UTF-8, encodable in base64), built in an array. */
  method Input(n: uint32) returns (s: bytes)
    ensures |s| == n as nat
  {
    var a := new uint8[n];
    var i: uint32 := 0;
    while i < n invariant i <= n { a[i] := (32 + i % 95) as uint8; i := i + 1; }
    return a[..];
  }

  /** The by-method idiom for a sequence that is read many times: one copy into an array. */
  method ToArray(s: bytes) returns (a: array<uint8>)
    requires |s| < 0x1_0000_0000
    ensures fresh(a) && a[..] == s
  {
    a := new uint8[|s|];
    var i: uint32 := 0;
    while i < |s| as uint32 invariant i as nat <= |s| && a[..i] == s[..i] { a[i] := s[i]; i := i + 1; }
  }

  method noop(s: bytes) returns (r: nat) { return |s|; }

  method seqRead(s: bytes) returns (r: nat)
    requires |s| < 0x1_0000_0000
  {
    var acc: uint64, i: uint32, n: uint32 := 0, 0, |s| as uint32;
    while i < n invariant i <= n && acc as nat <= 255 * i as nat { acc := acc + s[i] as uint64; i := i + 1; }
    return acc as nat;
  }

  method arrayRead(a: array<uint8>) returns (r: nat)
    requires a.Length < 0x1_0000_0000
  {
    var acc: uint64, i: uint32, n: uint32 := 0, 0, a.Length as uint32;
    while i < n invariant i <= n && acc as nat <= 255 * i as nat { acc := acc + a[i] as uint64; i := i + 1; }
    return acc as nat;
  }

  method seqToArrayRoundTrip(s: bytes) returns (r: nat)
    requires 0 < |s| < 0x1_0000_0000
  {
    var a := ToArray(s);
    var t := a[..];
    return |t| + t[|t| - 1] as nat;
  }

  method stringCompare(x: string, y: string) returns (r: nat)
    requires |x| == |y| == 64
  {
    var acc: uint32, i: uint32 := 0, 0;
    while i < 100_000 invariant acc <= i { if x == y { acc := acc + 1; } i := i + 1; }
    return acc as nat;
  }

  method stringMember() returns (r: nat) {
    var acc: uint32, i: uint32 := 0, 0;
    while i < 100_000 invariant acc <= i { if NAMES[i % 10] in NAMES { acc := acc + 1; } i := i + 1; }
    return acc as nat;
  }

  method bytesCompare(x: bytes, y: bytes) returns (r: nat)
    requires |x| == |y| == 64
  {
    var acc: uint32, i: uint32 := 0, 0;
    while i < 100_000 invariant acc <= i { if x == y { acc := acc + 1; } i := i + 1; }
    return acc as nat;
  }

  method concatPerStep(s: bytes) returns (r: nat)
    requires 0 < |s| < 0x1_0000_0000
  {
    var acc: bytes, i: uint32, n: uint32 := [], 0, |s| as uint32;
    while i < n invariant i <= n && |acc| == i as nat { acc := acc + [s[i]]; i := i + 1; }
    return |acc| + acc[|acc| - 1] as nat;
  }

  method arrayBuild(n: uint32) returns (r: nat)
    requires 0 < n
  {
    var a := new uint8[n];
    var i: uint32 := 0;
    while i < n invariant i <= n { a[i] := (i % 251) as uint8; i := i + 1; }
    var t := a[..];
    return |t| + t[|t| - 1] as nat;
  }

  method sliceLoop(s: bytes) returns (r: nat)
    requires 4 <= |s| < 0x1_0000_0000
  {
    var acc: uint64, i: uint32, n: uint32 := 0, 0, |s| as uint32 - 4;
    while i < n invariant i <= n && acc as nat <= 255 * i as nat { var t := s[i..i + 4]; acc := acc + t[3] as uint64; i := i + 1; }
    return acc as nat;
  }

  method comprehension(s: bytes) returns (r: nat)
    requires 0 < |s|
  {
    var t := seq(|s|, i requires 0 <= i < |s| => s[i]);
    return |t| + t[|t| - 1] as nat;
  }

  method uintLoop(n: uint32) returns (r: nat)
    requires n < 0x2000_0000
  {
    var acc: uint32, i: uint32 := 0, 0;
    while i < n invariant i <= n && acc <= 6 * i { acc := acc + i % 7; i := i + 1; }
    return acc as nat;
  }

  method intLoop(n: nat) returns (r: nat) {
    var acc: nat, i: nat := 0, 0;
    while i < n invariant i <= n { acc := acc + i % 7; i := i + 1; }
    return acc;
  }

  /** The recursive sum (not a tail call, so no backend turns it into a loop). */
  function SumRec(s: bytes, i: nat): nat
    requires i <= |s|
    decreases |s| - i
  {
    if i == |s| then 0 else s[i] as nat + SumRec(s, i + 1)
  }

  method recursion(s: bytes) returns (r: nat)
    requires 10_000 <= |s|
  {
    return SumRec(s[..10_000], 0);
  }

  method loop(s: bytes) returns (r: nat)
    requires 10_000 <= |s|
  {
    var acc: uint64, i: uint32 := 0, 0;
    while i < 10_000 invariant i <= 10_000 && acc as nat <= 255 * i as nat { acc := acc + s[i] as uint64; i := i + 1; }
    return acc as nat;
  }

  method optionPerStep(s: bytes) returns (r: nat)
    requires |s| < 0x1_0000_0000
  {
    var acc: uint64, i: uint32, n: uint32 := 0, 0, |s| as uint32;
    while i < n invariant i <= n && acc as nat <= 255 * i as nat {
      var o: Option<uint8> := if s[i] % 2 == 0 then Some(s[i]) else None;
      match o { case Some(v) => acc := acc + v as uint64; case None => }
      i := i + 1;
    }
    return acc as nat;
  }

  method datatypeMatch(s: bytes) returns (r: nat)
    requires |s| < 0x1_0000_0000
  {
    var acc: uint64, i: uint32, n: uint32 := 0, 0, |s| as uint32;
    while i < n invariant i <= n && acc as nat <= 255 * i as nat {
      var k, v := s[i] % 5, s[i];
      var d := if k == 0 then A(v) else if k == 1 then B(v) else if k == 2 then C(v) else if k == 3 then D(v) else E(v);
      match d { case A(x) => acc := acc + x as uint64; case B(x) => acc := acc + x as uint64; case C(x) => acc := acc + x as uint64; case D(x) => acc := acc + x as uint64; case E(x) => acc := acc + x as uint64; }
      i := i + 1;
    }
    return acc as nat;
  }

  method utf8Decode(s: bytes) returns (r: nat) {
    var d := Utf8Strict.DecodeStrict(s);
    return match d case Some(t) => |t| case None => 0;
  }

  method base64Decode(b64: string) returns (r: nat) {
    var d := Base64.DecodeStrict(b64);
    return match d case Some(b) => |b| case None => 0;
  }

  function ParseNat(s: string): nat {
    if |s| == 0 then 0 else ParseNat(s[..|s| - 1]) * 10 + (if '0' <= s[|s| - 1] <= '9' then s[|s| - 1] as int - '0' as int else 0)
  }

  method Main(args: seq<string>) {
    if |args| < 4 { print "usage: constructs <kernel> <reps> <n>\n"; return; }
    var kernel, reps, n := args[1], ParseNat(args[2]), ParseNat(args[3]);
    if n < 10_000 || n >= 0x2000_0000 { print "n out of range\n"; return; }
    var s := Input(n as uint32);
    var a := ToArray(s);
    var x, y := seq(64, i => ('a' as int + i % 26) as char), seq(64, i => ('a' as int + i % 26) as char);
    var u, v := seq(64, i => (i % 251) as uint8), seq(64, i => (i % 251) as uint8);
    var b64 := Base64.Encode(s[..n / 4 * 3]);
    var total: nat, k := 0, 0;
    while k < reps {
      var r: nat;
      if kernel == "noop" { r := noop(s); }
      else if kernel == "seqRead" { r := seqRead(s); }
      else if kernel == "arrayRead" { r := arrayRead(a); }
      else if kernel == "seqToArrayRoundTrip" { r := seqToArrayRoundTrip(s); }
      else if kernel == "stringCompare" { r := stringCompare(x, y); }
      else if kernel == "stringMember" { r := stringMember(); }
      else if kernel == "bytesCompare" { r := bytesCompare(u, v); }
      else if kernel == "concatPerStep" { r := concatPerStep(s); }
      else if kernel == "arrayBuild" { r := arrayBuild(n as uint32); }
      else if kernel == "sliceLoop" { r := sliceLoop(s); }
      else if kernel == "comprehension" { r := comprehension(s); }
      else if kernel == "uintLoop" { r := uintLoop(n as uint32); }
      else if kernel == "intLoop" { r := intLoop(n); }
      else if kernel == "recursion" { r := recursion(s); }
      else if kernel == "loop" { r := loop(s); }
      else if kernel == "optionPerStep" { r := optionPerStep(s); }
      else if kernel == "datatypeMatch" { r := datatypeMatch(s); }
      else if kernel == "utf8Decode" { r := utf8Decode(s); }
      else if kernel == "base64Decode" { r := base64Decode(b64); }
      else { print "unknown kernel ", kernel, "\n"; return; }
      total, k := total + r, k + 1;
    }
    print kernel, " ", reps, " ", n, " ", total, "\n";
  }
}
