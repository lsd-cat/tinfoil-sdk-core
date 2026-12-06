// Kit.Jcs: the JSON Canonicalization Scheme (RFC 8785) over Kit.Json.Value.
// Serialize writes members sorted by name as UTF-16 code units (Less), no
// whitespace, strings escaped minimally (section 3.2.2.2: the short forms
// for the control characters that have one, \u00xx lowercase for the rest,
// only '"' and '\\' besides), and numbers only as the integers the protocols
// produce: digits without a leading zero, below 2^53 (IsCanonicalInt); any
// other number makes it None. Bytes to hash come from Utf8Strict.Encode.
// Nothing recurses per character or per member: Quote and Sort run as array
// loops over their recursive specifications, Concat as a balanced tree of
// concatenations; Serialize gathers the pieces of its text through Emit,
// recursing per nesting level only, and joins them with one Concat.
// Proved: Sort yields a sorted permutation (SortSorted).
// TODO: the parser inversion ParseJson(Serialize(v)) == Some(Canon(v))
// (idempotence) is tested in shared/kit/tests.dfy on the RFC 8785 examples and a
// nested document but not yet proved: the string, number and array cases
// close, the object case times out on the postcondition that
// Kit.Json.MembersFrom reads the sorted members back (a 700-obligation proof
// in a scratch file, not committed).
include "../std/Wrappers.dfy"
include "../std/BoundedInts.dfy"
include "Json.dfy"
include "Hex.dfy"

module Kit.Jcs {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Json
  import Hex

  // --- Order: UTF-16 code units (RFC 8785 section 3.2.3) ---------------------

  /** The first UTF-16 code unit of c: itself below U+10000, else its high surrogate. */
  function Unit0(c: char): int { if c as int < 0x10000 then c as int else 0xD800 + (c as int - 0x10000) / 0x400 }

  /** Holds when a sorts before b by UTF-16 code units (RFC 8785 section 3.2.3). */
  predicate CharLess(a: char, b: char) { Unit0(a) < Unit0(b) || (Unit0(a) == Unit0(b) && a < b) }

  /** Compares a and b from index i on, as Less does. */
  predicate LessFrom(a: string, b: string, i: nat)
    requires i <= |a| && i <= |b|
    decreases |a| - i
  {
    if i == |a| then i < |b| else if i == |b| then false else if a[i] == b[i] then LessFrom(a, b, i + 1) else CharLess(a[i], b[i])
  }

  /** Holds when a sorts before b as a JCS member name: code unit by code unit, a proper prefix first. */
  predicate Less(a: string, b: string) { LessFrom(a, b, 0) }

  // --- Sorting by name: insertion from the right, stable ----------------------

  /** Inserts m into the sorted s from the right, after any equal name (stable). */
  function Insert<T>(m: (string, T), s: seq<(string, T)>): seq<(string, T)>
    decreases |s|
  {
    if |s| == 0 || !Less(m.0, s[|s| - 1].0) then s + [m] else Insert(m, s[..|s| - 1]) + [s[|s| - 1]]
  }

  /** Sorts members by name under Less, stably; compiled as an insertion-sort loop over an array, proved equal
      to the recursive form. */
  function Sort<T>(ms: seq<(string, T)>): seq<(string, T)>
    decreases |ms|
  {
    if |ms| == 0 then [] else Insert(ms[|ms| - 1], Sort(ms[..|ms| - 1]))
  }
  by method {
    if |ms| == 0 { return []; }
    var a := new (string, T)[|ms|](i requires 0 <= i < |ms| => ms[i]);
    var k := 0;
    while k < |ms|
      invariant 0 <= k <= |ms| && a.Length == |ms| && a[..k] == Sort(ms[..k]) && a[k..] == ms[k..]
    {
      var x := a[k];
      ghost var sorted := a[..k];
      var j := k;
      assert sorted[..k] == sorted && a[k + 1..k + 1] == [];
      assert a[k + 1..] == a[k..][1..] && ms[k + 1..] == ms[k..][1..];
      while j > 0 && Less(x.0, a[j - 1].0)
        invariant 0 <= j <= k && a[..j] == sorted[..j] && a[k + 1..] == ms[k + 1..]
        invariant Insert(x, sorted) == Insert(x, a[..j]) + a[j + 1..k + 1]
      {
        ghost var before := a[..];
        a[j] := a[j - 1];
        assert a[..j - 1] == before[..j - 1] && a[j..k + 1] == [before[j - 1]] + before[j + 1..k + 1];
        assert Insert(x, before[..j]) == Insert(x, before[..j - 1]) + [before[j - 1]] by { assert before[..j][..j - 1] == before[..j - 1]; }
        j := j - 1;
      }
      ghost var before := a[..];
      a[j] := x;
      assert a[..k + 1] == before[..j] + [x] + before[j + 1..k + 1];
      assert ms[..k + 1][..k] == ms[..k];
      k := k + 1;
    }
    assert ms[..|ms|] == ms;
    return a[..];
  }

  // --- Concatenation as a balanced tree ---------------------------------------

  /** Concatenates strings; compiled as a balanced tree of concatenations (ConcatRange), proved equal to the
      recursive form: a backend that concatenates lazily copies the output once, one that copies O(log n) times,
      and no character is touched one by one. */
  function Concat(ps: seq<string>): string
    decreases |ps|
  {
    if |ps| == 0 then "" else Concat(ps[..|ps| - 1]) + ps[|ps| - 1]
  }
  by method {
    var r := ConcatRange(ps, 0, |ps|);
    assert ps[0..|ps|] == ps;
    return r;
  }

  /** The concatenation of ps[lo..hi], halving the range at each level. */
  method ConcatRange(ps: seq<string>, lo: nat, hi: nat) returns (r: string)
    requires lo <= hi <= |ps|
    ensures r == Concat(ps[lo..hi])
    decreases hi - lo
  {
    if hi == lo { return ""; }
    if hi == lo + 1 { assert ps[lo..hi] == [ps[lo]] && [ps[lo]][..0] == []; return ps[lo]; }
    var mid := lo + (hi - lo) / 2;
    var a := ConcatRange(ps, lo, mid);
    var b := ConcatRange(ps, mid, hi);
    ConcatSplit(ps[lo..hi], mid - lo);
    assert ps[lo..hi][..mid - lo] == ps[lo..mid] && ps[lo..hi][mid - lo..] == ps[mid..hi];
    return a + b;
  }

  /** Concat distributes over a split of its input. */
  lemma {:isolate_assertions} ConcatSplit(x: seq<string>, k: nat)
    requires k <= |x|
    ensures Concat(x) == Concat(x[..k]) + Concat(x[k..])
    decreases |x|
  {
    if k == |x| { assert x[..k] == x && x[k..] == []; }
    else {
      var y := x[..|x| - 1];
      ConcatSplit(y, k);
      assert y[..k] == x[..k] && y[k..] == x[k..][..|x[k..]| - 1];
    }
  }

  /** Concatenates ps with sep between consecutive parts. */
  function Join(ps: seq<string>, sep: string): string {
    Concat(seq(|ps|, i requires 0 <= i < |ps| => if i == 0 then ps[0] else sep + ps[i]))
  }

  // --- Strings and numbers ---------------------------------------------------

  /** The JCS escape of one character (RFC 8785 section 3.2.2.2): the short forms, \u00xx for the other control
      characters, itself otherwise. */
  function EscChar(c: char): string {
    if c == '"' then "\\\"" else if c == '\\' then "\\\\"
    else if c as int == 8 then "\\b" else if c == '\t' then "\\t" else if c == '\n' then "\\n"
    else if c as int == 12 then "\\f" else if c == '\r' then "\\r"
    else if c as int < 0x20 then "\\u00" + [Hex.HexDigits[c as int / 16], Hex.HexDigits[c as int % 16]]
    else [c]
  }

  /** The quoted, escaped form of s; compiled as one pass over a preallocated array of one character per
      character of s plus the quotes, grown once to six per character at the first escape, writing each character
      or its escape in place, proved equal to the Concat form (an input of 2^29 characters or more takes it). */
  opaque function {:isolate_assertions} Quote(s: string): (q: string)
    ensures |q| >= 2 && q[0] == '"'
  {
    "\"" + Concat(seq(|s|, i requires 0 <= i < |s| => EscChar(s[i]))) + "\""
  }
  by method {
    reveal Quote();
    if |s| >= 0x2000_0000 { return "\"" + Concat(seq(|s|, i requires 0 <= i < |s| => EscChar(s[i]))) + "\""; }
    var m: uint32 := |s| as uint32;
    var a := new char[|s| + 2];
    a[0] := '"';
    var i: uint32, n: uint32 := 0, 1;
    while i < m
      invariant i <= m && 1 <= n <= 1 + 6 * i && fresh(a) && a.Length <= 6 * m as int + 2 && n as int + (m - i) as int + 1 <= a.Length
      invariant a[..n] == "\"" + Concat(Escapes(s, i as nat))
    {
      var c := s[i];
      var x := c as uint32;
      ghost var pre := a[..n];
      EscapesSnoc(s, i as nat);
      if 0x20 <= x && x != 0x22 && x != 0x5C {
        a[n] := c;
        n := n + 1;
      } else {
        var e := EscChar(c);
        assert |e| <= 6;
        if a.Length < 6 * m as int + 2 {
          a := Grown(a, n, 6 * |s| + 2);
        }
        var k: uint32 := 0;
        while k < |e| as uint32
          invariant k as nat <= |e| && a[..n + k] == pre + e[..k]
        {
          a[n + k] := e[k];
          assert e[..k + 1] == e[..k] + [e[k]];
          k := k + 1;
        }
        assert e[..k] == e;
        n := n + k;
      }
      assert a[..n] == pre + EscChar(c);
      i := i + 1;
    }
    a[n] := '"';
    assert a[..n + 1] == a[..n] + "\"" && Escapes(s, m as nat) == seq(|s|, i requires 0 <= i < |s| => EscChar(s[i]));
    return a[..n + 1];
  }

  /** A fresh array of size holding a's first n characters, copied by a loop (an initializer lambda runs per element
      with a boxed index on most backends). */
  method Grown(a: array<char>, n: uint32, size: nat) returns (b: array<char>)
    requires n as nat <= a.Length <= size
    ensures fresh(b) && b.Length == size && b[..n] == a[..n]
  {
    b := new char[size];
    var k: uint32 := 0;
    while k < n
      invariant k <= n && b[..k] == a[..k]
    {
      b[k] := a[k];
      k := k + 1;
    }
  }

  /** Proof helper for Quote: the escapes of the first i characters of s. */
  ghost function Escapes(s: string, i: nat): seq<string>
    requires i <= |s|
  {
    seq(i, k requires 0 <= k < i => EscChar(s[k]))
  }

  /** Proof helper for Quote: one more character appends its escape. */
  lemma EscapesSnoc(s: string, i: nat)
    requires i < |s|
    ensures Concat(Escapes(s, i + 1)) == Concat(Escapes(s, i)) + EscChar(s[i])
  {
    assert Escapes(s, i + 1)[..i] == Escapes(s, i);
  }

  /** The value of the digit string raw from index i on, accumulating into acc. */
  function IntValue(raw: string, i: nat, acc: nat): nat
    requires i <= |raw| && forall k :: 0 <= k < |raw| ==> IsDigit(raw[k])
    decreases |raw| - i
  {
    if i == |raw| then acc else assert IsDigit(raw[i]); IntValue(raw, i + 1, acc * 10 + (raw[i] as int - '0' as int))
  }

  /** 2^53, the first integer Serialize refuses. */
  const MaxSafeInteger: nat := 0x20_0000_0000_0000 // 2^53

  /** Holds for the number texts Serialize accepts: a non-negative integer below 2^53, digits without a leading
      zero. */
  predicate IsCanonicalInt(raw: string) {
    0 < |raw| <= 16 && (forall k :: 0 <= k < |raw| ==> IsDigit(raw[k])) && (raw[0] != '0' || |raw| == 1) && IntValue(raw, 0, 0) < MaxSafeInteger
  }

  // --- The serializer --------------------------------------------------------

  /** The RFC 8785 canonical text of v: members sorted by Less, no whitespace, minimal escapes; None when any
      number is not IsCanonicalInt (floats are out of scope). Compiled through Emit: the pieces of the text,
      one per token and per string, gathered once and joined by one Concat, proved equal to the recursive
      form. */
  function Serialize(v: Value): Option<string>
    decreases v
  {
    match v
    case JNull => Some("null")
    case JBool(x) => Some(if x then "true" else "false")
    case JNumber(raw) => if IsCanonicalInt(raw) then Some(raw) else None
    case JString(s) => Some(Quote(s))
    case JArray(items) =>
      var parts := seq(|items|, i requires 0 <= i < |items| => Serialize(items[i]));
      if forall i :: 0 <= i < |parts| ==> parts[i].Some?
      then Some("[" + Join(seq(|parts|, i requires 0 <= i < |parts| => parts[i].value), ",") + "]")
      else None
    case JObject(ms) =>
      var parts := seq(|ms|, i requires 0 <= i < |ms| => Serialize(ms[i].1));
      if forall i :: 0 <= i < |parts| ==> parts[i].Some?
      then
        var sorted := Sort(seq(|ms|, i requires 0 <= i < |ms| => (ms[i].0, parts[i].value)));
        Some("{" + Join(seq(|sorted|, i requires 0 <= i < |sorted| => Quote(sorted[i].0) + ":" + sorted[i].1), ",") + "}")
      else None
  }
  by method {
    var ok, parts := Emit(v);
    if !ok { return None; }
    return Some(Concat(parts));
  }

  /** The pieces of Serialize(v): ok when it is Some, and then Concat(parts) is its text. */
  method {:isolate_assertions} Emit(v: Value) returns (ok: bool, parts: seq<string>)
    ensures ok == Serialize(v).Some?
    ensures ok ==> Concat(parts) == Serialize(v).value
    decreases v
  {
    hide *;
    match v
    case JNull => ok, parts := true, ["null"]; ConcatOne("null"); reveal Serialize;
    case JBool(x) => ok, parts := true, [if x then "true" else "false"]; ConcatOne(parts[0]); reveal Serialize;
    case JNumber(raw) => ok, parts := IsCanonicalInt(raw), [raw]; ConcatOne(raw); reveal Serialize;
    case JString(s) => ok, parts := true, [Quote(s)]; ConcatOne(Quote(s)); reveal Serialize;
    case JArray(items) =>
      parts := ["["];
      ConcatOne("["); JoinNil(",");
      var i := 0;
      while i < |items|
        invariant i <= |items| && forall k :: 0 <= k < i ==> Serialize(items[k]).Some?
        invariant Concat(parts) == "[" + Join(Texts(items, i), ",")
      {
        var okI, sub := Emit(items[i]);
        if !okI { ok, parts := false, []; ArrayNone(items, i); return; }
        var sep: seq<string> := if i == 0 then [] else [","];
        ghost var x := Serialize(items[i]).value;
        ConcatAppend(parts, sep); ConcatAppend(parts + sep, sub); ConcatNil(); ConcatOne(",");
        JoinSnoc(Texts(items, i), ",", x);
        TextsSnoc(items, i);
        parts := parts + sep + sub;
        i := i + 1;
      }
      ConcatAppend(parts, ["]"]); ConcatOne("]");
      parts := parts + ["]"];
      ok := true;
      ArraySome(items);
    case JObject(ms) =>
      var subs: seq<(string, seq<string>)> := [];
      var i := 0;
      while i < |ms|
        invariant i <= |ms| && |subs| == i && forall k :: 0 <= k < i ==> Serialize(ms[k].1).Some? && subs[k].0 == ms[k].0 && Concat(subs[k].1) == Serialize(ms[k].1).value
      {
        var okI, sub := Emit(ms[i].1);
        if !okI { ok, parts := false, []; ObjectNone(ms, i); return; }
        subs := subs + [(ms[i].0, sub)];
        i := i + 1;
      }
      var sorted := Sort(subs);
      ghost var st := Map(sorted, Concat);
      assert MemberTexts(ms) == Map(subs, Concat);
      SortMap(subs, Concat);
      parts := ["{"];
      ConcatOne("{"); JoinNil(",");
      i := 0;
      while i < |sorted|
        invariant i <= |sorted| && Concat(parts) == "{" + Join(Entries(st, i), ",")
      {
        var sep: seq<string> := if i == 0 then [] else [","];
        var head := [Quote(sorted[i].0), ":"];
        ghost var x := Quote(st[i].0) + ":" + st[i].1;
        ConcatAppend(parts, sep); ConcatAppend(parts + sep, head); ConcatAppend(parts + sep + head, sorted[i].1); ConcatNil(); ConcatOne(",");
        assert Concat(head) == Quote(sorted[i].0) + ":" by { assert head == [Quote(sorted[i].0)] + [":"]; ConcatAppend([Quote(sorted[i].0)], [":"]); ConcatOne(":"); ConcatOne(Quote(sorted[i].0)); }
        JoinSnoc(Entries(st, i), ",", x);
        EntriesSnoc(st, i);
        parts := parts + sep + head + sorted[i].1;
        i := i + 1;
      }
      ConcatAppend(parts, ["}"]); ConcatOne("}");
      parts := parts + ["}"];
      ok := true;
      ObjectSome(ms);
  }

  /** Proof helper for Emit. */
  lemma ConcatNil()
    ensures Concat([]) == ""
  {}

  /** Proof helper for Emit. */
  lemma JoinNil(sep: string)
    ensures Join([], sep) == ""
  {}

  /** Proof helper for Emit: an item without a text makes the array None. */
  lemma ArrayNone(items: seq<Value>, i: nat)
    requires i < |items| && Serialize(items[i]).None?
    ensures Serialize(JArray(items)).None?
  {
    assert seq(|items|, k requires 0 <= k < |items| => Serialize(items[k]))[i].None?;
  }

  /** Proof helper for Emit: the array's text when every item has one. */
  lemma ArraySome(items: seq<Value>)
    requires forall k :: 0 <= k < |items| ==> Serialize(items[k]).Some?
    ensures Serialize(JArray(items)) == Some("[" + Join(Texts(items, |items|), ",") + "]")
  {
    var parts := seq(|items|, k requires 0 <= k < |items| => Serialize(items[k]));
    assert Texts(items, |items|) == seq(|parts|, i requires 0 <= i < |parts| => parts[i].value);
  }

  /** Proof helper for Emit: the members' names and texts, in input order. */
  ghost function MemberTexts(ms: seq<(string, Value)>): seq<(string, string)>
    requires forall k :: 0 <= k < |ms| ==> Serialize(ms[k].1).Some?
    ensures |MemberTexts(ms)| == |ms| && forall i :: 0 <= i < |ms| ==> MemberTexts(ms)[i] == (ms[i].0, Serialize(ms[i].1).value)
  {
    seq(|ms|, i requires 0 <= i < |ms| => (ms[i].0, Serialize(ms[i].1).value))
  }

  /** Proof helper for Emit: a member without a text makes the object None. */
  lemma ObjectNone(ms: seq<(string, Value)>, i: nat)
    requires i < |ms| && Serialize(ms[i].1).None?
    ensures Serialize(JObject(ms)).None?
  {
    assert seq(|ms|, k requires 0 <= k < |ms| => Serialize(ms[k].1))[i].None?;
  }

  /** Proof helper for Emit: the object's text when every member has one. */
  lemma ObjectSome(ms: seq<(string, Value)>)
    requires forall k :: 0 <= k < |ms| ==> Serialize(ms[k].1).Some?
    ensures var sorted := Sort(MemberTexts(ms)); Serialize(JObject(ms)) == Some("{" + Join(Entries(sorted, |sorted|), ",") + "}")
  {
    var parts := seq(|ms|, i requires 0 <= i < |ms| => Serialize(ms[i].1));
    assert MemberTexts(ms) == seq(|ms|, i requires 0 <= i < |ms| => (ms[i].0, parts[i].value));
    var sorted := Sort(MemberTexts(ms));
    assert Entries(sorted, |sorted|) == seq(|sorted|, i requires 0 <= i < |sorted| => Quote(sorted[i].0) + ":" + sorted[i].1);
  }

  /** Proof helper for Emit: one more item's text. */
  lemma TextsSnoc(items: seq<Value>, i: nat)
    requires i < |items| && forall k :: 0 <= k <= i ==> Serialize(items[k]).Some?
    ensures Texts(items, i + 1) == Texts(items, i) + [Serialize(items[i]).value]
  {}

  /** Proof helper for Emit: one more member's entry. */
  lemma EntriesSnoc(ms: seq<(string, string)>, i: nat)
    requires i < |ms|
    ensures Entries(ms, i + 1) == Entries(ms, i) + [Quote(ms[i].0) + ":" + ms[i].1]
  {}

  /** Proof helper for Emit: the texts of the first i items. */
  ghost function Texts(items: seq<Value>, i: nat): seq<string>
    requires i <= |items| && forall k :: 0 <= k < i ==> Serialize(items[k]).Some?
    ensures |Texts(items, i)| == i
  {
    seq(i, k requires 0 <= k < i => Serialize(items[k]).value)
  }

  /** Proof helper for Emit: the first i members as name:text. */
  ghost function Entries(ms: seq<(string, string)>, i: nat): seq<string>
    requires i <= |ms|
    ensures |Entries(ms, i)| == i
  {
    seq(i, k requires 0 <= k < i => Quote(ms[k].0) + ":" + ms[k].1)
  }

  /** Proof helper for Emit. */
  lemma ConcatOne(x: string)
    ensures Concat([x]) == x
  {
    assert [x][..0] == [];
  }

  /** Proof helper for Emit: Concat distributes over +. */
  lemma ConcatAppend(a: seq<string>, b: seq<string>)
    ensures Concat(a + b) == Concat(a) + Concat(b)
  {
    ConcatSplit(a + b, |a|);
    assert (a + b)[..|a|] == a && (a + b)[|a|..] == b;
  }

  /** Proof helper for Emit: one more part extends a Join by the separator and the part. */
  lemma JoinSnoc(ps: seq<string>, sep: string, x: string)
    ensures Join(ps + [x], sep) == Join(ps, sep) + (if |ps| == 0 then "" else sep) + x
  {
    var q := ps + [x];
    var parts := seq(|q|, i requires 0 <= i < |q| => if i == 0 then q[0] else sep + q[i]);
    assert parts[..|ps|] == seq(|ps|, i requires 0 <= i < |ps| => if i == 0 then ps[0] else sep + ps[i]);
    assert Concat(parts) == Concat(parts[..|ps|]) + parts[|ps|];
  }

  /** Proof helper for Emit: f applied to every member's value. */
  ghost function Map<T, U>(s: seq<(string, T)>, f: T -> U): seq<(string, U)>
    ensures |Map(s, f)| == |s| && forall i :: 0 <= i < |s| ==> Map(s, f)[i] == (s[i].0, f(s[i].1))
  {
    seq(|s|, i requires 0 <= i < |s| => (s[i].0, f(s[i].1)))
  }

  /** Proof helper for Emit: Insert compares names only, so it commutes with Map. */
  lemma InsertMap<T, U>(m: (string, T), s: seq<(string, T)>, f: T -> U)
    ensures Insert((m.0, f(m.1)), Map(s, f)) == Map(Insert(m, s), f)
    decreases |s|
  {
    if |s| == 0 || !Less(m.0, s[|s| - 1].0) {
      assert Map(s + [m], f) == Map(s, f) + [(m.0, f(m.1))];
    } else {
      InsertMap(m, s[..|s| - 1], f);
      assert Map(s, f)[..|s| - 1] == Map(s[..|s| - 1], f);
      assert Map(Insert(m, s[..|s| - 1]) + [s[|s| - 1]], f) == Map(Insert(m, s[..|s| - 1]), f) + [(s[|s| - 1].0, f(s[|s| - 1].1))];
    }
  }

  /** Proof helper for Emit: Sort compares names only, so it commutes with Map. */
  lemma SortMap<T, U>(s: seq<(string, T)>, f: T -> U)
    ensures Sort(Map(s, f)) == Map(Sort(s), f)
    decreases |s|
  {
    if |s| > 0 {
      SortMap(s[..|s| - 1], f);
      assert Map(s, f)[..|s| - 1] == Map(s[..|s| - 1], f);
      InsertMap(s[|s| - 1], Sort(s[..|s| - 1]), f);
    }
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only).

  /** Proof helper for LessAsymmetric. */
  lemma CharLessAsymmetric(a: char, b: char)
    ensures CharLess(a, b) ==> !CharLess(b, a)
  {}

  /** Proof helper for LessAsymmetric. */
  lemma LessFromAsymmetric(a: string, b: string, i: nat)
    requires i <= |a| && i <= |b|
    ensures LessFrom(a, b, i) ==> !LessFrom(b, a, i)
    decreases |a| - i
  {
    if i < |a| && i < |b| && a[i] == b[i] { LessFromAsymmetric(a, b, i + 1); }
  }

  /** Less is asymmetric: a before b rules out b before a. */
  lemma LessAsymmetric(a: string, b: string)
    ensures Less(a, b) ==> !Less(b, a)
  {
    LessFromAsymmetric(a, b, 0);
  }

  /** Holds when no member sorts before its predecessor. */
  ghost predicate Sorted<T>(s: seq<(string, T)>) {
    forall i :: 0 <= i < |s| - 1 ==> !Less(s[i + 1].0, s[i].0)
  }

  /** Inserting into a sorted sequence keeps it sorted and adds exactly that member. */
  lemma InsertSorted<T>(m: (string, T), s: seq<(string, T)>)
    requires Sorted(s)
    ensures Sorted(Insert(m, s))
    ensures |Insert(m, s)| == |s| + 1
    ensures var r := Insert(m, s); r[|r| - 1] == m || (|s| > 0 && r[|r| - 1] == s[|s| - 1])
    ensures multiset(Insert(m, s)) == multiset(s) + multiset{m}
    decreases |s|
  {
    if |s| > 0 && Less(m.0, s[|s| - 1].0) {
      var front := s[..|s| - 1];
      assert Sorted(front);
      InsertSorted(m, front);
      var r := Insert(m, front);
      LessAsymmetric(m.0, s[|s| - 1].0);
      assert s == front + [s[|s| - 1]];
    }
  }

  /** Sort yields a sorted permutation of its input (stable: equal names keep their order). */
  lemma SortSorted<T>(ms: seq<(string, T)>)
    ensures Sorted(Sort(ms)) && multiset(Sort(ms)) == multiset(ms)
    decreases |ms|
  {
    if |ms| > 0 {
      SortSorted(ms[..|ms| - 1]);
      InsertSorted(ms[|ms| - 1], Sort(ms[..|ms| - 1]));
      assert ms == ms[..|ms| - 1] + [ms[|ms| - 1]];
    }
  }
}
