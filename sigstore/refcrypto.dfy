// The reference primitives of the Dafny tests, shared by sigstore/tests.dfy
// and verifier/tests.dfy: SHA-256, SHA-384 and ECDSA over P-256 and P-384 in
// affine coordinates over Dafny's integers. The ports' native primitives are
// the real ones; nothing here is translated.
include "core.dfy"

module SigstoreRefCrypto {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Kit.Bytes
  import Der = Kit.Der
  import opened Sigstore


  const K256: seq<bv32> := [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]
  const H256: seq<bv32> := [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

  function Rotr(x: bv32, n: nat): bv32 requires 0 < n < 32 { (x >> n) | (x << (32 - n)) }
  function Word(b: bytes, i: nat): bv32 requires i + 4 <= |b| { (U32(b, i) as int) as bv32 }
  function WordBytes(w: bv32): bytes { BE32((w as int) as uint32) }

  function Schedule256(w: seq<bv32>): seq<bv32>
    requires 16 <= |w| <= 64
    ensures |Schedule256(w)| == 64
    decreases 64 - |w|
  {
    if |w| == 64 then w
    else
      var s0 := Rotr(w[|w| - 15], 7) ^ Rotr(w[|w| - 15], 18) ^ (w[|w| - 15] >> 3);
      var s1 := Rotr(w[|w| - 2], 17) ^ Rotr(w[|w| - 2], 19) ^ (w[|w| - 2] >> 10);
      Schedule256(w + [w[|w| - 16] + s0 + w[|w| - 7] + s1])
  }

  opaque function Rounds256(w: seq<bv32>, t: nat, v: seq<bv32>): seq<bv32>
    requires |w| == 64 && t <= 64 && |v| == 8
    ensures |Rounds256(w, t, v)| == 8
    decreases 64 - t
  {
    if t == 64 then v
    else
      var a, b, c, d, e, f, g, h := v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7];
      var t1 := h + (Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25)) + ((e & f) ^ (!e & g)) + K256[t] + w[t];
      var t2 := (Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
      Rounds256(w, t + 1, [t1 + t2, a, b, c, d + t1, e, f, g])
  }

  opaque function {:isolate_assertions} Blocks256(p: bytes, i: nat, h: seq<bv32>): seq<bv32>
    requires i <= |p| && (|p| - i) % 64 == 0 && |h| == 8
    ensures |Blocks256(p, i, h)| == 8
    decreases |p| - i
  {
    if i == |p| then h
    else
      var block := p[i .. i + 64];
      assert |block| == 64;
      var w := Schedule256(seq(16, j requires 0 <= j < 16 => Word(block, 4 * j)));
      var v := Rounds256(w, 0, h);
      Blocks256(p, i + 64, seq(8, j requires 0 <= j < 8 => h[j] + v[j]))
  }

  opaque function Sha256Ref(msg: bytes): (digest: bytes)
    ensures |digest| == 32
  {
    var pad := (119 - |msg| % 64) % 64;
    var bits := |msg| * 8;
    var padded := msg + [0x80] + seq(pad, i => 0 as uint8) + BE32((bits / 0x1_0000_0000 % 0x1_0000_0000) as uint32) + BE32((bits % 0x1_0000_0000) as uint32);
    assert |padded| % 64 == 0;
    var h := Blocks256(padded, 0, H256);
    WordBytes(h[0]) + WordBytes(h[1]) + WordBytes(h[2]) + WordBytes(h[3]) + WordBytes(h[4]) + WordBytes(h[5]) + WordBytes(h[6]) + WordBytes(h[7])
  }

  const K512: seq<bv64> := [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817]
  const H384: seq<bv64> := [0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939, 0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4]

  function Rotr64(x: bv64, n: nat): bv64 requires 0 < n < 64 { (x >> n) | (x << (64 - n)) }
  function Word64(b: bytes, i: nat): bv64 requires i + 8 <= |b| { ((U32(b, i) as bv64) << 32) | (U32(b, i + 4) as bv64) }
  function Word64Bytes(w: bv64): bytes { BE32(((w as int) / 0x1_0000_0000) as uint32) + BE32(((w as int) % 0x1_0000_0000) as uint32) }

  function Schedule512(w: seq<bv64>): seq<bv64>
    requires 16 <= |w| <= 80
    ensures |Schedule512(w)| == 80
    decreases 80 - |w|
  {
    if |w| == 80 then w
    else
      var s0 := Rotr64(w[|w| - 15], 1) ^ Rotr64(w[|w| - 15], 8) ^ (w[|w| - 15] >> 7);
      var s1 := Rotr64(w[|w| - 2], 19) ^ Rotr64(w[|w| - 2], 61) ^ (w[|w| - 2] >> 6);
      Schedule512(w + [w[|w| - 16] + s0 + w[|w| - 7] + s1])
  }

  opaque function Rounds512(w: seq<bv64>, t: nat, v: seq<bv64>): seq<bv64>
    requires |w| == 80 && t <= 80 && |v| == 8
    ensures |Rounds512(w, t, v)| == 8
    decreases 80 - t
  {
    if t == 80 then v
    else
      var a, b, c, d, e, f, g, h := v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7];
      var t1 := h + (Rotr64(e, 14) ^ Rotr64(e, 18) ^ Rotr64(e, 41)) + ((e & f) ^ (!e & g)) + K512[t] + w[t];
      var t2 := (Rotr64(a, 28) ^ Rotr64(a, 34) ^ Rotr64(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
      Rounds512(w, t + 1, [t1 + t2, a, b, c, d + t1, e, f, g])
  }

  opaque function {:isolate_assertions} Blocks512(p: bytes, i: nat, h: seq<bv64>): seq<bv64>
    requires i <= |p| && (|p| - i) % 128 == 0 && |h| == 8
    ensures |Blocks512(p, i, h)| == 8
    decreases |p| - i
  {
    if i == |p| then h
    else
      var block := p[i .. i + 128];
      assert |block| == 128;
      var w := Schedule512(seq(16, j requires 0 <= j < 16 => Word64(block, 8 * j)));
      var v := Rounds512(w, 0, h);
      Blocks512(p, i + 128, seq(8, j requires 0 <= j < 8 => h[j] + v[j]))
  }

  opaque function Sha384Ref(msg: bytes): (digest: bytes)
    ensures |digest| == 48
  {
    var pad := (239 - |msg| % 128) % 128;
    var bits := |msg| * 8;
    var padded := msg + [0x80] + seq(pad, i => 0 as uint8) + seq(8, i => 0 as uint8) + BE32((bits / 0x1_0000_0000 % 0x1_0000_0000) as uint32) + BE32((bits % 0x1_0000_0000) as uint32);
    assert |padded| % 128 == 0;
    var h := Blocks512(padded, 0, H384);
    Word64Bytes(h[0]) + Word64Bytes(h[1]) + Word64Bytes(h[2]) + Word64Bytes(h[3]) + Word64Bytes(h[4]) + Word64Bytes(h[5])
  }

  // --- ECDSA over the NIST curves (y^2 = x^3 - 3x + b), affine ---------------

  datatype Curve = Curve(p: int, b: int, gx: int, gy: int, n: int)

  const P256C := Curve(P256Prime as int, P256B as int,
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296, 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551)
  const P384C := Curve(P384Prime as int, P384B as int,
    0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973)

  opaque function PowMod(b: int, e: nat, m: int): int
    requires m > 0
    decreases e
  {
    if e == 0 then 1 % m
    else if e % 2 == 0 then var h := PowMod(b, e / 2, m); (h * h) % m
    else (b * PowMod(b, e - 1, m)) % m
  }

  function Inv(x: int, m: int): int requires m > 2 { PowMod(x % m, m - 2, m) }

  datatype Pt = Inf | Pt(x: int, y: int)

  function Double(c: Curve, q: Pt): Pt
    requires c.p > 2
  {
    if q.Inf? || q.y % c.p == 0 then Inf
    else
      var l := ((3 * q.x * q.x - 3) * Inv(2 * q.y, c.p)) % c.p;
      var x := (l * l - 2 * q.x) % c.p;
      Pt(x, (l * (q.x - x) - q.y) % c.p)
  }

  function Add(c: Curve, q: Pt, r: Pt): Pt
    requires c.p > 2
  {
    if q.Inf? then r else if r.Inf? then q
    else if q.x % c.p == r.x % c.p then (if (q.y + r.y) % c.p == 0 then Inf else Double(c, q))
    else
      var l := ((r.y - q.y) * Inv(r.x - q.x, c.p)) % c.p;
      var x := (l * l - q.x - r.x) % c.p;
      Pt(x, (l * (q.x - x) - q.y) % c.p)
  }

  opaque function Mul(c: Curve, k: nat, q: Pt): Pt
    requires c.p > 2
    decreases k
  {
    if k == 0 then Inf else var h := Double(c, Mul(c, k / 2, q)); if k % 2 == 1 then Add(c, h, q) else h
  }

  function BitLen(n: nat): nat decreases n { if n == 0 then 0 else 1 + BitLen(n / 2) }

  // The leftmost min(bits of n, bits of the digest) bits of the digest, as an integer (SEC 1, 4.1.4).
  function HashInt(digest: bytes, n: nat): nat
  {
    var e := Der.BE(digest, 0, |digest|);
    var extra := if 8 * |digest| > BitLen(n) then 8 * |digest| - BitLen(n) else 0;
    e / Pow2(extra)
  }

  function Pow2(k: nat): nat ensures Pow2(k) > 0 { if k == 0 then 1 else 2 * Pow2(k - 1) }

  function EcdsaVerifyRef(c: Curve, point: bytes, digest: bytes, sig: bytes): bool
    requires c.p > 2 && c.n > 2
  {
    var w := if c == P256C then 32 else 48;
    if |point| != 1 + 2 * w then false
    else
      var qx, qy := Der.BE(point, 1, w), Der.BE(point, 1 + w, w);
      match Der.Open(sig) {
        case Failure(_) => false
        case Success(top) =>
          match Der.Children(sig, top) {
            case Failure(_) => false
            case Success(ks) =>
              if top.tag != Der.Sequence || |ks| != 2 then false
              else match (Der.IntegerBytes(sig, ks[0]), Der.IntegerBytes(sig, ks[1])) {
                case (Success(rb), Success(sb)) =>
                  if rb[0] >= 0x80 || sb[0] >= 0x80 then false
                  else
                    var r, s := Der.BE(rb, 0, |rb|), Der.BE(sb, 0, |sb|);
                    if r == 0 || s == 0 || r >= c.n || s >= c.n then false
                    else
                      var e := HashInt(digest, c.n);
                      var wi := Inv(s, c.n);
                      var u1, u2 := (e * wi) % c.n, (r * wi) % c.n;
                      var p := Add(c, Mul(c, u1, Pt(c.gx, c.gy)), Mul(c, u2, Pt(qx, qy)));
                      p.Pt? && p.x % c.n == r
                case _ => false
              }
          }
      }
  }

  function EcdsaRef(spki: bytes, digest: bytes, sig: bytes): bool
  {
    match ParseSpki(spki) {
      case Ok(k) => if k.kind == P256 then EcdsaVerifyRef(P256C, k.point, digest, sig) else if k.kind == P384 then EcdsaVerifyRef(P384C, k.point, digest, sig) else false
      case Err(_) => false
    }
  }
}
