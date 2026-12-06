// The tests of the core (dafny test ehbp/tests.dfy). Nothing here is translated:
// the bundles are built from ehbp/events.dfy and ehbp/server.dfy, so the
// scripted handlers and the test vectors below stay out of every SDK.
include "server.dfy"
include "../shared/kit/tests.dfy"

module EHBPTests {
  import opened EHBP
  import opened EHBPEvents
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Kit.Bytes
  import opened Kit.Hex
  import opened Kit.Json
  import opened Kit.Hkdf
  import Std.Collections.Seq
  import KT = KitTests

  predicate Fails(r: Result<bytes, Fault>, code: Code) { r.Failure? && r.error.code == code }

  method {:test} ConfigRoundTrip() {
    var pk: bytes := seq(32, i => 7);
    var pkH: bytes := XWingPkM + XWingPkX;
    var cfg := MarshalConfig(pk);
    var cfgH := MarshalConfig(pkH);
    expect cfg.Success? && cfgH.Success? && |cfgH.value| == 1225;
    // An X25519 config alone is never selected; the hybrid is, in either order; parsing stops at an unknown KEM.
    expect Fails(ParseConfig(cfg.value), UnsupportedSuite);
    expect ParseConfig(cfgH.value) == Success(pkH) && ParseConfig(cfg.value + cfgH.value) == Success(pkH) && ParseConfig(cfgH.value + cfg.value) == Success(pkH);
    expect ParseConfig(cfgH.value + [0, 0, 0x10] + cfg.value[3..]) == Success(pkH);
    expect Fails(ParseConfig([0, 0, 0x10] + cfg.value[3..] + cfgH.value), UnsupportedSuite);
    expect Fails(ParseConfig(cfg.value[..10]), InvalidKeyConfig) && Fails(ParseConfig(cfgH.value[..1000]), InvalidKeyConfig);
    // A broken config anywhere rejects the whole body; a hybrid key that fails the ML-KEM check too.
    expect Fails(ParseConfig(cfg.value + cfgH.value[..1223] + [0, 3]), UnsupportedSuite);
    expect Fails(ParseConfig(MarshalConfig(seq(1216, i => 0xff)).value), InvalidKeyConfig);
    expect CheckPublicKey(pk) == Success(pk) && CheckPublicKey(pkH) == Success(pkH);
    expect Fails(CheckPublicKey(seq(1216, i => 0xff)), InvalidKeyConfig) && Fails(CheckPublicKey(seq(64, i => 1)), InvalidKeyConfig);
    expect ComputeNonce(seq(12, i => 0), 0x0102) == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2];
  }

  method {:test} HexAndMediaType() {
    expect DecodeHex("0aFF") == Some([10, 255]);
    expect DecodeHex("0x0a") == None && DecodeHex("abc") == None && DecodeHex("0 a") == None;
    expect EncodeHex([10, 255]) == "0aff";
    expect MediaType(" Application/OHTTP-Keys ; charset=x") == "application/ohttp-keys";
    expect OriginUrl(Origin("https", "example.com", 443)) == "https://example.com";
    expect OriginUrl(Origin("http", "127.0.0.1", 8080)) == "http://127.0.0.1:8080";
  }

  predicate RefusedWith(d: Disposition, code: Code) { d.Refuse? && d.code == code }

  method {:test} ClassifierPinsTheSpec() {
    var nonce := EncodeHex(seq(32, i => 1));
    var enc := true;
    expect Classify(false, Head(422, [("Content-Type", ProblemJsonMediaType)], false)).Passthrough?;
    expect RefusedWith(Classify(enc, Head(200, [], false)), MissingResponseNonce);
    expect Classify(enc, Head(502, [], false)).Passthrough?;
    expect Classify(enc, Head(422, [("content-type", "application/problem+json; charset=utf-8")], false)).NeedProblemBody?;
    expect RefusedWith(Classify(enc, Head(303, [(ResponseNonceHeader, nonce)], false)), UnexpectedRedirect);
    expect RefusedWith(Classify(enc, Head(200, [(ResponseNonceHeader, nonce)], true)), UnexpectedRedirect);
    expect RefusedWith(Classify(enc, Head(204, [(ResponseNonceHeader, "abcd")], false)), InvalidResponseNonce);
    expect RefusedWith(Classify(enc, Head(204, [(ResponseNonceHeader, nonce)], false)), FramingTruncated);
    expect RefusedWith(Classify(enc, Head(502, [(ResponseNonceHeader, "")], false)), InvalidResponseNonce);
    expect RefusedWith(Classify(enc, Head(200, [(ResponseNonceHeader, nonce), (ResponseNonceHeader, nonce)], false)), DuplicateResponseNonce);
    expect Classify(enc, Head(500, [(ResponseNonceHeader, nonce)], false)) == Decrypt(seq(32, i => 1), false);
    expect Classify(enc, Head(200, [(ResponseNonceHeader, nonce)], false)) == Decrypt(seq(32, i => 1), true);
    expect ClassifyProblem(false, true, Some(KeyConfigProblemType), None) == Refuse(KeyConfigMismatch, DefaultKeyConfigTitle);
    expect ClassifyProblem(true, true, Some(KeyConfigProblemType), None).Passthrough?;
    expect ClassifyDiscovery(Head(200, [("Content-Type", "APPLICATION/ohttp-keys;v=1")], false)).Success?;
    expect ClassifyDiscovery(Head(203, [("Content-Type", KeysMediaType)], false)).Failure?;
    var origin := Origin("https", "server.test", 443);
    expect ValidateRequest(origin, MakeOrigin("https", "SERVER.test", None, false), [("X-Custom", "1")]).Success?;
    expect ValidateRequest(origin, MakeOrigin("https", "server.test", Some(8443), false), []).Failure?;
    expect ValidateRequest(origin, MakeOrigin("https", "server.test", None, true), []).Failure?;
    expect ValidateRequest(origin, Success(origin), [("host", "evil")]).Failure?;
    expect DropFraming([("content-length", "1"), ("X", "y"), ("Transfer-Encoding", "chunked")]) == [("X", "y")];
  }

  // Ascii without the IsAscii obligation, for test literals.
  function A(s: string): bytes { seq(|s|, i requires 0 <= i < |s| => if s[i] as int < 0x80 then s[i] as int as uint8 else 0x3f) }

  method {:test} DeriveAndDecryptEntries() {
    var token := Token(Seq.Repeat(1, 32), Seq.Repeat(2, 32));
    var (s0, e) := DeriveStart(token, Seq.Repeat(3, 32));
    var (s, acts) := Step(s0, e);
    expect |acts| == 1 && acts[0].HmacSha256?;
    expect KeysOf(s).None?;
    var (s1, e2) := DecryptStart(token, 303, []);
    var (s2, acts2) := Step(s1, e2);
    expect |acts2| >= 1 && acts2[|acts2| - 1].Fail? && acts2[|acts2| - 1].code == UnexpectedRedirect;
  }

  method {:test} JsonStringsAreBoundedAndLinear() {
    // A 4,000-character member is kept to MaxJsonStringChars; the document still parses.
    var long := seq(4000, i => 'a');
    var doc := "{\"exportedSecret\":\"" + long + "\",\"requestEnc\":\"bb\"}";
    var t := ParseToken(doc);
    expect t.0.Some? && |t.0.value| == MaxJsonStringChars && t.1 == Some("bb");
    // Escapes inside a long run decode in place.
    var u := ParseToken("{\"exportedSecret\":\"x\\ny\",\"requestEnc\":\"\\u00e9\"}");
    expect u.0 == Some("x\ny") && u.1 == Some([0xe9 as char]);
  }

  // ---------------------------------------------------------------------------
  // Reference primitives: HMAC and X25519 in Dafny over the reference SHA-256
  // of shared/kit/tests.dfy (KitTests.Sha256), so the RFC 9180 vector can be driven
  // through HpkeStep here. The driver never uses them (the ports' native
  // primitives are the real ones), so they live with the tests and stay out
  // of every bundle.

  function XorPad(b: bytes, p: uint8): bytes { seq(|b|, i requires 0 <= i < |b| => ((b[i] as bv8) ^ (p as bv8)) as uint8) }

  opaque function HmacRef(key: bytes, data: bytes): bytes
  {
    var k := if |key| > 64 then KT.Sha256(key) else key;
    var kp := k + seq(64 - |k|, i => 0 as uint8);
    KT.Sha256(XorPad(kp, 0x5c) + KT.Sha256(XorPad(kp, 0x36) + data))
  }

  const P25519: int := 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed

  function Pow2(n: nat): int
    ensures Pow2(n) > 0
  {
    if n == 0 then 1 else 2 * Pow2(n - 1)
  }

  opaque function PowMod(b: int, e: nat): int
    decreases e
  {
    if e == 0 then 1 % P25519
    else if e % 2 == 0 then var h := PowMod(b, e / 2); (h * h) % P25519
    else (b * PowMod(b, e - 1)) % P25519
  }

  function LE(b: bytes): int
    ensures LE(b) >= 0
  {
    if |b| == 0 then 0 else b[0] as int + 256 * LE(b[1..])
  }

  function LEBytes(n: int, length: nat): bytes
    requires n >= 0
    ensures |LEBytes(n, length)| == length
  {
    seq(length, i requires 0 <= i < length => ((n / Pow2(8 * i)) % 256) as uint8)
  }

  function Clamp(k: bytes): bytes
    requires |k| == 32
  {
    [((k[0] as bv8) & 248) as uint8] + k[1 .. 31] + [(((k[31] as bv8) & 127) | 64) as uint8]
  }

  // RFC 7748 section 5, the Montgomery ladder from bit t down to bit 0.
  opaque function Ladder(k: int, x1: int, t: nat, x2: int, z2: int, x3: int, z3: int, swap: int): (int, int, int, int, int)
    requires k >= 0
    decreases t
  {
    var kt := (k / Pow2(t)) % 2;
    var sw := if swap != kt then 1 else 0;
    var (x2s, x3s) := if sw == 1 then (x3, x2) else (x2, x3);
    var (z2s, z3s) := if sw == 1 then (z3, z2) else (z2, z3);
    var a := (x2s + z2s) % P25519;
    var aa := (a * a) % P25519;
    var b := (x2s - z2s) % P25519;
    var bb := (b * b) % P25519;
    var e := (aa - bb) % P25519;
    var c := (x3s + z3s) % P25519;
    var d := (x3s - z3s) % P25519;
    var da := (d * a) % P25519;
    var cb := (c * b) % P25519;
    var nx3 := ((da + cb) * (da + cb)) % P25519;
    var nz3 := (x1 * (((da - cb) * (da - cb)) % P25519)) % P25519;
    var nx2 := (aa * bb) % P25519;
    var nz2 := (e * ((aa + 121665 * e) % P25519)) % P25519;
    if t == 0 then (nx2, nz2, nx3, nz3, kt) else Ladder(k, x1, t - 1, nx2, nz2, nx3, nz3, kt)
  }

  opaque function X25519Ref(scalar: bytes, point: bytes): bytes
    requires |scalar| == 32 && |point| == 32
  {
    var k := LE(Clamp(scalar));
    var u := LE(point) % Pow2(255);
    var (x2, z2, x3, z3, swap) := Ladder(k, u, 255, 1, 0, u, 1, 0);
    var (x, z) := if swap == 1 then (x3, z3) else (x2, z2);
    LEBytes((x * PowMod(z, P25519 - 2)) % P25519, 32)
  }

  method {:test} ReferencePrimitivesMatchKnownAnswers() {
    expect EncodeHex(KT.Sha256(A("abc"))) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    expect HmacRef(HmacKey, A("Hi There")) == HmacTag;
    expect |AliceSk| == 32 && |BobPk| == 32;
    expect X25519Ref(AliceSk, BasePoint) == AlicePk;
    expect X25519Ref(AliceSk, BobPk) == AliceBobShared;
    // RFC 5869 test case 1 through the HKDF job machine.
    var ikm: bytes := Seq.Repeat(0x0b, 22);
    var salt: bytes := Iota(13);
    var info: bytes := FromHex("f0f1f2f3f4f5f6f7f8f9");
    var prk := RunJob(Extract(salt, ikm));
    expect EncodeHex(prk) == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5";
    var okm := RunJob(Expand(prk, info, 42));
    expect EncodeHex(okm) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
    // The judge accepts the reference answers and names a wrong one.
    var results := [HmacResult(HmacTag), X25519Result(AlicePk), X25519Result(AliceBobShared), AeadSealResult(GcmCt),
      AeadOpenResult(true, A("ehbp")), AeadOpenResult(false, []), AeadOpenResult(false, []), RandomResult(Seq.Repeat(1, 32)), RandomResult(Seq.Repeat(2, 32)),
      Sha3Result(XWingSs), MlKemEncapsResult(Seq.Repeat(1, 32), Seq.Repeat(2, MlKemCtLength))];
    expect SelfCheckJudge(results) == [];
    expect SelfCheckJudge(results[8 := results[7]]) == ["RandomBytes: repeated output"];
    expect SelfCheckJudge(results[9 := Sha3Result(XWingSsM)]) == ["Sha3: X-Wing combiner vector"];
    expect SelfCheckJudge(results[10 := MlKemEncapsResult([], [])]) == ["MlKem768Encaps: lengths"];
  }

  // Drives a job with the reference HMAC until it outputs.
  method RunJob(job: Job) returns (out: bytes)
  {
    var j := job;
    out := [];
    for fuel := 0 to 256 {
      var a := JobAction(j);
      expect a.HmacSha256?;
      match JobStep(j, HmacRef(a.key, a.data)) {
        case Output(data) => return data;
        case Pending(next) => j := next;
        case JobFailed(_) => expect false;
      }
    }
  }

  // Performs crypto actions with the reference primitives; the AEAD is faked
  // as plaintext plus a 16-byte tag, since AES-GCM is native only.
  method RunHpke(start: (Hpke, Action), scalar: bytes) returns (ctx: Ctx, enc: bytes, shared: bytes)
  {
    ctx, enc, shared := RunHpkeWith(start, scalar, [], [], []);
  }

  // As RunHpke, with the native ML-KEM-768 and SHA3-256 results scripted from the X-Wing vector.
  method RunHpkeWith(start: (Hpke, Action), scalar: bytes, ssM: bytes, ctM: bytes, ss: bytes) returns (ctx: Ctx, enc: bytes, shared: bytes)
  {
    var o := HContinue(start.0, start.1);
    ctx, enc, shared := NoCtx, [], [];
    for fuel := 0 to 64 {
      match o {
        case HReady(c, e) => return c, e, shared;
        case HFailed(_, _) => expect false;
        case HContinue(h, a) =>
          if h.HSchedule? && h.stage == 2 { shared := h.shared; }
          var e: Event;
          if a.RandomBytes? { e := RandomResult(scalar); }
          else if a.X25519? { expect |a.scalar| == 32 && |a.point| == 32; e := X25519Result(X25519Ref(a.scalar, a.point)); }
          else if a.MlKem768Encaps? { e := MlKemEncapsResult(ssM, ctM); }
          else if a.Sha3? { e := Sha3Result(ss); }
          else { expect a.HmacSha256?; e := HmacResult(HmacRef(a.key, a.data)); }
          o := HpkeStep(h, e);
      }
    }
  }

  // RFC 9180 test vector: base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.
  method {:test} HpkeMatchesRfc9180Vector() {
    var info := FromHex("4f6465206f6e2061204772656369616e2055726e");
    var skEm := FromHex("179d4b53b6365c45b600c4163b61d95cbc2f4d9e36f1695558dce265ab8bab11");
    var pkRm := FromHex("430f4b9859665145a6b1ba274024487bd66f03a2dd577d7753c68d7d7d00c00c");
    var skRm := FromHex("497b4502664cfea5d5af0b39934dac72242a74f8480451e1aee7d6a53320333d");
    var ctx, enc, shared := RunHpke(SenderStart(pkRm, info), skEm);
    expect EncodeHex(enc) == "6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256";
    expect EncodeHex(shared) == "3101c54c3a4f87439eaac080699ed9bbcc726ffe44e860c0424ccb7e3e2ead7b";
    expect EncodeHex(ctx.key) == "f50b0609186798729ed0564b36ef2ef8044f1f9d05636874d1f46c819c7a669f";
    expect EncodeHex(ctx.baseNonce) == "151d9929e2449747889bc923";
    expect EncodeHex(ctx.exporterSecret) == "86017151bbff6a1940e8abae2ac9e0e7032e33df1eaaecc02ca6259b130d62df";
    // The first two seals use base_nonce XOR 0 and XOR 1 (the vector's nonces).
    var pt := FromHex("4265617574792069732074727574682c20747275746820626561757479");
    var s0 := SealAction(ctx, pt);
    expect s0.AeadSeal? && s0.key == ctx.key && EncodeHex(s0.nonce) == "151d9929e2449747889bc923" && s0.plaintext == pt;
    expect ctx.seqNo == 0;
    var s1 := SealAction(Bump(ctx), pt);
    expect s1.AeadSeal? && EncodeHex(s1.nonce) == "151d9929e2449747889bc922";
    var e0 := RunJob(ExportJob(ctx, [], 32));
    expect EncodeHex(e0) == "ded6cffafaea6b812cbf3e241e88332adbc077aca81512914213810ee291770a";
    var e1 := RunJob(ExportJob(ctx, FromHex("54657374436f6e74657874"), 32));
    expect EncodeHex(e1) == "7c5ded445732c14fe09727d29b4251c0fd38455fe8440571e687f0886aac94d2";
    // The recipient derives the same context from its private key and enc.
    var rctx, renc, rshared := RunHpke(RecipientStart(skRm, pkRm, enc, info), []);
    expect rctx == ctx && renc == enc && rshared == shared;
    var o0 := OpenAction(rctx, FromHex("e5d8"));
    expect o0.AeadOpen? && o0.key == ctx.key && EncodeHex(o0.nonce) == "151d9929e2449747889bc923";
    // A wrong-length primitive result fails the setup with HpkeSetupFailed.
    expect HpkeStep(HRandom(pkRm, info), RandomResult([1, 2, 3])) == HFailed(HpkeSetupFailed, "random bytes have the wrong length");
    expect HpkeStep(HRandom(pkRm, info), HmacResult([])) == HFailed(Transport, "unexpected event");
    expect ctx.kem == DhKemX25519;
  }

  /** ct_M of the X-Wing vector (ehbp/events.dfy holds the rest). */
  const XWingCtM: bytes := FromHex("b83aa828d4d62b9a83ceffe1d3d3bb1ef31264643c070c5798927e41fb07914a273f8f96e7826cd5375a283d7da885304c5de0516a0f0654243dc5b97f8bfeb831f68251219aabdd723bc6512041acbaef8af44265524942b902e68ffd23221cda70b1b55d776a92d1143ea3a0c475f63ee6890157c7116dae3f62bf72f60acd2bb8cc31ce2ba0de364f52b8ed38c79d719715963a5dd3842d8e8b43ab704e4759b5327bf027c63c8fa857c4908d5a8a7b88ac7f2be394d93c3706ddd4e698cc6ce370101f4d0213254238b4a2e8821b6e414a1cf20f6c1244b699046f5a01caa0a1a55516300b40d2048c77cc73afba79afeea9d2c0118bdf2adb8870dc328c5516cc45b1a2058141039e2c90a110a9e16b318dfb53bd49a126d6b73f215787517b8917cc01cabd107d06859854ee8b4f9861c226d3764c87339ab16c3667d2f49384e55456dd40414b70a6af841585f4c90c68725d57704ee8ee7ce6e2f9be582dbee985e038ffc346ebfb4e22158b6c84374a9ab4a44e1f91de5aac5197f89bc5e5442f51f9a5937b102ba3beaebf6e1c58380a4a5fedce4a4e5026f88f528f59ffd2db41752b3a3d90efabe463899b7d40870c530c8841e8712b733668ed033adbfafb2d49d37a44d4064e5863eb0af0a08d47b3cc888373bc05f7a33b841bc2587c57eb69554e8a3767b7506917b6b70498727f16eac1a36ec8d8cfaf751549f2277db277e8a55a9a5106b23a0206b4721fa9b3048552c5bd5b594d6e247f38c18c591aea7f56249c72ce7b117afcc3a8621582f9cf71787e183dee09367976e98409ad9217a497df888042384d7707a6b78f5f7fb8409e3b535175373461b776002d799cbad62860be70573ecbe13b246e0da7e93a52168e0fb6a9756b895ef7f0147a0dc81bfa644b088a9228160c0f9acf1379a2941cd28c06ebc80e44e17aa2f8177010afd78a97ce0868d1629ebb294c5151812c583daeb88685220f4da9118112e07041fcc24d5564a99fdbde28869fe0722387d7a9a4d16e1cc8555917e09944aa5ebaaaec2cf62693afad42a3f518fce67d273cc6c9fb5472b380e8573ec7de06a3ba2fd5f931d725b493026cb0acbd3fe62d00e4c790d965d7a03a3c0b4222ba8c2a9a16e2ac658f572ae0e746eafc4feba023576f08942278a041fb82a70a595d5bacbf297ce2029898a71e5c3b0d1c6228b485b1ade509b35fbca7eca97b2132e7cb6bc465375146b7dceac969308ac0c2ac89e7863eb8943015b24314cafb9c7c0e85fe543d56658c213632599efabfc1ec49dd8c88547bb2cc40c9d38cbd3099b4547840560531d0188cd1e9c23a0ebee0a03d5577d66b1d2bcb4baaf21cc7fef1e03806ca96299df0dfbc56e1b2b43e4fc20c37f834c4af62127e7dae86c3c25a2f696ac8b589dec71d595bfbe94b5ed4bc07d800b330796fda89edb77be0294136139354eb8cd37591578f9c600dd9be8ec6219fdd507adf3397ed4d68707b8d13b24ce4cd8fb22851bfe9d632407f31ed6f7cb1600d")

  /** sk_X of the X-Wing vector: the last 32 bytes of SHAKE256(seed, 96). */
  const XWingSkX: bytes := FromHex("cd3f2cce66ed130e5e73a0ebd454e15488885a2a1544252a20e0f58b6e8fc27b")

  /** ek_X of the X-Wing vector: the last 32 bytes of eseed. */
  const XWingEkX: bytes := FromHex("35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2")

  // draft-connolly-cfrg-xwing-kem appendix C, the first vector, through the machine: the sender's five steps in
  // the draft's order with the reference X25519 and the scripted native results, then the recipient from sk_X.
  method {:test} XWingMatchesDraftVector() {
    var pk := XWingPkM + XWingPkX;
    var info := Ascii(HpkeRequestInfo);
    expect |pk| == 1216 && KemOf(pk) == XWing && CheckPublicKey(pk) == Success(pk);
    expect |XWingEkX| == 32 && |XWingPkX| == 32 && |XWingCtX| == 32 && |XWingSkX| == 32 && |XWingSsX| == 32;
    expect X25519Ref(XWingEkX, BasePoint) == XWingCtX && X25519Ref(XWingEkX, XWingPkX) == XWingSsX && X25519Ref(XWingSkX, XWingCtX) == XWingSsX;
    var (h0, a0) := SenderStart(pk, info);
    expect a0 == RandomBytes(32);
    var o1 := HpkeStep(h0, RandomResult(XWingEkX));
    expect o1 == HContinue(HEnc(XWingEkX, pk, info), X25519(XWingEkX, BasePoint));
    var o2 := HpkeStep(o1.h, X25519Result(XWingCtX));
    expect o2 == HContinue(HDh(XWingCtX, pk, info), X25519(XWingEkX, XWingPkX));
    var o3 := HpkeStep(o2.h, X25519Result(XWingSsX));
    expect o3 == HContinue(HEncaps(XWingCtX, XWingSsX, pk, info), MlKem768Encaps(XWingPkM));
    var o4 := HpkeStep(o3.h, MlKemEncapsResult(XWingSsM, XWingCtM));
    expect o4 == HContinue(HCombine(XWingCtM + XWingCtX, pk, info), Sha3(XWingSsM + XWingSsX + XWingCtX + XWingPkX + XWingLabel));
    var o5 := HpkeStep(o4.h, Sha3Result(XWingSs));
    expect o5.HContinue? && o5.h.HSchedule? && o5.h.stage == 2 && o5.h.shared == XWingSs && o5.h.enc == XWingCtM + XWingCtX;
    // The whole setup, both sides, agrees on the context, which exports under the hybrid's suite_id.
    var ctx, enc, shared := RunHpkeWith(SenderStart(pk, info), XWingEkX, XWingSsM, XWingCtM, XWingSs);
    expect enc == XWingCtM + XWingCtX && |enc| == 1120 && shared == XWingSs && ctx.kem == XWing && ctx.seqNo == 0;
    var rctx, renc, rshared := RunHpkeWith(RecipientHybrid(XWingSsM, XWingSkX, pk, enc, info), [], [], [], XWingSs);
    expect rctx == ctx && renc == enc && rshared == XWingSs;
    expect ExportJob(ctx, [], 32) == LabeledExpand(HpkeSuiteId(XWing), ctx.exporterSecret, "sec", [], 32);
    // A wrong-length native result fails the setup; an X25519 key keeps the DHKEM path.
    expect HpkeStep(o3.h, MlKemEncapsResult(XWingSsM, [])) == HFailed(HpkeSetupFailed, "ML-KEM-768 encapsulation failed");
    expect HpkeStep(o4.h, Sha3Result([1])) == HFailed(HpkeSetupFailed, "SHA3-256 failed");
    expect HpkeStep(HDh(XWingCtX, XWingPkX, info), X25519Result(XWingSsX)).action.HmacSha256?;
  }

  method {:test} JsonParsesTheProtocolDocuments() {
    var (isObject, typeValue, title) := ParseProblem(A("{\"type\":\"x\",\"title\":5,\"TYPE\":\"y\"}"));
    expect isObject && typeValue == Some("x") && title == None;
    var (dup, typeDup, _) := ParseProblem(A(" {\"type\":\"first\", \"type\" : \"last\"} "));
    expect dup && typeDup == Some("last");
    var (arr, _, _) := ParseProblem(A("[1]"));
    expect !arr;
    var (bad, _, _) := ParseProblem(A("{bad"));
    expect !bad;
    var (nul, _, _) := ParseProblem(A("null"));
    expect !nul;
    var (trailing, _, _) := ParseProblem(A("{} x"));
    expect !trailing;
    var (nested, _, titleNested) := ParseProblem(A("{\"a\":[1,-2.5e+3,true,false,null,{\"b\":[]}],\"title\":\"t\"}"));
    expect nested && titleNested == Some("t");
    var (badNumber, _, _) := ParseProblem(A("{\"a\":01}"));
    expect !badNumber;
    var (trailingComma, _, _) := ParseProblem(A("{\"a\":1,}"));
    expect !trailingComma;
    var (esc, _, titleEsc) := ParseProblem(A("{\"title\":\"a\\\"b\\\\c\\n\\u0041\\ud83d\\ude00\\udc00\"}"));
    expect esc && titleEsc == Some("a\"b\\c\nA" + [0x1F600 as char, 0xFFFD as char]);
    var (utf8, _, titleUtf8) := ParseProblem(A("{\"title\":\"") + [0xC3, 0xA9, 0xFF] + A("\"}"));
    expect utf8 && titleUtf8 == Some([0xE9 as char, 0xFFFD as char]);
    var (control, _, _) := ParseProblem(A("{\"title\":\"a") + [0x01] + A("\"}"));
    expect !control;
    var deep := seq(65, i => '[') + seq(65, i => ']');
    expect ParseJson(deep) == None;
    expect ParseJson(seq(64, i => '[') + seq(64, i => ']')).Some?;
    var (over, _, _) := ParseProblem(A("{\"a\":") + A(deep) + A("}"));
    expect !over;
    expect FormatToken("aa", "b\"c") == "{\"exportedSecret\":\"aa\",\"requestEnc\":\"b\\\"c\"}";
    expect ParseToken(FormatToken("aa", "bb")) == (Some("aa"), Some("bb"));
    expect ParseToken("{\"exportedSecret\":1}") == (None, None);
    expect ParseToken("{\"exportedSecret\":\"a\",\"requestEnc\":[\"b\"]}") == (Some("a"), None);
  }

  // A scripted handler for the driver tests: crypto results come from fixed
  // bytes (the driver only checks lengths), the AEAD appends or strips a
  // 16-byte tag, BeginSession yields generation 1. I/O actions are logged for
  // the test to answer.
  method Pump(start: State, first: Event) returns (s: State, log: seq<Action>)
  {
    s := start;
    log := [];
    var e := first;
    for fuel := 0 to 64 {
      var (next, acts) := Step(s, e);
      s := next;
      log := log + acts;
      var pending: Option<Event> := None;
      for i := 0 to |acts| {
        var a := acts[i];
        if a.BeginSession? { pending := Some(SessionBegun(1)); }
        else if a.RandomBytes? { pending := Some(RandomResult(Seq.Repeat(7, a.length))); }
        else if a.X25519? { pending := Some(X25519Result(Seq.Repeat(8, 32))); }
        else if a.MlKem768Encaps? { pending := Some(MlKemEncapsResult(Seq.Repeat(10, 32), Seq.Repeat(11, MlKemCtLength))); }
        else if a.Sha3? { pending := Some(Sha3Result(Seq.Repeat(12, 32))); }
        else if a.HmacSha256? { pending := Some(HmacResult(Seq.Repeat(9, 32))); }
        else if a.AeadSeal? { pending := Some(AeadSealResult(a.plaintext + Seq.Repeat(0, 16))); }
        else if a.AeadOpen? { pending := Some(AeadOpenResult(true, a.ciphertext[.. |a.ciphertext| - AeadTagLength])); }
      }
      if pending.None? { return; }
      e := pending.value;
    }
  }


  const TestOrigin: Origin := Origin("https", "server.test", 443)
  const TestKey: bytes := Seq.Repeat(3, 32)
  const HybridKey: bytes := XWingPkM + XWingPkX
  const NonceHeader: (string, string) := (ResponseNonceHeader, EncodeHex(Seq.Repeat(1, 32)))

  function TestStart(headers: Headers, hasBody: bool): Event
  {
    Start("POST", "https://server.test/v1", "https", "server.test", 0, false, false, headers, hasBody)
  }

  method {:test} DecoderSplitsAtAnyBoundary() {
    // A frame, a zero-length frame, a frame: every split point yields the same frames.
    var wire: bytes := [0, 0, 0, 2, 0xAA, 0xBB, 0, 0, 0, 0, 0, 0, 0, 1, 0xCC];
    var want := [Framed(0, [0xAA, 0xBB]), Framed(1, [0xCC])];
    for k := 0 to |wire| + 1 {
      var (f1, d1, e1) := Push(Dec([], 0, false, true), wire[.. k]);
      expect e1.None?;
      var (f2, d2, e2) := Push(d1, wire[k ..]);
      expect e2.None? && f1 + f2 == want && Finish(d2).None?;
    }
    var (_, d3, _) := Push(Dec([], 0, false, true), wire[.. 5]);
    expect Finish(d3) == Some(FramingTruncated);
    var (_, _, e4) := Push(Dec([0x04, 0], 0, false, true), [0, 1]);
    expect e4 == Some(ChunkTooLarge);
  }

  method {:test} DriverHappyPath() {
    var s, log := Pump(Initial(TestOrigin, TestKey), TestStart([("Content-Length", "2"), ("X-A", "1")], true));
    expect log == [BeginSession, Read(RequestBody)];
    s, log := Pump(s, Chunk(RequestBody, A("hi"), true));
    expect |log| >= 6;
    // RandomBytes, X25519 x2, the key schedule, the export, then publish, send, seal, write, head.
    expect log[0] == RandomBytes(32) && log[1] == X25519(Seq.Repeat(7, 32), BasePoint) && log[2] == X25519(Seq.Repeat(7, 32), TestKey);
    var secret := Seq.Repeat(9, 32);
    var enc := Seq.Repeat(8, 32);
    expect log[|log| - 6] == PublishToken(1, secret, enc);
    expect log[|log| - 5] == Send("POST", "https://server.test/v1", [("X-A", "1"), (EncapsulatedKeyHeader, EncodeHex(enc))], true);
    expect log[|log| - 4].AeadSeal? && log[|log| - 4].plaintext == A("hi") && log[|log| - 4].nonce == ComputeNonce(Seq.Repeat(9, 12), 0);
    expect log[|log| - 3 ..] == FrameWrites(A("hi") + Seq.Repeat(0, 16), BodyEnd.Last) + [ReadHead];
    expect s.ctx.seqNo == 1 && s.published;
    // A 200 with a nonce: three HKDF steps then Done with framing headers dropped.
    s, log := Pump(s, ResponseHead(200, [NonceHeader, ("Content-Length", "99")], false));
    expect |log| == 4 && log[0] == HmacSha256(enc + Seq.Repeat(1, 32), secret);
    expect Seq.Last(log) == Done(200, [NonceHeader]);
    // The caller reads: two frames in one chunk are released together, the token after.
    s, log := Pump(s, CallerRead);
    expect log == [Read(ResponseBody)];
    var frame1 := Frame(A("ab") + Seq.Repeat(0, 16));
    var frame2 := Frame(A("cd") + Seq.Repeat(0, 16));
    s, log := Pump(s, Chunk(ResponseBody, frame1 + frame2, true));
    expect |log| == 4 && log[0].AeadOpen? && log[0].nonce == ComputeNonce(Seq.Repeat(9, 12), 0);
    expect log[1].AeadOpen? && log[1].nonce == ComputeNonce(Seq.Repeat(9, 12), 1);
    expect log[2..] == [EmitPlaintext(A("ab")), EmitPlaintext(A("cd"))];
    expect s.published;
    s, log := Pump(s, CallerRead);
    expect log == [ClearToken(1), Finished] && !s.published;
    s, log := Pump(s, CallerClose);
    expect log == [Close(ResponseBody)];
    // Under the hybrid key the setup adds the encapsulation and the combiner; the token carries the 1120-byte enc.
    s, log := Pump(Initial(TestOrigin, HybridKey), TestStart([], true));
    s, log := Pump(s, Chunk(RequestBody, A("hi"), true));
    var encH := Seq.Repeat(11, MlKemCtLength) + Seq.Repeat(8, 32);
    expect |log| >= 11;
    expect log[0] == RandomBytes(32) && log[1] == X25519(Seq.Repeat(7, 32), BasePoint) && log[2] == X25519(Seq.Repeat(7, 32), XWingPkX);
    expect log[3] == MlKem768Encaps(XWingPkM) && log[4] == Sha3(Seq.Repeat(10, 32) + Seq.Repeat(8, 32) + Seq.Repeat(8, 32) + XWingPkX + XWingLabel);
    expect log[|log| - 6] == PublishToken(1, secret, encH) && s.ctx.kem == XWing && s.token.requestEnc == encH;
    expect log[|log| - 5] == Send("POST", "https://server.test/v1", [(EncapsulatedKeyHeader, EncodeHex(encH))], true);
    s, log := Pump(s, ResponseHead(200, [NonceHeader], false));
    expect |log| == 4 && log[0] == HmacSha256(encH + Seq.Repeat(1, 32), secret) && Seq.Last(log) == Done(200, [NonceHeader]);
  }

  method {:test} DriverBodylessAndGuards() {
    // A reserved header is refused before any session work.
    var s, log := Pump(Initial(TestOrigin, TestKey), TestStart([("Host", "evil")], true));
    expect log == [Action.Fail(InvalidInput, "reserved request header cannot be set by callers: Host")];
    // A cross-origin URL likewise.
    s, log := Pump(Initial(TestOrigin, TestKey), Start("GET", "https://other.test/", "https", "other.test", 0, false, false, [], false));
    expect |log| == 1 && log[0].Fail? && log[0].code == InvalidInput;
    // No body: a plaintext exchange and no token to clear.
    s, log := Pump(Initial(TestOrigin, TestKey), TestStart([], false));
    expect log == [BeginSession, Send("POST", "https://server.test/v1", [], false), ReadHead];
    s, log := Pump(s, ResponseHead(201, [("X", "y")], false));
    expect log == [Action.Passthrough(201, [("X", "y")], [])];
    // An empty body is a plaintext exchange too, after the peek.
    s, log := Pump(Initial(TestOrigin, TestKey), TestStart([], true));
    s, log := Pump(s, Chunk(RequestBody, [], false));
    expect log == [Read(RequestBody)];
    s, log := Pump(s, Chunk(RequestBody, [], true));
    expect log == [Send("POST", "https://server.test/v1", [], false), ReadHead];
    // A body that never progresses is reported after MaxEmptyReads reads.
    s, log := Pump(Initial(TestOrigin, TestKey), TestStart([], true));
    var i := 0;
    while i < MaxEmptyReads - 1 {
      s, log := Pump(s, Chunk(RequestBody, [], false));
      i := i + 1;
      expect log == [Read(RequestBody)] && s.phase == Peeking(i);
    }
    s, log := Pump(s, Chunk(RequestBody, [], false));
    expect log == [Action.Fail(Transport, "request body made no progress")];
  }

  method {:test} SessionRulesPinTheSpec() {
    var t := Token(Seq.Repeat(1, 32), Seq.Repeat(2, 32));
    var st := SessionApply(NewSession, Begin);
    expect st == SessionStore(1, None);
    expect SessionApply(st, Publish(0, t)) == st;
    st := SessionApply(st, Publish(1, t));
    expect st.token == Some(t);
    expect SessionApply(st, Clear(2)) == st;
    expect SessionApply(st, Clear(1)) == SessionStore(1, None);
    expect SessionApply(st, Begin) == SessionStore(2, None);
  }

  method EncryptedExchange() returns (s: State)
  {
    var log;
    s, log := Pump(Initial(TestOrigin, TestKey), TestStart([], true));
    s, log := Pump(s, Chunk(RequestBody, A("hi"), true));
    expect |log| > 1 && log[|log| - 2].Write? && log[|log| - 2].end.Last? && Seq.Last(log) == ReadHead;
  }

  method {:test} DriverFailurePaths() {
    // Redirect: refused, closed, token cleared.
    var s := EncryptedExchange();
    var log;
    s, log := Pump(s, ResponseHead(302, [("Location", "/x")], false));
    expect log == [Close(ResponseBody), ClearToken(1), Action.Fail(UnexpectedRedirect, "redirect in response to an encrypted request")];
    // fetch's `redirect: 'manual'` in a browser reports an opaque redirect as status 0.
    s := EncryptedExchange();
    s, log := Pump(s, ResponseHead(0, [], true));
    expect log == [Close(ResponseBody), ClearToken(1), Action.Fail(UnexpectedRedirect, "redirect in response to an encrypted request")];
    // 502 without a nonce: pass-through consumes the token.
    s := EncryptedExchange();
    s, log := Pump(s, ResponseHead(502, [], false));
    expect log == [ClearToken(1), Action.Passthrough(502, [], [])];
    // 422 problem document: read, parsed here, refused as a key-config mismatch.
    s := EncryptedExchange();
    s, log := Pump(s, ResponseHead(422, [("Content-Type", "application/problem+json; charset=utf-8")], false));
    expect log == [Read(ResponseBody)];
    s, log := Pump(s, Chunk(ResponseBody, A("{\"type\":\"urn:ietf:params:ehbp:error:key-config\",\"title\":\"rotated\"}"), true));
    expect log == [Close(ResponseBody), ClearToken(1), Action.Fail(KeyConfigMismatch, "rotated")];
    // A different problem passes through with the bytes already read as prefix.
    s := EncryptedExchange();
    s, log := Pump(s, ResponseHead(422, [("Content-Type", "application/problem+json")], false));
    s, log := Pump(s, Chunk(ResponseBody, A("{\"type\":\"other\"}"), false));
    expect log == [Read(ResponseBody)];
    s, log := Pump(s, Chunk(ResponseBody, [], true));
    expect log == [ClearToken(1), Action.Passthrough(422, [("Content-Type", "application/problem+json")], A("{\"type\":\"other\"}"))];
    // A transport failure on the head.
    s := EncryptedExchange();
    s, log := Pump(s, StreamFailed(ResponseBody));
    expect log == [ClearToken(1), Action.Fail(Transport, "failed to make request")];
    // Inside the body: a tampered frame releases nothing and clears the token.
    s := EncryptedExchange();
    s, log := Pump(s, ResponseHead(200, [NonceHeader], false));
    s, log := Pump(s, CallerRead);
    var r1 := Step(s, Chunk(ResponseBody, Frame(Seq.Repeat(5, 20)), false));
    expect |r1.1| == 1 && r1.1[0].AeadOpen?;
    var r2 := Step(r1.0, AeadOpenResult(false, []));
    expect r2.1 == [ClearToken(1), Action.Fail(AeadDecryptFailed, "frame failed to authenticate")];
    // A partial length prefix at EOF is truncated framing; so is a transport failure.
    s := EncryptedExchange();
    s, log := Pump(s, ResponseHead(200, [NonceHeader], false));
    s, log := Pump(s, CallerRead);
    s, log := Pump(s, Chunk(ResponseBody, [0, 0, 0], true));
    expect log == [ClearToken(1), Action.Fail(FramingTruncated, "truncated response frame")];
    s := EncryptedExchange();
    s, log := Pump(s, ResponseHead(200, [NonceHeader], false));
    s, log := Pump(s, CallerRead);
    s, log := Pump(s, StreamFailed(ResponseBody));
    expect log == [ClearToken(1), Action.Fail(FramingTruncated, "response body failed")];
    // A 200 with no frame at all is truncated; a 500 with none is fine.
    s := EncryptedExchange();
    s, log := Pump(s, ResponseHead(200, [NonceHeader], false));
    s, log := Pump(s, CallerRead);
    s, log := Pump(s, Chunk(ResponseBody, [], true));
    expect log == [ClearToken(1), Action.Fail(FramingTruncated, "truncated response frame")];
    s := EncryptedExchange();
    s, log := Pump(s, ResponseHead(500, [NonceHeader], false));
    s, log := Pump(s, CallerRead);
    s, log := Pump(s, Chunk(ResponseBody, [], true));
    expect log == [ClearToken(1), Finished];
    // A frame shorter than the tag is an authentication failure before any AEAD call.
    s := EncryptedExchange();
    s, log := Pump(s, ResponseHead(200, [NonceHeader], false));
    s, log := Pump(s, CallerRead);
    s, log := Pump(s, Chunk(ResponseBody, Frame([1, 2, 3]), true));
    expect log == [ClearToken(1), Action.Fail(AeadDecryptFailed, "frame shorter than the AEAD tag")];
    // Closing early clears the token; the upload lane keeps going independently.
    s := EncryptedExchange();
    s, log := Pump(s, ResponseHead(200, [NonceHeader], false));
    s, log := Pump(s, CallerClose);
    expect log == [ClearToken(1), Close(ResponseBody)] && !s.published;
    s, log := Pump(s, CallerClose);
    expect log == [Close(ResponseBody)];
    // An unexpected event is a Transport failure, never an unhandled case.
    s, log := Pump(Initial(TestOrigin, TestKey), StreamFailed(ResponseBody));
    expect log == [Action.Fail(Transport, "unexpected event")];
    s := EncryptedExchange();
    s, log := Pump(s, HmacResult([]));
    expect log == [ClearToken(1), Action.Fail(Transport, "unexpected event")];
  }

  method {:test} LowOrderPointRefused() {
    // An all-zero X25519 output (a low-order point, RFC 9180 section 7.1.1) fails the setup in the core, whatever
    // the native library returned it for; nothing was published, so nothing is cleared.
    var s, log := Pump(Initial(TestOrigin, TestKey), TestStart([], true));
    var r := Step(s, Chunk(RequestBody, A("hi"), true));
    r := Step(r.0, RandomResult(Seq.Repeat(7, 32)));
    expect r.1 == [X25519(Seq.Repeat(7, 32), BasePoint)];
    r := Step(r.0, X25519Result(Seq.Repeat(0, 32)));
    expect r.1 == [Action.Fail(HpkeSetupFailed, "X25519 failed")] && r.0.phase.Ended?;
  }

  method {:test} DriverUploadLaneAndDiscovery() {
    var s, log := Pump(Initial(TestOrigin, TestKey), TestStart([], true));
    // A first chunk larger than a frame is sealed in RequestFrameBytes pieces, then the body is read on.
    var big := Seq.Repeat(4, RequestFrameBytes as nat + 1);
    s, log := Pump(s, Chunk(RequestBody, big, false));
    expect |log| >= 7 && log[|log| - 7].AeadSeal? && |log[|log| - 7].plaintext| == RequestFrameBytes as nat;
    expect log[|log| - 6 .. |log| - 4] == FrameWrites(big[.. RequestFrameBytes as nat] + Seq.Repeat(0, 16), More);
    expect log[|log| - 4].AeadSeal? && log[|log| - 4].plaintext == [4];
    expect log[|log| - 3 .. |log| - 1] == FrameWrites([4] + Seq.Repeat(0, 16), More);
    expect Seq.Last(log) == Read(RequestBody) && s.ctx.seqNo == 2;
    // The response head may arrive while the upload continues.
    s, log := Pump(s, ResponseHead(502, [], false));
    expect log == [ClearToken(1), Action.Passthrough(502, [], [])];
    s, log := Pump(s, Chunk(RequestBody, [], true));
    expect log == [Write([], BodyEnd.Last), ReadHead];
    // A body failure after commitment aborts the upload only.
    s, log := Pump(Initial(TestOrigin, TestKey), TestStart([], true));
    s, log := Pump(s, Chunk(RequestBody, A("x"), false));
    s, log := Pump(s, StreamFailed(RequestBody));
    expect log == [Write([], Aborted(Transport)), ReadHead] && s.published;
    // Discovery: GET the keys path, accept 200 + media type, select the hybrid config after the X25519 one.
    var cfgH := MarshalConfig(HybridKey);
    expect cfgH.Success?;
    var cfg := MarshalConfig(TestKey).value + cfgH.value;
    s, log := Pump(Initial(TestOrigin, []), DiscoverStart);
    expect log == [Send("GET", "https://server.test/.well-known/hpke-keys", [], false), ReadHead];
    s, log := Pump(s, ResponseHead(200, [("Content-Type", "application/ohttp-keys")], false));
    expect log == [Read(ResponseBody)];
    s, log := Pump(s, Chunk(ResponseBody, cfg[.. 10], false));
    expect log == [Read(ResponseBody)];
    s, log := Pump(s, Chunk(ResponseBody, cfg[10 ..] + [0, 0, 0x10, 0], true));
    expect log == [Close(ResponseBody), Discovered(HybridKey)];
    s, log := Pump(Initial(TestOrigin, []), DiscoverStart);
    s, log := Pump(s, ResponseHead(200, [("Content-Type", "application/ohttp-keys")], false));
    s, log := Pump(s, Chunk(ResponseBody, MarshalConfig(TestKey).value, true));
    expect log == [Close(ResponseBody), Action.Fail(UnsupportedSuite, "no MLKEM768-X25519 key config")];
    s, log := Pump(Initial(TestOrigin, []), DiscoverStart);
    s, log := Pump(s, ResponseHead(203, [("Content-Type", "application/ohttp-keys")], false));
    expect log == [Close(ResponseBody), Action.Fail(InvalidKeyConfig, "discovery returned a non-200 status")];
    s, log := Pump(Initial(TestOrigin, []), DiscoverStart);
    s, log := Pump(s, ResponseHead(200, [("Content-Type", "text/plain")], false));
    expect log == [Close(ResponseBody), Action.Fail(InvalidKeyConfig, "discovery returned the wrong media type")];
  }
}

// A scripted handler as EHBPTests.Pump, for the server driver.
module EHBPServerTests {
  import opened EHBP
  import EV = EHBPEvents
  import opened EHBPServer
  import T = EHBPTests
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Kit.Bytes
  import opened Kit.Hex
  import Std.Collections.Seq

  method SPump(start: SState, first: SEvent) returns (s: SState, log: seq<SAction>)
    requires Inv(start)
    ensures Inv(s)
  {
    s := start;
    log := [];
    var e := first;
    for fuel := 0 to 64
      invariant Inv(s)
    {
      var (next, acts) := ServerStep(s, e);
      s := next;
      log := log + acts;
      var pending: Option<SEvent> := None;
      for i := 0 to |acts| {
        var a := acts[i];
        if a.RandomBytes? { pending := Some(RandomResult(Seq.Repeat(7, a.length))); }
        else if a.X25519? { pending := Some(X25519Result(Seq.Repeat(8, 32))); }
        else if a.MlKem768Decaps? { pending := Some(MlKemDecapsResult(Seq.Repeat(10, 32))); }
        else if a.Sha3? { pending := Some(Sha3Result(Seq.Repeat(12, 32))); }
        else if a.HmacSha256? { pending := Some(HmacResult(Seq.Repeat(9, 32))); }
        else if a.AeadSeal? { pending := Some(AeadSealResult(a.plaintext + Seq.Repeat(0, 16))); }
        else if a.AeadOpen? && |a.ciphertext| >= AeadTagLength { pending := Some(AeadOpenResult(true, a.ciphertext[.. |a.ciphertext| - AeadTagLength])); }
      }
      if pending.None? { return; }
      e := pending.value;
    }
  }


  const Sk: bytes := Seq.Repeat(3, 32)
  const Pk: bytes := Seq.Repeat(4, 32)
  const SkH: bytes := Seq.Repeat(5, 64) + Seq.Repeat(6, 32)
  const PkH: bytes := EV.XWingPkM + EV.XWingPkX
  const Keys: seq<KeyPair> := [KeyPair(Sk, Pk), KeyPair(SkH, PkH)]
  const Enc: bytes := Seq.Repeat(2, 32)
  const EncH: bytes := Seq.Repeat(2, 1088) + Seq.Repeat(1, 32)
  const KeyHeader: Headers := [(EncapsulatedKeyHeader, EncodeHex(Enc))]
  const TestNonce: bytes := Seq.Repeat(7, 32)
  const TestKeys: Headers := [(ResponseNonceHeader, EncodeHex(TestNonce)), ("Transfer-Encoding", "chunked")]
  const Tag: bytes := Seq.Repeat(0, 16)

  // Decapsulated and waiting for the first chunk.
  method Decapped() returns (s: SState)
    ensures Inv(s)
  {
    var log;
    s, log := SPump(ServerInitial(Keys), RequestStart(KeyHeader, true));
    expect |log| > 0 && log[0] == X25519(Sk, Enc) && Seq.Last(log) == Read(EV.RequestBody) && s.phase == Peek(Reading(0));
  }

  // Through to Dispatch, with "hi" released and the body not yet at eof.
  method Dispatched() returns (s: SState)
    ensures Inv(s)
  {
    s := Decapped();
    var log;
    s, log := SPump(s, Chunk(Frame(T.A("hi") + Tag), false));
    expect |log| > 3 && log[0] == AeadOpen(Seq.Repeat(9, 32), ComputeNonce(Seq.Repeat(9, 12), 0), T.A("hi") + Tag);
    expect log[1] == EmitPlaintext(T.A("hi")) && log[2].HmacSha256? && Seq.Last(log) == Dispatch;
    expect s.phase.Running? && s.phase.req == Waiting && !s.phase.resp.started && s.payload;
  }

  method {:test} ServerHappyPath() {
    var s := Dispatched();
    var log;
    s, log := SPump(s, HandlerRead);
    expect log == [Read(EV.RequestBody)];
    // Two frames in one chunk are released one by one, then the body ends.
    s, log := SPump(s, Chunk(Frame(T.A("ab") + Tag) + Frame(T.A("cd") + Tag), true));
    expect |log| == 5 && log[1] == EmitPlaintext(T.A("ab")) && log[3] == EmitPlaintext(T.A("cd")) && log[4] == Close(EV.RequestBody);
    expect log[2].AeadOpen? && log[2].nonce == ComputeNonce(Seq.Repeat(9, 12), 2);
    s, log := SPump(s, HandlerRead);
    expect log == [Close(EV.RequestBody)];
    // The first write starts the response with the nonce and seals one frame.
    s, log := SPump(s, HandlerChunk(T.A("ok")));
    expect log == [StartResponse(200, TestKeys), AeadSeal(Seq.Repeat(9, 32), ComputeNonce(Seq.Repeat(9, 12), 0), T.A("ok")), Write(Frame(T.A("ok") + Tag), EV.More)];
    s, log := SPump(s, HandlerChunk([]));
    expect log == [];
    s, log := SPump(s, HandlerDone);
    expect log == [Close(EV.ResponseBody)] && s.phase.Ended?;
    // A write larger than a frame is sealed in RequestFrameBytes pieces.
    s := Dispatched();
    var big := Seq.Repeat(4, RequestFrameBytes as nat + 1);
    s, log := SPump(s, HandlerChunk(big));
    expect |log| == 5 && log[1].AeadSeal? && |log[1].plaintext| == RequestFrameBytes as nat && log[3].AeadSeal? && log[3].plaintext == [4];
    expect log[3].nonce == ComputeNonce(Seq.Repeat(9, 12), 1) && log[4] == Write(Frame([4] + Tag), EV.More);
  }

  method {:test} ServerRefusesBadKeys() {
    var s, log := SPump(ServerInitial(Keys), RequestStart([("X-A", "1")], true));
    expect log == [PassRequest];
    s, log := SPump(ServerInitial(Keys), RequestStart([("X-A", "1")], false));
    expect log == [PassRequest];
    var bad := [[("ehbp-encapsulated-key", "zz")], [(EncapsulatedKeyHeader, "abcd")], [(EncapsulatedKeyHeader, "")], KeyHeader + KeyHeader];
    for i := 0 to |bad| {
      s, log := SPump(ServerInitial(Keys), RequestStart(bad[i], true));
      expect |log| == 1 && log[0].Respond? && log[0].status == 400 && log[0].code == InvalidEncapsulatedKey;
      expect log[0].headers == TextHeaders && log[0].body == Text("failed to decrypt request\n");
    }
    s, log := SPump(ServerInitial(Keys), RequestStart(KeyHeader, false));
    expect |log| == 1 && log[0].Respond? && log[0].status == 400 && log[0].code == FramingTruncated;
  }

  method {:test} ServerPicksTheKeyByEncapsulatedLength() {
    // A 1120-byte key selects the hybrid pair: the native decapsulation of ct_M first, then X25519 on ct_X, the combiner, the schedule.
    var (s, acts) := ServerStep(ServerInitial(Keys), RequestStart([(EncapsulatedKeyHeader, EncodeHex(EncH))], true));
    expect acts == [MlKem768Decaps(Seq.Repeat(5, 64), Seq.Repeat(2, 1088))] && s.phase == DecapHybrid(Seq.Repeat(6, 32), PkH) && s.enc == EncH;
    var (s2, acts2) := ServerStep(s, MlKemDecapsResult(Seq.Repeat(10, 32)));
    expect acts2 == [X25519(Seq.Repeat(6, 32), Seq.Repeat(1, 32))] && s2.phase == Decap(EV.HDecaps(Seq.Repeat(10, 32), EncH, PkH, Ascii(HpkeRequestInfo)));
    var (s3, acts3) := ServerStep(s2, X25519Result(Seq.Repeat(8, 32)));
    expect acts3 == [Sha3(Seq.Repeat(10, 32) + Seq.Repeat(8, 32) + Seq.Repeat(1, 32) + EV.XWingPkX + EV.XWingLabel)];
    var log;
    s, log := SPump(s3, Sha3Result(Seq.Repeat(12, 32)));
    expect |log| > 0 && Seq.Last(log) == Read(EV.RequestBody) && s.phase == Peek(Reading(0)) && s.ctx.kem == XWing;
    // A failed decapsulation is the 422 of a stale key; a length that is neither KEM's is a 400.
    var (_, bad) := ServerStep(s.(phase := DecapHybrid(Seq.Repeat(6, 32), PkH)), MlKemDecapsResult([]));
    expect |bad| == 1 && bad[0].Respond? && bad[0].status == 422 && bad[0].code == HpkeSetupFailed;
    var (_, wrong) := ServerStep(ServerInitial(Keys), RequestStart([(EncapsulatedKeyHeader, EncodeHex(Seq.Repeat(2, 64)))], true));
    expect |wrong| == 1 && wrong[0].Respond? && wrong[0].status == 400 && wrong[0].code == InvalidEncapsulatedKey;
    // A server without the hybrid key refuses its length the same way.
    var (_, none) := ServerStep(ServerInitial([KeyPair(Sk, Pk)]), RequestStart([(EncapsulatedKeyHeader, EncodeHex(EncH))], true));
    expect |none| == 1 && none[0].Respond? && none[0].status == 400 && none[0].code == InvalidEncapsulatedKey;
  }

  method {:test} {:isolate_assertions} ServerDecapsulationFailureIs422() {
    var (s, acts) := ServerStep(ServerInitial(Keys), RequestStart(KeyHeader, true));
    expect acts == [X25519(Sk, Enc)];
    var (s2, acts2) := ServerStep(s, X25519Result([]));
    expect |acts2| == 1 && acts2[0].Respond? && acts2[0].status == 422 && acts2[0].code == HpkeSetupFailed;
    // An all-zero shared secret (a low-order client key) is the same 422.
    var (_, actsZ) := ServerStep(s, X25519Result(Seq.Repeat(0, 32)));
    expect |actsZ| == 1 && actsZ[0].Respond? && actsZ[0].status == 422 && actsZ[0].code == HpkeSetupFailed;
    expect acts2[0].headers == [("Content-Type", ProblemJsonMediaType)];
    expect acts2[0].body == Text("{\"type\":\"urn:ietf:params:ehbp:error:key-config\",\"title\":\"failed to decrypt request\"}\n");
    // The first frame failing to authenticate is the same recovery; a later one is a 400.
    s := Decapped();
    var (s3, acts3) := ServerStep(s, Chunk(Frame(Seq.Repeat(5, 20)), false));
    expect |acts3| == 1 && acts3[0].AeadOpen?;
    var (_, acts4) := ServerStep(s3, AeadOpenResult(false, []));
    expect |acts4| == 1 && acts4[0].Respond? && acts4[0].status == 422 && acts4[0].code == AeadDecryptFailed && acts4[0].body == Text("{\"type\":\"urn:ietf:params:ehbp:error:key-config\",\"title\":\"failed to decrypt request\"}\n");
    s := Decapped();
    var (s5, acts5) := ServerStep(s, Chunk(Frame(T.A("hi") + Tag) + Frame(Seq.Repeat(5, 20)), false));
    var (s6, acts6) := ServerStep(s5, AeadOpenResult(true, T.A("hi")));
    expect |acts6| == 2 && acts6[0] == EmitPlaintext(T.A("hi")) && acts6[1].AeadOpen?;
    var (s7, acts7) := ServerStep(s6, AeadOpenResult(false, []));
    // The plaintext before the bad frame reaches the handler; its next read fails; the answer is a 400.
    expect |acts7| == 1 && acts7[0].HmacSha256? && s7.phase.Exporting?;
    var log;
    s, log := SPump(s7, HmacResult(Seq.Repeat(9, 32)));
    expect |log| > 0 && Seq.Last(log) == Dispatch;
    s, log := SPump(s, HandlerRead);
    expect log == [SAction.Fail(AeadDecryptFailed, "frame failed to authenticate")];
    s, log := SPump(s, HandlerDone);
    expect |log| == 1 && log[0].Respond? && log[0].status == 400 && log[0].code == AeadDecryptFailed && log[0].body == Text("failed to read decrypted request body\n");
  }

  method {:test} ServerTruncatedRequests() {
    // A partial length prefix at eof, before any plaintext.
    var s := Decapped();
    var log;
    s, log := SPump(s, Chunk([0, 0, 0], true));
    expect |log| == 1 && log[0].Respond? && log[0].status == 400 && log[0].code == FramingTruncated;
    // Zero-length frames only.
    s := Decapped();
    s, log := SPump(s, Chunk([0, 0, 0, 0, 0, 0, 0, 0], true));
    expect |log| == 1 && log[0].Respond? && log[0].status == 400 && log[0].code == FramingTruncated && log[0].message == "encrypted request ended before any plaintext";
    // An empty frame that authenticates is not a payload either.
    s := Decapped();
    s, log := SPump(s, Chunk(Frame(Tag), true));
    expect |log| == 2 && log[0].AeadOpen? && log[1].Respond? && log[1].code == FramingTruncated;
    // A chunk without a complete frame is read on; a failed read is a truncation.
    s := Decapped();
    s, log := SPump(s, Chunk([0, 0], false));
    expect log == [Read(EV.RequestBody)];
    s, log := SPump(s, StreamFailed);
    expect |log| == 1 && log[0].Respond? && log[0].status == 400 && log[0].code == FramingTruncated;
    // An oversized length prefix is refused before any read of the frame.
    s := Decapped();
    s, log := SPump(s, Chunk([0xff, 0xff, 0xff, 0xff], false));
    expect |log| == 1 && log[0].Respond? && log[0].status == 400 && log[0].code == ChunkTooLarge;
    // After dispatch a truncation fails the handler's read; the started response is aborted.
    s := Dispatched();
    s, log := SPump(s, HandlerHead(201));
    expect log == [StartResponse(201, TestKeys)];
    s, log := SPump(s, HandlerRead);
    s, log := SPump(s, Chunk([0, 0, 0, 9], true));
    expect log == [SAction.Fail(FramingTruncated, "truncated request frame")];
    s, log := SPump(s, HandlerDone);
    expect log == [Write([], EV.Aborted(FramingTruncated))] && s.phase.Ended?;
    s, log := SPump(s, HandlerRead);
    expect log == [Close(EV.RequestBody)];
  }

  method {:test} ServerEmptyResponseCarriesAFrame() {
    var s := Dispatched();
    var log;
    s, log := SPump(s, HandlerDone);
    expect log == [StartResponse(200, TestKeys), AeadSeal(Seq.Repeat(9, 32), ComputeNonce(Seq.Repeat(9, 12), 0), []), Write(Frame(Tag), EV.More), Close(EV.ResponseBody)];
    // 204 is sent as 200; an informational status is forwarded and does not start the response.
    s := Dispatched();
    s, log := SPump(s, HandlerHead(103));
    expect log == [StartResponse(103, [])];
    s, log := SPump(s, HandlerHead(204));
    expect log == [StartResponse(200, TestKeys)];
    s, log := SPump(s, HandlerHead(500));
    expect log == [];
    s, log := SPump(s, HandlerDone);
    expect |log| == 3 && log[0].AeadSeal? && log[0].plaintext == [] && log[2] == Close(EV.ResponseBody);
    // 304 cannot carry a body: no frame.
    s := Dispatched();
    s, log := SPump(s, HandlerHead(304));
    s, log := SPump(s, HandlerDone);
    expect log == [Close(EV.ResponseBody)];
  }
}
