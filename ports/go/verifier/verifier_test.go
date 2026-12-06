// The attestation verifier shim over the Dafny core: one accepting and one
// rejecting conformance fixture (conformance/vectors/verifier/golden.json; the
// whole family runs under the harness), the RSASSA-PSS binding against a vector
// made with cryptography (SHA-384, MGF1-SHA-384, salt 48, over "abc"), and the
// golden-happy bench (go test -bench . ./verifier).
package verifier

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/internal/native"
)

var vectors = filepath.Join("..", "..", "..", "conformance", "vectors", "verifier")

type fixture struct {
	ID     string `json:"id"`
	Inputs struct {
		DocumentJSON string `json:"document_json"`
		NonceHex     string `json:"nonce_hex"`
		Repo         string `json:"repo"`
		Now          int64  `json:"verification_time_unix"`
		Trust        map[string]json.RawMessage `json:"trust"`
	} `json:"inputs"`
	Expect struct {
		Outputs struct {
			CodeDigest         string                       `json:"code_digest"`
			CodeMeasurement    struct{ Registers []string } `json:"code_measurement"`
			EnclaveMeasurement struct{ Registers []string } `json:"enclave_measurement"`
			TLSKeyFP           string                       `json:"tls_public_key_fp"`
			HPKEKey            string                       `json:"hpke_public_key"`
		} `json:"outputs"`
	} `json:"expect"`
}

// anchor is an anchor of the fixture inlined: a {"ref"} names a file under trust/.
func anchor(tb testing.TB, raw json.RawMessage) json.RawMessage {
	var ref struct {
		Ref string `json:"ref"`
	}
	if json.Unmarshal(raw, &ref) != nil || ref.Ref == "" {
		return raw
	}
	out, err := os.ReadFile(filepath.Join(vectors, "trust", ref.Ref+".json"))
	if err != nil {
		tb.Fatal(err)
	}
	return out
}

// inputs is the fixture's inputs as the shim takes them: the trust anchors inlined (SPEC 3.9.2), the pin as the policy.
func inputs(tb testing.TB, id string) (fixture, []byte, []byte, []byte, []byte, int64) {
	tb.Helper()
	raw, err := os.ReadFile(filepath.Join(vectors, "golden.json"))
	if err != nil {
		tb.Fatal(err)
	}
	var fixtures []fixture
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		tb.Fatal(err)
	}
	for _, f := range fixtures {
		if f.ID != id {
			continue
		}
		in := f.Inputs
		trust := map[string]json.RawMessage{}
		for k, v := range in.Trust {
			var many []json.RawMessage
			if json.Unmarshal(v, &many) == nil {
				for i := range many {
					many[i] = anchor(tb, many[i])
				}
				v, _ = json.Marshal(many)
			} else {
				v = anchor(tb, v)
			}
			trust[k] = v
		}
		t, _ := json.Marshal(trust)
		policy, _ := json.Marshal(map[string]string{"repo": in.Repo})
		document, _ := base64.StdEncoding.DecodeString(in.DocumentJSON)
		nonce, _ := hex.DecodeString(in.NonceHex)
		return f, document, nonce, t, policy, in.Now
	}
	tb.Fatalf("no fixture %s", id)
	return fixture{}, nil, nil, nil, nil, 0
}

func hexes(rs [][]byte) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = hex.EncodeToString(r)
	}
	return out
}

func same(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestVerifyAttestationAcceptsTheGoldenDocumentWithItsPinnedFacts(t *testing.T) {
	f, document, nonce, trust, policy, now := inputs(t, "golden-happy")
	v, err := VerifyAttestation(document, nonce, trust, policy, now)
	if err != nil {
		t.Fatal(err)
	}
	want := f.Expect.Outputs
	if v.Platform != "sev-snp" || hex.EncodeToString(v.CodeDigest) != want.CodeDigest || !same(hexes(v.CodeMeasurement), want.CodeMeasurement.Registers) ||
		!same(hexes(v.EnclaveMeasurement), want.EnclaveMeasurement.Registers) || hex.EncodeToString(v.TLSKeyFingerprint) != want.TLSKeyFP ||
		hex.EncodeToString(v.HPKEKey) != want.HPKEKey || v.Expiry <= 0 {
		t.Fatalf("result %+v", v)
	}
}

func TestVerifyAttestationRejectsWithTheSpecCode(t *testing.T) {
	_, document, nonce, trust, policy, now := inputs(t, "i5-not-endorsed")
	_, err := VerifyAttestation(document, nonce, trust, policy, now)
	var e *Error
	if !errors.As(err, &e) || e.Code != "POLICY_NOT_ENDORSED" || err.Error()[:len("POLICY_NOT_ENDORSED: ")] != "POLICY_NOT_ENDORSED: " {
		t.Fatalf("err %v", err)
	}
	// A misspelt trust member is refused by name (SPEC 3.9.2).
	if _, err := VerifyAttestation(document, nonce, []byte(`{"amd_chains":[]}`), policy, now); err == nil || err.Error() != "INVALID_INPUT: trust: unknown member amd_chains" {
		t.Fatalf("err %v", err)
	}
}

// SPEC 3.6.3, 5.5.6, 5.8.3, 5.8.5: a pin equal to the quote's register accepts with the platform artifact; a
// conflicting one rejects at the policy layer with the facts of the layers before it.
func TestVerifyAttestationPinsAndPartialFacts(t *testing.T) {
	f, document, nonce, trust, _, now := inputs(t, "golden-happy")
	launch := f.Expect.Outputs.EnclaveMeasurement.Registers[0]
	policy, _ := json.Marshal(map[string]string{"repo": f.Inputs.Repo, "pinned_launch": launch})
	v, err := VerifyAttestation(document, nonce, trust, policy, now)
	if err != nil || v.PlatformArtifact.Repo != "tinfoilsh/cvmimage" || len(v.PlatformArtifact.Digest) != 32 || hex.EncodeToString(v.Code.Digest) != f.Expect.Outputs.CodeDigest {
		t.Fatalf("pinned: %v %+v", err, v)
	}
	policy, _ = json.Marshal(map[string]string{"repo": f.Inputs.Repo, "pinned_launch": hex.EncodeToString(make([]byte, 48))})
	_, err = VerifyAttestation(document, nonce, trust, policy, now)
	var e *Error
	if !errors.As(err, &e) || e.Code != "POLICY_PIN_CONFLICT" || e.Partial == nil {
		t.Fatalf("err %v", err)
	}
	p := e.Partial
	if p.CPUFormat == "" || p.Code == nil || p.Code.Repo != f.Inputs.Repo || p.PlatformArtifact == nil || !same(hexes(p.EnclaveMeasurement), []string{launch}) || p.ExpectedMeasurement != nil ||
		hex.EncodeToString(p.TLSKeyFingerprint) != f.Expect.Outputs.TLSKeyFP || len(p.HPKEKeyFingerprint) != 32 {
		t.Fatalf("partial %+v", p)
	}
}

func TestRsassaPssSha384Salt48OverTheMessage(t *testing.T) {
	spki, _ := hex.DecodeString("30820122300d06092a864886f70d01010105000382010f003082010a0282010100b284684656c993bd3a22a3e2d4282da3630fee7eb09938746fba87e1304037182bd4fc04f4d9e9f707273781e766072bb8c91432434f1750a61d3e53260443120e7c1f9814cebf8619cbdf1082e991daa8751cda03a713a23b942eb11e429927022b28808f863b9a1444675675707351cef4d626879962f94ac250f547da4bc69bf094970c02c99dfb133d2b33d245076af8457df3d029a515308a54679a8d7e2b9281f151714164f874fd9b8457664f1a7114033c4ab9b2d6570c765245149562ba8b0576a346b67b7353cab19c0b15f3d46c56bcf3b1d06117891acca731ec68a9c31710dc0f76777443266cc4665dff5743f7e473c596f5f5a69ae1cc4d090203010001")
	sig, _ := hex.DecodeString("4abe020efb1ea41acb480ec99e759566ed0061a5b6ef755ad7c5114650a61d6e91a6287ca72bcd71f264e5530faaa1dea367cb76ac842a7cc67a9a47a075d4b62c0dc8e545b954c6aef6823a72872633c33df17646f7e6312fe59dcb5037cf80034950d1cb32c00b195a26aca88c94673d9aea0f43c6fa695b9b49178885ae20b24489cfbe56231ae605e9fef08d8696e5e97681c706b9d4c41da0ffc1145d68bde939a254ffd0d2bc003e52f214e99bdab0b9a262afbcc56f35d00bc10cfc0b23f9c3f6305d57a68e15683400d55cdc162c8e886a3664144687a9247ae882dc01bcd7609354d26bc026c7716a50cc223ec7c6dad81f79f5494a76946245af62")
	flipped := append([]byte(nil), sig...)
	flipped[100] ^= 1
	if !native.VerifyRsaPssSha384(spki, []byte("abc"), sig) || native.VerifyRsaPssSha384(spki, []byte("abd"), sig) ||
		native.VerifyRsaPssSha384(spki, []byte("abc"), flipped) || native.VerifyRsaPssSha384(spki[1:], []byte("abc"), sig) { // not an SPKI
		t.Fatal("rsa-pss")
	}
}

// BenchmarkGoldenHappy times VerifyAttestation over the golden document (SEV-SNP, two AMD RSA-PSS links and the CRL).
func BenchmarkGoldenHappy(b *testing.B) {
	_, document, nonce, trust, policy, now := inputs(b, "golden-happy")
	for b.Loop() {
		if _, err := VerifyAttestation(document, nonce, trust, policy, now); err != nil {
			b.Fatal(err)
		}
	}
}
