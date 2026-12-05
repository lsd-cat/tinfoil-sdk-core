// The Sigstore shim over the Dafny core: one accepting and one rejecting
// conformance fixture (conformance/vectors/sigstore/synthetic.json; the whole
// family runs under the harness) and the native bindings against known vectors
// (FIPS 180-4 "abc"; RFC 6979 A.2.5 P-256 over "sample"; RFC 8032 7.1 test 1).
package sigstore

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

var vectors = filepath.Join("..", "..", "..", "conformance", "vectors", "sigstore")

type fixture struct {
	ID     string `json:"id"`
	Inputs struct {
		BundleJSON      string `json:"bundle_json"`
		TrustedRootRef  string `json:"trusted_root_ref"`
		TrustedRootJSON string `json:"trusted_root_json"`
		DigestHex       string `json:"digest_hex"`
		Policy          json.RawMessage `json:"policy"`
	} `json:"inputs"`
	Expect struct {
		Outcome string `json:"outcome"`
	} `json:"expect"`
}

func inputs(t *testing.T, id string) ([]byte, []byte, []byte, Artifact) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectors, "synthetic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []fixture
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	for _, f := range fixtures {
		if f.ID != id {
			continue
		}
		root, err := os.ReadFile(filepath.Join(vectors, "roots", f.Inputs.TrustedRootRef+".json"))
		if err != nil {
			t.Fatal(err)
		}
		bundle, _ := base64.StdEncoding.DecodeString(f.Inputs.BundleJSON)
		digest, _ := hex.DecodeString(f.Inputs.DigestHex)
		return bundle, root, f.Inputs.Policy, Artifact{Digest: digest}
	}
	t.Fatalf("no fixture %s", id)
	return nil, nil, nil, Artifact{}
}

// BenchmarkAccepting times VerifyWithRoot over every accepting fixture of the family, the root loaded
// once per fixture; conformance/tools/bench_ports.py reads each sub-benchmark's ns/op.
func BenchmarkAccepting(b *testing.B) {
	for _, file := range []string{"synthetic.json", "tinfoil.json", "upstream.json"} {
		raw, err := os.ReadFile(filepath.Join(vectors, file))
		if err != nil {
			b.Fatal(err)
		}
		var fixtures []fixture
		if err := json.Unmarshal(raw, &fixtures); err != nil {
			b.Fatal(err)
		}
		for _, f := range fixtures {
			if f.Expect.Outcome != "ok" {
				continue
			}
			root, err := base64.StdEncoding.DecodeString(f.Inputs.TrustedRootJSON)
			if f.Inputs.TrustedRootRef != "" {
				root, err = os.ReadFile(filepath.Join(vectors, "roots", f.Inputs.TrustedRootRef+".json"))
			}
			if err != nil {
				b.Fatal(err)
			}
			loaded, err := LoadTrustedRoot(root)
			if err != nil {
				b.Fatal(f.ID, err)
			}
			bundle, _ := base64.StdEncoding.DecodeString(f.Inputs.BundleJSON)
			digest, _ := hex.DecodeString(f.Inputs.DigestHex)
			b.Run(f.ID, func(b *testing.B) {
				for b.Loop() {
					if _, err := VerifyWithRoot(bundle, loaded, f.Inputs.Policy, Artifact{Digest: digest}); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func TestVerifyBundleAcceptsThePinnedCertificateFixture(t *testing.T) {
	v, err := VerifyBundle(inputs(t, "synthetic-pinned-certificate-accepts"))
	if err != nil {
		t.Fatal(err)
	}
	if v.Signer.Hint == "" || v.Signer.San != "" { // a key signer with the default hint
		t.Fatalf("signer %+v", v.Signer)
	}
	if len(v.ObserverTimes) != 0 || v.Logs != 0 || v.Ctlogs != 0 { // the policy waives logs and observer time
		t.Fatalf("result %+v", v)
	}
	if len(v.Statement) == 0 || v.Statement[0] != '{' { // the DSSE statement
		t.Fatalf("statement %q", v.Statement)
	}
}

func TestALoadedRootVerifiesLikeItsBytesAndABadOneFailsOnLoad(t *testing.T) {
	bundle, root, policy, artifact := inputs(t, "synthetic-pinned-certificate-accepts")
	loaded, err := LoadTrustedRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := VerifyWithRoot(bundle, loaded, policy, artifact)
	b, _ := VerifyBundle(bundle, root, policy, artifact)
	if a == nil || string(a.Statement) != string(b.Statement) || a.Signer.Hint != b.Signer.Hint {
		t.Fatalf("%+v != %+v", a, b)
	}
	var e *Error
	if _, err := LoadTrustedRoot([]byte("{}")); !errors.As(err, &e) || e.Code != "INVALID_TRUSTED_ROOT" {
		t.Fatalf("err %v", err)
	}
}

func TestVerifyBundleRejectsWithTheSpecCode(t *testing.T) {
	_, err := VerifyBundle(inputs(t, "synthetic-pinned-certificate-other-cert-rejects"))
	var e *Error
	if !errors.As(err, &e) || e.Code != "KEY_NOT_TRUSTED" || err.Error()[:len("KEY_NOT_TRUSTED: ")] != "KEY_NOT_TRUSTED: " {
		t.Fatalf("err %v", err)
	}
	// A misspelt policy member is refused by name (SPEC 3.8.1).
	bundle, root, _, artifact := inputs(t, "synthetic-pinned-certificate-accepts")
	_, err = VerifyBundle(bundle, root, []byte(`{"keys":[],"tlog_treshold":1,"sct_threshold":0,"require_observer_time":false,"subject_selector":"any"}`), artifact)
	if err == nil || err.Error() != "INVALID_POLICY: policy: unknown member tlog_treshold" {
		t.Fatalf("err %v", err)
	}
}

func h(s string) []byte { b, _ := hex.DecodeString(s); return b }

func TestHashesMatchFIPS1804(t *testing.T) {
	if hex.EncodeToString(native.Sha256([]byte("abc"))) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal("sha256")
	}
	if hex.EncodeToString(native.Sha384([]byte("abc"))) != "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7" {
		t.Fatal("sha384")
	}
}

func TestEcdsaP256OverADigestAndOverTheMessage(t *testing.T) {
	spki := h("3059301306072a8648ce3d020106082a8648ce3d0301070342000460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
	sig := h("3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
	if !native.VerifyEcdsa(spki, native.Sha256([]byte("sample")), sig) || native.VerifyEcdsa(spki, native.Sha256([]byte("samplf")), sig) ||
		native.VerifyEcdsa(spki[1:], native.Sha256([]byte("sample")), sig) || // not an SPKI
		!native.VerifyEcdsaSha256(spki, []byte("sample"), sig) || native.VerifyEcdsaSha256(spki, []byte("sample"), sig[:len(sig)-1]) { // truncated DER
		t.Fatal("ecdsa")
	}
}

func TestEd25519OverTheMessage(t *testing.T) {
	spki := h("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	sig := h("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
	if !native.VerifyEd25519(spki, nil, sig) || native.VerifyEd25519(spki, []byte{1}, sig) {
		t.Fatal("ed25519")
	}
}
