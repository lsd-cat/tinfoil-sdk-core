//go:build nativecodecs

// Cross-checks the --native-codecs substitutions of build/patch-runtime.py against the Dafny
// translations they replace (kept as <Name>__dafny): every string and byte sequence of the
// fixtures plus adversarial inputs must give the same value. Built only with -tags nativecodecs,
// as the __dafny names exist only in a bundle patched with the flag.
package nativecodecs

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	Kit_Base64 "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Kit_Base64"
	Kit_Hex "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Kit_Hex"
	Kit_Utf8Strict "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Kit_Utf8Strict"
	_dafny "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/dafny"
)

var badUtf8 = []string{"c080", "e08080", "eda080", "edbfbf", "f4908080", "f5808080", "e282", "80", "c3", "f0808080", "f08fbfbf", "ff", "c1bf", "61c2", "efbbbf78", "f48fbfbf", "", "00"}
var badText = []string{"Zg", "Zg===", "Zg=", "Zh==", "Zm9=", "Zm8=\n", "Zm 8=", "-_8=", " Zm8=", "Zm8=Zm8=", "QQ==QQ==", "====", "Zm8é", "ab", "AB", "aB0F", "0x10", "a b", "ab\n", "é", "\U0001f600", "a\"b", "a\\b", "\t \n\rx", "   ", " x", "line\nline\n", "\n", "a\x00b"}
var isB64 = regexp.MustCompile(`^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$`)
var isHex = regexp.MustCompile(`^(?:[0-9a-fA-F]{2})*$`)

func walk(v interface{}, strs map[string]bool) {
	switch x := v.(type) {
	case string:
		strs[x] = true
	case []interface{}:
		for _, e := range x {
			walk(e, strs)
		}
	case map[string]interface{}:
		for _, e := range x {
			walk(e, strs)
		}
	}
}

func corpus(t *testing.T) ([]string, [][]byte) {
	strs := map[string]bool{}
	root := filepath.Join("..", "..", "..", "..", "conformance", "vectors")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".json") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var v interface{}
		if err := json.Unmarshal(data, &v); err != nil {
			return err
		}
		walk(v, strs)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	blobs := map[string][]byte{}
	for _, h := range badUtf8 {
		b, _ := hex.DecodeString(h)
		blobs[h] = b
	}
	for s := range strs {
		blobs[hex.EncodeToString([]byte(s))] = []byte(s)
		if isB64.MatchString(s) {
			b, _ := base64.StdEncoding.DecodeString(s)
			blobs[hex.EncodeToString(b)] = b
		}
		if isHex.MatchString(s) {
			b, _ := hex.DecodeString(s)
			blobs[hex.EncodeToString(b)] = b
		}
	}
	var ss []string
	for s := range strs {
		ss = append(ss, s)
	}
	sort.Strings(ss)
	ss = append(ss, badText...)
	var bs [][]byte
	for _, b := range blobs {
		bs = append(bs, b)
	}
	return ss, bs
}

func same(t *testing.T, name string, a, b interface{}, input string) {
	t.Helper()
	if !_dafny.AreEqual(a, b) {
		if len(input) > 80 {
			input = input[:80] + "..."
		}
		t.Errorf("%s(%q): native %v differs from Dafny %v", name, input, a, b)
	}
}

func TestNativeCodecsMatchDafny(t *testing.T) {
	strs, blobs := corpus(t)
	u, b64, hx := Kit_Utf8Strict.Companion_Default___, Kit_Base64.Companion_Default___, Kit_Hex.Companion_Default___
	for _, blob := range blobs {
		forms := []_dafny.Sequence{_dafny.SeqOfBytes(blob)}
		if len(blob) < 64 { // the boxed form a Dafny loop builds
			boxed := make([]interface{}, len(blob))
			for i, x := range blob {
				boxed[i] = x
			}
			forms = append(forms, _dafny.SeqFromArray(boxed, false))
		}
		for _, form := range forms {
			same(t, "Utf8Strict.DecodeStrict", u.DecodeStrict(form), u.DecodeStrict__dafny(form), hex.EncodeToString(blob))
			same(t, "Base64.Encode", b64.Encode(form), b64.Encode__dafny(form), hex.EncodeToString(blob))
			same(t, "Hex.EncodeHex", hx.EncodeHex(form), hx.EncodeHex__dafny(form), hex.EncodeToString(blob))
		}
	}
	for _, text := range strs {
		s := _dafny.UnicodeSeqOfUtf8Bytes(text)
		same(t, "Utf8Strict.Encode", u.Encode(s), u.Encode__dafny(s), text)
		same(t, "Base64.DecodeStrict", b64.DecodeStrict(s), b64.DecodeStrict__dafny(s), text)
		same(t, "Hex.DecodeHex", hx.DecodeHex(s), hx.DecodeHex__dafny(s), text)
	}
}
