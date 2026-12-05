package verifier

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"testing"

	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/client"
)

// The two EHBP flows bench_ports.py times against the Go oracle (ORACLE_URL; skipped without it):
// BenchmarkExchange is one encrypted 1 KiB POST to /s/echo and its decrypted reply on a warm
// Transport; BenchmarkFullFlow is the verifier over golden-happy, then a new Transport (key
// discovery) and one exchange, the client's connection-setup cost.

func oracle(b *testing.B) (string, *client.Transport) {
	b.Helper()
	base := os.Getenv("ORACLE_URL")
	if base == "" {
		b.Skip("ORACLE_URL is not set")
	}
	tr, err := client.New(base, client.Discovered())
	if err != nil {
		b.Fatal(err)
	}
	return base, tr
}

func exchange(b *testing.B, base string, tr *client.Transport) {
	b.Helper()
	body := bytes.Repeat([]byte("a"), 1024)
	req, _ := http.NewRequest("POST", base+"/s/echo", bytes.NewReader(body))
	resp, err := tr.RoundTrip(req)
	if err != nil {
		b.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || !bytes.Equal(got, body) {
		b.Fatalf("echo failed: %d %v", resp.StatusCode, err)
	}
}

func BenchmarkExchange(b *testing.B) {
	base, tr := oracle(b)
	for b.Loop() {
		exchange(b, base, tr)
	}
}

func BenchmarkFullFlow(b *testing.B) {
	base, _ := oracle(b)
	_, document, nonce, trust, policy, now := inputs(b, "golden-happy")
	for b.Loop() {
		if _, err := VerifyAttestation(document, nonce, trust, policy, now); err != nil {
			b.Fatal(err)
		}
		tr, err := client.New(base, client.Discovered())
		if err != nil {
			b.Fatal(err)
		}
		exchange(b, base, tr)
	}
}
