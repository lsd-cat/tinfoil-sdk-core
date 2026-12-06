package identity

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func requireIdentitiesEqual(t *testing.T, expected, actual *Identity) {
	t.Helper()
	if expected.legacy != nil || actual.legacy != nil {
		require.NotNil(t, expected.legacy)
		require.NotNil(t, actual.legacy)
		requireIdentitiesEqual(t, expected.legacy, actual.legacy)
	}
	assert.Equal(t, expected.pk.Bytes(), actual.pk.Bytes())
	expectedSK, err := expected.sk.Bytes()
	require.NoError(t, err)
	actualSK, err := actual.sk.Bytes()
	require.NoError(t, err)
	assert.Equal(t, expectedSK, actualSK)
	assert.Equal(t, expected.kem.ID(), actual.kem.ID())
	assert.Equal(t, expected.kdf.ID(), actual.kdf.ID())
	assert.Equal(t, expected.aead.ID(), actual.aead.ID())
}

func TestIdentityExportImport(t *testing.T) {
	original, err := NewIdentity()
	require.NoError(t, err)
	exported, err := original.Export()
	require.NoError(t, err)
	imported, err := Import(exported)
	require.NoError(t, err)
	requireIdentitiesEqual(t, original, imported)

	for _, bad := range []string{"invalid json", ""} {
		_, err = Import([]byte(bad))
		assert.Error(t, err)
	}
	malformed, err := json.Marshal(IdentityStore{PublicKey: []byte("invalid"), SecretKey: []byte("invalid"), KEM: 0x0020, KDF: 0x0001, AEAD: 0x0002})
	require.NoError(t, err)
	_, err = Import(malformed)
	assert.Error(t, err)
}

func TestFromFile(t *testing.T) {
	identityFile := filepath.Join(t.TempDir(), "test_identity.json")
	created, err := FromFile(identityFile)
	require.NoError(t, err)
	loaded, err := FromFile(identityFile)
	require.NoError(t, err)
	requireIdentitiesEqual(t, created, loaded)
}

// The config advertises the X25519 key first and the hybrid key second (SPEC 7.3); the core's key pairs
// are the X25519 scalar and the expanded X-Wing seed (draft-connolly-cfrg-xwing-kem section 5.2).
func TestDualKeyIdentity(t *testing.T) {
	id, err := NewIdentity()
	require.NoError(t, err)
	assert.Equal(t, uint16(0x647a), id.kem.ID())
	assert.Len(t, id.MarshalPublicKey(), 1216)
	cfg, err := id.MarshalConfig()
	require.NoError(t, err)
	assert.Len(t, cfg, 41+1225)
	assert.Equal(t, []byte{0, 0x00, 0x20}, cfg[:3])
	assert.Equal(t, append([]byte{0, 0x64, 0x7a}, id.MarshalPublicKey()...), cfg[41:41+1219])
	keys, err := id.KeyPairs()
	require.NoError(t, err)
	require.Len(t, keys, 2)
	assert.Len(t, keys[0].Private, 32)
	assert.Len(t, keys[1].Private, 96)
	assert.Equal(t, id.MarshalPublicKey(), keys[1].Public)
	// An identity file without a legacy key still loads, with one key pair.
	single, err := Import([]byte(`{"PublicKey":"` + base64.StdEncoding.EncodeToString(id.legacy.pk.Bytes()) + `","SecretKey":"` + base64.StdEncoding.EncodeToString(keys[0].Private) + `","KEM":32,"KDF":1,"AEAD":2}`))
	require.NoError(t, err)
	keys, err = single.KeyPairs()
	require.NoError(t, err)
	assert.Len(t, keys, 1)
}

func TestConfigHandler(t *testing.T) {
	id, err := NewIdentity()
	require.NoError(t, err)
	w := httptest.NewRecorder()
	id.ConfigHandler(w, httptest.NewRequest("GET", protocol.KeysPath, nil))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, protocol.KeysMediaType, w.Header().Get("Content-Type"))
	cfg, err := id.MarshalConfig()
	require.NoError(t, err)
	assert.Equal(t, cfg, w.Body.Bytes())
}
