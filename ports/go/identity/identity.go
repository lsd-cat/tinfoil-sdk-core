package identity

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"

	core "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/EHBP"
	wrappers "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Std_Wrappers"
	_dafny "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/dafny"
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/internal/native"
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/protocol"
)

type Identity struct {
	pk   hpke.PublicKey
	sk   hpke.PrivateKey
	kem  hpke.KEM
	kdf  hpke.KDF
	aead hpke.AEAD

	// legacy is an X25519 identity advertised before this one, for clients that
	// predate MLKEM768-X25519 (SPEC 3.1, 7.3); the server decrypts under either.
	legacy *Identity
}

// IdentityStore is a serializable representation of an Identity
type IdentityStore struct {
	PublicKey []byte
	SecretKey []byte

	// HPKE suite parameters (stored as RFC 9180 identifiers)
	KEM  uint16
	KDF  uint16
	AEAD uint16

	// Legacy is the X25519 identity advertised first for older clients.
	Legacy *IdentityStore `json:",omitempty"`
}

// NewIdentity generates an MLKEM768-X25519 key pair plus an X25519 one that is
// advertised first for clients that predate the hybrid KEM (SPEC 7.3).
func NewIdentity() (*Identity, error) {
	i, err := newIdentity(hpke.MLKEM768X25519())
	if err != nil {
		return nil, err
	}
	i.legacy, err = newIdentity(hpke.DHKEM(ecdh.X25519()))
	return i, err
}

func newIdentity(kem hpke.KEM) (*Identity, error) {
	// The 32 bytes come from the port's RandomBytes: the X25519 scalar, or the
	// X-Wing seed crypto/hpke expands with SHAKE256 as the core does (keyPairs).
	sk, err := kem.NewPrivateKey(native.RandomBytes(32))
	if err != nil {
		return nil, err
	}
	return &Identity{pk: sk.PublicKey(), sk: sk, kem: kem, kdf: hpke.HKDFSHA256(), aead: hpke.AES256GCM()}, nil
}

// KeyPairs is what the core's server takes (EHBPServer.KeyPair), legacy first: the X25519 scalar, or the X-Wing
// seed expanded to the 64-byte ML-KEM-768 seed then the X25519 scalar (draft-connolly-cfrg-xwing-kem section 5.2).
func (i *Identity) KeyPairs() ([]native.KeyPair, error) {
	var keys []native.KeyPair
	for _, id := range []*Identity{i.legacy, i} {
		if id == nil {
			continue
		}
		sk, err := id.sk.Bytes()
		if err != nil {
			return nil, err
		}
		if id.kem.ID() == hpke.MLKEM768X25519().ID() {
			sk = sha3.SumSHAKE256(sk, 96)
		}
		keys = append(keys, native.KeyPair{Private: sk, Public: id.pk.Bytes()})
	}
	return keys, nil
}

// FromFile loads an identity from a file or creates a new one if it doesn't exist
func FromFile(filename string) (*Identity, error) {
	var i *Identity
	if _, err := os.Stat(filename); os.IsNotExist(err) {
		i, err = NewIdentity()
		if err != nil {
			return nil, err
		}
		identityBytes, err := i.Export()
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filename, identityBytes, 0644); err != nil {
			return nil, err
		}
	} else {
		identityBytes, err := os.ReadFile(filename)
		if err != nil {
			return nil, err
		}
		i, err = Import(identityBytes)
		if err != nil {
			return nil, err
		}
	}
	return i, nil
}

// MarshalPublicKey returns a binary representation of the public key
func (i *Identity) MarshalPublicKey() []byte {
	return i.pk.Bytes()
}

// MarshalPublicKeyHex returns a hex string representation of the public key
func (i *Identity) MarshalPublicKeyHex() string {
	return hex.EncodeToString(i.MarshalPublicKey())
}

// MarshalConfig returns the identity's key_configs in the RFC 9458 application/ohttp-keys layout, one after
// another (SPEC 3.1): the legacy X25519 config first, since older clients read only the first one.
func (i *Identity) MarshalConfig() ([]byte, error) {
	var out []byte
	for _, id := range []*Identity{i.legacy, i} {
		if id == nil {
			continue
		}
		r := core.Companion_Default___.MarshalConfig(_dafny.SeqOfBytes(id.pk.Bytes()))
		if err := resultErr(r); err != nil {
			return nil, err
		}
		out = append(out, _dafny.ToByteArray(r.Dtor_value().(_dafny.Sequence))...)
	}
	return out, nil
}

// ConfigHandler is an HTTP handler that returns the identity's configuration
func (i *Identity) ConfigHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", protocol.KeysMediaType)
	configs, err := i.MarshalConfig()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Write(configs)
}

// resultErr is a core Result's Fault as a Go error: nil for Success.
func resultErr(r wrappers.Result) error {
	if r.Is_Failure() {
		f := r.Dtor_error().(core.Fault)
		return protocol.FromCore(f.Dtor_code(), f.Dtor_message().VerbatimString(false), nil)
	}
	return nil
}

// Export returns a JSON representation of the identity
func (i *Identity) Export() ([]byte, error) {
	store, err := i.store()
	if err != nil {
		return nil, err
	}
	return json.Marshal(store)
}

func (i *Identity) store() (*IdentityStore, error) {
	skBytes, err := i.sk.Bytes()
	if err != nil {
		return nil, err
	}
	store := &IdentityStore{PublicKey: i.pk.Bytes(), SecretKey: skBytes, KEM: i.kem.ID(), KDF: i.kdf.ID(), AEAD: i.aead.ID()}
	if i.legacy != nil {
		store.Legacy, err = i.legacy.store()
	}
	return store, err
}

// Import restores an identity from a JSON representation
func Import(identityJSONBytes []byte) (*Identity, error) {
	var identityStore *IdentityStore
	if err := json.Unmarshal(identityJSONBytes, &identityStore); err != nil {
		return nil, err
	}
	return fromStore(identityStore)
}

func fromStore(identityStore *IdentityStore) (*Identity, error) {
	if identityStore == nil || identityStore.KEM == 0 || identityStore.KDF == 0 || identityStore.AEAD == 0 {
		return nil, protocol.Errorf(protocol.InvalidKeyConfig, "invalid identity HPKE configuration")
	}

	kem, err := hpke.NewKEM(identityStore.KEM)
	if err != nil {
		return nil, protocol.Errorf(protocol.UnsupportedSuite, "invalid KEM: %w", err)
	}
	kdf, err := hpke.NewKDF(identityStore.KDF)
	if err != nil {
		return nil, protocol.Errorf(protocol.UnsupportedSuite, "invalid KDF: %w", err)
	}
	aead, err := hpke.NewAEAD(identityStore.AEAD)
	if err != nil {
		return nil, protocol.Errorf(protocol.UnsupportedSuite, "invalid AEAD: %w", err)
	}

	var i Identity
	i.kem = kem
	i.kdf = kdf
	i.aead = aead

	i.pk, err = kem.NewPublicKey(identityStore.PublicKey)
	if err != nil {
		return nil, err
	}
	i.sk, err = kem.NewPrivateKey(identityStore.SecretKey)
	if err != nil {
		return nil, err
	}
	if identityStore.Legacy != nil {
		if i.legacy, err = fromStore(identityStore.Legacy); err != nil {
			return nil, err
		}
	}

	return &i, nil
}
