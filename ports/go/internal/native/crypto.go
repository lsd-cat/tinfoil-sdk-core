// Package native is the Go native glue of the cores: Native, the one object
// of the Native trait (shared/native.dfy) handed to every core, and the Http
// and Session objects the EHBP core's actions drive (docs/ports.md section
// 1). Http holds the exchange and feeds the core's Run (section 2); the
// conversions are the patched runtime's (build/patch-runtime.py). Nothing
// here decides anything.
//
// | method              | used by  | library                                                                 |
// | X25519              | EHBP     | crypto/ecdh                                                             |
// | MlKem768Encaps      | EHBP     | crypto/mlkem                                                            |
// | Sha3                | EHBP     | crypto/sha3                                                             |
// | HmacSha256          | EHBP     | crypto/hmac                                                             |
// | AeadSeal            | EHBP     | crypto/aes with crypto/cipher                                           |
// | AeadOpen            | EHBP     | crypto/aes with crypto/cipher                                           |
// | RandomBytes         | EHBP     | crypto/rand                                                             |
// | Sha256              | Sigstore | crypto/sha256                                                           |
// | Sha384              | Sigstore | crypto/sha512                                                           |
// | VerifyEcdsa         | Sigstore | crypto/ecdsa over the digest, P-256/P-384 by the key, DER signature (the artifact signature only) |
// | VerifyEcdsaSha256   | Sigstore | crypto/sha256 then VerifyEcdsa                                          |
// | VerifyEcdsaSha384   | Sigstore | crypto/sha512 then VerifyEcdsa                                          |
// | VerifyEd25519       | Sigstore | crypto/ed25519                                                          |
// | VerifyRsaPssSha384  | Verifier | crypto/rsa RSASSA-PSS SHA-384, MGF1-SHA-384, salt 48, over the message  |
// | MlKem768Decaps      | server   | crypto/mlkem (EHBPServer.ServerCrypto, the Go middleware only)          |
package native

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"io"

	_dafny "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/dafny"
)

// crypto: one native call each, bytes in, bytes out. A failure is an empty
// result (or ok false for AeadOpen), which the core rejects by length.
// The stdlib: crypto/ecdh (its raw output; the core refuses an all-zero one), crypto/mlkem, crypto/sha3,
// crypto/hmac, crypto/aes with crypto/cipher, crypto/rand.

// gcm is AES-256-GCM under key; the nonce must be the standard 12 bytes.
func gcm(key, nonce []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err == nil && len(nonce) != g.NonceSize() {
		return nil, errors.New("nonce length")
	}
	return g, err
}

// Rand is the source of the ephemeral KEM scalar; tests may replace it.
var Rand io.Reader = rand.Reader

func orNil(v []byte, err error) []byte {
	if err != nil {
		return nil
	}
	return v
}

func X25519(scalar []byte, point []byte) []byte {
	priv, errS := ecdh.X25519().NewPrivateKey(scalar)
	pub, errP := ecdh.X25519().NewPublicKey(point)
	if errS != nil || errP != nil {
		return nil
	}
	return orNil(priv.ECDH(pub))
}

// MlKem768Encaps is ML-KEM-768 encapsulation to pk: the shared secret and the ciphertext.
func MlKem768Encaps(pk []byte) ([]byte, []byte) {
	ek, err := mlkem.NewEncapsulationKey768(pk)
	if err != nil {
		return nil, nil
	}
	return ek.Encapsulate()
}

func Sha3(data []byte) []byte { h := sha3.Sum256(data); return h[:] }

// MlKem768Decaps is ML-KEM-768 decapsulation of ct under the 64-byte seed sk (the server's).
func MlKem768Decaps(sk []byte, ct []byte) []byte {
	dk, err := mlkem.NewDecapsulationKey768(sk)
	if err != nil {
		return nil
	}
	return orNil(dk.Decapsulate(ct))
}

func HmacSha256(key []byte, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func AeadSeal(key []byte, nonce []byte, plaintext []byte) []byte {
	g, err := gcm(key, nonce)
	if err != nil {
		return nil
	}
	return g.Seal(nil, nonce, plaintext, nil)
}

func AeadOpen(key []byte, nonce []byte, ciphertext []byte) (bool, []byte) {
	g, err := gcm(key, nonce)
	if err != nil {
		return false, nil
	}
	v, err := g.Open(nil, nonce, ciphertext, nil)
	return err == nil, v
}

func RandomBytes(length int) []byte {
	return orNil(io.ReadAll(io.LimitReader(Rand, int64(length))))
}

// Sigstore (sigstore/core.dfy, trait Crypto): the key is SPKI DER, parsed by
// crypto/x509; any malformation is false.

func Sha256(data []byte) []byte { h := sha256.Sum256(data); return h[:] }
func Sha384(data []byte) []byte { h := sha512.Sum384(data); return h[:] }

// VerifyEcdsa is ECDSA over a precomputed digest, P-256 or P-384 by the key, DER Ecdsa-Sig-Value.
func VerifyEcdsa(spki, digest, sig []byte) bool {
	key, err := x509.ParsePKIXPublicKey(spki)
	ec, ok := key.(*ecdsa.PublicKey)
	return err == nil && ok && ecdsa.VerifyASN1(ec, digest, sig)
}

func VerifyEcdsaSha256(spki, msg, sig []byte) bool { return VerifyEcdsa(spki, Sha256(msg), sig) }
func VerifyEcdsaSha384(spki, msg, sig []byte) bool { return VerifyEcdsa(spki, Sha384(msg), sig) }

// VerifyEd25519 is Ed25519 over the message, 64-byte signature; strict RFC 8032 as crypto/ed25519 verifies.
func VerifyEd25519(spki, msg, sig []byte) bool {
	key, err := x509.ParsePKIXPublicKey(spki)
	ed, ok := key.(ed25519.PublicKey)
	return err == nil && ok && len(sig) == 64 && ed25519.Verify(ed, msg, sig)
}

// Verifier (verifier/core.dfy, trait Crypto): RSASSA-PSS with SHA-384,
// MGF1-SHA-384 and a 48-byte salt over the message.

func VerifyRsaPssSha384(spki, msg, sig []byte) bool {
	key, err := x509.ParsePKIXPublicKey(spki)
	pub, ok := key.(*rsa.PublicKey)
	return err == nil && ok && rsa.VerifyPSS(pub, crypto.SHA384, Sha384(msg), sig, &rsa.PSSOptions{SaltLength: 48, Hash: crypto.SHA384}) == nil
}

// Native is the Native trait (shared/native.dfy): each method converts at the
// runtime boundary and calls one binding; the one object every core takes.
type Native struct{}

func (Native) String() string { return "Native" }
func (Native) X25519(scalar, point _dafny.Sequence) _dafny.Sequence {
	return _dafny.SeqOfBytes(X25519(_dafny.ToByteArray(scalar), _dafny.ToByteArray(point)))
}
func (Native) MlKem768Encaps(pk _dafny.Sequence) (_dafny.Sequence, _dafny.Sequence) {
	ss, ct := MlKem768Encaps(_dafny.ToByteArray(pk))
	return _dafny.SeqOfBytes(ss), _dafny.SeqOfBytes(ct)
}
func (Native) Sha3(data _dafny.Sequence) _dafny.Sequence {
	return _dafny.SeqOfBytes(Sha3(_dafny.ToByteArray(data)))
}
func (Native) MlKem768Decaps(sk, ct _dafny.Sequence) _dafny.Sequence {
	return _dafny.SeqOfBytes(MlKem768Decaps(_dafny.ToByteArray(sk), _dafny.ToByteArray(ct)))
}
func (Native) HmacSha256(key, data _dafny.Sequence) _dafny.Sequence {
	return _dafny.SeqOfBytes(HmacSha256(_dafny.ToByteArray(key), _dafny.ToByteArray(data)))
}
func (Native) AeadSeal(key, nonce, plaintext _dafny.Sequence) _dafny.Sequence {
	return _dafny.SeqOfBytes(AeadSeal(_dafny.ToByteArray(key), _dafny.ToByteArray(nonce), _dafny.ToByteArray(plaintext)))
}
func (Native) AeadOpen(key, nonce, ciphertext _dafny.Sequence) (bool, _dafny.Sequence) {
	ok, plaintext := AeadOpen(_dafny.ToByteArray(key), _dafny.ToByteArray(nonce), _dafny.ToByteArray(ciphertext))
	return ok, _dafny.SeqOfBytes(plaintext)
}
func (Native) RandomBytes(length _dafny.Int) _dafny.Sequence {
	return _dafny.SeqOfBytes(RandomBytes(length.Int()))
}
func (Native) Sha256(b _dafny.Sequence) _dafny.Sequence {
	return _dafny.SeqOfBytes(Sha256(_dafny.ToByteArray(b)))
}
func (Native) Sha384(b _dafny.Sequence) _dafny.Sequence {
	return _dafny.SeqOfBytes(Sha384(_dafny.ToByteArray(b)))
}
func (Native) VerifyEcdsa(spki, digest, sig _dafny.Sequence) bool {
	return VerifyEcdsa(_dafny.ToByteArray(spki), _dafny.ToByteArray(digest), _dafny.ToByteArray(sig))
}
func (Native) VerifyEcdsaSha256(spki, msg, sig _dafny.Sequence) bool {
	return VerifyEcdsaSha256(_dafny.ToByteArray(spki), _dafny.ToByteArray(msg), _dafny.ToByteArray(sig))
}
func (Native) VerifyEcdsaSha384(spki, msg, sig _dafny.Sequence) bool {
	return VerifyEcdsaSha384(_dafny.ToByteArray(spki), _dafny.ToByteArray(msg), _dafny.ToByteArray(sig))
}
func (Native) VerifyEd25519(spki, msg, sig _dafny.Sequence) bool {
	return VerifyEd25519(_dafny.ToByteArray(spki), _dafny.ToByteArray(msg), _dafny.ToByteArray(sig))
}
func (Native) VerifyRsaPssSha384(spki, msg, sig _dafny.Sequence) bool {
	return VerifyRsaPssSha384(_dafny.ToByteArray(spki), _dafny.ToByteArray(msg), _dafny.ToByteArray(sig))
}
