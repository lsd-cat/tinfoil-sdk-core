"""crypto: the native primitives of the Python glue (docs/ports.md section 1),
bytes in and bytes out, and the trait objects over them: Crypto for EHBP,
SigstoreCrypto and VerifierCrypto for the two verifier cores.

| method               | used by  | library                                            |
| x25519               | EHBP     | cryptography X25519                                |
| hmac_sha256          | EHBP     | cryptography HMAC                                  |
| aead_seal            | EHBP     | cryptography AESGCM                                |
| aead_open            | EHBP     | cryptography AESGCM                                |
| random_bytes         | EHBP     | os.urandom                                         |
| sha256               | Sigstore | hashlib                                            |
| sha384               | Sigstore | hashlib                                            |
| verify_ecdsa         | Sigstore | cryptography ECDSA over the digest, P-256/P-384, DER signature (the artifact signature only) |
| verify_ecdsa_sha256  | Sigstore | hashlib then verify_ecdsa                          |
| verify_ecdsa_sha384  | Sigstore | hashlib then verify_ecdsa                          |
| verify_ed25519       | Sigstore | cryptography Ed25519                               |
| verify_rsa_pss_sha384 | Verifier | cryptography RSASSA-PSS SHA-384, MGF1-SHA-384, salt 48, over the message |
"""

from __future__ import annotations

import hashlib
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import pump
from .._gen import EHBPEvents as ev
from .._gen import Sigstore, Verifier, _dafny

# crypto: one native call each, bytes in, bytes out. A failure is an empty
# result (or ok False for aead_open), which the core rejects by length.
# The cryptography package: X25519 (raw output; the core refuses an all-zero one), HMAC, AESGCM; os.urandom.


def x25519(scalar: bytes, point: bytes) -> bytes:
    try:
        priv = X25519PrivateKey.from_private_bytes(scalar)
        return priv.exchange(X25519PublicKey.from_public_bytes(point))
    except Exception:  # noqa: BLE001 - a failure is an empty result
        return b""


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    try:
        h = hmac.HMAC(key, hashes.SHA256())
        h.update(data)
        return h.finalize()
    except Exception:  # noqa: BLE001 - a failure is an empty result
        return b""


def aead_seal(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    try:
        return AESGCM(key).encrypt(nonce, plaintext, b"")
    except Exception:  # noqa: BLE001 - a failure is an empty result
        return b""


def aead_open(key: bytes, nonce: bytes, ciphertext: bytes) -> tuple[bool, bytes]:
    try:
        return True, AESGCM(key).decrypt(nonce, ciphertext, b"")
    except Exception:  # noqa: BLE001 - a failure is an empty result
        return False, b""


def random_bytes(length: int) -> bytes:
    try:
        return os.urandom(length)
    except Exception:  # noqa: BLE001 - a failure is an empty result
        return b""


class Crypto(ev.Crypto):
    """The core's Crypto: each method converts at the runtime boundary and calls one binding."""

    def X25519(self, scalar: _dafny.Seq, point: _dafny.Seq) -> _dafny.Seq:
        return pump.seq(x25519(pump.bytes_(scalar), pump.bytes_(point)))

    def HmacSha256(self, key: _dafny.Seq, data: _dafny.Seq) -> _dafny.Seq:
        return pump.seq(hmac_sha256(pump.bytes_(key), pump.bytes_(data)))

    def AeadSeal(self, key: _dafny.Seq, nonce: _dafny.Seq, plaintext: _dafny.Seq) -> _dafny.Seq:
        return pump.seq(aead_seal(pump.bytes_(key), pump.bytes_(nonce), pump.bytes_(plaintext)))

    def AeadOpen(self, key: _dafny.Seq, nonce: _dafny.Seq, ciphertext: _dafny.Seq) -> tuple[bool, _dafny.Seq]:
        ok, plaintext = aead_open(pump.bytes_(key), pump.bytes_(nonce), pump.bytes_(ciphertext))
        return ok, pump.seq(plaintext)

    def RandomBytes(self, length: int) -> _dafny.Seq:
        return pump.seq(random_bytes(length))


# Sigstore (sigstore/core.dfy, trait Crypto): the key is SPKI DER, parsed by
# cryptography; any malformation is False.


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


def verify_ecdsa(spki: bytes, digest: bytes, sig: bytes) -> bool:
    """ECDSA over a precomputed digest (SHA-256 or SHA-384 by its length), DER Ecdsa-Sig-Value."""
    try:
        key = serialization.load_der_public_key(spki)
        if not isinstance(key, ec.EllipticCurvePublicKey):
            return False
        h = {32: hashes.SHA256(), 48: hashes.SHA384()}[len(digest)]
        key.verify(sig, digest, ec.ECDSA(Prehashed(h)))
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False


def verify_ecdsa_sha256(spki: bytes, msg: bytes, sig: bytes) -> bool:
    return verify_ecdsa(spki, sha256(msg), sig)


def verify_ecdsa_sha384(spki: bytes, msg: bytes, sig: bytes) -> bool:
    return verify_ecdsa(spki, sha384(msg), sig)


def verify_ed25519(spki: bytes, msg: bytes, sig: bytes) -> bool:
    """Ed25519 over the message, 64-byte signature; strict RFC 8032 as OpenSSL verifies."""
    try:
        key = serialization.load_der_public_key(spki)
        if not isinstance(key, ed25519.Ed25519PublicKey) or len(sig) != 64:
            return False
        key.verify(sig, msg)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# Verifier (verifier/core.dfy, trait Crypto): RSASSA-PSS with SHA-384,
# MGF1-SHA-384 and a 48-byte salt over the message.


def verify_rsa_pss_sha384(spki: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        key = serialization.load_der_public_key(spki)
        if not isinstance(key, rsa.RSAPublicKey):
            return False
        key.verify(sig, msg, padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48), hashes.SHA384())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


class SigstoreCrypto(Sigstore.Crypto):
    """The Sigstore core's Crypto: one conversion and one binding call per method."""

    def Sha256(self, b: _dafny.Seq) -> _dafny.Seq:
        return pump.seq(sha256(pump.bytes_(b)))

    def Sha384(self, b: _dafny.Seq) -> _dafny.Seq:
        return pump.seq(sha384(pump.bytes_(b)))

    def VerifyEcdsa(self, spki: _dafny.Seq, digest: _dafny.Seq, sig: _dafny.Seq) -> bool:
        return verify_ecdsa(pump.bytes_(spki), pump.bytes_(digest), pump.bytes_(sig))

    def VerifyEcdsaSha256(self, spki: _dafny.Seq, msg: _dafny.Seq, sig: _dafny.Seq) -> bool:
        return verify_ecdsa_sha256(pump.bytes_(spki), pump.bytes_(msg), pump.bytes_(sig))

    def VerifyEcdsaSha384(self, spki: _dafny.Seq, msg: _dafny.Seq, sig: _dafny.Seq) -> bool:
        return verify_ecdsa_sha384(pump.bytes_(spki), pump.bytes_(msg), pump.bytes_(sig))

    def VerifyEd25519(self, spki: _dafny.Seq, msg: _dafny.Seq, sig: _dafny.Seq) -> bool:
        return verify_ed25519(pump.bytes_(spki), pump.bytes_(msg), pump.bytes_(sig))


class VerifierCrypto(SigstoreCrypto, Verifier.Crypto):
    """The verifier core's Crypto: the Sigstore one plus RSASSA-PSS."""

    def VerifyRsaPssSha384(self, spki: _dafny.Seq, msg: _dafny.Seq, sig: _dafny.Seq) -> bool:
        return verify_rsa_pss_sha384(pump.bytes_(spki), pump.bytes_(msg), pump.bytes_(sig))
