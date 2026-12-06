"""Shared test fixtures, including an in-process EHBP mock server.

The mock server implements the server half of the protocol (HPKE recipient and
response encryption) so the client can be exercised end-to-end over
``httpx.MockTransport`` without real sockets or TLS. Protocol edge cases live
in the conformance fixtures; these tests cover the httpx surface only.
"""

import hashlib
import os
import struct
from typing import Optional

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pyhpke import AEADId, CipherSuite, KDFId, KEMId
from pyhpke.kem_interface import KEMInterface
from pyhpke.kem_key import KEMKeyPair
from pyhpke.kem_key_interface import KEMKeyInterface

from ehbp import Client, PublicKey, core
from ehbp.protocol import (
    AEAD_AES_256_GCM,
    ENCAPSULATED_KEY_HEADER,
    EXPORT_LABEL,
    EXPORT_LENGTH,
    HPKE_REQUEST_INFO,
    KDF_HKDF_SHA256,
    KEM_MLKEM768_X25519,
    KEM_X25519_HKDF_SHA256,
    KEY_ID,
    KEYS_MEDIA_TYPE,
    KEYS_PATH,
    LENGTH_PREFIX_SIZE,
    RESPONSE_NONCE_HEADER,
    RESPONSE_NONCE_LENGTH,
)

DEFAULT_BASE_URL = "https://server.example/"


class _XWingKey(KEMKeyInterface):
    """An X-Wing key pair from its 32-byte seed (draft-connolly-cfrg-xwing-kem section 5.2)."""

    def __init__(self, seed: bytes) -> None:
        expanded = hashlib.shake_256(seed).digest(96)
        self.pq = MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
        self.t = X25519PrivateKey.from_private_bytes(expanded[64:])
        super().__init__((self.pq, self.t))

    def to_public_bytes(self) -> bytes:
        return self.pq.public_key().public_bytes_raw() + self.t.public_key().public_bytes_raw()

    def to_private_bytes(self) -> bytes:
        raise NotImplementedError


class _XWing(KEMInterface):
    """The test server's X-Wing recipient as a pyhpke KEM, independent of the core: ML-KEM-768 and X25519 from
    cryptography, the combiner SHA3-256(ss_M || ss_X || ct_X || pk_X || label)."""

    id = type("Id", (), {"value": KEM_MLKEM768_X25519})()

    def deserialize_public_key(self, key: bytes) -> KEMKeyInterface:
        raise NotImplementedError

    def deserialize_private_key(self, key: bytes) -> KEMKeyInterface:
        raise NotImplementedError

    def derive_key_pair(self, ikm: bytes) -> KEMKeyPair:
        key = _XWingKey(hashlib.sha256(ikm).digest())
        return KEMKeyPair(key, key)

    def encap(self, pkr, sks=None, eks=None):
        raise NotImplementedError

    def decap(self, enc: bytes, skr: KEMKeyInterface, pks=None) -> bytes:
        pq, t = skr.raw
        ct_t = enc[1088:]
        ss_t = t.exchange(X25519PublicKey.from_public_bytes(ct_t))
        pk_t = t.public_key().public_bytes_raw()
        return hashlib.sha3_256(pq.decapsulate(enc[:1088]) + ss_t + ct_t + pk_t + b"\\.//^\\").digest()


class MockServer:
    """Advertises an X25519 config then an MLKEM768-X25519 one (SPEC 7.3) and decrypts under either."""

    def __init__(self, *, chunk_size: Optional[int] = None) -> None:
        self.suite = CipherSuite.new(
            KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.AES256_GCM
        )
        self.keypair = self.suite.kem.derive_key_pair(b"ehbp-python-test-server-ikm-0001")
        self.hybrid_suite = CipherSuite(_XWing(), self.suite.kdf, self.suite.aead)
        self.hybrid_keypair = self.hybrid_suite.kem.derive_key_pair(b"ehbp-python-test-server-ikm-0002")
        self.public_key_bytes = self.hybrid_keypair.public_key.to_public_bytes()
        self.chunk_size = chunk_size
        self.last_request: Optional[httpx.Request] = None

    def config_bytes(self) -> bytes:
        config = bytearray()
        for kem, pk in ((KEM_X25519_HKDF_SHA256, self.keypair.public_key.to_public_bytes()),
                        (KEM_MLKEM768_X25519, self.public_key_bytes)):
            config += bytes([KEY_ID]) + kem.to_bytes(2, "big") + pk + (4).to_bytes(2, "big")
            config += KDF_HKDF_SHA256.to_bytes(2, "big") + AEAD_AES_256_GCM.to_bytes(2, "big")
        return bytes(config)

    def _open_request(self, enc: bytes, body: bytes) -> "tuple[bytes, bytes]":
        suite, keypair = (self.hybrid_suite, self.hybrid_keypair) if len(enc) == 1120 else (self.suite, self.keypair)
        recipient = suite.create_recipient_context(enc, keypair.private_key, info=HPKE_REQUEST_INFO)
        plaintext = bytearray()
        offset = 0
        while offset < len(body):
            (chunk_len,) = struct.unpack_from(">I", body, offset)
            offset += LENGTH_PREFIX_SIZE
            if chunk_len == 0:
                continue
            plaintext += recipient.open(bytes(body[offset : offset + chunk_len]), b"")
            offset += chunk_len
        return bytes(plaintext), recipient.export(EXPORT_LABEL, EXPORT_LENGTH)

    def _encrypt_response(
        self, exported: bytes, enc: bytes, plaintext: bytes
    ) -> "tuple[bytes, bytes]":
        response_nonce = os.urandom(RESPONSE_NONCE_LENGTH)
        key, nonce_base = core.derive_keys(exported, enc, response_nonce)
        size = self.chunk_size or max(len(plaintext), 1)
        framed = bytearray()
        for seq, start in enumerate(range(0, len(plaintext), size)):
            chunk = plaintext[start : start + size]
            sealed = AESGCM(key).encrypt(core.nonce_for(nonce_base, seq), chunk, b"")
            framed += struct.pack(">I", len(sealed)) + sealed
        return response_nonce, bytes(framed)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.last_request = request
        if request.url.path == KEYS_PATH:
            return httpx.Response(
                200, headers={"content-type": KEYS_MEDIA_TYPE}, content=self.config_bytes()
            )
        enc_hex = request.headers.get(ENCAPSULATED_KEY_HEADER)
        body = request.read()
        if not enc_hex:
            return httpx.Response(200, content=b"plaintext ok")
        enc = bytes.fromhex(enc_hex)
        request_plaintext, exported = self._open_request(enc, body)
        response_nonce, framed = self._encrypt_response(exported, enc, b"echo:" + request_plaintext)
        headers = {RESPONSE_NONCE_HEADER: response_nonce.hex()}
        return httpx.Response(200, headers=headers, content=framed)

    def http_client(self, handler=None) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(handler or self.handler))

    def make_client(self, http_client: Optional[httpx.Client] = None) -> Client:
        http_client = http_client or self.http_client()
        return Client(DEFAULT_BASE_URL, PublicKey(self.public_key_bytes), http_client=http_client)


@pytest.fixture
def make_server():
    return lambda **kwargs: MockServer(**kwargs)


@pytest.fixture
def server() -> MockServer:
    return MockServer()
