// crypto: the native primitives of the JavaScript glue (docs/ports.md
// section 1), bytes in and bytes out. EHBP's five are awaited by pump.ts in
// `perform` (WebCrypto is asynchronous). Sigstore.Verify is a synchronous
// Dafny method over its Crypto trait, so its four are @noble (synchronous)
// and `sigstoreCrypto` is the trait object the shim hands the core.
//
// | method        | used by  | library                                    |
// | x25519        | EHBP     | @noble/curves (sync)                       |
// | hmacSha256    | EHBP     | WebCrypto (async)                          |
// | aeadSeal      | EHBP     | WebCrypto (async)                          |
// | aeadOpen      | EHBP     | WebCrypto (async)                          |
// | randomBytes   | EHBP     | WebCrypto getRandomValues (sync)           |
// | sha256        | Sigstore | @noble/hashes (sync)                       |
// | sha384        | Sigstore | @noble/hashes (sync)                       |
// | verifyEcdsa   | Sigstore | @noble/curves p256, p384 over the digest   |
// | verifyEd25519 | Sigstore | @noble/curves ed25519 over the message     |
import { ed25519, x25519 as curve } from '@noble/curves/ed25519.js';
import { p256, p384 } from '@noble/curves/nist.js';
import { sha256 as nobleSha256, sha384 as nobleSha384 } from '@noble/hashes/sha2.js';
import { type Bytes, EMPTY, Sigstore, core, num } from '../bundle.js';
import { bytes, seq } from './pump.js';

// crypto: one native call each, bytes in, bytes out. A failure is an empty
// result (or ok false for aeadOpen), which the core rejects by length.
// X25519 is @noble/curves (raw output; the core refuses an all-zero one) because WebCrypto's X25519 is not
// universal; AES-GCM, HMAC-SHA256 and randomness are WebCrypto (crypto.subtle / getRandomValues).
// WebCrypto refuses an empty HMAC key; HMAC zero-pads keys to the block size, so 32 zero bytes is the same key.

const subtle = globalThis.crypto.subtle;
const buf = (b: Uint8Array): BufferSource => b as unknown as BufferSource;
const aesKey = (key: Uint8Array, nonce: Uint8Array, usage: KeyUsage): Promise<CryptoKey> => {
  if (nonce.length !== num(core.NonceLength)) throw new Error('nonce length'); // WebCrypto would accept any iv
  return subtle.importKey('raw', buf(key), 'AES-GCM', false, [usage]);
};

export function x25519(scalar: Uint8Array, point: Uint8Array): Uint8Array {
  try {
    return curve.getSharedSecret(scalar, point);
  } catch { return EMPTY; }
}

export async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  try {
    let k = await subtle.importKey('raw', buf(key.length ? key : new Uint8Array(32)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await subtle.sign('HMAC', k, buf(data)));
  } catch { return EMPTY; }
}

export async function aeadSeal(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
  try {
    return new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: buf(nonce) }, await aesKey(key, nonce, 'encrypt'), buf(plaintext)));
  } catch { return EMPTY; }
}

export async function aeadOpen(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array): Promise<[boolean, Uint8Array]> {
  try {
    return [true, new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: buf(nonce) }, await aesKey(key, nonce, 'decrypt'), buf(ciphertext)))];
  } catch { return [false, EMPTY]; }
}

export function randomBytes(length: number): Uint8Array {
  try {
    return globalThis.crypto.getRandomValues(new Uint8Array(length));
  } catch { return EMPTY; }
}

// Sigstore (sigstore/core.dfy, trait Crypto): the key is SPKI DER, parsed by
// the core's own ParseSpki to its kind and raw point; a failure is false.

export function sha256(data: Uint8Array): Uint8Array {
  return nobleSha256(data);
}

export function sha384(data: Uint8Array): Uint8Array {
  return nobleSha384(data);
}

/** ECDSA over a precomputed digest (no prehash), DER Ecdsa-Sig-Value; high-S accepted as OpenSSL does. */
export function verifyEcdsa(spkiDer: Uint8Array, digest: Uint8Array, derSig: Uint8Array): boolean {
  try {
    const k = Sigstore.__default.ParseSpki(seq(spkiDer));
    if (!k.is_Ok) return false;
    const ecdsa = k.dtor_value.dtor_kind.is_P256 ? p256 : k.dtor_value.dtor_kind.is_P384 ? p384 : undefined;
    return ecdsa !== undefined && ecdsa.verify(derSig, digest, bytes(k.dtor_value.dtor_point), { prehash: false, lowS: false, format: 'der' });
  } catch { return false; }
}

/** Ed25519 over the message, 64-byte signature; strict RFC 8032 (no ZIP215), as the Python reference's OpenSSL. */
export function verifyEd25519(spkiDer: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  try {
    const k = Sigstore.__default.ParseSpki(seq(spkiDer));
    return k.is_Ok && k.dtor_value.dtor_kind.is_Ed25519 && sig.length === 64 && ed25519.verify(sig, msg, bytes(k.dtor_value.dtor_point), { zip215: false });
  } catch { return false; }
}

/** The core's Crypto trait object: one conversion and one binding call per method. */
export const sigstoreCrypto = {
  Sha256: (b: Bytes): Bytes => seq(sha256(bytes(b))),
  Sha384: (b: Bytes): Bytes => seq(sha384(bytes(b))),
  VerifyEcdsa: (spki: Bytes, digest: Bytes, sig: Bytes): boolean => verifyEcdsa(bytes(spki), bytes(digest), bytes(sig)),
  VerifyEd25519: (spki: Bytes, msg: Bytes, sig: Bytes): boolean => verifyEd25519(bytes(spki), bytes(msg), bytes(sig)),
};
