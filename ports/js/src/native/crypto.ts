// crypto: the native primitives of the JavaScript glue (docs/ports.md
// section 1), bytes in and bytes out. EHBP's five are awaited by pump.ts in
// `perform` (WebCrypto is asynchronous). Sigstore.Verify and Verifier.Verify
// are synchronous Dafny methods over their Crypto traits, so their five are
// @noble (synchronous) and `sigstoreCrypto` and `verifierCrypto` are the
// trait objects the shims hand the cores.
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
// | verifyRsaPss  | Verifier | bigint modular exponentiation, @noble/hashes sha384 (RFC 8017 9.1.2) |
import { ed25519, x25519 as curve } from '@noble/curves/ed25519.js';
import { p256, p384 } from '@noble/curves/nist.js';
import { bytesToNumberBE, numberToBytesBE } from '@noble/curves/utils.js';
import { sha256 as nobleSha256, sha384 as nobleSha384 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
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

// Verifier (verifier/core.dfy, trait Crypto): RSASSA-PSS over a SHA-384
// digest, salt 48, MGF1-SHA-384 (RFC 8017 9.1.2) on bigint; neither noble
// package has RSA and WebCrypto is asynchronous. The core reads no RSA key, so
// the RSAPublicKey (SEQUENCE of two INTEGERs) inside the SPKI is walked here.

/** The content range of a DER value of `tag` at `at`, lengths up to four bytes. */
function der(b: Uint8Array, at: number, tag: number): [number, number] | undefined {
  if (b[at] !== tag) return undefined;
  let len = b[at + 1], i = at + 2;
  if (len & 0x80) { const n = len & 0x7f; if (n > 4) return undefined; len = 0; for (let k = 0; k < n; k++) len = len * 256 + b[i++]; }
  return i + len <= b.length ? [i, i + len] : undefined;
}

/** The modulus and exponent of an rsaEncryption SPKI (the core's ParseSpki keeps the key bits as `point`). */
function rsaKey(spkiDer: Uint8Array): { n: bigint; e: bigint; k: number } | undefined {
  const s = Sigstore.__default.ParseSpki(seq(spkiDer));
  if (!s.is_Ok || !s.dtor_value.dtor_kind.is_OtherKey) return undefined;
  const key = bytes(s.dtor_value.dtor_point);
  const top = der(key, 0, 0x30), n = top && der(key, top[0], 0x02), e = n && der(key, n[1], 0x02);
  if (!top || !n || !e || e[1] !== top[1]) return undefined;
  const mod = key[n[0]] === 0 ? key.subarray(n[0] + 1, n[1]) : key.subarray(n[0], n[1]); // a positive INTEGER's leading zero
  return { n: bytesToNumberBE(mod), e: bytesToNumberBE(key.subarray(e[0], e[1])), k: mod.length };
}

function modPow(b: bigint, e: bigint, m: bigint): bigint {
  let r = 1n;
  for (b %= m; e > 0n; e >>= 1n) { if (e & 1n) r = r * b % m; b = b * b % m; }
  return r;
}

function mgf1(seed: Uint8Array, length: number): Uint8Array {
  const out = new Uint8Array(length);
  for (let c = 0; c * 48 < length; c++) out.set(nobleSha384(concatBytes(seed, new Uint8Array([c >>> 24, c >>> 16, c >>> 8, c]))).subarray(0, length - c * 48), c * 48);
  return out;
}

/** RSASSA-PSS-VERIFY with SHA-384, MGF1-SHA-384 and a 48-byte salt over a 48-byte digest; false on any malformation. */
export function verifyRsaPss(spkiDer: Uint8Array, digest: Uint8Array, sig: Uint8Array): boolean {
  try {
    const key = rsaKey(spkiDer);
    if (!key || digest.length !== 48 || sig.length !== key.k) return false;
    const s = bytesToNumberBE(sig);
    if (s >= key.n) return false;
    const emBits = key.n.toString(2).length - 1, emLen = Math.ceil(emBits / 8), topBits = 8 * emLen - emBits;
    const em = numberToBytesBE(modPow(s, key.e, key.n), emLen);
    if (emLen < 48 + 48 + 2 || em[emLen - 1] !== 0xbc || em[0] >> (8 - topBits) !== 0) return false;
    const h = em.subarray(emLen - 49, emLen - 1);
    const db = mgf1(h, emLen - 49).map((m, i) => em[i] ^ m);
    db[0] &= 0xff >> topBits;
    const ps = emLen - 48 - 48 - 2;
    if (db.subarray(0, ps).some((x) => x !== 0) || db[ps] !== 0x01) return false;
    const hp = nobleSha384(concatBytes(new Uint8Array(8), digest, db.subarray(ps + 1)));
    return h.every((x, i) => x === hp[i]);
  } catch { return false; }
}

/** The Sigstore core's Crypto trait object: one conversion and one binding call per method. */
export const sigstoreCrypto = {
  Sha256: (b: Bytes): Bytes => seq(sha256(bytes(b))),
  Sha384: (b: Bytes): Bytes => seq(sha384(bytes(b))),
  VerifyEcdsa: (spki: Bytes, digest: Bytes, sig: Bytes): boolean => verifyEcdsa(bytes(spki), bytes(digest), bytes(sig)),
  VerifyEd25519: (spki: Bytes, msg: Bytes, sig: Bytes): boolean => verifyEd25519(bytes(spki), bytes(msg), bytes(sig)),
};

/** The verifier core's Crypto trait object: the Sigstore one plus RSASSA-PSS. */
export const verifierCrypto = {
  ...sigstoreCrypto,
  VerifyRsaPss: (spki: Bytes, digest: Bytes, sig: Bytes): boolean => verifyRsaPss(bytes(spki), bytes(digest), bytes(sig)),
};
