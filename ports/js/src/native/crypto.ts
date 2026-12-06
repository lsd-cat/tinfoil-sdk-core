// crypto: the native primitives of the JavaScript glue (docs/ports.md
// section 1), bytes in and bytes out, and `native`, the one object of the
// Native trait (shared/native.dfy) handed to every core. The cores call it
// from methods that build/patch-runtime.py makes asynchronous (asyncify), so
// the methods are WebCrypto. Only the digest form of ECDSA stays
// synchronous, on noble: WebCrypto hashes the message itself.
//
// | method             | used by  | library                                          |
// | x25519             | EHBP     | @noble/curves (sync)                             |
// | mlKem768Encaps     | EHBP     | @noble/post-quantum ml_kem768 (sync)             |
// | sha3               | EHBP     | @noble/hashes sha3_256 (sync)                    |
// | hmacSha256         | EHBP     | WebCrypto (async)                                |
// | aeadSeal           | EHBP     | WebCrypto (async)                                |
// | aeadOpen           | EHBP     | WebCrypto (async)                                |
// | randomBytes        | EHBP     | WebCrypto getRandomValues (sync)                 |
// | sha256             | Sigstore | WebCrypto digest (async)                         |
// | sha384             | Sigstore | WebCrypto digest (async)                         |
// | verifyEcdsa        | Sigstore | @noble/curves p256, p384 over the digest (the artifact signature only) |
// | verifyEcdsaSha256  | Sigstore | WebCrypto ECDSA over the message (async)         |
// | verifyEcdsaSha384  | Sigstore | WebCrypto ECDSA over the message (async)         |
// | verifyEd25519      | Sigstore | WebCrypto Ed25519 where present, else @noble/curves ed25519 |
// | verifyRsaPssSha384 | Verifier | WebCrypto RSA-PSS over the message (async)       |
import { ed25519, x25519 as curve } from '@noble/curves/ed25519.js';
import { p256, p384 } from '@noble/curves/nist.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { type BigNumber, type Bytes, EMPTY, Sigstore, _dafny, core, num } from '../bundle.js';

// crypto: one native call each, bytes in, bytes out. A failure is an empty
// result (or ok false for aeadOpen), which the core rejects by length.
// X25519 is @noble/curves (raw output; the core refuses an all-zero one) because WebCrypto's X25519 is not
// universal; ML-KEM-768 and SHA3-256 are noble too (WebCrypto has neither; the core checks the ML-KEM key, which
// noble does not); AES-GCM, HMAC-SHA256 and randomness are WebCrypto (crypto.subtle / getRandomValues).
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

export function mlKem768Encaps(pk: Uint8Array): [Uint8Array, Uint8Array] {
  try {
    const { sharedSecret, cipherText } = ml_kem768.encapsulate(pk);
    return [sharedSecret, cipherText];
  } catch { return [EMPTY, EMPTY]; }
}

export function sha3(data: Uint8Array): Uint8Array {
  return sha3_256(data);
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

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle.digest('SHA-256', buf(data)));
}

export async function sha384(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle.digest('SHA-384', buf(data)));
}

/** The content range of a DER value of `tag` at `at`; a long-form length is minimal (strict DER), up to two bytes. */
function der(b: Uint8Array, at: number, tag: number): [number, number] | undefined {
  if (b[at] !== tag) return undefined;
  let len = b[at + 1], i = at + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 2 || b[i] === 0) return undefined;
    len = 0;
    for (let k = 0; k < n; k++) len = len * 256 + b[i++];
    if (len < 0x80) return undefined;
  }
  return i + len <= b.length ? [i, i + len] : undefined;
}

/** The raw r || s (n bytes each) of a strict DER Ecdsa-Sig-Value: positive minimal INTEGERs, nothing trailing; undefined otherwise. */
function rawSig(sig: Uint8Array, n: number): Uint8Array | undefined {
  const top = der(sig, 0, 0x30), r = top && der(sig, top[0], 0x02), s = r && der(sig, r[1], 0x02);
  if (!top || !r || !s || top[1] !== sig.length || s[1] !== top[1]) return undefined;
  const out = new Uint8Array(2 * n);
  for (const [i, [a, b]] of [r, s].entries()) {
    if (a === b || sig[a] & 0x80 || (b - a > 1 && sig[a] === 0 && !(sig[a + 1] & 0x80))) return undefined;
    const from = sig[a] === 0 ? a + 1 : a;
    if (b - from > n) return undefined;
    out.set(sig.subarray(from, b), (i + 1) * n - (b - from));
  }
  return out;
}

/** The curve of an EC SPKI as the core parses it: its WebCrypto name and coordinate size. */
function curveOf(spkiDer: Uint8Array): { name: 'P-256' | 'P-384'; n: number } | undefined {
  const k = Sigstore.__default.ParseSpki(new _dafny.Bytes(spkiDer));
  if (!k.is_Ok) return undefined;
  return k.dtor_value.dtor_kind.is_P256 ? { name: 'P-256', n: 32 } : k.dtor_value.dtor_kind.is_P384 ? { name: 'P-384', n: 48 } : undefined;
}

/** ECDSA over a precomputed digest (no prehash), DER Ecdsa-Sig-Value; high-S accepted as OpenSSL does. */
export function verifyEcdsa(spkiDer: Uint8Array, digest: Uint8Array, derSig: Uint8Array): boolean {
  try {
    const k = Sigstore.__default.ParseSpki(new _dafny.Bytes(spkiDer));
    if (!k.is_Ok) return false;
    const ecdsa = k.dtor_value.dtor_kind.is_P256 ? p256 : k.dtor_value.dtor_kind.is_P384 ? p384 : undefined;
    return ecdsa !== undefined && ecdsa.verify(derSig, digest, k.dtor_value.dtor_point.toBytes(), { prehash: false, lowS: false, format: 'der' });
  } catch { return false; }
}

/** ECDSA over the message, hashed by WebCrypto: the verdict of hashing then verifyEcdsa (high-S accepted). */
async function ecdsa(spkiDer: Uint8Array, msg: Uint8Array, derSig: Uint8Array, hash: 'SHA-256' | 'SHA-384'): Promise<boolean> {
  try {
    const c = curveOf(spkiDer), raw = c && rawSig(derSig, c.n);
    if (!c || !raw) return false;
    const key = await subtle.importKey('spki', buf(spkiDer), { name: 'ECDSA', namedCurve: c.name }, false, ['verify']);
    return await subtle.verify({ name: 'ECDSA', hash }, key, buf(raw), buf(msg));
  } catch { return false; }
}
export const verifyEcdsaSha256 = (spkiDer: Uint8Array, msg: Uint8Array, derSig: Uint8Array): Promise<boolean> => ecdsa(spkiDer, msg, derSig, 'SHA-256');
export const verifyEcdsaSha384 = (spkiDer: Uint8Array, msg: Uint8Array, derSig: Uint8Array): Promise<boolean> => ecdsa(spkiDer, msg, derSig, 'SHA-384');

/** Ed25519 over the message, 64-byte signature; strict RFC 8032 (no ZIP215), as the Python reference's OpenSSL. WebCrypto where it has Ed25519, else noble. */
export async function verifyEd25519(spkiDer: Uint8Array, msg: Uint8Array, sig: Uint8Array): Promise<boolean> {
  try {
    const k = Sigstore.__default.ParseSpki(new _dafny.Bytes(spkiDer));
    if (!k.is_Ok || !k.dtor_value.dtor_kind.is_Ed25519 || sig.length !== 64) return false;
    try {
      const key = await subtle.importKey('spki', buf(spkiDer), 'Ed25519', false, ['verify']);
      return await subtle.verify('Ed25519', key, buf(sig), buf(msg));
    } catch {
      return ed25519.verify(sig, msg, k.dtor_value.dtor_point.toBytes(), { zip215: false });
    }
  } catch { return false; }
}

// Verifier (verifier/core.dfy, trait Crypto): RSASSA-PSS with SHA-384,
// MGF1-SHA-384 and a 48-byte salt over the message; the SPKI goes to WebCrypto as is.

/** RSASSA-PSS over the message; false on any malformation. */
export async function verifyRsaPssSha384(spkiDer: Uint8Array, msg: Uint8Array, sig: Uint8Array): Promise<boolean> {
  try {
    const key = await subtle.importKey('spki', buf(spkiDer), { name: 'RSA-PSS', hash: 'SHA-384' }, false, ['verify']);
    return await subtle.verify({ name: 'RSA-PSS', saltLength: 48 }, key, buf(sig), buf(msg));
  } catch { return false; }
}

/** The Native trait object (shared/native.dfy): one conversion and one binding call per method, handed to every core. */
export const native = {
  X25519(scalar: Bytes, point: Bytes): Bytes { return new _dafny.Bytes(x25519(scalar.toBytes(), point.toBytes())); },
  MlKem768Encaps(pk: Bytes): [Bytes, Bytes] { const [ss, ct] = mlKem768Encaps(pk.toBytes()); return [new _dafny.Bytes(ss), new _dafny.Bytes(ct)]; },
  Sha3(data: Bytes): Bytes { return new _dafny.Bytes(sha3(data.toBytes())); },
  async HmacSha256(key: Bytes, data: Bytes): Promise<Bytes> { return new _dafny.Bytes(await hmacSha256(key.toBytes(), data.toBytes())); },
  async AeadSeal(key: Bytes, nonce: Bytes, plaintext: Bytes): Promise<Bytes> { return new _dafny.Bytes(await aeadSeal(key.toBytes(), nonce.toBytes(), plaintext.toBytes())); },
  async AeadOpen(key: Bytes, nonce: Bytes, ciphertext: Bytes): Promise<[boolean, Bytes]> { const [ok, plaintext] = await aeadOpen(key.toBytes(), nonce.toBytes(), ciphertext.toBytes()); return [ok, new _dafny.Bytes(plaintext)]; },
  RandomBytes(length: BigNumber): Bytes { return new _dafny.Bytes(randomBytes(num(length))); },
  Sha256: async (b: Bytes): Promise<Bytes> => new _dafny.Bytes(await sha256(b.toBytes())),
  Sha384: async (b: Bytes): Promise<Bytes> => new _dafny.Bytes(await sha384(b.toBytes())),
  VerifyEcdsa: (spki: Bytes, digest: Bytes, sig: Bytes): boolean => verifyEcdsa(spki.toBytes(), digest.toBytes(), sig.toBytes()),
  VerifyEcdsaSha256: (spki: Bytes, msg: Bytes, sig: Bytes): Promise<boolean> => verifyEcdsaSha256(spki.toBytes(), msg.toBytes(), sig.toBytes()),
  VerifyEcdsaSha384: (spki: Bytes, msg: Bytes, sig: Bytes): Promise<boolean> => verifyEcdsaSha384(spki.toBytes(), msg.toBytes(), sig.toBytes()),
  VerifyEd25519: (spki: Bytes, msg: Bytes, sig: Bytes): Promise<boolean> => verifyEd25519(spki.toBytes(), msg.toBytes(), sig.toBytes()),
  VerifyRsaPssSha384: (spki: Bytes, msg: Bytes, sig: Bytes): Promise<boolean> => verifyRsaPssSha384(spki.toBytes(), msg.toBytes(), sig.toBytes()),
};
