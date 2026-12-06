//! crypto: the native primitives of the Rust glue (docs/ports.md section 1),
//! bytes in and bytes out, and `Native`, the one object of the Native trait
//! (shared/native.dfy) handed to every core.
//!
//! | method                | used by  | library                                                                 |
//! | x25519                | EHBP     | x25519-dalek                                                            |
//! | ml_kem768_encaps      | EHBP     | ml-kem                                                                  |
//! | sha3                  | EHBP     | sha3                                                                    |
//! | hmac_sha256           | EHBP     | hmac with sha2                                                          |
//! | aead_seal             | EHBP     | aes-gcm                                                                 |
//! | aead_open             | EHBP     | aes-gcm                                                                 |
//! | random_bytes          | EHBP     | rand OsRng                                                              |
//! | sha256                | Sigstore | sha2                                                                    |
//! | sha384                | Sigstore | sha2                                                                    |
//! | verify_ecdsa          | Sigstore | p256/p384 `verify_prehash` over the digest, DER signature (the artifact signature only) |
//! | verify_ecdsa_sha256   | Sigstore | sha2 then verify_ecdsa                                                  |
//! | verify_ecdsa_sha384   | Sigstore | sha2 then verify_ecdsa                                                  |
//! | verify_ed25519        | Sigstore | ed25519-dalek `verify_strict`                                           |
//! | verify_rsa_pss_sha384 | Verifier | rsa RSASSA-PSS SHA-384, MGF1-SHA-384, salt 48, over the message         |

use aes_gcm::{
    aead::{consts::U12, Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use dafny_runtime::{DynAny, Object, UpcastObject, UpcastObjectFn};
use ehbp_core::EHBPEvents as ev;
use ehbp_core::EHBP::Sequence;
use ehbp_core::{Native as native, Sigstore as sigstore, Verifier as verifier};
use hmac::{Hmac, Mac};
use ml_kem::{kem::Encapsulate, EncapsulationKey768};
use p256::{ecdsa::signature::hazmat::PrehashVerifier, pkcs8::DecodePublicKey};
use rand::{rngs::OsRng, TryRngCore};
use sha2::{Digest, Sha256, Sha384};

use crate::core::{bytes, seq};

// crypto: one native call each, bytes in, bytes out. A failure is an empty
// result (or ok false for aead_open), which the core rejects by length.
// x25519-dalek (its raw output; the core refuses an all-zero one), ml-kem (the system RNG), sha3, hmac with
// sha2, aes-gcm, rand's OsRng.

#[rustfmt::skip]
fn gcm<'a>(key: &[u8], nonce: &'a [u8]) -> Option<(Aes256Gcm, &'a Nonce<U12>)> {
    Some((Aes256Gcm::new_from_slice(key).ok()?, <&Nonce<U12>>::try_from(nonce).ok()?))
}

#[rustfmt::skip]
pub(crate) fn x25519(scalar: &[u8], point: &[u8]) -> Vec<u8> {
    let (scalar, point) = (<[u8; 32]>::try_from(scalar).ok(), <[u8; 32]>::try_from(point).ok());
    scalar.zip(point).map(|(s, p)| x25519_dalek::x25519(s, p).to_vec()).unwrap_or_default()
}

#[rustfmt::skip]
pub(crate) fn ml_kem768_encaps(pk: &[u8]) -> (Vec<u8>, Vec<u8>) {
    match <[u8; 1184]>::try_from(pk).ok().and_then(|b| EncapsulationKey768::new(&b.into()).ok()) {
        Some(ek) => { let (ct, ss) = ek.encapsulate(); (ss.to_vec(), ct.to_vec()) }
        None => (Vec::new(), Vec::new()),
    }
}

#[rustfmt::skip]
pub(crate) fn sha3(data: &[u8]) -> Vec<u8> { <sha3::Sha3_256 as sha3::Digest>::digest(data).to_vec() }

#[rustfmt::skip]
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    <Hmac<Sha256> as Mac>::new_from_slice(key).ok().map(|mut mac| { mac.update(data); mac.finalize().into_bytes().to_vec() }).unwrap_or_default()
}

#[rustfmt::skip]
pub(crate) fn aead_seal(key: &[u8], nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
    gcm(key, nonce).and_then(|(g, n)| g.encrypt(n, plaintext).ok()).unwrap_or_default()
}

#[rustfmt::skip]
pub(crate) fn aead_open(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> (bool, Vec<u8>) {
    match gcm(key, nonce).and_then(|(g, n)| g.decrypt(n, ciphertext).ok()) { Some(v) => (true, v), None => (false, Vec::new()) }
}

#[rustfmt::skip]
pub(crate) fn random_bytes(length: usize) -> Vec<u8> {
    let mut out = vec![0; length];
    OsRng.try_fill_bytes(&mut out).ok().map(|()| out).unwrap_or_default()
}

// Sigstore (sigstore/core.dfy, trait Crypto): the key is SPKI DER, parsed by
// the curve crate; any malformation is false. Verifier adds RSASSA-PSS.

#[rustfmt::skip]
pub(crate) fn sha256(data: &[u8]) -> Vec<u8> { Sha256::digest(data).to_vec() }
#[rustfmt::skip]
pub(crate) fn sha384(data: &[u8]) -> Vec<u8> { Sha384::digest(data).to_vec() }

/// ECDSA over a precomputed digest (SHA-256 or SHA-384 by its length), P-256 or P-384 by the key, DER Ecdsa-Sig-Value.
#[rustfmt::skip]
pub(crate) fn verify_ecdsa(spki: &[u8], digest: &[u8], sig: &[u8]) -> bool {
    if !matches!(digest.len(), 32 | 48) { return false; }
    if let Ok(key) = p256::ecdsa::VerifyingKey::from_public_key_der(spki) {
        return p256::ecdsa::Signature::from_der(sig).is_ok_and(|s| key.verify_prehash(digest, &s).is_ok());
    }
    p384::ecdsa::VerifyingKey::from_public_key_der(spki).is_ok_and(|key| p384::ecdsa::Signature::from_der(sig).is_ok_and(|s| key.verify_prehash(digest, &s).is_ok()))
}

#[rustfmt::skip]
pub(crate) fn verify_ecdsa_sha256(spki: &[u8], msg: &[u8], sig: &[u8]) -> bool { verify_ecdsa(spki, &sha256(msg), sig) }
#[rustfmt::skip]
pub(crate) fn verify_ecdsa_sha384(spki: &[u8], msg: &[u8], sig: &[u8]) -> bool { verify_ecdsa(spki, &sha384(msg), sig) }

/// Ed25519 over the message, 64-byte signature; strict RFC 8032. The SPKI of an Ed25519 key has one encoding (RFC 8410): the 12-byte prefix then the point.
#[rustfmt::skip]
pub(crate) fn verify_ed25519(spki: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Some(point), Ok(sig)) = (spki.strip_prefix(b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00"), ed25519_dalek::Signature::from_slice(sig)) else { return false };
    <[u8; 32]>::try_from(point).ok().and_then(|p| ed25519_dalek::VerifyingKey::from_bytes(&p).ok()).is_some_and(|key| key.verify_strict(msg, &sig).is_ok())
}

/// RSASSA-PSS with SHA-384, MGF1-SHA-384 and a 48-byte salt over the message.
#[rustfmt::skip]
pub(crate) fn verify_rsa_pss_sha384(spki: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    rsa::RsaPublicKey::from_public_key_der(spki).is_ok_and(|key| key.verify(rsa::pss::Pss::new_with_salt::<Sha384>(48), &sha384(msg), sig).is_ok())
}

/// The Native trait (shared/native.dfy): each method converts at the runtime boundary and calls one
/// binding. One struct; the `object` accessors are its handle as each core's trait object.
pub(crate) struct Native;

#[rustfmt::skip]
impl Native {
    pub fn ehbp() -> Object<dyn ev::Crypto> { UpcastObject::<dyn ev::Crypto>::upcast(Object::new(Native).as_ref()) }
    pub fn sigstore() -> Object<dyn sigstore::Crypto> { UpcastObject::<dyn sigstore::Crypto>::upcast(Object::new(Native).as_ref()) }
    pub fn verifier() -> Object<dyn verifier::Crypto> { UpcastObject::<dyn verifier::Crypto>::upcast(Object::new(Native).as_ref()) }
}

impl native::Native for Native {}

#[rustfmt::skip]
impl ev::Crypto for Native {
    fn X25519(&self, scalar: &Sequence<u8>, point: &Sequence<u8>) -> Sequence<u8> { seq(&x25519(&bytes(scalar), &bytes(point))) }
    fn MlKem768Encaps(&self, pk: &Sequence<u8>) -> (Sequence<u8>, Sequence<u8>) { let (ss, ct) = ml_kem768_encaps(&bytes(pk)); (seq(&ss), seq(&ct)) }
    fn Sha3(&self, data: &Sequence<u8>) -> Sequence<u8> { seq(&sha3(&bytes(data))) }
    fn HmacSha256(&self, key: &Sequence<u8>, data: &Sequence<u8>) -> Sequence<u8> { seq(&hmac_sha256(&bytes(key), &bytes(data))) }
    fn AeadSeal(&self, key: &Sequence<u8>, nonce: &Sequence<u8>, plaintext: &Sequence<u8>) -> Sequence<u8> { seq(&aead_seal(&bytes(key), &bytes(nonce), &bytes(plaintext))) }
    fn AeadOpen(&self, key: &Sequence<u8>, nonce: &Sequence<u8>, ciphertext: &Sequence<u8>) -> (bool, Sequence<u8>) { let (ok, plaintext) = aead_open(&bytes(key), &bytes(nonce), &bytes(ciphertext)); (ok, seq(&plaintext)) }
    fn RandomBytes(&self, length: &ehbp_core::EHBP::nat) -> Sequence<u8> { seq(&random_bytes(length.clone().into())) }
}

#[rustfmt::skip]
impl sigstore::Crypto for Native {
    fn Sha256(&self, b: &Sequence<u8>) -> Sequence<u8> { seq(&sha256(&bytes(b))) }
    fn Sha384(&self, b: &Sequence<u8>) -> Sequence<u8> { seq(&sha384(&bytes(b))) }
    fn VerifyEcdsa(&self, spki: &Sequence<u8>, digest: &Sequence<u8>, sig: &Sequence<u8>) -> bool { verify_ecdsa(&bytes(spki), &bytes(digest), &bytes(sig)) }
    fn VerifyEd25519(&self, spki: &Sequence<u8>, msg: &Sequence<u8>, sig: &Sequence<u8>) -> bool { verify_ed25519(&bytes(spki), &bytes(msg), &bytes(sig)) }
    fn VerifyEcdsaSha256(&self, spki: &Sequence<u8>, msg: &Sequence<u8>, sig: &Sequence<u8>) -> bool { verify_ecdsa_sha256(&bytes(spki), &bytes(msg), &bytes(sig)) }
    fn VerifyEcdsaSha384(&self, spki: &Sequence<u8>, msg: &Sequence<u8>, sig: &Sequence<u8>) -> bool { verify_ecdsa_sha384(&bytes(spki), &bytes(msg), &bytes(sig)) }
}

#[rustfmt::skip]
impl verifier::Crypto for Native {
    fn VerifyRsaPssSha384(&self, spki: &Sequence<u8>, msg: &Sequence<u8>, sig: &Sequence<u8>) -> bool { verify_rsa_pss_sha384(&bytes(spki), &bytes(msg), &bytes(sig)) }
}

impl UpcastObject<DynAny> for Native {
    UpcastObjectFn!(DynAny);
}
impl UpcastObject<dyn ev::Crypto> for Native {
    UpcastObjectFn!(dyn ev::Crypto);
}
impl UpcastObject<dyn sigstore::Crypto> for Native {
    UpcastObjectFn!(dyn sigstore::Crypto);
}
impl UpcastObject<dyn verifier::Crypto> for Native {
    UpcastObjectFn!(dyn verifier::Crypto);
}
impl UpcastObject<dyn native::Native> for Native {
    UpcastObjectFn!(dyn native::Native);
}
