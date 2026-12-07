//! Thin wrappers over RustCrypto. No primitive is implemented here.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use hkdf::Hkdf;
use sha2::{Digest, Sha512};
use shake::{ExtendableOutput, Update};
use sha3::Sha3_256;
use shake::Shake256;
use subtle::ConstantTimeEq;

use crate::Error;

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS randomness unavailable");
    b
}

pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

pub fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

pub fn shake256(data: &[u8], out: &mut [u8]) {
    let mut h = Shake256::default();
    Update::update(&mut h, data);
    h.finalize_xof_into(out);
}

/// HKDF-SHA-512 (RFC 5869).
pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha512>::new(Some(salt), ikm).expand(info, out).expect("HKDF output length");
}

pub fn aes_gcm_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let c = Aes256Gcm::new(key.into());
    c.encrypt(nonce.into(), Payload { msg: pt, aad }).expect("AES-GCM encrypt")
}

pub fn aes_gcm_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, Error> {
    if ct.len() < 16 {
        return Err(Error::Auth);
    }
    let c = Aes256Gcm::new(key.into());
    c.decrypt(nonce.into(), Payload { msg: ct, aad }).map_err(|_| Error::Auth)
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
