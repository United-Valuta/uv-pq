//! KEM suite 0x0003: pure ML-KEM-1024 (FIPS 203, category 5), no classical component.
//! The CNSA 2.0 end state; opt-in only (`Policy::cnsa2()`, `Profile::PurePq`), not in `Policy::default()`.
//! Secret = 32-byte seed, (d || z) = SHAKE256(seed, 64) as in the hybrid suites; the shared secret is the
//! FIPS 203 shared secret unchanged (the envelope KDF binds suite id and context). ML-KEM via RustCrypto `ml-kem`.

use ml_kem::{Decapsulate, DecapsulationKey1024, EncapsulationKey1024, KeyExport, Seed};
use zeroize::{Zeroize, Zeroizing};

use crate::primitives::{random, shake256};
use crate::Error;

pub const SECRET_KEY_BYTES: usize = 32;
pub const PUBLIC_KEY_BYTES: usize = 1568;
pub const CIPHERTEXT_BYTES: usize = 1568;

fn expand(sk: &[u8]) -> Result<DecapsulationKey1024, Error> {
    if sk.len() != SECRET_KEY_BYTES {
        return Err(Error::Key("ML-KEM-1024 secret key must be 32 bytes"));
    }
    let mut e = Zeroizing::new([0u8; 64]);
    shake256(sk, &mut e[..]);
    let mut seed = Seed::default();
    seed.copy_from_slice(&e[..]);
    Ok(DecapsulationKey1024::from_seed(seed))
}

pub fn public_key(sk: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(expand(sk)?.encapsulation_key().to_bytes().to_vec())
}

pub fn generate() -> (Zeroizing<[u8; 32]>, Vec<u8>) {
    let sk = Zeroizing::new(random::<32>());
    let pk = public_key(&sk[..]).expect("32-byte seed");
    (sk, pk)
}

/// Deterministic encapsulation with message m; test vectors only.
pub fn encapsulate_derand(pk: &[u8], m: &[u8; 32]) -> Result<([u8; 32], Vec<u8>), Error> {
    if pk.len() != PUBLIC_KEY_BYTES {
        return Err(Error::Key("ML-KEM-1024 public key must be 1568 bytes"));
    }
    let arr = pk.try_into().map_err(|_| Error::Key("ML-KEM-1024 public key length"))?;
    // FIPS 203 encapsulation-key check (modulus check) inside `new`.
    let ek = EncapsulationKey1024::new(arr).map_err(|_| Error::Key("invalid ML-KEM-1024 public key"))?;
    let mut mm = ml_kem::B32::default();
    mm.copy_from_slice(m);
    let (ct, ss) = ek.encapsulate_deterministic(&mm);
    mm.zeroize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&ss);
    Ok((out, ct.to_vec()))
}

pub fn encapsulate(pk: &[u8]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), Error> {
    let m = Zeroizing::new(random::<32>());
    let (ss, ct) = encapsulate_derand(pk, &m)?;
    Ok((Zeroizing::new(ss), ct))
}

pub fn decapsulate(ct: &[u8], sk: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    if ct.len() != CIPHERTEXT_BYTES {
        return Err(Error::Kem("ML-KEM-1024 ciphertext must be 1568 bytes"));
    }
    let dk = expand(sk)?;
    // Implicit rejection per FIPS 203: a wrong ciphertext gives a pseudorandom key, not an error.
    let ss = dk.decapsulate_slice(ct).map_err(|_| Error::Kem("ML-KEM ciphertext length"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&ss);
    Ok(out)
}
