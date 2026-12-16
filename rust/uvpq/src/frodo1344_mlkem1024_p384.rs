//! KEM suite 0x0004: FRODO1344-MLKEM1024-P384, a second post-quantum anchor from different mathematics.
//!
//! Why: every other UV-PQ KEM rests, against a quantum adversary, on module lattices alone (ML-KEM). FrodoKEM
//! rests on plain (unstructured) LWE, a different hardness assumption. CIRG (statement 1, 30 Nov 2026) advises
//! "hybrids that combine schemes based on different mathematical foundations" after a quantum algorithm against
//! some structured (Ring/Module) lattice problems; it reports no improvement on unstructured lattices.
//!
//! Construction: the UK framework of draft-irtf-cfrg-hybrid-kems-12 §5.4 (universal combiner, no C2PRI
//! assumption on either component), unmodified, with
//! * KEM_PQ = FrodoKEM-1344-SHAKE (ISO/IEC 18033-2:2006/Amd 2:2026, standard salted variant), via RustCrypto
//!   `frodo-kem`. DeriveKeyPair(seed_PQ) = Frodo.KeyGen with its randomness (s || seedSE || z, 112 bytes)
//!   taken from seed_PQ instead of the RNG.
//! * KEM_T  = UV-PQ suite 0x0002 MLKEM1024-P384 (itself the CG framework of the same draft), seed 32 bytes.
//! * PRG = SHAKE256, KDF = SHA3-256, Label = "UVPQ-FRODO1344SHAKE-MLKEM1024-P384".
//!
//! ss = SHA3-256(ss_F || ss_T || ct_F || ct_T || ek_F || ek_T || Label); ct = ct_F || ct_T; ek = ek_F || ek_T.
//! The universal combiner keeps the hybrid IND-CCA if EITHER component is (draft §5.1.3). The draft's slot
//! names ("PQ", "T") are positional; here both slots carry post-quantum components and 0x0002 also carries
//! P-384. This exact instantiation is UV-PQ's own (no third-party vectors exist); every primitive and the
//! combiner are taken unchanged from the cited documents. Opt-in only (`Profile::DiversePq`,
//! `Policy::diverse_pq()`), not in `Policy::default()`.

use frodo_kem::{Algorithm, Ciphertext, DecryptionKey, EncryptionKey};
use rand_core::{TryCryptoRng, TryRng};
use zeroize::{Zeroize, Zeroizing};

use crate::primitives::{random, sha3_256, shake256};
use crate::{mlkem1024_p384 as t, Error};

const FRODO: Algorithm = Algorithm::FrodoKem1344Shake;
const FRODO_PK: usize = 21_520;
/// c1 || c2 || salt (the ISO salted variant appends the 64-byte salt to the ciphertext).
const FRODO_CT: usize = 21_696;
/// Frodo.KeyGen randomness: s (32) || seedSE (64) || z (16).
const FRODO_SEED: usize = 112;
const FRODO_MU: usize = 32;
const FRODO_SALT: usize = 64;
const LABEL: &[u8] = b"UVPQ-FRODO1344SHAKE-MLKEM1024-P384";

pub const SECRET_KEY_BYTES: usize = 32;
pub const PUBLIC_KEY_BYTES: usize = FRODO_PK + t::PUBLIC_KEY_BYTES;
pub const CIPHERTEXT_BYTES: usize = FRODO_CT + t::CIPHERTEXT_BYTES;
/// mu (32) || salt (64) for FrodoKEM, then the 80 bytes of 0x0002.
pub const ENCAPS_RANDOMNESS_BYTES: usize = FRODO_MU + FRODO_SALT + t::ENCAPS_RANDOMNESS_BYTES;

/// Hands a fixed byte string to `Frodo.KeyGen` as its randomness. KeyGen reads exactly FRODO_SEED bytes in one
/// call; anything else (a crate change) is detected and refused, never silently padded.
struct SeedRng<'a> {
    buf: &'a [u8],
    at: usize,
    overrun: bool,
}

impl SeedRng<'_> {
    fn take(&mut self, dst: &mut [u8]) {
        if self.at + dst.len() > self.buf.len() {
            self.overrun = true;
            dst.fill(0);
            return;
        }
        dst.copy_from_slice(&self.buf[self.at..self.at + dst.len()]);
        self.at += dst.len();
    }
}

impl TryRng for SeedRng<'_> {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.take(&mut b);
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.take(&mut b);
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.take(dst);
        Ok(())
    }
}

impl TryCryptoRng for SeedRng<'_> {}

struct Expanded {
    dk_f: DecryptionKey,
    ek_f: Vec<u8>,
    sk_t: Zeroizing<[u8; 32]>,
    ek_t: Vec<u8>,
}

/// Frodo.KeyGen with the given randomness (s || seedSE || z) instead of the RNG.
fn frodo_keygen(randomness: &[u8]) -> Result<(Vec<u8>, DecryptionKey), Error> {
    let mut rng = SeedRng { buf: randomness, at: 0, overrun: false };
    let (ek, dk) = FRODO.generate_keypair(&mut rng);
    if rng.overrun || rng.at != FRODO_SEED || randomness.len() != FRODO_SEED {
        return Err(Error::Backend("FrodoKEM key generation read an unexpected amount of randomness"));
    }
    let ek = ek.value().to_vec();
    if ek.len() != FRODO_PK {
        return Err(Error::Backend("FrodoKEM-1344 public key length"));
    }
    Ok((ek, dk))
}

/// The FrodoKEM-1344-SHAKE component alone, on the same code path as the suite (key generation from given
/// randomness, deterministic encapsulation, decapsulation). Test hook for the official known-answer test
/// (vectors/frodokem1344shake-kat0.json); returns (pk, sk, ct, ss from encapsulation, ss from decapsulation).
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub fn frodo_component_kat(keygen_randomness: &[u8], mu_salt: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>), Error> {
    if mu_salt.len() != FRODO_MU + FRODO_SALT {
        return Err(Error::Key("mu || salt must be 96 bytes"));
    }
    let (ek, dk) = frodo_keygen(keygen_randomness)?;
    let pk = EncryptionKey::from_bytes(FRODO, &ek).map_err(|_| Error::Key("FrodoKEM-1344 public key"))?;
    let (ct, ss) = FRODO.encapsulate(&pk, &mu_salt[..FRODO_MU], &mu_salt[FRODO_MU..]).map_err(|_| Error::Kem("FrodoKEM-1344 encapsulation"))?;
    let (ss2, mut mu) = FRODO.decapsulate(&dk, &ct).map_err(|_| Error::Kem("FrodoKEM-1344 decapsulation"))?;
    mu.zeroize();
    Ok((ek, dk.value().to_vec(), ct.value().to_vec(), ss.as_ref().to_vec(), ss2.as_ref().to_vec()))
}

/// expandDecapsKeyK (draft §5.1.2): seed_full = SHAKE256(seed, 112 + 32) = seed_F || seed_T.
fn expand(sk: &[u8]) -> Result<Expanded, Error> {
    if sk.len() != SECRET_KEY_BYTES {
        return Err(Error::Key("FRODO1344-MLKEM1024-P384 secret key must be 32 bytes"));
    }
    let mut e = Zeroizing::new([0u8; FRODO_SEED + t::SECRET_KEY_BYTES]);
    shake256(sk, &mut e[..]);
    let (ek_f, dk_f) = frodo_keygen(&e[..FRODO_SEED])?;
    let mut sk_t = Zeroizing::new([0u8; t::SECRET_KEY_BYTES]);
    sk_t.copy_from_slice(&e[FRODO_SEED..]);
    // Fails only on a P-384 scalar rejection (< 2^-192), as in 0x0002.
    let ek_t = t::public_key(&sk_t[..])?;
    Ok(Expanded { dk_f, ek_f, sk_t, ek_t })
}

fn combine(ss_f: &[u8], ss_t: &[u8], ct_f: &[u8], ct_t: &[u8], ek_f: &[u8], ek_t: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(sha3_256(&[ss_f, ss_t, ct_f, ct_t, ek_f, ek_t, LABEL]))
}

pub fn public_key(sk: &[u8]) -> Result<Vec<u8>, Error> {
    let x = expand(sk)?;
    let mut pk = x.ek_f.clone();
    pk.extend_from_slice(&x.ek_t);
    Ok(pk)
}

pub fn generate() -> (Zeroizing<[u8; 32]>, Vec<u8>) {
    loop {
        let sk = Zeroizing::new(random::<32>());
        if let Ok(pk) = public_key(&sk[..]) {
            return (sk, pk);
        }
    }
}

/// Deterministic encapsulation; test vectors only. randomness = mu || salt || (0x0002 randomness).
pub fn encapsulate_derand(pk: &[u8], randomness: &[u8; ENCAPS_RANDOMNESS_BYTES]) -> Result<([u8; 32], Vec<u8>), Error> {
    if pk.len() != PUBLIC_KEY_BYTES {
        return Err(Error::Key("FRODO1344-MLKEM1024-P384 public key must be 23185 bytes"));
    }
    let (pk_f, pk_t) = pk.split_at(FRODO_PK);
    let ek = EncryptionKey::from_bytes(FRODO, pk_f).map_err(|_| Error::Key("invalid FrodoKEM-1344 public key"))?;
    let (ct_f, ss_f) = FRODO
        .encapsulate(&ek, &randomness[..FRODO_MU], &randomness[FRODO_MU..FRODO_MU + FRODO_SALT])
        .map_err(|_| Error::Kem("FrodoKEM-1344 encapsulation"))?;
    let mut r_t = Zeroizing::new([0u8; t::ENCAPS_RANDOMNESS_BYTES]);
    r_t.copy_from_slice(&randomness[FRODO_MU + FRODO_SALT..]);
    let (mut ss_t, ct_t) = t::encapsulate_derand(pk_t, &r_t)?;
    let ct_f = ct_f.value();
    if ct_f.len() != FRODO_CT {
        ss_t.zeroize();
        return Err(Error::Backend("FrodoKEM-1344 ciphertext length"));
    }
    let ss = combine(ss_f.as_ref(), &ss_t, ct_f, &ct_t, pk_f, pk_t);
    ss_t.zeroize();
    let mut ct = ct_f.to_vec();
    ct.extend_from_slice(&ct_t);
    Ok((*ss, ct))
}

pub fn encapsulate(pk: &[u8]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), Error> {
    let r = Zeroizing::new(random::<ENCAPS_RANDOMNESS_BYTES>());
    let (ss, ct) = encapsulate_derand(pk, &r)?;
    Ok((Zeroizing::new(ss), ct))
}

pub fn decapsulate(ct: &[u8], sk: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    if ct.len() != CIPHERTEXT_BYTES {
        return Err(Error::Kem("FRODO1344-MLKEM1024-P384 ciphertext must be 23361 bytes"));
    }
    let x = expand(sk)?;
    let (ct_f, ct_t) = ct.split_at(FRODO_CT);
    let c = Ciphertext::from_bytes(FRODO, ct_f).map_err(|_| Error::Kem("FrodoKEM-1344 ciphertext length"))?;
    // Implicit rejection inside FrodoKEM: a modified ciphertext gives a pseudorandom key, not an error.
    let (ss_f, mut mu) = FRODO.decapsulate(&x.dk_f, &c).map_err(|_| Error::Kem("FrodoKEM-1344 decapsulation"))?;
    mu.zeroize();
    // 0x0002 rejects an invalid P-384 element explicitly (public data only), as on its own.
    let ss_t = t::decapsulate(ct_t, &x.sk_t[..])?;
    Ok(combine(ss_f.as_ref(), &ss_t[..], ct_f, ct_t, &x.ek_f, &x.ek_t))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_iso_parameter_set() {
        let p = FRODO.params();
        assert_eq!(p.encryption_key_length, FRODO_PK);
        assert_eq!(p.ciphertext_length, FRODO_CT);
        assert_eq!(p.message_length, FRODO_MU);
        assert_eq!(p.salt_length, FRODO_SALT);
        assert_eq!(p.shared_secret_length + p.bytes_seed_a + 2 * p.shared_secret_length, FRODO_SEED);
        assert_eq!(p.claimed_nist_level, 5);
        assert_eq!((PUBLIC_KEY_BYTES, CIPHERTEXT_BYTES, ENCAPS_RANDOMNESS_BYTES), (23_185, 23_361, 176));
    }

    #[test]
    fn round_trip_determinism_and_rejection() {
        let (sk, pk) = generate();
        assert_eq!(public_key(&sk[..]).unwrap(), pk, "the 32-byte seed determines the key pair");
        let (ss, ct) = encapsulate(&pk).unwrap();
        assert_eq!(*decapsulate(&ct, &sk[..]).unwrap(), *ss);
        // Each component's ciphertext change changes the key (implicit rejection / combiner binding).
        for at in [0, FRODO_CT - 1, FRODO_CT + 10] {
            let mut bad = ct.clone();
            bad[at] ^= 1;
            assert_ne!(*decapsulate(&bad, &sk[..]).unwrap(), *ss, "byte {at}");
        }
        let (sk2, _) = generate();
        assert_ne!(*decapsulate(&ct, &sk2[..]).unwrap(), *ss);
        assert!(decapsulate(&ct[1..], &sk[..]).is_err());
        assert!(encapsulate(&pk[1..]).is_err());
    }
}
