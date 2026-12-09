//! KEM suite 0x0002: MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3), the CG
//! framework of draft-irtf-cfrg-hybrid-kems-12: ML-KEM-1024 (FIPS 203) + the P-384 nominal group
//! (SP 800-186), PRG SHAKE256, KDF SHA3-256, C2PRI combiner
//! `ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")`.
//! The draft can still change before it becomes an RFC; the revision is pinned in SPEC.md.
//! UV-PQ does not modify the construction. ML-KEM via RustCrypto `ml-kem`, P-384 via RustCrypto `p384`.

use ml_kem::{Decapsulate, DecapsulationKey1024, EncapsulationKey1024, KeyExport, Seed};
use p384::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p384::{PublicKey as P384Public, SecretKey as P384Secret};
use zeroize::{Zeroize, Zeroizing};

use crate::primitives::{random, sha3_256, shake256};
use crate::Error;

pub const SECRET_KEY_BYTES: usize = 32;
pub const PUBLIC_KEY_BYTES: usize = 1665;
pub const CIPHERTEXT_BYTES: usize = 1665;
/// EncapsDerand randomness: ML-KEM m (32) || P-384 RandomScalar seed (48).
pub const ENCAPS_RANDOMNESS_BYTES: usize = 80;
const MLKEM_PK: usize = 1568;
const MLKEM_CT: usize = 1568;
const P384_ELEM: usize = 97;
const P384_SEED: usize = 48;
const LABEL: &[u8] = b"MLKEM1024-P384";

/// RandomScalar (concrete-hybrid-kems §3.1.1): OS2IP(seed), rejected if 0 or >= n. With
/// Nseed = Nscalar = 48 there is no second candidate; a rejection (< 2^-192) is an error.
/// `SecretKey::from_slice` on exactly 48 bytes performs exactly that check.
pub(crate) fn random_scalar(seed: &[u8]) -> Result<P384Secret, Error> {
    if seed.len() != P384_SEED {
        return Err(Error::Key("P-384 seed must be 48 bytes"));
    }
    P384Secret::from_slice(seed).map_err(|_| Error::Key("P-384 RandomScalar rejection"))
}

fn element(pk: &P384Public) -> [u8; P384_ELEM] {
    let p = pk.to_sec1_point(false);
    let mut out = [0u8; P384_ELEM];
    out.copy_from_slice(p.as_bytes());
    out
}

/// Decode a group element: SEC1 uncompressed only (0x04 || X || Y), on the curve, not identity.
pub(crate) fn decode_element(b: &[u8]) -> Option<P384Public> {
    if b.len() != P384_ELEM || b[0] != 0x04 {
        return None;
    }
    let p = p384::Sec1Point::from_bytes(b).ok()?;
    P384Public::from_sec1_point(&p).into_option()
}

/// ElementToSharedSecret(Exp(peer, k)): the 48-byte X coordinate.
pub(crate) fn dh(k: &P384Secret, peer: &P384Public) -> Zeroizing<[u8; 48]> {
    let ss = k.diffie_hellman(peer);
    let mut out = Zeroizing::new([0u8; 48]);
    out.copy_from_slice(ss.raw_secret_bytes());
    out
}

struct Expanded {
    dk: DecapsulationKey1024,
    k: P384Secret,
    ek_t: [u8; P384_ELEM],
}

fn expand(sk: &[u8]) -> Result<Expanded, Error> {
    if sk.len() != SECRET_KEY_BYTES {
        return Err(Error::Key("MLKEM1024-P384 secret key must be 32 bytes"));
    }
    let mut e = Zeroizing::new([0u8; 64 + P384_SEED]);
    shake256(sk, &mut e[..]);
    let mut seed = Seed::default();
    seed.copy_from_slice(&e[..64]);
    let dk = DecapsulationKey1024::from_seed(seed);
    let k = random_scalar(&e[64..])?;
    let ek_t = element(&k.public_key());
    Ok(Expanded { dk, k, ek_t })
}

pub fn public_key(sk: &[u8]) -> Result<Vec<u8>, Error> {
    let x = expand(sk)?;
    let mut pk = x.dk.encapsulation_key().to_bytes().to_vec();
    pk.extend_from_slice(&x.ek_t);
    Ok(pk)
}

pub fn generate() -> (Zeroizing<[u8; 32]>, Vec<u8>) {
    loop {
        let sk = Zeroizing::new(random::<32>());
        // DeriveKeyPair fails only on a P-384 scalar rejection (< 2^-192): draw a new seed.
        if let Ok(pk) = public_key(&sk[..]) {
            return (sk, pk);
        }
    }
}

fn combine(ss_pq: &[u8], ss_t: &[u8], ct_t: &[u8], ek_t: &[u8]) -> [u8; 32] {
    sha3_256(&[ss_pq, ss_t, ct_t, ek_t, LABEL])
}

/// Deterministic encapsulation (draft-irtf-cfrg-hybrid-kems-12 Appendix A); test vectors only.
pub fn encapsulate_derand(pk: &[u8], randomness: &[u8; ENCAPS_RANDOMNESS_BYTES]) -> Result<([u8; 32], Vec<u8>), Error> {
    if pk.len() != PUBLIC_KEY_BYTES {
        return Err(Error::Key("MLKEM1024-P384 public key must be 1665 bytes"));
    }
    let (pk_m, pk_t) = pk.split_at(MLKEM_PK);
    let arr = pk_m.try_into().map_err(|_| Error::Key("ML-KEM-1024 public key length"))?;
    let ek = EncapsulationKey1024::new(arr).map_err(|_| Error::Key("invalid ML-KEM-1024 public key"))?;
    let peer = decode_element(pk_t).ok_or(Error::Key("invalid P-384 public key"))?;
    let mut m = ml_kem::B32::default();
    m.copy_from_slice(&randomness[..32]);
    let (ct_m, ss_m) = ek.encapsulate_deterministic(&m);
    m.zeroize();
    let k_e = random_scalar(&randomness[32..])?;
    let ct_t = element(&k_e.public_key());
    let ss_t = dh(&k_e, &peer);
    let ss = combine(&ss_m, &ss_t[..], &ct_t, pk_t);
    let mut ct = ct_m.to_vec();
    ct.extend_from_slice(&ct_t);
    Ok((ss, ct))
}

pub fn encapsulate(pk: &[u8]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), Error> {
    let r = Zeroizing::new(random::<ENCAPS_RANDOMNESS_BYTES>());
    let (ss, ct) = encapsulate_derand(pk, &r)?;
    Ok((Zeroizing::new(ss), ct))
}

pub fn decapsulate(ct: &[u8], sk: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    if ct.len() != CIPHERTEXT_BYTES {
        return Err(Error::Kem("MLKEM1024-P384 ciphertext must be 1665 bytes"));
    }
    let x = expand(sk)?;
    let (ct_m, ct_t) = ct.split_at(MLKEM_CT);
    // Explicit rejection of an invalid point: public data only (hybrid-kems-12 §4.2).
    let peer = decode_element(ct_t).ok_or(Error::Kem("P-384 element invalid"))?;
    let ss_m = x.dk.decapsulate_slice(ct_m).map_err(|_| Error::Kem("ML-KEM ciphertext length"))?;
    let ss_t = dh(&x.k, &peer);
    Ok(Zeroizing::new(combine(&ss_m, &ss_t[..], ct_t, &x.ek_t)))
}
