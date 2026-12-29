//! Hybrid TLS 1.3 key agreement groups of RFC 10024 (published August 2026 from draft-ietf-tls-ecdhe-mlkem), for the
//! OpenSSL 3 provider (openssl-provider/DESIGN.md): SecP256r1MLKEM768 (0x11EB), X25519MLKEM768 (0x11EC) and
//! SecP384r1MLKEM1024 (0x11ED).
//!
//! This module implements no cryptography. RFC 10024 §4 defines each group as plain concatenation of the two
//! component key exchanges (shares and shared secrets); TLS 1.3's own key schedule then derives the keys. ML-KEM via
//! libcrux (mlkem_backend.rs, with the FIPS 203 §7.2 encapsulation-key check), X25519 via x25519-dalek (all-zero /
//! low-order shared secrets refused, RFC 8446 §7.4.2), P-256 / P-384 via RustCrypto `p256` / `p384` (SEC1 uncompressed
//! points only,
//! on-curve and non-identity, RFC 8446 §4.2.8.2).
//!
//! Component order (RFC 10024 §4.1-4.3): X25519MLKEM768 puts ML-KEM first in the client share, the server share and
//! the shared secret; SecP256r1MLKEM768 and SecP384r1MLKEM1024 put ECDH first in all three.
//! Every function runs the power-on self-tests first (selftest::ensure), as the C ABI does.

use p256::elliptic_curve::sec1::FromSec1Point as _;
use p384::elliptic_curve::sec1::ToSec1Point;
use x25519_dalek::{PublicKey as XPub, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::mlkem_backend::{l1024, l768};
use crate::mlkem1024_p384::{decode_element, dh as p384_dh, random_scalar};
use crate::primitives::random;
use crate::Error;

/// A hybrid group of RFC 10024 supported here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    /// SecP256r1MLKEM768, IANA TLS Supported Groups 4587 (0x11EB).
    SecP256r1MlKem768,
    /// X25519MLKEM768, IANA TLS Supported Groups 4588 (0x11EC).
    X25519MlKem768,
    /// SecP384r1MLKEM1024, IANA TLS Supported Groups 4589 (0x11ED).
    SecP384r1MlKem1024,
}

const X_LEN: usize = 32;
const P256_ELEM: usize = 65;
const P256_SCALAR: usize = 32;
const P384_ELEM: usize = 97;
const P384_SCALAR: usize = 48;
const SEED: usize = 64;

impl Group {
    pub fn name(self) -> &'static str {
        match self {
            Group::SecP256r1MlKem768 => "SecP256r1MLKEM768",
            Group::X25519MlKem768 => "X25519MLKEM768",
            Group::SecP384r1MlKem1024 => "SecP384r1MLKEM1024",
        }
    }

    pub fn iana_id(self) -> u16 {
        match self {
            Group::SecP256r1MlKem768 => 0x11EB,
            Group::X25519MlKem768 => 0x11EC,
            Group::SecP384r1MlKem1024 => 0x11ED,
        }
    }

    pub fn from_name(n: &str) -> Option<Group> {
        match n {
            "SecP256r1MLKEM768" => Some(Group::SecP256r1MlKem768),
            "X25519MLKEM768" => Some(Group::X25519MlKem768),
            "SecP384r1MLKEM1024" => Some(Group::SecP384r1MlKem1024),
            _ => None,
        }
    }

    /// Client key share length (key_exchange in the ClientHello).
    pub fn client_share_len(self) -> usize {
        match self {
            Group::SecP256r1MlKem768 => P256_ELEM + l768::PUBLIC_KEY_BYTES,
            Group::X25519MlKem768 => l768::PUBLIC_KEY_BYTES + X_LEN,
            Group::SecP384r1MlKem1024 => P384_ELEM + l1024::PUBLIC_KEY_BYTES,
        }
    }

    /// Server key share length (key_exchange in the ServerHello).
    pub fn server_share_len(self) -> usize {
        match self {
            Group::SecP256r1MlKem768 => P256_ELEM + l768::CIPHERTEXT_BYTES,
            Group::X25519MlKem768 => l768::CIPHERTEXT_BYTES + X_LEN,
            Group::SecP384r1MlKem1024 => P384_ELEM + l1024::CIPHERTEXT_BYTES,
        }
    }

    pub fn shared_secret_len(self) -> usize {
        match self {
            Group::SecP256r1MlKem768 => P256_SCALAR + 32,
            Group::X25519MlKem768 => 32 + X_LEN,
            Group::SecP384r1MlKem1024 => P384_SCALAR + 32,
        }
    }

    /// Secret key length: X25519MLKEM768 = ML-KEM seed d||z (64) || X25519 scalar (32);
    /// SecP384r1MLKEM1024 = P-384 scalar (48) || ML-KEM seed d||z (64);
    /// SecP256r1MLKEM768 = P-256 scalar (32) || ML-KEM seed d||z (64).
    pub fn secret_len(self) -> usize {
        match self {
            Group::SecP256r1MlKem768 => P256_SCALAR + SEED,
            Group::X25519MlKem768 => SEED + X_LEN,
            Group::SecP384r1MlKem1024 => P384_SCALAR + SEED,
        }
    }

    /// Claimed classical security in bits, as OpenSSL lists it for these groups.
    pub fn security_bits(self) -> u32 {
        match self {
            Group::SecP256r1MlKem768 => 192,
            Group::X25519MlKem768 => 192,
            Group::SecP384r1MlKem1024 => 256,
        }
    }
}

/// A fresh key pair: (secret, client key share).
pub fn generate(g: Group) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), Error> {
    crate::selftest::ensure()?;
    match g {
        Group::X25519MlKem768 => {
            let seed = Zeroizing::new(random::<SEED>());
            let xs = Zeroizing::new(random::<X_LEN>());
            let mut sk = Zeroizing::new(Vec::with_capacity(g.secret_len()));
            sk.extend_from_slice(&seed[..]);
            sk.extend_from_slice(&xs[..]);
            let share = client_share(g, &sk)?;
            Ok((sk, share))
        }
        Group::SecP256r1MlKem768 => {
            let mut sk = Zeroizing::new(Vec::with_capacity(g.secret_len()));
            let mut scalar = Zeroizing::new(random::<P256_SCALAR>());
            if p256_scalar(&scalar[..]).is_err() {
                scalar = Zeroizing::new(random::<P256_SCALAR>());
                p256_scalar(&scalar[..])?;
            }
            sk.extend_from_slice(&scalar[..]);
            sk.extend_from_slice(&Zeroizing::new(random::<SEED>())[..]);
            let share = client_share(g, &sk)?;
            Ok((sk, share))
        }
        Group::SecP384r1MlKem1024 => {
            // RandomScalar: a 48-byte seed rejected if 0 or >= n (probability < 2^-192); retry once on rejection.
            let mut sk = Zeroizing::new(Vec::with_capacity(g.secret_len()));
            let mut scalar = Zeroizing::new(random::<P384_SCALAR>());
            if random_scalar(&scalar[..]).is_err() {
                scalar = Zeroizing::new(random::<P384_SCALAR>());
                random_scalar(&scalar[..])?;
            }
            sk.extend_from_slice(&scalar[..]);
            sk.extend_from_slice(&Zeroizing::new(random::<SEED>())[..]);
            let share = client_share(g, &sk)?;
            Ok((sk, share))
        }
    }
}

/// The client key share for a secret key (deterministic).
pub fn client_share(g: Group, sk: &[u8]) -> Result<Vec<u8>, Error> {
    crate::selftest::ensure()?;
    if sk.len() != g.secret_len() {
        return Err(Error::Key("hybrid TLS secret key length"));
    }
    let mut out = Vec::with_capacity(g.client_share_len());
    match g {
        Group::X25519MlKem768 => {
            let dk = l768::from_seed(seed64(&sk[..SEED])?);
            out.extend_from_slice(dk.public_key());
            let mut xs: [u8; X_LEN] = sk[SEED..].try_into().map_err(|_| Error::Key("hybrid TLS secret key length"))?;
            let x = StaticSecret::from(xs);
            xs.zeroize(); // assurance Z-1: the array is Copy; wipe the local copy (StaticSecret wipes its own)
            out.extend_from_slice(XPub::from(&x).as_bytes());
        }
        Group::SecP256r1MlKem768 => {
            let k = p256_scalar(&sk[..P256_SCALAR])?;
            out.extend_from_slice(k.public_key().to_sec1_point(false).as_bytes());
            let dk = l768::from_seed(seed64(&sk[P256_SCALAR..])?);
            out.extend_from_slice(dk.public_key());
        }
        Group::SecP384r1MlKem1024 => {
            let k = random_scalar(&sk[..P384_SCALAR])?;
            out.extend_from_slice(k.public_key().to_sec1_point(false).as_bytes());
            let dk = l1024::from_seed(seed64(&sk[P384_SCALAR..])?);
            out.extend_from_slice(dk.public_key());
        }
    }
    Ok(out)
}

fn seed64(b: &[u8]) -> Result<&[u8; SEED], Error> {
    b.try_into().map_err(|_| Error::Key("hybrid TLS secret key length"))
}

/// P-256 RandomScalar: 32 bytes as a big-endian integer, rejected if 0 or >= n (`SecretKey::from_slice` on exactly
/// 32 bytes performs that check; a rejection has probability < 2^-32 and the callers retry once).
fn p256_scalar(seed: &[u8]) -> Result<p256::SecretKey, Error> {
    if seed.len() != P256_SCALAR {
        return Err(Error::Key("P-256 scalar must be 32 bytes"));
    }
    p256::SecretKey::from_slice(seed).map_err(|_| Error::Key("P-256 RandomScalar rejection"))
}

/// SEC1 uncompressed only (0x04 || X || Y), on the curve, not identity (RFC 8446 §4.2.8.2).
fn p256_decode(b: &[u8]) -> Option<p256::PublicKey> {
    if b.len() != P256_ELEM || b[0] != 0x04 {
        return None;
    }
    let p = p256::Sec1Point::from_bytes(b).ok()?;
    p256::PublicKey::from_sec1_point(&p).into_option()
}

/// The ECDH shared secret: the 32-byte X coordinate (RFC 8446 §7.4.2).
fn p256_dh(k: &p256::SecretKey, peer: &p256::PublicKey) -> Zeroizing<[u8; 32]> {
    let ss = k.diffie_hellman(peer);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(ss.raw_secret_bytes());
    out
}

fn x25519_dh(sk: &StaticSecret, peer: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let p: [u8; X_LEN] = peer.try_into().map_err(|_| Error::Kem("X25519 share length"))?;
    let ss = sk.diffie_hellman(&XPub::from(p));
    if !ss.was_contributory() {
        return Err(Error::Kem("X25519 low-order point"));
    }
    Ok(Zeroizing::new(ss.to_bytes()))
}

/// Server side: from the client key share, the server key share and the shared secret.
pub fn encapsulate(g: Group, client: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    crate::selftest::ensure()?;
    if client.len() != g.client_share_len() {
        return Err(Error::Kem("hybrid TLS client share length"));
    }
    let mut share = Vec::with_capacity(g.server_share_len());
    let mut ss = Zeroizing::new(Vec::with_capacity(g.shared_secret_len()));
    match g {
        Group::X25519MlKem768 => {
            let (ek, xpk) = client.split_at(l768::PUBLIC_KEY_BYTES);
            let m = Zeroizing::new(random::<32>());
            let (ct, ss_m) = l768::encapsulate(ek, &m)?;
            let mut eb = random::<X_LEN>();
            let e = StaticSecret::from(eb);
            eb.zeroize(); // assurance Z-1
            let ss_x = x25519_dh(&e, xpk)?;
            share.extend_from_slice(&ct);
            share.extend_from_slice(XPub::from(&e).as_bytes());
            ss.extend_from_slice(&ss_m[..]);
            ss.extend_from_slice(&ss_x[..]);
        }
        Group::SecP256r1MlKem768 => {
            let (pt, ek) = client.split_at(P256_ELEM);
            let peer = p256_decode(pt).ok_or(Error::Kem("P-256 share is not a valid point"))?;
            let mut seed = Zeroizing::new(random::<P256_SCALAR>());
            let e = match p256_scalar(&seed[..]) {
                Ok(e) => e,
                Err(_) => {
                    seed = Zeroizing::new(random::<P256_SCALAR>());
                    p256_scalar(&seed[..])?
                }
            };
            let ss_e = p256_dh(&e, &peer);
            let m = Zeroizing::new(random::<32>());
            let (ct, ss_m) = l768::encapsulate(ek, &m)?;
            share.extend_from_slice(e.public_key().to_sec1_point(false).as_bytes());
            share.extend_from_slice(&ct);
            ss.extend_from_slice(&ss_e[..]);
            ss.extend_from_slice(&ss_m[..]);
        }
        Group::SecP384r1MlKem1024 => {
            let (pt, ek) = client.split_at(P384_ELEM);
            let peer = decode_element(pt).ok_or(Error::Kem("P-384 share is not a valid point"))?;
            let mut seed = Zeroizing::new(random::<P384_SCALAR>());
            let e = match random_scalar(&seed[..]) {
                Ok(e) => e,
                Err(_) => {
                    seed = Zeroizing::new(random::<P384_SCALAR>());
                    random_scalar(&seed[..])?
                }
            };
            let ss_e = p384_dh(&e, &peer);
            let m = Zeroizing::new(random::<32>());
            let (ct, ss_m) = l1024::encapsulate(ek, &m)?;
            share.extend_from_slice(e.public_key().to_sec1_point(false).as_bytes());
            share.extend_from_slice(&ct);
            ss.extend_from_slice(&ss_e[..]);
            ss.extend_from_slice(&ss_m[..]);
        }
    }
    Ok((share, ss))
}

/// Client side: from its secret key and the server key share, the shared secret.
pub fn decapsulate(g: Group, sk: &[u8], server: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    crate::selftest::ensure()?;
    if sk.len() != g.secret_len() {
        return Err(Error::Key("hybrid TLS secret key length"));
    }
    if server.len() != g.server_share_len() {
        return Err(Error::Kem("hybrid TLS server share length"));
    }
    let mut ss = Zeroizing::new(Vec::with_capacity(g.shared_secret_len()));
    match g {
        Group::X25519MlKem768 => {
            let (ct, xpk) = server.split_at(l768::CIPHERTEXT_BYTES);
            let dk = l768::from_seed(seed64(&sk[..SEED])?);
            let ss_m = l768::decapsulate(&dk, ct)?;
            let mut xs: [u8; X_LEN] = sk[SEED..].try_into().map_err(|_| Error::Key("hybrid TLS secret key length"))?;
            let x = StaticSecret::from(xs);
            xs.zeroize(); // assurance Z-1
            let ss_x = x25519_dh(&x, xpk)?;
            ss.extend_from_slice(&ss_m[..]);
            ss.extend_from_slice(&ss_x[..]);
        }
        Group::SecP256r1MlKem768 => {
            let (pt, ct) = server.split_at(P256_ELEM);
            let peer = p256_decode(pt).ok_or(Error::Kem("P-256 share is not a valid point"))?;
            let k = p256_scalar(&sk[..P256_SCALAR])?;
            let ss_e = p256_dh(&k, &peer);
            let dk = l768::from_seed(seed64(&sk[P256_SCALAR..])?);
            let ss_m = l768::decapsulate(&dk, ct)?;
            ss.extend_from_slice(&ss_e[..]);
            ss.extend_from_slice(&ss_m[..]);
        }
        Group::SecP384r1MlKem1024 => {
            let (pt, ct) = server.split_at(P384_ELEM);
            let peer = decode_element(pt).ok_or(Error::Kem("P-384 share is not a valid point"))?;
            let k = random_scalar(&sk[..P384_SCALAR])?;
            let ss_e = p384_dh(&k, &peer);
            let dk = l1024::from_seed(seed64(&sk[P384_SCALAR..])?);
            let ss_m = l1024::decapsulate(&dk, ct)?;
            ss.extend_from_slice(&ss_e[..]);
            ss.extend_from_slice(&ss_m[..]);
        }
    }
    Ok(ss)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUPS: [Group; 3] = [Group::SecP256r1MlKem768, Group::X25519MlKem768, Group::SecP384r1MlKem1024];

    #[test]
    fn round_trip_and_lengths() {
        for g in GROUPS {
            let (sk, cs) = generate(g).unwrap();
            assert_eq!(sk.len(), g.secret_len());
            assert_eq!(cs.len(), g.client_share_len());
            assert_eq!(client_share(g, &sk).unwrap(), cs, "client share is deterministic from the secret");
            let (srv, ss) = encapsulate(g, &cs).unwrap();
            assert_eq!(srv.len(), g.server_share_len());
            assert_eq!(ss.len(), g.shared_secret_len());
            assert_eq!(&decapsulate(g, &sk, &srv).unwrap()[..], &ss[..]);
        }
        assert_eq!((Group::X25519MlKem768.client_share_len(), Group::X25519MlKem768.server_share_len()), (1216, 1120));
        assert_eq!((Group::SecP384r1MlKem1024.client_share_len(), Group::SecP384r1MlKem1024.server_share_len()), (1665, 1665));
        assert_eq!((Group::SecP256r1MlKem768.client_share_len(), Group::SecP256r1MlKem768.server_share_len()), (1249, 1153));
    }

    #[test]
    fn component_order_follows_rfc_10024() {
        // X25519MLKEM768: the ML-KEM secret is the FIRST 32 bytes; SecP384r1MLKEM1024: the ECDH secret is the FIRST 48.
        // Tampering with the ML-KEM ciphertext changes exactly the ML-KEM half (implicit rejection), so the half that
        // stays equal is the ECDH half: this pins the order without a second implementation.
        let g = Group::X25519MlKem768;
        let (sk, cs) = generate(g).unwrap();
        let (mut srv, ss) = encapsulate(g, &cs).unwrap();
        srv[0] ^= 1; // first byte of the ML-KEM ciphertext
        let bad = decapsulate(g, &sk, &srv).unwrap();
        assert_ne!(&bad[..32], &ss[..32]);
        assert_eq!(&bad[32..], &ss[32..]);

        let g = Group::SecP384r1MlKem1024;
        let (sk, cs) = generate(g).unwrap();
        let (mut srv, ss) = encapsulate(g, &cs).unwrap();
        srv[P384_ELEM] ^= 1; // first byte of the ML-KEM ciphertext (after the 97-byte point)
        let bad = decapsulate(g, &sk, &srv).unwrap();
        assert_eq!(&bad[..48], &ss[..48]);
        assert_ne!(&bad[48..], &ss[48..]);

        // SecP256r1MLKEM768: the ECDH secret is the FIRST 32 bytes.
        let g = Group::SecP256r1MlKem768;
        let (sk, cs) = generate(g).unwrap();
        let (mut srv, ss) = encapsulate(g, &cs).unwrap();
        srv[P256_ELEM] ^= 1; // first byte of the ML-KEM ciphertext (after the 65-byte point)
        let bad = decapsulate(g, &sk, &srv).unwrap();
        assert_eq!(&bad[..32], &ss[..32]);
        assert_ne!(&bad[32..], &ss[32..]);
    }

    #[test]
    fn bad_inputs_are_refused() {
        for g in GROUPS {
            let (sk, cs) = generate(g).unwrap();
            assert!(encapsulate(g, &cs[..cs.len() - 1]).is_err());
            let (srv, _) = encapsulate(g, &cs).unwrap();
            assert!(decapsulate(g, &sk, &srv[1..]).is_err());
            assert!(decapsulate(g, &sk[1..], &srv).is_err());
        }
        // X25519 low-order point (all zero) in the client share is refused.
        let g = Group::X25519MlKem768;
        let (_, mut cs) = generate(g).unwrap();
        let n = cs.len();
        cs[n - X_LEN..].fill(0);
        assert!(matches!(encapsulate(g, &cs), Err(Error::Kem(_))));
        // P-384: compressed or off-curve points are refused.
        let g = Group::SecP384r1MlKem1024;
        let (_, mut cs) = generate(g).unwrap();
        cs[0] = 0x02;
        assert!(matches!(encapsulate(g, &cs), Err(Error::Kem(_))));
        let (_, mut cs) = generate(g).unwrap();
        cs[50] ^= 1;
        assert!(encapsulate(g, &cs).is_err());
        // P-256: the same refusals.
        let g = Group::SecP256r1MlKem768;
        let (_, mut cs) = generate(g).unwrap();
        cs[0] = 0x02;
        assert!(matches!(encapsulate(g, &cs), Err(Error::Kem(_))));
        let (_, mut cs) = generate(g).unwrap();
        cs[30] ^= 1;
        assert!(encapsulate(g, &cs).is_err());
    }

    #[test]
    fn names_and_ids() {
        for g in GROUPS {
            assert_eq!(Group::from_name(g.name()), Some(g));
        }
        assert_eq!(Group::X25519MlKem768.iana_id(), 4588);
        assert_eq!(Group::SecP384r1MlKem1024.iana_id(), 4589);
        assert_eq!(Group::SecP256r1MlKem768.iana_id(), 4587);
        assert_eq!(Group::from_name("MLKEM768"), None, "pure groups are not offered");
    }
}
