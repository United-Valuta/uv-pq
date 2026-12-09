//! X-Wing hybrid KEM (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 + X25519,
//! ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel). UV addition: low-order refusal.

use ml_kem::{DecapsulationKey768, Decapsulate, EncapsulationKey768, KeyExport, Seed};
use x25519_dalek::{PublicKey as XPub, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::primitives::{random, sha3_256, shake256};
use crate::Error;

pub const SECRET_KEY_BYTES: usize = 32;
pub const PUBLIC_KEY_BYTES: usize = 1216;
pub const CIPHERTEXT_BYTES: usize = 1120;
const MLKEM_PK: usize = 1184;
const MLKEM_CT: usize = 1088;
const LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

struct Expanded {
    dk: DecapsulationKey768,
    sk_x: StaticSecret,
    pk_x: [u8; 32],
}

fn expand(sk: &[u8]) -> Result<Expanded, Error> {
    if sk.len() != SECRET_KEY_BYTES {
        return Err(Error::Key("X-Wing secret key must be 32 bytes"));
    }
    let mut e = Zeroizing::new([0u8; 96]);
    shake256(sk, &mut e[..]);
    let mut seed = Seed::default();
    seed.copy_from_slice(&e[..64]);
    let dk = DecapsulationKey768::from_seed(seed);
    let mut xs = [0u8; 32];
    xs.copy_from_slice(&e[64..]);
    let sk_x = StaticSecret::from(xs);
    xs.zeroize();
    let pk_x = XPub::from(&sk_x).to_bytes();
    Ok(Expanded { dk, sk_x, pk_x })
}

pub fn public_key(sk: &[u8]) -> Result<Vec<u8>, Error> {
    let x = expand(sk)?;
    let mut pk = x.dk.encapsulation_key().to_bytes().to_vec();
    pk.extend_from_slice(&x.pk_x);
    Ok(pk)
}

pub fn generate() -> (Zeroizing<[u8; 32]>, Vec<u8>) {
    let sk = Zeroizing::new(random::<32>());
    let pk = public_key(&sk[..]).expect("32-byte seed");
    (sk, pk)
}

fn x25519(sk: &StaticSecret, peer: &[u8]) -> Result<[u8; 32], Error> {
    let p: [u8; 32] = peer.try_into().map_err(|_| Error::Kem("X25519 point length"))?;
    let ss = sk.diffie_hellman(&XPub::from(p));
    if !ss.was_contributory() {
        return Err(Error::Kem("X25519 low-order point"));
    }
    Ok(ss.to_bytes())
}

/// The X-Wing combiner input (draft-connolly-cfrg-xwing-kem-11 §5.3): ss_M || ss_X || ct_X || pk_X || XWingLabel.
/// Separate from the hash so its layout can be proved against the draft (Kani, formal/KANI.md).
fn combine_preimage(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::with_capacity(ss_m.len() + ss_x.len() + ct_x.len() + pk_x.len() + LABEL.len()));
    for part in [ss_m, ss_x, ct_x, pk_x, &LABEL[..]] {
        v.extend_from_slice(part);
    }
    v
}

fn combine(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 32] {
    sha3_256(&[&combine_preimage(ss_m, ss_x, ct_x, pk_x)[..]])
}

fn mlkem_ek(pk_m: &[u8]) -> Result<EncapsulationKey768, Error> {
    let arr = pk_m.try_into().map_err(|_| Error::Key("ML-KEM-768 public key length"))?;
    EncapsulationKey768::new(arr).map_err(|_| Error::Key("invalid ML-KEM-768 public key"))
}

/// Deterministic encapsulation (eseed = m (32) || ek_X (32)); for test vectors only.
pub fn encapsulate_derand(pk: &[u8], eseed: &[u8; 64]) -> Result<([u8; 32], Vec<u8>), Error> {
    if pk.len() != PUBLIC_KEY_BYTES {
        return Err(Error::Key("X-Wing public key must be 1216 bytes"));
    }
    let (pk_m, pk_x) = pk.split_at(MLKEM_PK);
    let ek = mlkem_ek(pk_m)?;
    let mut m = ml_kem::B32::default();
    m.copy_from_slice(&eseed[..32]);
    let (ct_m, ss_m) = ek.encapsulate_deterministic(&m);
    m.zeroize();
    let mut ekx = [0u8; 32];
    ekx.copy_from_slice(&eseed[32..]);
    let ek_x = StaticSecret::from(ekx);
    ekx.zeroize();
    let ct_x = XPub::from(&ek_x).to_bytes();
    let mut ss_x = x25519(&ek_x, pk_x)?;
    let ss = combine(&ss_m, &ss_x, &ct_x, pk_x);
    ss_x.zeroize();
    let mut ct = ct_m.to_vec();
    ct.extend_from_slice(&ct_x);
    Ok((ss, ct))
}

pub fn encapsulate(pk: &[u8]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), Error> {
    let eseed = Zeroizing::new(random::<64>());
    let (ss, ct) = encapsulate_derand(pk, &eseed)?;
    Ok((Zeroizing::new(ss), ct))
}

pub fn decapsulate(ct: &[u8], sk: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    if ct.len() != CIPHERTEXT_BYTES {
        return Err(Error::Kem("X-Wing ciphertext must be 1120 bytes"));
    }
    let x = expand(sk)?;
    let (ct_m, ct_x) = ct.split_at(MLKEM_CT);
    let ss_m = x.dk.decapsulate_slice(ct_m).map_err(|_| Error::Kem("ML-KEM ciphertext length"))?;
    let mut ss_x = x25519(&x.sk_x, ct_x)?;
    let ss = combine(&ss_m, &ss_x, ct_x, &x.pk_x);
    ss_x.zeroize();
    Ok(Zeroizing::new(ss))
}

/// Kani proofs (formal/KANI.md). Compiled only under `cargo kani`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// The combiner input is exactly ss_M || ss_X || ct_X || pk_X || XWingLabel (draft-11 §5.3), 134 bytes, with
    /// XWingLabel = 0x5c2e2f2f5e5c ("\.//^\"), for all 32-byte inputs. SHA3-256 itself is covered by KATs.
    #[kani::proof]
    fn xwing_combine_preimage_matches_draft() {
        let (a, b, c, d): ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) = (kani::any(), kani::any(), kani::any(), kani::any());
        let p = combine_preimage(&a, &b, &c, &d);
        assert_eq!(p.len(), 134);
        assert_eq!(&p[0..32], &a[..]);
        assert_eq!(&p[32..64], &b[..]);
        assert_eq!(&p[64..96], &c[..]);
        assert_eq!(&p[96..128], &d[..]);
        assert_eq!(&p[128..], &[0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]);
    }

    /// Decapsulation input checks never panic: any ciphertext length other than 1120 is a KEM error, and any
    /// peer length other than 32 is refused by the X25519 wrapper.
    #[kani::proof]
    fn xwing_length_checks_do_not_panic() {
        let n: usize = kani::any();
        kani::assume(n <= 2048);
        if n != CIPHERTEXT_BYTES {
            let ct = vec![0u8; n];
            assert!(matches!(decapsulate(&ct, &[0u8; 32]), Err(Error::Kem(_))));
        }
        let m: usize = kani::any();
        kani::assume(m <= 64 && m != 32);
        let sk = StaticSecret::from([1u8; 32]);
        assert!(x25519(&sk, &vec![9u8; m]).is_err());
    }
}
