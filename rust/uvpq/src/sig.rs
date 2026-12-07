//! Hybrid signatures (SPEC.md §5.2): PQ (ML-DSA FIPS 204 / SLH-DSA FIPS 205) AND Ed25519 over
//! M' = "UVPQ-v1-SIG\0" || u16 suite || short(ctx) || SHA-512(M); PQ context = suite name.

use ed25519_dalek::{Signer as _, SigningKey as EdSk, VerifyingKey as EdVk};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, MlDsa87, MlDsaParams, Signature as DsaSig, VerifyingKey as DsaVk};
use slh_dsa::{Sha2_128s, Signature as SlhSig, SigningKey as SlhSk, VerifyingKey as SlhVk};
use zeroize::Zeroizing;

use crate::encoding::Writer;
use crate::primitives::{random, sha512};
use crate::suites::{sig_params, PqSig, SigParams};
use crate::Error;

pub const ED25519_SIG_BYTES: usize = 64;
const PREFIX: &[u8] = b"UVPQ-v1-SIG\0";

fn params(suite: u16) -> Result<SigParams, Error> {
    sig_params(suite).ok_or(Error::Suite(suite))
}

pub fn message_representative(suite: u16, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(Writer::new().raw(PREFIX).u16(suite).short(ctx)?.raw(&sha512(&[msg])).done())
}

fn mldsa_pub<P: MlDsaParams>(xi: &[u8]) -> Vec<u8> {
    let seed = ml_dsa::B32::try_from(xi).expect("32-byte xi");
    ExpandedSigningKey::<P>::from_seed(&seed).verifying_key().encode().to_vec()
}

fn mldsa_sign<P: MlDsaParams>(xi: &[u8], mp: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
    let seed = ml_dsa::B32::try_from(xi).expect("32-byte xi");
    let sk = ExpandedSigningKey::<P>::from_seed(&seed);
    let mut rng = getrandom::SysRng;
    let s = sk.sign_randomized(mp, ctx, &mut rng).map_err(|_| Error::Backend("ML-DSA sign"))?;
    Ok(s.encode().to_vec())
}

fn mldsa_verify<P: MlDsaParams>(pk: &[u8], mp: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(epk) = EncodedVerifyingKey::<P>::try_from(pk) else { return false };
    let Ok(esig) = EncodedSignature::<P>::try_from(sig) else { return false };
    let Some(s) = DsaSig::<P>::decode(&esig) else { return false };
    DsaVk::<P>::decode(&epk).verify_with_context(mp, ctx, &s)
}

fn pq_public(p: &SigParams, sec: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(match p.pq {
        PqSig::MlDsa65 => mldsa_pub::<MlDsa65>(sec),
        PqSig::MlDsa87 => mldsa_pub::<MlDsa87>(sec),
        PqSig::SlhDsaSha2_128s => {
            let sk = SlhSk::<Sha2_128s>::try_from(sec).map_err(|_| Error::Key("SLH-DSA secret key"))?;
            let vk: &SlhVk<Sha2_128s> = sk.as_ref();
            vk.to_bytes().to_vec()
        }
    })
}

/// secret = pqSecret || ed25519 seed  ->  public = pqPublic || ed25519 public
pub fn public_from_secret(suite: u16, secret: &[u8]) -> Result<Vec<u8>, Error> {
    let p = params(suite)?;
    if secret.len() != p.pq_secret_bytes + 32 {
        return Err(Error::Key("signature secret key length"));
    }
    let (pq, ed) = secret.split_at(p.pq_secret_bytes);
    let mut out = pq_public(&p, pq)?;
    let ed = EdSk::from_bytes(ed.try_into().unwrap());
    out.extend_from_slice(&ed.verifying_key().to_bytes());
    Ok(out)
}

pub fn generate(suite: u16) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), Error> {
    let p = params(suite)?;
    let mut secret = Zeroizing::new(Vec::with_capacity(p.pq_secret_bytes + 32));
    match p.pq {
        PqSig::SlhDsaSha2_128s => {
            let s = Zeroizing::new(random::<48>());
            let sk = SlhSk::<Sha2_128s>::slh_keygen_internal(&s[..16], &s[16..32], &s[32..]);
            secret.extend_from_slice(&sk.to_bytes());
        }
        _ => secret.extend_from_slice(&*Zeroizing::new(random::<32>())),
    }
    secret.extend_from_slice(&*Zeroizing::new(random::<32>()));
    let public = public_from_secret(suite, &secret)?;
    Ok((secret, public))
}

pub fn sign(suite: u16, secret: &[u8], ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
    let p = params(suite)?;
    if secret.len() != p.pq_secret_bytes + 32 {
        return Err(Error::Key("signature secret key length"));
    }
    let mp = message_representative(suite, ctx, msg)?;
    let (pq, ed) = secret.split_at(p.pq_secret_bytes);
    let name = p.name.as_bytes();
    let mut out = match p.pq {
        PqSig::MlDsa65 => mldsa_sign::<MlDsa65>(pq, &mp, name)?,
        PqSig::MlDsa87 => mldsa_sign::<MlDsa87>(pq, &mp, name)?,
        PqSig::SlhDsaSha2_128s => {
            let sk = SlhSk::<Sha2_128s>::try_from(pq).map_err(|_| Error::Key("SLH-DSA secret key"))?;
            let r = random::<16>();
            let s = sk.try_sign_with_context(&mp, name, Some(&r)).map_err(|_| Error::Backend("SLH-DSA sign"))?;
            Vec::from(&s)
        }
    };
    let ed = EdSk::from_bytes(ed.try_into().unwrap());
    out.extend_from_slice(&ed.sign(&mp).to_bytes());
    if out.len() != p.pq_signature_bytes + ED25519_SIG_BYTES {
        return Err(Error::Backend("unexpected signature size"));
    }
    Ok(out)
}

/// Valid iff BOTH components verify. Ed25519 uses strict verification.
pub fn verify(suite: u16, public: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(p) = params(suite) else { return false };
    if public.len() != p.pq_public_key_bytes + 32 || sig.len() != p.pq_signature_bytes + ED25519_SIG_BYTES {
        return false;
    }
    let Ok(mp) = message_representative(suite, ctx, msg) else { return false };
    let (pq_pk, ed_pk) = public.split_at(p.pq_public_key_bytes);
    let (pq_sig, ed_sig) = sig.split_at(p.pq_signature_bytes);
    let name = p.name.as_bytes();
    let pq_ok = match p.pq {
        PqSig::MlDsa65 => mldsa_verify::<MlDsa65>(pq_pk, &mp, name, pq_sig),
        PqSig::MlDsa87 => mldsa_verify::<MlDsa87>(pq_pk, &mp, name, pq_sig),
        PqSig::SlhDsaSha2_128s => match (SlhVk::<Sha2_128s>::try_from(pq_pk), SlhSig::<Sha2_128s>::try_from(pq_sig)) {
            (Ok(vk), Ok(s)) => vk.try_verify_with_context(&mp, name, &s).is_ok(),
            _ => false,
        },
    };
    let ed_ok = match EdVk::from_bytes(ed_pk.try_into().unwrap()) {
        Ok(vk) => vk.verify_strict(&mp, &ed25519_dalek::Signature::from_bytes(ed_sig.try_into().unwrap())).is_ok(),
        Err(_) => false,
    };
    pq_ok & ed_ok
}
