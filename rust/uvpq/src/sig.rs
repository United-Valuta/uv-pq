//! Hybrid signatures (SPEC.md §5.2): PQ (ML-DSA FIPS 204 / SLH-DSA FIPS 205) AND Ed25519 over
//! M' = "UVPQ-v1-SIG\0" || u16 suite || short(ctx) || SHA-512(M); PQ context = suite name.
//! Pure PQ suites (`SigParams::ed25519 == false`, 0x0105) sign the same M' with the PQ component only.

use ed25519_dalek::{Signer as _, SigningKey as EdSk, VerifyingKey as EdVk};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, MlDsa87, MlDsaParams, Signature as DsaSig, VerifyingKey as DsaVk};
use slh_dsa::{ParameterSet, Sha2_128s, Sha2_256s, Signature as SlhSig, SigningKey as SlhSk, VerifyingKey as SlhVk};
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

pub(crate) fn mldsa_pub<P: MlDsaParams>(xi: &[u8]) -> Vec<u8> {
    let seed = ml_dsa::B32::try_from(xi).expect("32-byte xi");
    ExpandedSigningKey::<P>::from_seed(&seed).verifying_key().encode().to_vec()
}

pub(crate) fn mldsa_sign<P: MlDsaParams>(xi: &[u8], mp: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
    let seed = ml_dsa::B32::try_from(xi).expect("32-byte xi");
    let sk = ExpandedSigningKey::<P>::from_seed(&seed);
    let mut rng = getrandom::SysRng;
    let s = sk.sign_randomized(mp, ctx, &mut rng).map_err(|_| Error::Backend("ML-DSA sign"))?;
    Ok(s.encode().to_vec())
}

pub(crate) fn mldsa_verify<P: MlDsaParams>(pk: &[u8], mp: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(epk) = EncodedVerifyingKey::<P>::try_from(pk) else { return false };
    let Ok(esig) = EncodedSignature::<P>::try_from(sig) else { return false };
    let Some(s) = DsaSig::<P>::decode(&esig) else { return false };
    DsaVk::<P>::decode(&epk).verify_with_context(mp, ctx, &s)
}

// SLH-DSA secret = SK.seed || SK.prf || PK.seed || PK.root (n bytes each). PK.root is
// recomputed from the seeds and must match, so a corrupted stored key is refused at
// import instead of producing signatures that never verify (SPEC §4, attack-lab F-10).
fn slh_pub<P: ParameterSet>(sec: &[u8]) -> Result<Vec<u8>, Error> {
    let n = sec.len() / 4;
    let sk = SlhSk::<P>::try_from(sec).map_err(|_| Error::Key("SLH-DSA secret key"))?;
    let re = SlhSk::<P>::slh_keygen_internal(&sec[..n], &sec[n..2 * n], &sec[2 * n..3 * n]);
    let vk: &SlhVk<P> = sk.as_ref();
    let rvk: &SlhVk<P> = re.as_ref();
    if vk.to_bytes() != rvk.to_bytes() {
        return Err(Error::Key("SLH-DSA secret key inconsistent (PK.root)"));
    }
    Ok(vk.to_bytes().to_vec())
}

fn slh_generate<P: ParameterSet>(n: usize) -> Zeroizing<Vec<u8>> {
    let s = Zeroizing::new(random::<96>());
    let sk = SlhSk::<P>::slh_keygen_internal(&s[..n], &s[n..2 * n], &s[2 * n..3 * n]);
    Zeroizing::new(sk.to_bytes().to_vec())
}

fn slh_sign<P: ParameterSet>(sec: &[u8], mp: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
    let sk = SlhSk::<P>::try_from(sec).map_err(|_| Error::Key("SLH-DSA secret key"))?;
    let r = random::<32>();
    let opt = Some(&r[..sec.len() / 4]);
    let s = sk.try_sign_with_context(mp, ctx, opt).map_err(|_| Error::Backend("SLH-DSA sign"))?;
    // Fault countermeasure (SPEC §5.2.1, R-05): a fault in an inner WOTS+/XMSS layer gives a
    // signature that still VERIFIES but enables tree grafting (universal forgery from one
    // faulty signature), so verify-after-sign cannot catch it. Recompute with the same
    // randomness and release only if both runs agree byte for byte.
    let again = sk.try_sign_with_context(mp, ctx, opt).map_err(|_| Error::Backend("SLH-DSA sign"))?;
    if Vec::from(&s) != Vec::from(&again) {
        return Err(Error::Backend("SLH-DSA redundant signing mismatch (fault?); not released"));
    }
    Ok(Vec::from(&s))
}

pub(crate) fn slh_verify<P: ParameterSet>(pk: &[u8], mp: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    match (SlhVk::<P>::try_from(pk), SlhSig::<P>::try_from(sig)) {
        (Ok(vk), Ok(s)) => vk.try_verify_with_context(mp, ctx, &s).is_ok(),
        _ => false,
    }
}

fn pq_public(p: &SigParams, sec: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(match p.pq {
        PqSig::MlDsa65 => mldsa_pub::<MlDsa65>(sec),
        PqSig::MlDsa87 => mldsa_pub::<MlDsa87>(sec),
        PqSig::SlhDsaSha2_128s => slh_pub::<Sha2_128s>(sec)?,
        PqSig::SlhDsaSha2_256s => slh_pub::<Sha2_256s>(sec)?,
    })
}

/// secret = pqSecret || ed25519 seed  ->  public = pqPublic || ed25519 public (pure PQ: no Ed25519 part)
pub fn public_from_secret(suite: u16, secret: &[u8]) -> Result<Vec<u8>, Error> {
    let p = params(suite)?;
    if secret.len() != p.pq_secret_bytes + p.ed_key_bytes() {
        return Err(Error::Key("signature secret key length"));
    }
    let (pq, ed) = secret.split_at(p.pq_secret_bytes);
    let mut out = pq_public(&p, pq)?;
    if p.ed25519 {
        let ed = EdSk::from_bytes(ed.try_into().map_err(|_| Error::Key("Ed25519 seed length"))?);
        out.extend_from_slice(&ed.verifying_key().to_bytes());
    }
    Ok(out)
}

pub fn generate(suite: u16) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), Error> {
    let p = params(suite)?;
    let mut secret = Zeroizing::new(Vec::with_capacity(p.pq_secret_bytes + p.ed_key_bytes()));
    match p.pq {
        PqSig::SlhDsaSha2_128s => secret.extend_from_slice(&slh_generate::<Sha2_128s>(16)),
        PqSig::SlhDsaSha2_256s => secret.extend_from_slice(&slh_generate::<Sha2_256s>(32)),
        _ => secret.extend_from_slice(&*Zeroizing::new(random::<32>())),
    }
    if p.ed25519 {
        secret.extend_from_slice(&*Zeroizing::new(random::<32>()));
    }
    let public = public_from_secret(suite, &secret)?;
    Ok((secret, public))
}

pub fn sign(suite: u16, secret: &[u8], ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
    let p = params(suite)?;
    if secret.len() != p.pq_secret_bytes + p.ed_key_bytes() {
        return Err(Error::Key("signature secret key length"));
    }
    let mp = message_representative(suite, ctx, msg)?;
    let (pq, ed) = secret.split_at(p.pq_secret_bytes);
    let name = p.name.as_bytes();
    let mut out = match p.pq {
        PqSig::MlDsa65 => mldsa_sign::<MlDsa65>(pq, &mp, name)?,
        PqSig::MlDsa87 => mldsa_sign::<MlDsa87>(pq, &mp, name)?,
        PqSig::SlhDsaSha2_128s => slh_sign::<Sha2_128s>(pq, &mp, name)?,
        PqSig::SlhDsaSha2_256s => slh_sign::<Sha2_256s>(pq, &mp, name)?,
    };
    if p.ed25519 {
        let ed = EdSk::from_bytes(ed.try_into().map_err(|_| Error::Key("Ed25519 seed length"))?);
        out.extend_from_slice(&ed.sign(&mp).to_bytes());
    }
    if out.len() != p.pq_signature_bytes + p.ed_sig_bytes() {
        return Err(Error::Backend("unexpected signature size"));
    }
    Ok(out)
}

/// Valid iff BOTH components verify (pure PQ suites: the PQ component). Ed25519 uses strict verification.
pub fn verify(suite: u16, public: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(p) = params(suite) else { return false };
    if public.len() != p.pq_public_key_bytes + p.ed_key_bytes() || sig.len() != p.pq_signature_bytes + p.ed_sig_bytes() {
        return false;
    }
    let Ok(mp) = message_representative(suite, ctx, msg) else { return false };
    let (pq_pk, ed_pk) = public.split_at(p.pq_public_key_bytes);
    let (pq_sig, ed_sig) = sig.split_at(p.pq_signature_bytes);
    let name = p.name.as_bytes();
    let pq_ok = match p.pq {
        PqSig::MlDsa65 => mldsa_verify::<MlDsa65>(pq_pk, &mp, name, pq_sig),
        PqSig::MlDsa87 => mldsa_verify::<MlDsa87>(pq_pk, &mp, name, pq_sig),
        PqSig::SlhDsaSha2_128s => slh_verify::<Sha2_128s>(pq_pk, &mp, name, pq_sig),
        PqSig::SlhDsaSha2_256s => slh_verify::<Sha2_256s>(pq_pk, &mp, name, pq_sig),
    };
    if !p.ed25519 {
        return pq_ok;
    }
    let (Ok(ed_pk), Ok(ed_sig)) = (<[u8; 32]>::try_from(ed_pk), <[u8; 64]>::try_from(ed_sig)) else { return false };
    let ed_ok = match EdVk::from_bytes(&ed_pk) {
        Ok(vk) => vk.verify_strict(&mp, &ed25519_dalek::Signature::from_bytes(&ed_sig)).is_ok(),
        Err(_) => false,
    };
    pq_ok & ed_ok
}
