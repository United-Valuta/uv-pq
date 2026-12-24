//! Hybrid signatures (SPEC.md §5.2): PQ (ML-DSA FIPS 204 / SLH-DSA FIPS 205) AND Ed25519 over
//! M' = "UVPQ-v1-SIG\0" || u16 suite || short(ctx) || SHA-512(M); PQ context = suite name.
//! Pure PQ suites (`SigParams::ed25519 == false`, 0x0105) sign the same M' with the PQ component only.

use ed25519_dalek::{Signer as _, SigningKey as EdSk, VerifyingKey as EdVk};
use slh_dsa::{ParameterSet, Sha2_128s, Sha2_256s, Signature as SlhSig, SigningKey as SlhSk, VerifyingKey as SlhVk};
use zeroize::Zeroizing;

use crate::encoding::Writer;
use crate::mldsa_backend::{Level, MlDsa65, MlDsa87};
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

// ML-DSA via libcrux-ml-dsa (src/mldsa_backend.rs); xi is always 32 bytes (checked by the callers' length checks).
pub(crate) fn mldsa_pub<P: Level>(xi: &[u8]) -> Vec<u8> {
    P::public_from_seed(xi.try_into().expect("32-byte xi"))
}

pub(crate) fn mldsa_sign<P: Level>(xi: &[u8], mp: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
    P::sign(xi.try_into().map_err(|_| Error::Key("ML-DSA seed length"))?, mp, ctx)
}

/// Every ML-DSA verification in UV-PQ (hybrid suites, pure-PQ suites, composite, verify-after-sign) goes through
/// here. The check runs TWICE and both runs must say true: a single glitched comparison (fault injection, a bit flip
/// in a register) then no longer turns a forgery into an accept. The second run gets its inputs through
/// `black_box`, so the optimiser cannot merge the two calls into one. Same rule as `pqVerifyTwice` in ts/src/sig.ts.
/// This is a fault-hardening measure, not a claim of fault resistance.
#[inline(never)] // kept as a symbol so tools/verify_twice_scan.sh can count its calls (R27-1)
pub(crate) fn mldsa_verify<P: Level>(pk: &[u8], mp: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    pq_verify_twice(P::verify, pk, mp, ctx, sig)
}

/// Pure: no global switch, no test hook. Tests pass their own `verify` to show both runs are needed.
pub(crate) fn pq_verify_twice(verify: fn(&[u8], &[u8], &[u8], &[u8]) -> bool, pk: &[u8], mp: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    use core::hint::black_box;
    let first = verify(pk, mp, ctx, sig);
    let second = black_box(verify)(black_box(pk), black_box(mp), black_box(ctx), black_box(sig));
    black_box(first) & black_box(second)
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

/// SLH-DSA verification, also run twice (see `mldsa_verify`), as the TypeScript side does for every PQ suite.
#[inline(never)] // R27-1, as mldsa_verify
pub(crate) fn slh_verify<P: ParameterSet>(pk: &[u8], mp: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    pq_verify_twice(slh_verify_once::<P>, pk, mp, ctx, sig)
}

#[inline(never)]
fn slh_verify_once<P: ParameterSet>(pk: &[u8], mp: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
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

#[cfg(test)]
mod verify_twice_tests {
    use super::pq_verify_twice;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Each test has its own counter, so tests running in parallel do not share state.
    static CALLS_A: AtomicUsize = AtomicUsize::new(0);
    static CALLS_B: AtomicUsize = AtomicUsize::new(0);
    static CALLS_C: AtomicUsize = AtomicUsize::new(0);

    fn first_glitched(_: &[u8], _: &[u8], _: &[u8], _: &[u8]) -> bool { CALLS_A.fetch_add(1, Ordering::SeqCst) == 0 }
    fn second_glitched(_: &[u8], _: &[u8], _: &[u8], _: &[u8]) -> bool { CALLS_B.fetch_add(1, Ordering::SeqCst) == 1 }
    fn honest_accept(_: &[u8], _: &[u8], _: &[u8], _: &[u8]) -> bool { CALLS_C.fetch_add(1, Ordering::SeqCst); true }

    #[test]
    fn a_glitch_in_either_run_is_rejected_and_both_runs_happen() {
        assert!(!pq_verify_twice(first_glitched, b"", b"", b"", b""));
        assert_eq!(CALLS_A.load(Ordering::SeqCst), 2);
        assert!(!pq_verify_twice(second_glitched, b"", b"", b"", b""));
        assert_eq!(CALLS_B.load(Ordering::SeqCst), 2);
        assert!(pq_verify_twice(honest_accept, b"", b"", b"", b""));
        assert_eq!(CALLS_C.load(Ordering::SeqCst), 2);
    }
}
