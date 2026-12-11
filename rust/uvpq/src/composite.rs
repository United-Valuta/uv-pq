//! RFC 10073 (Composite ML-DSA) interop export, id-MLDSA65-Ed25519-SHA512 (SPEC §5.3, R-06).
//! Same behaviour as ts/src/composite.ts. UV-PQ objects keep their own wire format (§5.2).
//!
//!   M'  = "CompositeAlgorithmSignatures2025" || Label || u8 len(ctx) || ctx || SHA-512(M)
//!   sig = ML-DSA-65.Sign(sk, M', ctx = Label) || Ed25519.Sign(sk, M')   valid iff BOTH verify
//!   pk  = mldsaPK (1952) || edPK (32);  sk = mldsaSeed (32) || edSeed (32);  sig = 3309 + 64

use ed25519_dalek::{Signer as _, SigningKey as EdSk, VerifyingKey as EdVk};
use zeroize::Zeroizing;

use crate::mldsa_backend::MlDsa65;
use crate::primitives::{random, sha512};
use crate::sig::{mldsa_pub, mldsa_sign, mldsa_verify};
use crate::Error;

pub const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
pub const MLDSA65_ED25519_SHA512_LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
pub const MLDSA65_ED25519_SHA512_OID: &str = "1.3.6.1.5.5.7.6.48";
pub const PUBLIC_KEY_BYTES: usize = 1952 + 32;
pub const SECRET_KEY_BYTES: usize = 32 + 32;
pub const SIGNATURE_BYTES: usize = 3309 + 64;

pub fn message_representative(msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
    if ctx.len() > 255 {
        return Err(Error::Encode("composite context > 255 bytes"));
    }
    let mut mp = Vec::with_capacity(PREFIX.len() + MLDSA65_ED25519_SHA512_LABEL.len() + 1 + ctx.len() + 64);
    mp.extend_from_slice(PREFIX);
    mp.extend_from_slice(MLDSA65_ED25519_SHA512_LABEL);
    mp.push(ctx.len() as u8);
    mp.extend_from_slice(ctx);
    mp.extend_from_slice(&sha512(&[msg]));
    Ok(mp)
}

pub fn public_from_secret(sk: &[u8]) -> Result<Vec<u8>, Error> {
    if sk.len() != SECRET_KEY_BYTES {
        return Err(Error::Key("composite private key length"));
    }
    let mut pk = mldsa_pub::<MlDsa65>(&sk[..32]);
    pk.extend_from_slice(&EdSk::from_bytes(sk[32..].try_into().unwrap()).verifying_key().to_bytes());
    Ok(pk)
}

/// (secret, public)
pub fn generate() -> (Zeroizing<Vec<u8>>, Vec<u8>) {
    let sk = Zeroizing::new(random::<64>().to_vec());
    let pk = public_from_secret(&sk).expect("64-byte key");
    (sk, pk)
}

pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    if pk.len() != PUBLIC_KEY_BYTES || sig.len() != SIGNATURE_BYTES {
        return false;
    }
    let Ok(mp) = message_representative(msg, ctx) else { return false };
    if !mldsa_verify::<MlDsa65>(&pk[..1952], &mp, MLDSA65_ED25519_SHA512_LABEL, &sig[..3309]) {
        return false;
    }
    match EdVk::from_bytes(pk[1952..].try_into().unwrap()) {
        Ok(vk) => vk.verify_strict(&mp, &ed25519_dalek::Signature::from_bytes(sig[3309..].try_into().unwrap())).is_ok(),
        Err(_) => false,
    }
}

/// Hedged ML-DSA; verify-after-sign against the public key re-derived from `sk` (SPEC §5.2.1).
pub fn sign(sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
    let pk = public_from_secret(sk)?;
    let mp = message_representative(msg, ctx)?;
    let mut sig = mldsa_sign::<MlDsa65>(&sk[..32], &mp, MLDSA65_ED25519_SHA512_LABEL)?;
    sig.extend_from_slice(&EdSk::from_bytes(sk[32..].try_into().unwrap()).sign(&mp).to_bytes());
    if !verify(&pk, msg, &sig, ctx) {
        return Err(Error::Backend("composite signature failed its verify-after-sign self-check; not released"));
    }
    Ok(sig)
}
