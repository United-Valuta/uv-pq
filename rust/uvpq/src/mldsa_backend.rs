//! ML-DSA-65 / ML-DSA-87 (FIPS 204) through libcrux-ml-dsa 0.0.12 (Cryspen), since 2026-12-11.
//!
//! Why this backend: libcrux-ml-dsa's portable and AVX2 code for field arithmetic, NTT polynomial arithmetic and
//! serialization is formally verified with hax + F* (crate README "Verification"; the high-level sign/verify
//! algorithms are not covered by that statement). The previous backend (RustCrypto ml-dsa 0.1.2) is not formally
//! verified; it stays a dev-dependency for the byte-for-byte differential test (rust/difftest-libcrux), which also
//! fixes the signing randomness and compares signatures bit for bit.
//!
//! This module implements no cryptography. It converts byte slices to libcrux types, uses hedged signing
//! (FIPS 204 Algorithm 2 with fresh 32-byte randomness, the same mode as before) and wipes the expanded signing
//! key after every use: libcrux 0.0.12 has no zeroize support. Copies on libcrux's own stack frames are not
//! covered (SIDE_CHANNELS.md "Zeroization"). UV-PQ stores only the 32-byte seed xi, as before.

use zeroize::Zeroize;

use crate::primitives::random;
use crate::Error;

/// One ML-DSA parameter set. The marker types replace the RustCrypto `ml_dsa::MlDsa65/87` parameters.
pub trait Level {
    /// FIPS 204 ML-DSA.KeyGen_internal(xi): the encoded verification key.
    fn public_from_seed(xi: &[u8; 32]) -> Vec<u8>;
    /// FIPS 204 ML-DSA.Sign (hedged) of `msg` under context `ctx`.
    fn sign(xi: &[u8; 32], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error>;
    /// FIPS 204 ML-DSA.Verify; any malformed input is `false`.
    fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool;
}

macro_rules! level {
    ($marker:ident, $lc:ident, $pk:expr, $sig:expr) => {
        pub struct $marker;

        impl Level for $marker {
            fn public_from_seed(xi: &[u8; 32]) -> Vec<u8> {
                let mut kp = libcrux_ml_dsa::$lc::generate_key_pair(*xi);
                kp.signing_key.as_mut_slice().zeroize();
                kp.verification_key.as_slice().to_vec()
            }

            fn sign(xi: &[u8; 32], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
                let mut kp = libcrux_ml_dsa::$lc::generate_key_pair(*xi);
                let r = libcrux_ml_dsa::$lc::sign(&kp.signing_key, msg, ctx, random::<32>());
                kp.signing_key.as_mut_slice().zeroize();
                let s = r.map_err(|_| Error::Backend("ML-DSA sign"))?;
                Ok(s.as_slice().to_vec())
            }

            #[inline(never)] // R27-1: a real call target, so the double verify is countable in the binary
            fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
                let Ok(pk) = <[u8; $pk]>::try_from(pk) else { return false };
                let Ok(sig) = <[u8; $sig]>::try_from(sig) else { return false };
                let vk = libcrux_ml_dsa::MLDSAVerificationKey::<$pk>::new(pk);
                let s = libcrux_ml_dsa::MLDSASignature::<$sig>::new(sig);
                libcrux_ml_dsa::$lc::verify(&vk, msg, ctx, &s).is_ok()
            }
        }
    };
}

level!(MlDsa65, ml_dsa_65, 1952, 3309);
level!(MlDsa87, ml_dsa_87, 2592, 4627);
