//! ML-KEM-768 / ML-KEM-1024 (FIPS 203) through libcrux-ml-kem 0.0.12 (Cryspen), since 2026-12-11.
//!
//! Why this backend: libcrux's portable and AVX2 field arithmetic, NTT polynomial arithmetic, serialization and the
//! generic high-level algorithms are formally verified with hax + F* (crate README "Verification" and
//! proofs/verification_status.md in the crate). The previous backend (RustCrypto ml-kem 0.3.4) is not formally
//! verified; it stays a dev-dependency for the byte-for-byte differential test (rust/difftest-libcrux).
//!
//! This module implements no cryptography. It (1) converts byte slices to libcrux types, (2) runs the FIPS 203
//! §7.2 encapsulation-key check (`validate_public_key`) before every encapsulation, and (3) wipes the private key
//! on drop: libcrux 0.0.12 has no zeroize support, so `Dk` zeroizes the stored private key itself. Copies on
//! libcrux's own stack frames are not covered (as for every backend, SIDE_CHANNELS.md "Zeroization").
//! Outputs are byte-identical to RustCrypto for the same seeds (FIPS 203 KATs, ACVP, Wycheproof in conformance).

use libcrux_ml_kem::{mlkem1024, mlkem768, MlKemPrivateKey, MlKemPublicKey};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;

/// A decapsulation key expanded from a 64-byte FIPS 203 seed d || z. Wiped on drop.
pub struct Dk<const SK: usize, const PK: usize> {
    sk: MlKemPrivateKey<SK>,
    pk: MlKemPublicKey<PK>,
}

impl<const SK: usize, const PK: usize> Dk<SK, PK> {
    /// The encapsulation key (public key) bytes.
    pub fn public_key(&self) -> &[u8; PK] {
        self.pk.as_slice()
    }
}

impl<const SK: usize, const PK: usize> Drop for Dk<SK, PK> {
    fn drop(&mut self) {
        self.sk[0..].zeroize();
    }
}

macro_rules! level {
    ($modname:ident, $lc:ident, $sk:expr, $pk:expr, $ct:expr, $label:expr) => {
        pub mod $modname {
            use super::*;

            pub const PUBLIC_KEY_BYTES: usize = $pk;
            pub const CIPHERTEXT_BYTES: usize = $ct;
            pub type DecapKey = Dk<$sk, $pk>;

            /// FIPS 203 ML-KEM.KeyGen_internal(d, z) from seed = d || z.
            pub fn from_seed(seed: &[u8; 64]) -> DecapKey {
                let mut s = Zeroizing::new(*seed);
                let (sk, pk) = $lc::generate_key_pair(*s).into_parts();
                s.zeroize();
                Dk { sk, pk }
            }

            /// FIPS 203 ML-KEM.Encaps_internal(ek, m) after the §7.2 input check of ek.
            /// Returns (ciphertext, shared secret).
            pub fn encapsulate(pk: &[u8], m: &[u8; 32]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), Error> {
                let arr: &[u8; $pk] = pk.try_into().map_err(|_| Error::Key(concat!($label, " public key length")))?;
                let ek = MlKemPublicKey::<$pk>::from(arr);
                if !$lc::validate_public_key(&ek) {
                    return Err(Error::Key(concat!("invalid ", $label, " public key")));
                }
                let (ct, ss) = $lc::encapsulate(&ek, *m);
                Ok((ct.as_slice().to_vec(), Zeroizing::new(ss)))
            }

            /// FIPS 203 ML-KEM.Decaps_internal (implicit rejection) after the ciphertext length check.
            pub fn decapsulate(dk: &DecapKey, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
                let arr: &[u8; $ct] = ct.try_into().map_err(|_| Error::Kem(concat!($label, " ciphertext length")))?;
                let c = libcrux_ml_kem::MlKemCiphertext::<$ct>::from(arr);
                Ok(Zeroizing::new($lc::decapsulate(&dk.sk, &c)))
            }
        }
    };
}

level!(l768, mlkem768, 2400, 1184, 1088, "ML-KEM-768");
level!(l1024, mlkem1024, 3168, 1568, 1568, "ML-KEM-1024");
