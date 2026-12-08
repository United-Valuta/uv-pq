//! Suites, object kinds and Policy (SPEC.md §3, §4).

use crate::Error;

pub const MAGIC: &[u8; 4] = b"UVPQ";
pub const VERSION: u8 = 1;

#[allow(non_snake_case)]
pub mod KIND {
    pub const KEM_PUBLIC_KEY: u8 = 0x01;
    pub const KEM_SECRET_KEY: u8 = 0x02;
    pub const SIG_PUBLIC_KEY: u8 = 0x03;
    pub const SIG_SECRET_KEY: u8 = 0x04;
    pub const ENVELOPE: u8 = 0x10;
    pub const SIGNATURE: u8 = 0x20;
    pub const ROTATION_STATEMENT: u8 = 0x30;
    pub const PROTECTED_SECRET_KEY: u8 = 0x40;
}

/// X-Wing (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 + X25519.
pub const KEM_XWING: u16 = 0x0001;
/// MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3): ML-KEM-1024 + P-384, CG framework.
pub const KEM_MLKEM1024_P384: u16 = 0x0002;
pub const SIG_MLDSA65_ED25519: u16 = 0x0101;
pub const SIG_MLDSA87_ED25519: u16 = 0x0102;
pub const SIG_SLHDSA128S_ED25519: u16 = 0x0103;
/// Root-of-trust suite: SLH-DSA-SHA2-256s (FIPS 205, category 5) + Ed25519.
pub const SIG_SLHDSA256S_ED25519: u16 = 0x0104;
pub const AEAD_AES256GCM: u16 = 0x0201;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqSig {
    MlDsa65,
    MlDsa87,
    SlhDsaSha2_128s,
    SlhDsaSha2_256s,
}

#[derive(Clone, Copy, Debug)]
pub struct SigParams {
    pub id: u16,
    pub name: &'static str,
    pub pq: PqSig,
    pub pq_public_key_bytes: usize,
    pub pq_secret_bytes: usize,
    pub pq_signature_bytes: usize,
}

pub fn sig_params(id: u16) -> Option<SigParams> {
    match id {
        SIG_MLDSA65_ED25519 => Some(SigParams {
            id, name: "UVPQ-SIG-MLDSA65-ED25519", pq: PqSig::MlDsa65,
            pq_public_key_bytes: 1952, pq_secret_bytes: 32, pq_signature_bytes: 3309,
        }),
        SIG_MLDSA87_ED25519 => Some(SigParams {
            id, name: "UVPQ-SIG-MLDSA87-ED25519", pq: PqSig::MlDsa87,
            pq_public_key_bytes: 2592, pq_secret_bytes: 32, pq_signature_bytes: 4627,
        }),
        SIG_SLHDSA128S_ED25519 => Some(SigParams {
            id, name: "UVPQ-SIG-SLHDSA128S-ED25519", pq: PqSig::SlhDsaSha2_128s,
            pq_public_key_bytes: 32, pq_secret_bytes: 64, pq_signature_bytes: 7856,
        }),
        SIG_SLHDSA256S_ED25519 => Some(SigParams {
            id, name: "UVPQ-SIG-SLHDSA256S-ED25519", pq: PqSig::SlhDsaSha2_256s,
            pq_public_key_bytes: 64, pq_secret_bytes: 128, pq_signature_bytes: 29792,
        }),
        _ => None,
    }
}

/// Allowed suites. Anything not listed is refused (`Error::Policy`), unknown ids `Error::Suite`.
#[derive(Clone, Debug)]
pub struct Policy {
    pub kem: Vec<u16>,
    pub sig: Vec<u16>,
    pub aead: Vec<u16>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            kem: vec![KEM_XWING, KEM_MLKEM1024_P384],
            sig: vec![SIG_MLDSA65_ED25519, SIG_MLDSA87_ED25519, SIG_SLHDSA128S_ED25519, SIG_SLHDSA256S_ED25519],
            aead: vec![AEAD_AES256GCM],
        }
    }
}

impl Policy {
    /// Category-5 policy (R-07): only ML-KEM-1024 + P-384, ML-DSA-87 + Ed25519 and
    /// SLH-DSA-SHA2-256s + Ed25519; same as `CAT5_POLICY` in the TypeScript reference.
    pub fn cat5() -> Self {
        Self { kem: vec![KEM_MLKEM1024_P384], sig: vec![SIG_MLDSA87_ED25519, SIG_SLHDSA256S_ED25519], aead: vec![AEAD_AES256GCM] }
    }
    pub fn require_kem(&self, id: u16) -> Result<(), Error> {
        if id != KEM_XWING && id != KEM_MLKEM1024_P384 {
            return Err(Error::Suite(id));
        }
        if !self.kem.contains(&id) {
            return Err(Error::Policy(id));
        }
        Ok(())
    }
    pub fn require_sig(&self, id: u16) -> Result<SigParams, Error> {
        let p = sig_params(id).ok_or(Error::Suite(id))?;
        if !self.sig.contains(&id) {
            return Err(Error::Policy(id));
        }
        Ok(p)
    }
    pub fn require_aead(&self, id: u16) -> Result<(), Error> {
        if id != AEAD_AES256GCM {
            return Err(Error::Suite(id));
        }
        if !self.aead.contains(&id) {
            return Err(Error::Policy(id));
        }
        Ok(())
    }
}

/// A profile names a whole choice of suites for a purpose (SPEC.md §3.1). Opt-in: existing
/// defaults (`generate_kem_key()` = X-Wing, caller-chosen signature suites) are unchanged.
///
/// * `LongLived`: data at rest, backups, mail store, cloud objects, rotation statements,
///   identity/authority keys: KEM 0x0002 (ML-KEM-1024 + P-384), SIG 0x0102 (ML-DSA-87 + Ed25519),
///   roots of trust 0x0104 (SLH-DSA-SHA2-256s + Ed25519).
/// * `Interactive`: sessions, chat messages, tokens, short-lived data: KEM 0x0001 (X-Wing),
///   SIG 0x0101 (ML-DSA-65 + Ed25519).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Interactive,
    LongLived,
}

impl Profile {
    pub const fn kem_suite(self) -> u16 {
        match self {
            Profile::Interactive => KEM_XWING,
            Profile::LongLived => KEM_MLKEM1024_P384,
        }
    }
    pub const fn sig_suite(self) -> u16 {
        match self {
            Profile::Interactive => SIG_MLDSA65_ED25519,
            Profile::LongLived => SIG_MLDSA87_ED25519,
        }
    }
    /// Signature suite for roots of trust under this profile (roots belong in `LongLived`).
    pub const fn root_sig_suite(self) -> u16 {
        match self {
            Profile::Interactive => SIG_MLDSA65_ED25519,
            Profile::LongLived => SIG_SLHDSA256S_ED25519,
        }
    }
}
