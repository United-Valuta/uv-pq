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
    pub const ROTATION_STATEMENT_SEQ: u8 = 0x31;
    pub const PROTECTED_SECRET_KEY: u8 = 0x40;
}

/// X-Wing (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 + X25519.
pub const KEM_XWING: u16 = 0x0001;
/// MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3): ML-KEM-1024 + P-384, CG framework.
pub const KEM_MLKEM1024_P384: u16 = 0x0002;
/// Pure ML-KEM-1024 (FIPS 203, category 5), no classical component: CNSA 2.0 end state. Opt-in only.
pub const KEM_MLKEM1024: u16 = 0x0003;
/// FRODO1344-MLKEM1024-P384: FrodoKEM-1344-SHAKE (ISO/IEC 18033-2 Amd 2, unstructured LWE) + suite 0x0002, UK
/// framework of draft-irtf-cfrg-hybrid-kems-12. A second PQ anchor from different mathematics. Opt-in only.
pub const KEM_FRODO1344_MLKEM1024_P384: u16 = 0x0004;
pub const SIG_MLDSA65_ED25519: u16 = 0x0101;
pub const SIG_MLDSA87_ED25519: u16 = 0x0102;
pub const SIG_SLHDSA128S_ED25519: u16 = 0x0103;
/// Root-of-trust suite: SLH-DSA-SHA2-256s (FIPS 205, category 5) + Ed25519.
pub const SIG_SLHDSA256S_ED25519: u16 = 0x0104;
/// Pure ML-DSA-87 (FIPS 204, category 5), no Ed25519: CNSA 2.0 end state. Opt-in only.
pub const SIG_MLDSA87: u16 = 0x0105;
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
    /// true = hybrid (PQ AND Ed25519); false = pure PQ (no classical component).
    pub ed25519: bool,
}

impl SigParams {
    /// Bytes of the Ed25519 seed / public key part: 32 for hybrid suites, 0 for pure PQ.
    pub const fn ed_key_bytes(&self) -> usize {
        if self.ed25519 { 32 } else { 0 }
    }
    /// Bytes of the Ed25519 signature part: 64 for hybrid suites, 0 for pure PQ.
    pub const fn ed_sig_bytes(&self) -> usize {
        if self.ed25519 { 64 } else { 0 }
    }
}

pub fn sig_params(id: u16) -> Option<SigParams> {
    match id {
        SIG_MLDSA65_ED25519 => Some(SigParams {
            id, name: "UVPQ-SIG-MLDSA65-ED25519", pq: PqSig::MlDsa65,
            pq_public_key_bytes: 1952, pq_secret_bytes: 32, pq_signature_bytes: 3309, ed25519: true,
        }),
        SIG_MLDSA87_ED25519 => Some(SigParams {
            id, name: "UVPQ-SIG-MLDSA87-ED25519", pq: PqSig::MlDsa87,
            pq_public_key_bytes: 2592, pq_secret_bytes: 32, pq_signature_bytes: 4627, ed25519: true,
        }),
        SIG_SLHDSA128S_ED25519 => Some(SigParams {
            id, name: "UVPQ-SIG-SLHDSA128S-ED25519", pq: PqSig::SlhDsaSha2_128s,
            pq_public_key_bytes: 32, pq_secret_bytes: 64, pq_signature_bytes: 7856, ed25519: true,
        }),
        SIG_SLHDSA256S_ED25519 => Some(SigParams {
            id, name: "UVPQ-SIG-SLHDSA256S-ED25519", pq: PqSig::SlhDsaSha2_256s,
            pq_public_key_bytes: 64, pq_secret_bytes: 128, pq_signature_bytes: 29792, ed25519: true,
        }),
        SIG_MLDSA87 => Some(SigParams {
            id, name: "UVPQ-SIG-MLDSA87", pq: PqSig::MlDsa87,
            pq_public_key_bytes: 2592, pq_secret_bytes: 32, pq_signature_bytes: 4627, ed25519: false,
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
    /// Since 2026-12-09 it also accepts KEM 0x0004 (FrodoKEM-1344 + ML-KEM-1024 + P-384, all category 5).
    pub fn cat5() -> Self {
        Self { kem: vec![KEM_MLKEM1024_P384, KEM_FRODO1344_MLKEM1024_P384], sig: vec![SIG_MLDSA87_ED25519, SIG_SLHDSA256S_ED25519], aead: vec![AEAD_AES256GCM] }
    }
    /// CNSA 2.0 end-state policy (pure PQ): only ML-KEM-1024 (0x0003), ML-DSA-87 (0x0105) and AES-256-GCM;
    /// hybrid and classical suites are refused. Opt-in; the default stays hybrid. Same as `CNSA2_POLICY` in TS.
    /// Choosing the CNSA 2.0 algorithms is not a claim of CNSA 2.0 or FIPS 140-3 compliance of a product.
    pub fn cnsa2() -> Self {
        Self { kem: vec![KEM_MLKEM1024], sig: vec![SIG_MLDSA87], aead: vec![AEAD_AES256GCM] }
    }
    /// Diverse-mathematics policy: only KEM 0x0004 (FrodoKEM-1344 + ML-KEM-1024 + P-384), signatures
    /// ML-DSA-87 + Ed25519 (0x0102) and the hash-based SLH-DSA-SHA2-256s + Ed25519 (0x0104), AES-256-GCM.
    /// For data that must stay confidential even if module lattices (ML-KEM) fall. Rust only: the TS reference names suite `0x0004` but refuses it (SPEC §3.3), so there is no TS policy constant.
    pub fn diverse_pq() -> Self {
        Self { kem: vec![KEM_FRODO1344_MLKEM1024_P384], sig: vec![SIG_MLDSA87_ED25519, SIG_SLHDSA256S_ED25519], aead: vec![AEAD_AES256GCM] }
    }
    /// EU strict policy (opt-in, docs/EU_PROFILE.md): only suites whose components ECCG ACM v3.0 lists and that
    /// are hybrid as its Notes 52/62 ask: KEM 0x0001, 0x0002, 0x0004; SIG 0x0101, 0x0102, 0x0104; AES-256-GCM.
    /// Refuses 0x0103 (SLH-DSA-128s: ACM v3 Note 53 agrees only levels 3 and 5) and the standalone 0x0003/0x0105
    /// with `Error::Policy`. The default policy is unchanged. Choosing this policy is not a claim that a product
    /// is certified or that the combiners match ACM v3 section 3.9 byte for byte (see EU_PROFILE.md).
    pub fn eu_strict() -> Self {
        Self {
            kem: vec![KEM_XWING, KEM_MLKEM1024_P384, KEM_FRODO1344_MLKEM1024_P384],
            sig: vec![SIG_MLDSA65_ED25519, SIG_MLDSA87_ED25519, SIG_SLHDSA256S_ED25519],
            aead: vec![AEAD_AES256GCM],
        }
    }
    /// Every suite this library implements (hybrid and pure). Only for places where the CALLER chooses the
    /// suite (key generation, sealing to a recipient's key); decoding and verifying use the caller's policy.
    pub fn all_suites() -> Self {
        let mut p = Self::default();
        p.kem.push(KEM_MLKEM1024);
        p.kem.push(KEM_FRODO1344_MLKEM1024_P384);
        p.sig.push(SIG_MLDSA87);
        p
    }
    pub fn require_kem(&self, id: u16) -> Result<(), Error> {
        if id != KEM_XWING && id != KEM_MLKEM1024_P384 && id != KEM_MLKEM1024 && id != KEM_FRODO1344_MLKEM1024_P384 {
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
    /// Pure PQ, CNSA 2.0 end state: KEM 0x0003 ML-KEM-1024, SIG 0x0105 ML-DSA-87. Verify with `Policy::cnsa2()`.
    PurePq,
    /// Diverse mathematics for long-lived confidentiality: KEM 0x0004 (FrodoKEM-1344 + ML-KEM-1024 + P-384),
    /// SIG 0x0102, roots 0x0104 (hash-based SLH-DSA). Verify with `Policy::diverse_pq()`. Large keys (23 KB).
    DiversePq,
}

impl Profile {
    pub const fn kem_suite(self) -> u16 {
        match self {
            Profile::Interactive => KEM_XWING,
            Profile::LongLived => KEM_MLKEM1024_P384,
            Profile::PurePq => KEM_MLKEM1024,
            Profile::DiversePq => KEM_FRODO1344_MLKEM1024_P384,
        }
    }
    pub const fn sig_suite(self) -> u16 {
        match self {
            Profile::Interactive => SIG_MLDSA65_ED25519,
            Profile::LongLived => SIG_MLDSA87_ED25519,
            Profile::PurePq => SIG_MLDSA87,
            Profile::DiversePq => SIG_MLDSA87_ED25519,
        }
    }
    /// Signature suite for roots of trust under this profile (roots belong in `LongLived`).
    pub const fn root_sig_suite(self) -> u16 {
        match self {
            Profile::Interactive => SIG_MLDSA65_ED25519,
            Profile::LongLived => SIG_SLHDSA256S_ED25519,
            Profile::PurePq => SIG_MLDSA87,
            Profile::DiversePq => SIG_SLHDSA256S_ED25519,
        }
    }
}
