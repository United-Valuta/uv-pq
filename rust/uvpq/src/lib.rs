//! United Valuta PQ (UV-PQ v1) — Rust core.
//!
//! Built on NIST FIPS 203/204/205 via RustCrypto (`ml-kem`, `ml-dsa`, `slh-dsa`) plus
//! X25519/Ed25519 (dalek), P-384 (`p384`), AES-256-GCM, HKDF-SHA-512, SHA-3. **Not yet externally audited.**
//! No primitive is implemented here; this crate is protocol, encoding and key management.
//! Wire format: `uv-pq/SPEC.md`; must pass the vectors in `uv-pq/vectors/`.
#![forbid(unsafe_code)]

pub mod composite;
pub mod encoding;
pub mod envelope;
pub mod frodo1344_mlkem1024_p384;
pub mod kem;
pub mod kem_suite;
pub mod keys;
pub mod mldsa_backend;
pub mod mlkem1024;
pub mod mlkem1024_p384;
pub mod mlkem_backend;
pub mod objects;
pub mod primitives;
pub mod provenance;
pub mod release;
pub mod selftest;
pub mod sig;
pub mod suites;
pub mod tls_hybrid;

#[allow(deprecated)]
pub use envelope::seal_v1;
pub use envelope::{envelope_version, open, open_stream, recipients, rewrap, seal, seal_stream, OpenOptions, Opened, SealOptions, ENVELOPE_V1, ENVELOPE_V2};
pub use keys::{hw_platform, issue_rotation, protect_secret_key, unprotect_secret_key, verify_rotation, issue_rotation_sequenced, verify_rotation_sequenced, verify_rotation_ordered, RotationState, SequencedRotation, SequencedRotationArgs, Argon2Params, HardwareWrap, KeyState, Keyring, Protector, Rotation, RotationArgs};
pub use objects::{
    decode_public_key, decode_secret_key, encode_public_key, encode_secret_key, generate_kem_key, generate_kem_key_for, generate_kem_key_suite,
    generate_sig_key, generate_sig_key_for, key_id, PublicKey, SecretKey,
};
pub use suites::{Policy, Profile, AEAD_AES256GCM, KEM_FRODO1344_MLKEM1024_P384, KEM_MLKEM1024, KEM_MLKEM1024_P384, KEM_XWING, KIND, SIG_MLDSA65_ED25519, SIG_MLDSA87, SIG_MLDSA87_ED25519, SIG_SLHDSA128S_ED25519, SIG_SLHDSA256S_ED25519};

/// Error codes are identical to the TypeScript reference (`UvPqError.code`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Encode(&'static str),
    Decode(&'static str),
    Version,
    Suite(u16),
    Policy(u16),
    Context,
    NoKey,
    Auth,
    Truncated,
    Unsigned,
    SignerUnknown,
    BadSignature,
    Key(&'static str),
    Kem(&'static str),
    Backend(&'static str),
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Error::Encode(_) => "ENCODE",
            Error::Decode(_) => "DECODE",
            Error::Version => "VERSION",
            Error::Suite(_) => "SUITE",
            Error::Policy(_) => "POLICY",
            Error::Context => "CONTEXT",
            Error::NoKey => "NO_KEY",
            Error::Auth => "AUTH",
            Error::Truncated => "TRUNCATED",
            Error::Unsigned => "UNSIGNED",
            Error::SignerUnknown => "SIGNER_UNKNOWN",
            Error::BadSignature => "BAD_SIGNATURE",
            Error::Key(_) => "KEY",
            Error::Kem(_) => "KEM",
            Error::Backend(_) => "BACKEND",
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {:?}", self.code(), self)
    }
}

impl std::error::Error for Error {}
