//! UV-PQ PKI helpers (verification only, 2026-12-27): LMS/HSS signatures (RFC 8554) for firmware, and X.509
//! certificates signed with ML-DSA. No own primitives: the mathematics comes from pinned RustCrypto crates and from
//! the UV-PQ core (libcrux ML-DSA); this crate only parses and dispatches. Status: tested, LAB, no audit.

pub mod lms;
pub mod x509;
