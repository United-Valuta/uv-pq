//! X.509 certificate signature checks with ML-DSA (RFC 9881), through the uvpq ML-DSA backend (libcrux-ml-dsa).
//!
//! What this checks, for `verify_issued_by(cert, issuer)`:
//! - both inputs are DER certificates that re-encode to exactly the input bytes (no BER, no trailing data);
//! - the outer signatureAlgorithm equals the TBS signature field, is id-ml-dsa-65, id-ml-dsa-87 (RFC 9881 section 2)
//!   or the composite id-MLDSA65-Ed25519-SHA512 (RFC 10073), and has absent parameters;
//! - the issuer's SubjectPublicKeyInfo uses the same algorithm, with absent parameters and the exact key length;
//! - the certificate's issuer Name equals the issuer certificate's subject Name;
//! - the issuer is a v3 certificate with basicConstraints cA = TRUE, and, if keyUsage is present, keyCertSign;
//! - the signature BIT STRING has no unused bits, and ML-DSA.Verify(pk, DER(TBSCertificate), sig, ctx = "") holds.
//!   Pure ML-DSA only: HashML-DSA is not allowed in certificates (RFC 9881 section 8.3). For the composite, both the
//!   ML-DSA-65 and the Ed25519 component must verify (RFC 10073, empty context), through `uvpq::composite::verify`.
//!
//! What this does NOT check: validity dates, the rest of RFC 5280 section 6 path validation (path length, name
//! constraints, policies, unknown critical extensions), revocation, or trust-anchor selection. Callers must do those.
//! ML-DSA-44 and the other RFC 10073 composites (ECDSA, RSA, Ed448) are refused as unsupported: UV-PQ's core has
//! ML-DSA-65/87 and only the Ed25519 composite.

use uvpq::mldsa_backend::{Level, MlDsa65, MlDsa87};
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};
use x509_cert::spki::{AlgorithmIdentifierOwned, ObjectIdentifier};
use x509_cert::{Certificate, Version};

pub const ID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
pub const ID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
pub const ID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
/// id-MLDSA65-Ed25519-SHA512 (RFC 10073).
pub const ID_MLDSA65_ED25519_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap(uvpq::composite::MLDSA65_ED25519_SHA512_OID);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X509Error {
    /// Not DER, does not re-encode to the same bytes, or a field is malformed.
    Malformed,
    /// Signature algorithm is not ML-DSA-65/87 (ML-DSA-44 included), or parameters are present.
    UnsupportedAlgorithm,
    /// The two signature algorithm fields disagree, or the issuer key is for another algorithm.
    AlgorithmMismatch,
    /// The certificate's issuer is not the issuer certificate's subject.
    NameMismatch,
    /// The issuer certificate is not allowed to sign certificates (version, basicConstraints, keyUsage).
    NotACa,
    /// The signature does not verify.
    Invalid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Alg {
    MlDsa65,
    MlDsa87,
    CompMlDsa65Ed25519,
}

fn alg(id: &AlgorithmIdentifierOwned) -> Result<Alg, X509Error> {
    if id.parameters.is_some() {
        return Err(X509Error::UnsupportedAlgorithm);
    }
    match id.oid {
        ID_ML_DSA_65 => Ok(Alg::MlDsa65),
        ID_ML_DSA_87 => Ok(Alg::MlDsa87),
        ID_MLDSA65_ED25519_SHA512 => Ok(Alg::CompMlDsa65Ed25519),
        _ => Err(X509Error::UnsupportedAlgorithm),
    }
}

fn parse(der: &[u8]) -> Result<Certificate, X509Error> {
    let c = Certificate::from_der(der).map_err(|_| X509Error::Malformed)?;
    match c.to_der() {
        Ok(re) if re == der => Ok(c),
        _ => Err(X509Error::Malformed),
    }
}

fn may_sign_certificates(issuer: &Certificate) -> Result<(), X509Error> {
    let tbs = issuer.tbs_certificate();
    if tbs.version() != Version::V3 {
        return Err(X509Error::NotACa);
    }
    match tbs.get_extension::<BasicConstraints>() {
        Ok(Some((_, bc))) if bc.ca => {}
        Ok(_) => return Err(X509Error::NotACa),
        Err(_) => return Err(X509Error::Malformed),
    }
    match tbs.get_extension::<KeyUsage>() {
        Ok(None) => Ok(()),
        Ok(Some((_, ku))) if ku.key_cert_sign() => Ok(()),
        Ok(Some(_)) => Err(X509Error::NotACa),
        Err(_) => Err(X509Error::Malformed),
    }
}

/// Checks that `cert_der` is signed by the key in `issuer_der`; see the module documentation for the exact checks
/// and for what is left to the caller.
pub fn verify_issued_by(cert_der: &[u8], issuer_der: &[u8]) -> Result<(), X509Error> {
    check(cert_der, issuer_der, true)
}

fn check(cert_der: &[u8], issuer_der: &[u8], need_ca: bool) -> Result<(), X509Error> {
    let cert = parse(cert_der)?;
    let issuer = parse(issuer_der)?;
    let tbs = cert.tbs_certificate();
    let a = alg(cert.signature_algorithm())?;
    if cert.signature_algorithm() != tbs.signature() {
        return Err(X509Error::AlgorithmMismatch);
    }
    let spki = issuer.tbs_certificate().subject_public_key_info();
    match alg(&spki.algorithm) {
        Ok(k) if k == a => {}
        Ok(_) => return Err(X509Error::AlgorithmMismatch),
        Err(e) => return Err(e),
    }
    if tbs.issuer() != issuer.tbs_certificate().subject() {
        return Err(X509Error::NameMismatch);
    }
    if need_ca {
        may_sign_certificates(&issuer)?;
    }
    let pk = spki.subject_public_key.as_bytes().ok_or(X509Error::Malformed)?;
    let sig = cert.signature().as_bytes().ok_or(X509Error::Malformed)?;
    let msg = tbs.to_der().map_err(|_| X509Error::Malformed)?;
    let ok = match a {
        Alg::MlDsa65 => verify_twice::<MlDsa65>(pk, &msg, sig),
        Alg::MlDsa87 => verify_twice::<MlDsa87>(pk, &msg, sig),
        // uvpq::composite::verify checks both components (its ML-DSA part already runs the double verify).
        Alg::CompMlDsa65Ed25519 => uvpq::composite::verify(pk, &msg, sig, b""),
    };
    if ok { Ok(()) } else { Err(X509Error::Invalid) }
}

/// A self-signed certificate (for example a trust anchor) checked against its own key, with the same rules.
pub fn verify_self_signed(cert_der: &[u8]) -> Result<(), X509Error> {
    verify_issued_by(cert_der, cert_der)
}

/// A self-signed certificate that is NOT a CA (for example a self-signed end-entity or a test certificate): the same
/// checks without the CA rule. This only shows that the certificate was signed with its own key; it gives the key no
/// authority to issue anything.
pub fn verify_self_signed_end_entity(cert_der: &[u8]) -> Result<(), X509Error> {
    check(cert_der, cert_der, false)
}

// Same rule as uvpq's internal double verify: two independent calls, both must pass (fault hardening, not a claim of
// fault resistance). Lengths are checked by the backend; any malformed input is false.
fn verify_twice<P: Level>(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use core::hint::black_box;
    let first = P::verify(pk, msg, b"", sig);
    let second = black_box(P::verify)(black_box(pk), black_box(msg), black_box(b""), black_box(sig));
    black_box(first) & black_box(second)
}
