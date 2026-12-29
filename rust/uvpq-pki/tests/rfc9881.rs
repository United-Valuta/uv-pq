//! X.509 ML-DSA certificate checks against the self-signed example certificates of RFC 9881 Appendix C.3
//! (vectors/rfc9881-appendix-c3.json, extracted from the RFC text; its SHA-256 is in the file).

use uvpq_pki::x509::{verify_issued_by, verify_self_signed, verify_self_signed_end_entity, X509Error};

fn certs() -> Vec<(String, Vec<u8>)> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/rfc9881-appendix-c3.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["name"].as_str().unwrap().to_string(), hex::decode(c["certificate_der_hex"].as_str().unwrap()).unwrap()))
        .collect()
}

fn cert(name: &str) -> Vec<u8> {
    certs().into_iter().find(|(n, _)| n == name).unwrap().1
}

#[test]
fn rfc9881_examples_verify() {
    assert_eq!(verify_self_signed(&cert("ML-DSA-65")), Ok(()));
    assert_eq!(verify_self_signed(&cert("ML-DSA-87")), Ok(()));
    // ML-DSA-44 is not shipped by UV-PQ: refused as unsupported, never accepted.
    assert_eq!(verify_self_signed(&cert("ML-DSA-44")), Err(X509Error::UnsupportedAlgorithm));
}

#[test]
fn wrong_issuer_algorithm_is_refused() {
    assert_eq!(verify_issued_by(&cert("ML-DSA-65"), &cert("ML-DSA-87")), Err(X509Error::AlgorithmMismatch));
    assert_eq!(verify_issued_by(&cert("ML-DSA-87"), &cert("ML-DSA-65")), Err(X509Error::AlgorithmMismatch));
}

#[test]
fn encoding_changes_are_refused() {
    let c = cert("ML-DSA-65");
    let mut t = c.clone();
    t.push(0);
    assert_eq!(verify_self_signed(&t), Err(X509Error::Malformed));
    assert_eq!(verify_self_signed(&c[..c.len() - 1]), Err(X509Error::Malformed));
    assert_eq!(verify_self_signed(&[]), Err(X509Error::Malformed));
    let mut s = c.clone();
    let n = s.len();
    s[n - 1] ^= 1; // last signature byte
    assert_eq!(verify_self_signed(&s), Err(X509Error::Invalid));
}

#[test]
fn every_flipped_byte_is_refused() {
    // Flipping any byte must never verify. Every 61st byte keeps the run short (each check verifies twice).
    for name in ["ML-DSA-65", "ML-DSA-87"] {
        let c = cert(name);
        for i in (0..c.len()).step_by(61) {
            let mut t = c.clone();
            t[i] ^= 0x01;
            assert!(verify_self_signed(&t).is_err(), "{name}: byte {i} flipped still verifies");
        }
    }
}

fn replace_once(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let i = hay.windows(from.len()).position(|w| w == from).unwrap();
    let mut out = hay.to_vec();
    out[i..i + to.len()].copy_from_slice(to);
    out
}

#[test]
fn issuer_name_must_match() {
    // The first "IETF" is in the issuer Name (the second in the subject): the issuer no longer names the key's owner.
    let c = replace_once(&cert("ML-DSA-65"), b"IETF", b"IETG");
    assert_eq!(verify_self_signed(&c), Err(X509Error::NameMismatch));
}

#[test]
fn issuer_must_be_allowed_to_sign_certificates() {
    // keyUsage digitalSignature|keyCertSign|cRLSign (03 02 01 86) becomes digitalSignature only (03 02 07 80), still DER.
    let c = cert("ML-DSA-65");
    let issuer = replace_once(&c, &[0x03, 0x02, 0x01, 0x86], &[0x03, 0x02, 0x07, 0x80]);
    assert_eq!(verify_issued_by(&c, &issuer), Err(X509Error::NotACa));
}

fn composite_cert() -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/rfc10073-mldsa65-ed25519-cert.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    hex::decode(v["certificate_der_hex"].as_str().unwrap()).unwrap()
}

#[test]
fn rfc10073_composite_example_verifies() {
    let c = composite_cert();
    // The RFC's example is a self-signed certificate without cA = TRUE: refused as an issuer, valid as itself.
    assert_eq!(verify_self_signed(&c), Err(X509Error::NotACa));
    assert_eq!(verify_self_signed_end_entity(&c), Ok(()));
    // Each component matters: break the last byte (Ed25519 part) and a byte early in the signature (ML-DSA part).
    let n = c.len();
    for i in [n - 1, n - 3373 + 10] {
        let mut t = c.clone();
        t[i] ^= 1;
        assert_eq!(verify_self_signed_end_entity(&t), Err(X509Error::Invalid), "byte {i}");
    }
    assert_eq!(verify_issued_by(&c, &cert("ML-DSA-65")), Err(X509Error::AlgorithmMismatch));
    assert_eq!(verify_issued_by(&cert("ML-DSA-65"), &c), Err(X509Error::AlgorithmMismatch));
}
