//! Ciphertext byte sweep for every KEM suite (research round 2026-12-09, improvement 2; lesson of wolfSSL
//! CVE-2026-10097): flipping one bit in ANY ciphertext byte, including the last 32, must change the shared secret.
//! The ML-KEM part must never be refused (implicit rejection, FIPS 203); the classical part may be refused.
use std::collections::HashSet;
use uvpq::kem_suite::{decapsulate, encapsulate, generate};
use uvpq::{KEM_MLKEM1024, KEM_MLKEM1024_P384, KEM_XWING};

#[test]
fn every_ciphertext_byte_is_bound() {
    for (suite, mlkem_bytes) in [(KEM_XWING, 1088usize), (KEM_MLKEM1024_P384, 1568), (KEM_MLKEM1024, 1568)] {
        let (sk, pk) = generate(suite).unwrap();
        let (ss, ct) = encapsulate(suite, &pk).unwrap();
        assert_eq!(&decapsulate(suite, &ct, &sk[..]).unwrap()[..], &ss[..]);
        let mut seen = HashSet::new();
        let mut refused = 0usize;
        for i in 0..ct.len() {
            let mut bad = ct.clone();
            bad[i] ^= 1 << (i % 8);
            match decapsulate(suite, &bad, &sk[..]) {
                Err(e) => {
                    assert!(i >= mlkem_bytes, "suite {suite:#06x}: byte {i} (ML-KEM part) refused: {e:?}");
                    refused += 1;
                }
                Ok(got) => {
                    assert_ne!(&got[..], &ss[..], "suite {suite:#06x}: byte {i} of {} not bound", ct.len());
                    assert_eq!(&decapsulate(suite, &bad, &sk[..]).unwrap()[..], &got[..], "suite {suite:#06x}: byte {i} not deterministic");
                    seen.insert(got.to_vec());
                }
            }
        }
        assert_eq!(seen.len() + refused, ct.len(), "suite {suite:#06x}: two modified ciphertexts gave the same secret");
    }
}
