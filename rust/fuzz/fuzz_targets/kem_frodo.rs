//! KEM suite 0x0004 FRODO1344-MLKEM1024-P384 through the public kem_suite API. Must never panic.
//! Input = 32-byte secret key (seed) || mode byte || rest.
//! * mode even: `rest` is the ciphertext as given. A wrong length must be refused; at the right length,
//!   decapsulation is a function (same inputs, same secret); FrodoKEM rejects implicitly, the 0x0002 part may
//!   refuse an invalid P-384 element explicitly (public data), as on its own.
//! * mode odd: honest derandomized encapsulation to the seed's public key with randomness from `rest` must
//!   decapsulate to the same secret; then `rest` (3-byte groups: u16 position, xor byte) modifies the
//!   ciphertext, and any modified ciphertext must give an error or a DIFFERENT secret (implicit rejection +
//!   the combiner hashes both ciphertexts).
#![no_main]
use libfuzzer_sys::fuzz_target;
use uvpq::frodo1344_mlkem1024_p384 as frodo;
use uvpq::{kem_suite, KEM_FRODO1344_MLKEM1024_P384 as SUITE};

fuzz_target!(|data: &[u8]| {
    if data.len() < 33 {
        return;
    }
    let (seed, rest) = data.split_at(32);
    let (mode, rest) = (rest[0], &rest[1..]);
    let n = kem_suite::ciphertext_bytes(SUITE).unwrap();
    if mode & 1 == 0 {
        let a = kem_suite::decapsulate(SUITE, rest, seed);
        if rest.len() != n {
            assert!(a.is_err(), "wrong-length ciphertext accepted");
            return;
        }
        if let Ok(a) = a {
            let b = kem_suite::decapsulate(SUITE, rest, seed).expect("decapsulation is not deterministic");
            assert_eq!(&a[..], &b[..]);
        }
        return;
    }
    // A key is refused only on a P-384 scalar rejection (< 2^-192), as for 0x0002.
    let Ok(pk) = kem_suite::public_key(SUITE, seed) else { return };
    assert_eq!(pk.len(), kem_suite::public_key_bytes(SUITE).unwrap());
    let mut r = [0u8; frodo::ENCAPS_RANDOMNESS_BYTES];
    for (i, b) in rest.iter().enumerate() {
        r[i % frodo::ENCAPS_RANDOMNESS_BYTES] ^= b;
    }
    // Refused only if the 0x0002 randomness is not a valid P-384 ephemeral scalar.
    let Ok((ss, ct)) = frodo::encapsulate_derand(&pk, &r) else { return };
    assert_eq!(ct.len(), n);
    let got = kem_suite::decapsulate(SUITE, &ct, seed).expect("honest ciphertext refused");
    assert_eq!(&got[..], &ss[..], "decapsulation disagrees with encapsulation");
    let mut bad = ct.clone();
    for g in rest.chunks_exact(3) {
        let at = u16::from_be_bytes([g[0], g[1]]) as usize % n;
        bad[at] ^= g[2];
    }
    if bad != ct {
        if let Ok(other) = kem_suite::decapsulate(SUITE, &bad, seed) {
            assert_ne!(&other[..], &ss[..], "modified ciphertext gave the same shared secret");
        }
    }
});
