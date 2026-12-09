//! Raw KEM decapsulation for every suite with an input-chosen seed and ciphertext. Must never panic;
//! wrong-length inputs must be refused; decapsulation is a function (same inputs, same secret).
#![no_main]
use libfuzzer_sys::fuzz_target;
use uvpq::kem_suite;

fuzz_target!(|data: &[u8]| {
    if data.len() < 33 {
        return;
    }
    let (seed, ct) = data.split_at(32);
    for suite in [uvpq::KEM_XWING, uvpq::KEM_MLKEM1024_P384, uvpq::KEM_MLKEM1024] {
        let a = kem_suite::decapsulate(suite, ct, seed);
        if ct.len() != kem_suite::ciphertext_bytes(suite).unwrap() {
            assert!(a.is_err(), "wrong-length ciphertext accepted");
            continue;
        }
        if let Ok(a) = a {
            let b = kem_suite::decapsulate(suite, ct, seed).unwrap();
            assert_eq!(&a[..], &b[..]);
        }
    }
});
