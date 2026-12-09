//! Protected-key blobs (KEK and passphrase) on arbitrary bytes. Must never panic. (Acceptance of mutated real blobs is checked in tests/fuzz.rs.)
#![no_main]
use libfuzzer_sys::fuzz_target;
use uvpq::{unprotect_secret_key, Protector, KIND};

fuzz_target!(|data: &[u8]| {
    let f = uvpq_fuzz::fixtures();
    let kek = [7u8; 32];
    for k in [KIND::KEM_SECRET_KEY, KIND::SIG_SECRET_KEY] {
        let _ = unprotect_secret_key(data, &Protector::Kek(&kek), k, &f.policy);
    }
});
