//! Every key-object decoder, every kind, on arbitrary bytes. Must never panic; a decoded public key
//! must re-encode to the same bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use uvpq::{objects, KIND};

fuzz_target!(|data: &[u8]| {
    let f = uvpq_fuzz::fixtures();
    for k in [KIND::KEM_PUBLIC_KEY, KIND::SIG_PUBLIC_KEY] {
        if let Ok(pk) = objects::decode_public_key(data, k, &f.policy) {
            assert_eq!(objects::encode_public_key(&pk), data, "public key does not round-trip");
        }
    }
    for k in [KIND::KEM_SECRET_KEY, KIND::SIG_SECRET_KEY] {
        let _ = objects::decode_secret_key(data, k, &f.policy);
    }
});
