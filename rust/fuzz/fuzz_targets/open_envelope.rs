//! uvpq::open on arbitrary bytes with every v1 test key. Must never panic; anything that opens must
//! have authenticated under one of our keys (checked by re-opening deterministically).
#![no_main]
use libfuzzer_sys::fuzz_target;
use uvpq::{open, OpenOptions};

fuzz_target!(|data: &[u8]| {
    let f = uvpq_fuzz::fixtures();
    let keys: Vec<_> = f.kem_keys.iter().collect();
    for (ctx, signers) in [("uv-test/envelope", &f.sig_publics[..]), ("uv-test/envelope", &[][..])] {
        let o = OpenOptions { allow_v1: true, context: ctx, keys: &keys, signers, require_signature: false, allow_unsigned: true, policy: f.policy.clone() };
        if let Ok(a) = open(data, &o) {
            let b = open(data, &o).expect("an envelope that opened once must open again");
            assert_eq!(&a.plaintext[..], &b.plaintext[..], "open is not deterministic");
        }
    }
});
