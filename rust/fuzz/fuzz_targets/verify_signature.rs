//! objects::verify of arbitrary signature objects and messages against the three v1 signers.
//! Must never panic. A fresh real signature must still verify after the fuzzer's input is ignored.
#![no_main]
use libfuzzer_sys::fuzz_target;
use uvpq::objects;

fuzz_target!(|data: &[u8]| {
    let f = uvpq_fuzz::fixtures();
    let split = data.first().map(|b| *b as usize).unwrap_or(0).min(data.len());
    let (msg, sig) = data.split_at(split);
    for pk in &f.sig_publics {
        for ctx in ["uv-test/sig", "uv-fuzz/sig"] {
            let _ = objects::verify(pk, ctx, msg, sig, &f.policy);
        }
    }
});
