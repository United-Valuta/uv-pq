//! Probe for tools/verify_twice_scan.py (Assurance Lab R27-1): links the real verify paths into one release binary
//! so the scan can count, in the machine code, that every PQ verification calls the backend twice.
//! `single_verify_control` calls the backend ONCE: the scan's --control mode must report it as single.
use uvpq::mldsa_backend::{Level, MlDsa65};
use uvpq::objects::{generate_sig_key, sign, verify};
use uvpq::{Policy, SIG_MLDSA65_ED25519, SIG_SLHDSA128S_ED25519};

#[inline(never)]
#[unsafe(no_mangle)]
pub fn single_verify_control(pk: &[u8], m: &[u8], c: &[u8], s: &[u8]) -> bool {
    MlDsa65::verify(pk, m, c, s)
}

#[inline(never)]
fn unrelated(x: bool) -> bool {
    std::hint::black_box(x)
}

/// Control 2 (Lab R28-1): ONE backend call plus one unrelated indirect call. The scan must still reject it.
#[inline(never)]
#[unsafe(no_mangle)]
pub fn single_plus_unrelated_control(pk: &[u8], m: &[u8], c: &[u8], s: &[u8]) -> bool {
    let f: fn(bool) -> bool = std::hint::black_box(unrelated);
    f(MlDsa65::verify(pk, m, c, s))
}

fn main() {
    for suite in [SIG_MLDSA65_ED25519, SIG_SLHDSA128S_ED25519] {
        let k = generate_sig_key(suite).unwrap();
        let s = sign(&k, "probe", b"m").unwrap();
        assert!(verify(&k.public_key, "probe", b"m", &s, &Policy::default()).unwrap());
    }
    let n = std::hint::black_box(0u8);
    println!("probe ok {} {}", single_verify_control(&[n], &[], &[], &[]), single_plus_unrelated_control(&[n], &[], &[], &[]));
}
