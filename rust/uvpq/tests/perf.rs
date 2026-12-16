//! End-to-end UV-PQ timings per suite (2026-12-09): seal/open (1 KiB, one recipient) per KEM suite and
//! sign/verify per signature suite. Correctness is asserted; medians are printed as a markdown table and
//! mean something only in --release on the machine that printed them.
//!   UVPQ_BENCH_REPS=50 cargo test --release --test perf -- --nocapture
use std::time::Instant;

use uvpq::objects::{sign, verify};
use uvpq::*;

fn med<F: FnMut()>(n: usize, mut f: F) -> f64 {
    let mut v: Vec<f64> = (0..n).map(|_| { let t = Instant::now(); f(); t.elapsed().as_secs_f64() * 1e3 }).collect();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[n / 2]
}

#[test]
fn suite_timings() {
    let n: usize = std::env::var("UVPQ_BENCH_REPS").ok().and_then(|s| s.parse().ok()).unwrap_or(5);
    let p = Policy::all_suites();
    let msg = vec![0x42u8; 1024];
    println!("\n| suite | operation | median ms |\n|---|---|---|");
    for (name, suite) in [("X-Wing 0x0001", KEM_XWING), ("ML-KEM-1024+P-384 0x0002", KEM_MLKEM1024_P384), ("ML-KEM-1024 0x0003", KEM_MLKEM1024)] {
        let k = generate_kem_key_suite(suite).unwrap();
        let rec = [k.public_key.clone()];
        let so = SealOptions { context: "uv-perf/seal", recipients: &rec, signer: None };
        let env = seal(&msg, &so).unwrap();
        let keys = [&k];
        let oo = OpenOptions { allow_v1: true, context: "uv-perf/seal", keys: &keys, signers: &[], require_signature: false, allow_unsigned: true, policy: p.clone() };
        assert_eq!(&open(&env, &oo).unwrap().plaintext[..], &msg[..]);
        println!("| {name} | keygen | {:.3} |", med(n, || { std::hint::black_box(generate_kem_key_suite(suite).unwrap()); }));
        println!("| {name} | seal 1 KiB | {:.3} |", med(n, || { std::hint::black_box(seal(&msg, &so).unwrap()); }));
        println!("| {name} | open 1 KiB | {:.3} |", med(n, || { std::hint::black_box(open(&env, &oo).unwrap()); }));
    }
    for (name, suite) in [("ML-DSA-65+Ed25519 0x0101", SIG_MLDSA65_ED25519), ("ML-DSA-87+Ed25519 0x0102", SIG_MLDSA87_ED25519),
                          ("SLH-DSA-128s+Ed25519 0x0103", SIG_SLHDSA128S_ED25519), ("ML-DSA-87 0x0105", SIG_MLDSA87)] {
        let s = generate_sig_key(suite).unwrap();
        let sig = sign(&s, "uv-perf/sig", &msg).unwrap();
        assert!(verify(&s.public_key, "uv-perf/sig", &msg, &sig, &p).unwrap());
        let reps = if suite == SIG_SLHDSA128S_ED25519 { n.min(3) } else { n };
        println!("| {name} | sign | {:.3} |", med(reps, || { std::hint::black_box(sign(&s, "uv-perf/sig", &msg).unwrap()); }));
        println!("| {name} | verify | {:.3} |", med(n, || { assert!(verify(&s.public_key, "uv-perf/sig", &msg, &sig, &p).unwrap()); }));
    }
}
