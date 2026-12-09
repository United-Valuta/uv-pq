//! Vote-certificate measurement for UVN (2026-12-09): n validators sign the same vote with
//! SIG 0x0102 (ML-DSA-87 + Ed25519). Reports certificate bytes, sign and verify time, and `verify_many`.
//! Correctness is asserted; timings are printed (meaningful only in --release, on the CI runner):
//!   cargo test --release --test vote_cert_bench -- --nocapture
use std::time::Instant;
use uvpq::objects::{sign, verify, verify_many};
use uvpq::*;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

#[test]
fn vote_certificate_0x0102() {
    let reps: usize = std::env::var("UVPQ_BENCH_REPS").ok().and_then(|s| s.parse().ok()).unwrap_or(5);
    let p = Policy::default();
    let ctx = "uvn/vote/bench";
    let vote = [7u8; 72]; // e.g. chain id + height + round + block hash
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    println!("vote certificate, suite 0x0102 ML-DSA-87+Ed25519, {cores} cores, median of {reps}");
    println!("  n | cert bytes | sign ms/vote | verify ms (sequential) | verify_many ms");
    for n in [4usize, 7, 10] {
        let keys: Vec<_> = (0..n).map(|_| generate_sig_key(SIG_MLDSA87_ED25519).unwrap()).collect();
        let mut sign_ms = Vec::new();
        let mut sigs = Vec::new();
        for _ in 0..reps {
            let t = Instant::now();
            sigs = keys.iter().map(|k| sign(k, ctx, &vote).unwrap()).collect::<Vec<_>>();
            sign_ms.push(t.elapsed().as_secs_f64() * 1000.0 / n as f64);
        }
        let bytes: usize = sigs.iter().map(|s| s.len()).sum();
        let items: Vec<(&PublicKey, &[u8])> = keys.iter().zip(&sigs).map(|(k, s)| (&k.public_key, s.as_slice())).collect();
        let mut seq_ms = Vec::new();
        let mut many_ms = Vec::new();
        for _ in 0..reps {
            let t = Instant::now();
            for (pk, s) in &items {
                assert!(verify(pk, ctx, &vote, s, &p).unwrap());
            }
            seq_ms.push(t.elapsed().as_secs_f64() * 1000.0);
            let t = Instant::now();
            assert!(verify_many(ctx, &vote, &items, &p).unwrap().iter().all(|b| *b));
            many_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        println!("{n:>3} | {bytes:>10} | {:>12.2} | {:>22.2} | {:>14.2}", median(sign_ms), median(seq_ms), median(many_ms));

        // a forged / swapped / garbage vote is reported per item, never accepted
        let mut bad = sigs.clone();
        let last = bad[n - 1].len() - 1;
        bad[n - 1][last] ^= 1;
        bad[0] = sigs[1].clone(); // signer 1's signature presented as signer 0's
        bad[1] = vec![1, 2, 3];
        let bitems: Vec<(&PublicKey, &[u8])> = keys.iter().zip(&bad).map(|(k, s)| (&k.public_key, s.as_slice())).collect();
        let r = verify_many(ctx, &vote, &bitems, &p).unwrap();
        assert!(!r[0] && !r[1] && !r[n - 1]);
        assert!(r[2..n - 1].iter().all(|b| *b));
        assert!(verify_many(ctx, b"other vote", &items, &p).unwrap().iter().all(|b| !*b));
        assert!(verify_many("uvpq-seal/x", &vote, &items, &p).is_err());
    }
}
