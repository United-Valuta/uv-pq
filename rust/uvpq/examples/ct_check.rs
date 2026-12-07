//! Indicative constant-time check (dudect-style Welch t-test), mirror of ts/tools/ct-check.ts.
//! NOT a proof: it flags gross secret-dependent timing in UV-PQ's own glue and the backends
//! as used here. |t| > 10 => investigate.  cargo run --release --example ct_check -- [n]
//!   1. X-Wing decapsulation: valid ciphertext vs ML-KEM-invalid (implicit rejection path).
//!   2. AES-GCM unwrap: tag wrong in first vs last byte.
//!   3. Hybrid verify: PQ part broken vs Ed25519 part broken (no short-circuit allowed).
//!   4. X25519 inside decaps: two different valid ciphertexts (secret-independent).

use std::hint::black_box;
use std::time::Instant;
use uvpq::primitives::{aes_gcm_open, aes_gcm_seal, random};
use uvpq::{kem, sig, SIG_MLDSA65_ED25519};

fn welch(a: &[f64], b: &[f64]) -> f64 {
    let m = |x: &[f64]| x.iter().sum::<f64>() / x.len() as f64;
    let v = |x: &[f64], mu: f64| x.iter().map(|y| (y - mu).powi(2)).sum::<f64>() / (x.len() - 1) as f64;
    let (ma, mb) = (m(a), m(b));
    (ma - mb) / (v(a, ma) / a.len() as f64 + v(b, mb) / b.len() as f64).sqrt()
}

fn trim(mut x: Vec<f64>) -> Vec<f64> {
    x.sort_by(|p, q| p.partial_cmp(q).unwrap());
    x.truncate(x.len() * 9 / 10); // drop the slowest 10% (scheduling, interrupts)
    x
}

fn measure(name: &str, n: usize, mut a: impl FnMut(), mut b: impl FnMut()) -> bool {
    let (mut ta, mut tb) = (Vec::with_capacity(n), Vec::with_capacity(n));
    for _ in 0..n {
        let first_a = random::<1>()[0] & 1 == 0; // interleave in random order
        for which in if first_a { [0, 1] } else { [1, 0] } {
            let t0 = Instant::now();
            if which == 0 { a() } else { b() }
            let dt = t0.elapsed().as_nanos() as f64;
            if which == 0 { ta.push(dt) } else { tb.push(dt) }
        }
    }
    let t = welch(&trim(ta), &trim(tb));
    let ok = t.abs() <= 10.0;
    println!("{} t={:>7.2}  {name}", if ok { "ok         " } else { "INVESTIGATE" }, t);
    ok
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(3000);
    let (sk, pk) = kem::generate();
    let (_, ct) = kem::encapsulate(&pk).unwrap();
    let (_, ct2) = kem::encapsulate(&pk).unwrap();
    let mut bad = ct.clone();
    bad[5] ^= 1;
    let mut all = true;
    all &= measure("X-Wing decaps valid vs ML-KEM-invalid ciphertext", n,
        || { black_box(kem::decapsulate(black_box(&ct), &sk[..]).unwrap()); },
        || { black_box(kem::decapsulate(black_box(&bad), &sk[..]).unwrap()); });
    all &= measure("X-Wing decaps two different valid ciphertexts", n,
        || { black_box(kem::decapsulate(black_box(&ct), &sk[..]).unwrap()); },
        || { black_box(kem::decapsulate(black_box(&ct2), &sk[..]).unwrap()); });

    let key = random::<32>();
    let aad = [0u8; 36];
    let sealed = aes_gcm_seal(&key, &[0u8; 12], &aad, &random::<32>());
    let (mut f, mut l) = (sealed.clone(), sealed.clone());
    f[32] ^= 1;
    l[47] ^= 1;
    all &= measure("AES-GCM unwrap: tag error first byte vs last byte", n * 4,
        || { black_box(aes_gcm_open(&key, &[0u8; 12], &aad, black_box(&f)).is_err()); },
        || { black_box(aes_gcm_open(&key, &[0u8; 12], &aad, black_box(&l)).is_err()); });

    let (ssk, spk) = sig::generate(SIG_MLDSA65_ED25519).unwrap();
    let s = sig::sign(SIG_MLDSA65_ED25519, &ssk, b"ct", b"m").unwrap();
    let (mut pq_broken, mut ed_broken) = (s.clone(), s.clone());
    pq_broken[10] ^= 1;
    let last = s.len() - 10;
    ed_broken[last] ^= 1;
    all &= measure("hybrid verify: PQ part broken vs Ed25519 part broken", n / 3,
        || { black_box(sig::verify(SIG_MLDSA65_ED25519, &spk, b"ct", b"m", black_box(&pq_broken))); },
        || { black_box(sig::verify(SIG_MLDSA65_ED25519, &spk, b"ct", b"m", black_box(&ed_broken))); });
    println!("{}", if all { "no gross timing differences found (indicative only)" } else { "at least one check needs investigation" });
}
