//! Measured, not claimed (2026-12-09): raw ML-KEM / ML-DSA operation times of UV-PQ's backend (RustCrypto
//! ml-kem 0.3.4 / ml-dsa 0.1.2, portable Rust) next to libcrux 0.0.12 (Cryspen; hax/F*-verified, picks
//! AVX2 / NEON at run time where the CPU has it). Prints a markdown table of medians; asserts only that both
//! produce the same results. Numbers mean something only in --release on the runner that printed them.
//!   cargo test --release --test bench -- --nocapture
use std::time::Instant;

use ml_dsa::{ExpandedSigningKey, MlDsa65, MlDsa87};
use ml_kem::{Decapsulate, KeyExport};

fn reps() -> usize {
    std::env::var("UVPQ_BENCH_REPS").ok().and_then(|s| s.parse().ok()).unwrap_or(200)
}

fn median_us<F: FnMut()>(mut f: F) -> f64 {
    let n = reps();
    let mut v: Vec<f64> = (0..n)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[n / 2]
}

fn row(op: &str, rc: f64, lc: f64) {
    println!("| {op} | {rc:.1} | {lc:.1} | {:.2}x |", rc / lc);
}

macro_rules! kem {
    ($label:expr, $lc:ident, $dk:ty, $ek:ty) => {{
        use libcrux_ml_kem::$lc as lc;
        let seed = [3u8; 64];
        let m = [5u8; 32];
        let mut s = ml_kem::Seed::default();
        s.copy_from_slice(&seed);
        row(&format!("{} keygen", $label), median_us(|| { std::hint::black_box(<$dk>::from_seed(s.clone())); }), median_us(|| { std::hint::black_box(lc::generate_key_pair(seed)); }));
        let rdk = <$dk>::from_seed(s.clone());
        let rpk = rdk.encapsulation_key().to_bytes();
        let rek = <$ek>::new(rpk.as_slice().try_into().unwrap()).unwrap();
        let kp = lc::generate_key_pair(seed);
        row(&format!("{} encaps", $label),
            median_us(|| { std::hint::black_box(rek.encapsulate_deterministic(&ml_kem::B32::from(m))); }),
            median_us(|| { std::hint::black_box(lc::encapsulate(kp.public_key(), m)); }));
        let (lct, lss) = lc::encapsulate(kp.public_key(), m);
        assert_eq!(&rdk.decapsulate_slice(lct.as_slice()).unwrap()[..], &lss[..]);
        row(&format!("{} decaps", $label),
            median_us(|| { std::hint::black_box(rdk.decapsulate_slice(lct.as_slice()).unwrap()); }),
            median_us(|| { std::hint::black_box(lc::decapsulate(kp.private_key(), &lct)); }));
    }};
}

macro_rules! dsa {
    ($label:expr, $lc:ident, $p:ty) => {{
        use libcrux_ml_dsa::$lc as lc;
        let xi = [9u8; 32];
        let r = [1u8; 32];
        let msg = [7u8; 64];
        let ctx: &[u8] = b"UVPQ-SIG-MLDSA-ED25519";
        row(&format!("{} keygen", $label),
            median_us(|| { std::hint::black_box(ExpandedSigningKey::<$p>::from_seed(&ml_dsa::B32::from(xi))); }),
            median_us(|| { std::hint::black_box(lc::generate_key_pair(xi)); }));
        let rsk = ExpandedSigningKey::<$p>::from_seed(&ml_dsa::B32::from(xi));
        let kp = lc::generate_key_pair(xi);
        let mp: [&[u8]; 4] = [&[0u8], &[ctx.len() as u8], ctx, &msg];
        let lsig = lc::sign(&kp.signing_key, &msg, ctx, r).unwrap();
        assert_eq!(lsig.as_ref(), rsk.sign_internal(&mp, &ml_dsa::B32::from(r)).encode().as_slice());
        row(&format!("{} sign", $label),
            median_us(|| { std::hint::black_box(rsk.sign_internal(&mp, &ml_dsa::B32::from(r))); }),
            median_us(|| { std::hint::black_box(lc::sign(&kp.signing_key, &msg, ctx, r).unwrap()); }));
        let rvk = rsk.verifying_key();
        let rs = rsk.sign_internal(&mp, &ml_dsa::B32::from(r));
        row(&format!("{} verify", $label),
            median_us(|| { assert!(rvk.verify_with_context(&msg, ctx, &rs)); }),
            median_us(|| { assert!(lc::verify(&kp.verification_key, &msg, ctx, &lsig).is_ok()); }));
    }};
}

#[test]
fn backend_timings() {
    println!("\n| operation | RustCrypto (UV-PQ backend) median µs | libcrux median µs | ratio |\n|---|---|---|---|");
    kem!("ML-KEM-768", mlkem768, ml_kem::DecapsulationKey768, ml_kem::EncapsulationKey768);
    kem!("ML-KEM-1024", mlkem1024, ml_kem::DecapsulationKey1024, ml_kem::EncapsulationKey1024);
    dsa!("ML-DSA-65", ml_dsa_65, MlDsa65);
    dsa!("ML-DSA-87", ml_dsa_87, MlDsa87);
    println!("\nreps per cell: {}; arch: {}", reps(), std::env::consts::ARCH);
}
