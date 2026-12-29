//! Indicative constant-time check (dudect-style Welch t-test), mirror of ts/tools/ct-check.ts.
//! NOT a proof: it flags gross secret-dependent timing in UV-PQ's own glue and the backends
//! as used here. |t| > 10 => investigate.  cargo run --release --example ct_check -- [n]
//!   1. X-Wing decapsulation: valid ciphertext vs ML-KEM-invalid (implicit rejection path).
//!   2. AES-GCM unwrap: tag wrong in first vs last byte.
//!   3. Hybrid verify: PQ part broken vs Ed25519 part broken (no short-circuit allowed).
//!   4. X25519 inside decaps: two different valid ciphertexts (secret-independent).
//!   5. Decaps under two different secret keys (each with its own valid ciphertext): key-independent.
//!   6. Envelope open: payload tag error in the first vs the last chunk byte (DEK check added after F-02).
//!   7-9. KEM 0x0002 (MLKEM1024-P384) decaps: valid vs ML-KEM-invalid ciphertext, two different
//!        valid ciphertexts, two different secret keys (same classes as X-Wing 1, 4, 5).
//!   10. Envelope v2 open: key commitment wrong in the first vs the last byte. The DEK is wrapped
//!       correctly for the recipient (as an attacker with write access can do), so open() unwraps
//!       it and both classes are refused at the commitment comparison (attack-lab F-01).
//!   11. KEM 0x0004 (FRODO1344-MLKEM1024-P384) decaps: valid vs FrodoKEM-invalid ciphertext, same key
//!       (FrodoKEM implicit rejection: re-encryption check and key selection must not branch on the result).
//!   12. INFO, never fails: hybrid ML-DSA-65+Ed25519 signing of two fixed messages, same key. ML-DSA's
//!       rejection loop (FIPS 204) takes a message-dependent, PUBLIC number of attempts: permitted variable
//!       time, so a large t here is expected and printed for the record only.
//!   13. `primitives::ct_eq` (subtle) on 1024 bytes: equal vs first byte differs (no early exit).
//!
//! Classes 5 and 9 (two secret keys): decapsulation from a 32-byte seed re-runs ML-KEM KeyGen,
//! which expands the matrix A from the PUBLIC seed rho by rejection sampling (FIPS 203 Alg. 7).
//! Its cost (SHAKE128 blocks) differs per key and is public, permitted variable time. Two random
//! keys therefore differ in time without any secret leaking (seen on CI: t up to -34 on arm).
//! Key B is drawn until its matrix costs exactly as many SHAKE128 blocks as key A's, so what is
//! left in classes 5 and 9 is secret-dependent. The block counts are printed.

use shake::{ExtendableOutput, Shake128, Update};
use std::hint::black_box;
use std::time::Instant;
use uvpq::encoding::Writer;
use uvpq::primitives::{aes_gcm_open, aes_gcm_seal, ct_eq, hkdf, random, sha3_256};
use uvpq::{kem, kem_suite, open, seal, sig, Error, OpenOptions, Policy, SealOptions, SecretKey, KEM_FRODO1344_MLKEM1024_P384, KEM_MLKEM1024_P384, SIG_MLDSA65_ED25519};

/// SHAKE128 blocks (168 B) SampleNTT consumes to expand the k x k matrix A from public `rho`
/// (FIPS 203 Alg. 7: XOF(rho || j || i), 3 bytes -> two 12-bit candidates, accept if < q).
fn matrix_blocks(rho: &[u8], k: u8) -> usize {
    let mut total = 0;
    for i in 0..k {
        for j in 0..k {
            let mut h = Shake128::default();
            Update::update(&mut h, rho);
            Update::update(&mut h, &[j, i]);
            let mut buf = [0u8; 168 * 16];
            h.finalize_xof_into(&mut buf);
            let (mut n, mut pos) = (0usize, 0usize);
            while n < 256 {
                let (b0, b1, b2) = (buf[pos] as u16, buf[pos + 1] as u16, buf[pos + 2] as u16);
                pos += 3;
                let d1 = b0 | ((b1 & 15) << 8);
                let d2 = (b1 >> 4) | (b2 << 4);
                if d1 < 3329 {
                    n += 1;
                }
                if d2 < 3329 && n < 256 {
                    n += 1;
                }
            }
            total += pos.div_ceil(168);
        }
    }
    total
}

/// Rebuild a single-recipient v2 envelope with an attacker-chosen DEK wrapped for `rk` and a key
/// commitment that is correct for that DEK except for one flipped bit in byte `flip`
/// (SPEC §6.1 layout: pre-core || commitment(32) || u16 n || stanza || payload).
fn forged_commitment(env: &[u8], rk: &SecretKey, dek: &[u8; 32], flip: usize) -> Vec<u8> {
    let pre_len = 11 + env[10] as usize + 32; // magic..chunk(10) || short context || salt(32)
    let pre = &env[..pre_len];
    let mut c = [0u8; 32];
    hkdf(dek, &sha3_256(&[pre]), b"UVPQ-v2-COMMIT\0", &mut c);
    c[flip] ^= 1;
    let core = [pre, &c[..]].concat();
    let h = sha3_256(&[&core]);
    let suite = rk.public_key.suite;
    let (ss, kem_ct) = kem_suite::encapsulate(suite, &rk.public_key.key).unwrap();
    let aad = Writer::new().raw(&h).u16(suite).raw(&rk.public_key.kid).done();
    let mut kek = [0u8; 32];
    hkdf(&ss[..], &h, &[&b"UVPQ-v2-WRAP\0"[..], &aad[32..]].concat(), &mut kek);
    let wrapped = aes_gcm_seal(&kek, &[0u8; 12], &aad, dek);
    let stanza_len = 2 + 16 + 4 + kem_suite::ciphertext_bytes(suite).unwrap() + 4 + 48;
    let payload = &env[pre_len + 32 + 2 + stanza_len..];
    Writer::new()
        .raw(&core)
        .u16(1)
        .u16(suite)
        .raw(&rk.public_key.kid)
        .bytes(&kem_ct)
        .unwrap()
        .bytes(&wrapped)
        .unwrap()
        .raw(payload)
        .done()
}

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

fn tstat(n: usize, mut a: impl FnMut(), mut b: impl FnMut()) -> f64 {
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
    welch(&trim(ta), &trim(tb))
}

fn measure(name: &str, n: usize, a: impl FnMut(), b: impl FnMut()) -> bool {
    let t = tstat(n, a, b);
    let ok = t.abs() <= 10.0;
    println!("{} t={:>7.2}  {name}", if ok { "ok         " } else { "INVESTIGATE" }, t);
    ok
}

/// Same measurement for a class whose timing difference is public and permitted: printed, never fails.
fn info(name: &str, n: usize, a: impl FnMut(), b: impl FnMut()) {
    let t = tstat(n, a, b);
    println!("INFO        t={:>7.2}  {name} (informational, does not fail)", t);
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
    // Diagnostics for class 3 (x86 showed t = 10.28 / 6.52, sign opposite to an early exit):
    // same classes in swapped order, a middle byte, and an A/A control (identical inputs).
    let mut m = sealed.clone();
    m[40] ^= 1;
    let f2 = f.clone();
    all &= measure("AES-GCM unwrap (diag): tag error last byte vs first byte", n * 4,
        || { black_box(aes_gcm_open(&key, &[0u8; 12], &aad, black_box(&l)).is_err()); },
        || { black_box(aes_gcm_open(&key, &[0u8; 12], &aad, black_box(&f)).is_err()); });
    all &= measure("AES-GCM unwrap (diag): tag error first byte vs middle byte", n * 4,
        || { black_box(aes_gcm_open(&key, &[0u8; 12], &aad, black_box(&f)).is_err()); },
        || { black_box(aes_gcm_open(&key, &[0u8; 12], &aad, black_box(&m)).is_err()); });
    all &= measure("AES-GCM unwrap (diag): A/A control, first byte vs a copy of it", n * 4,
        || { black_box(aes_gcm_open(&key, &[0u8; 12], &aad, black_box(&f)).is_err()); },
        || { black_box(aes_gcm_open(&key, &[0u8; 12], &aad, black_box(&f2)).is_err()); });

    let (ssk, spk) = sig::generate(SIG_MLDSA65_ED25519).unwrap();
    let s = sig::sign(SIG_MLDSA65_ED25519, &ssk, b"ct", b"m").unwrap();
    let (mut pq_broken, mut ed_broken) = (s.clone(), s.clone());
    pq_broken[10] ^= 1;
    let last = s.len() - 10;
    ed_broken[last] ^= 1;
    all &= measure("hybrid verify: PQ part broken vs Ed25519 part broken", n / 3,
        || { black_box(sig::verify(SIG_MLDSA65_ED25519, &spk, b"ct", b"m", black_box(&pq_broken))); },
        || { black_box(sig::verify(SIG_MLDSA65_ED25519, &spk, b"ct", b"m", black_box(&ed_broken))); });
    // X-Wing pk = ML-KEM-768 ek (1184, rho = last 32) || X25519 (32).
    let xw_blocks = |p: &[u8]| matrix_blocks(&p[1152..1184], 3);
    let want = xw_blocks(&pk);
    let (sk2, pk2) = loop {
        let (s, p) = kem::generate();
        if xw_blocks(&p) == want {
            break (s, p);
        }
    };
    println!("            X-Wing matrix A: {} SHAKE128 blocks for key A and key B", want);
    let (_, ct_b) = kem::encapsulate(&pk2).unwrap();
    all &= measure("X-Wing decaps under two different secret keys", n,
        || { black_box(kem::decapsulate(black_box(&ct), &sk[..]).unwrap()); },
        || { black_box(kem::decapsulate(black_box(&ct_b), &sk2[..]).unwrap()); });

    let rk = uvpq::generate_kem_key();
    let env = seal(&[7u8; 1000], &SealOptions { context: "ct/env", recipients: &[rk.public_key.clone()], signer: None }).unwrap();
    let (mut e_first, mut e_last) = (env.clone(), env.clone());
    let tail = env.len() - 1;
    e_first[tail - 1015] ^= 1; // inside the payload ciphertext, near its start
    e_last[tail] ^= 1; // last tag byte
    let o = OpenOptions { allow_v1: false, context: "ct/env", keys: &[&rk], signers: &[], require_signature: false, allow_unsigned: false, policy: Policy::default() };
    all &= measure("envelope open: payload error near start vs last tag byte", n / 3,
        || { black_box(open(black_box(&e_first), &o).is_err()); },
        || { black_box(open(black_box(&e_last), &o).is_err()); });

    let s2 = KEM_MLKEM1024_P384;
    let (k2a, p2a) = kem_suite::generate(s2).unwrap();
    let (_, c2a) = kem_suite::encapsulate(s2, &p2a).unwrap();
    let (_, c2a2) = kem_suite::encapsulate(s2, &p2a).unwrap();
    let mut c2bad = c2a.clone();
    c2bad[5] ^= 1; // inside the ML-KEM-1024 ciphertext: implicit rejection path
    all &= measure("KEM 0x0002 decaps valid vs ML-KEM-invalid ciphertext", n,
        || { black_box(kem_suite::decapsulate(s2, black_box(&c2a), &k2a[..]).unwrap()); },
        || { black_box(kem_suite::decapsulate(s2, black_box(&c2bad), &k2a[..]).unwrap()); });
    all &= measure("KEM 0x0002 decaps two different valid ciphertexts", n,
        || { black_box(kem_suite::decapsulate(s2, black_box(&c2a), &k2a[..]).unwrap()); },
        || { black_box(kem_suite::decapsulate(s2, black_box(&c2a2), &k2a[..]).unwrap()); });
    // 0x0002 pk = ML-KEM-1024 ek (1568, rho = last 32) || P-384 element (97).
    let m_blocks = |p: &[u8]| matrix_blocks(&p[1536..1568], 4);
    let want2 = m_blocks(&p2a);
    let (k2b, p2b) = loop {
        let (k, p) = kem_suite::generate(s2).unwrap();
        if m_blocks(&p) == want2 {
            break (k, p);
        }
    };
    println!("            KEM 0x0002 matrix A: {} SHAKE128 blocks for key A and key B", want2);
    let (_, c2b) = kem_suite::encapsulate(s2, &p2b).unwrap();
    all &= measure("KEM 0x0002 decaps under two different secret keys", n,
        || { black_box(kem_suite::decapsulate(s2, black_box(&c2a), &k2a[..]).unwrap()); },
        || { black_box(kem_suite::decapsulate(s2, black_box(&c2b), &k2b[..]).unwrap()); });

    let dek = random::<32>();
    let (c_first, c_last) = (forged_commitment(&env, &rk, &dek, 0), forged_commitment(&env, &rk, &dek, 31));
    // AUTH (not NO_KEY) shows the DEK was unwrapped and the commitment comparison refused it.
    assert_eq!(open(&c_first, &o).err(), Some(Error::Auth));
    assert_eq!(open(&c_last, &o).err(), Some(Error::Auth));
    all &= measure("envelope v2 open: key commitment wrong in first vs last byte", n / 3,
        || { black_box(open(black_box(&c_first), &o).is_err()); },
        || { black_box(open(black_box(&c_last), &o).is_err()); });

    // 11. Every 0x0004 decapsulation re-runs FrodoKEM KeyGen from the seed (matrix A from the PUBLIC seedA):
    // same key in both classes, so that cost is identical. ~10-30 ms per call: fewer samples.
    let s4 = KEM_FRODO1344_MLKEM1024_P384;
    let (k4, p4) = kem_suite::generate(s4).unwrap();
    let (ss4, c4) = kem_suite::encapsulate(s4, &p4).unwrap();
    let mut c4bad = c4.clone();
    c4bad[5] ^= 1; // inside the FrodoKEM-1344 ciphertext (c1): implicit rejection path
    assert_eq!(*kem_suite::decapsulate(s4, &c4, &k4[..]).unwrap(), *ss4);
    assert_ne!(*kem_suite::decapsulate(s4, &c4bad, &k4[..]).unwrap(), *ss4);
    all &= measure("KEM 0x0004 decaps valid vs FrodoKEM-invalid ciphertext", (n / 20).max(50),
        || { black_box(kem_suite::decapsulate(s4, black_box(&c4), &k4[..]).unwrap()); },
        || { black_box(kem_suite::decapsulate(s4, black_box(&c4bad), &k4[..]).unwrap()); });

    // 12. Informational: ML-DSA signing time depends on the (public) number of rejection-loop attempts.
    info("hybrid ML-DSA-65+Ed25519 signing, two fixed messages, same key", n / 3,
        || { black_box(sig::sign(SIG_MLDSA65_ED25519, &ssk, b"ct", black_box(b"message class A")).unwrap()); },
        || { black_box(sig::sign(SIG_MLDSA65_ED25519, &ssk, b"ct", black_box(b"message class B")).unwrap()); });

    // 13. The comparison UV-PQ uses for key commitments, tags it checks itself, and kids.
    let eq_a = vec![0x5au8; 1024];
    let eq_b = eq_a.clone();
    let mut eq_d = eq_a.clone();
    eq_d[0] ^= 1;
    assert!(ct_eq(&eq_a, &eq_b) && !ct_eq(&eq_a, &eq_d));
    all &= measure("primitives::ct_eq (subtle), 1024 bytes: equal vs first byte differs", n * 4,
        || { black_box(ct_eq(black_box(&eq_a), black_box(&eq_b))); },
        || { black_box(ct_eq(black_box(&eq_a), black_box(&eq_d))); });
    println!("{}", if all { "no gross timing differences found (indicative only)" } else { "at least one check needs investigation" });
}
