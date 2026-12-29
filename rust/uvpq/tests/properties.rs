//! Property tests over the suite-level public API (2026-12-27), without an extra crate: a reproducible
//! xorshift64* generator (same as tests/fuzz.rs) drives random inputs. Decoders are already mutation-fuzzed in
//! tests/fuzz.rs and tests/fuzz_adaptive.rs; this file covers the KEM and signature operations themselves.
//!   UVPQ_PROP_ITERS=200 UVPQ_PROP_SEED=7 cargo test --release --test properties
//! Properties, per KEM suite: decapsulate(encapsulate(pk)) gives the same secret; a ciphertext with one bit
//! flipped never gives the honest secret (implicit rejection or error); a decapsulation with another key never
//! gives the honest secret; wrong lengths of public key, ciphertext and secret are refused with an error, never a
//! panic; random public keys of the right length never panic. Per signature suite: sign then verify is true; one
//! flipped bit in the signature, the message, the context or the public key makes verify false; wrong lengths are
//! false, never a panic; a context over 255 bytes is refused.

use std::panic::{catch_unwind, AssertUnwindSafe};

use uvpq::kem_suite;
use uvpq::sig;
use uvpq::suites::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn flip(&mut self, b: &[u8]) -> Vec<u8> {
        let mut v = b.to_vec();
        let i = self.below(v.len());
        v[i] ^= 1 << self.below(8);
        v
    }
    /// A length different from `n`: shorter, longer, zero or far off.
    fn wrong_len(&mut self, n: usize) -> usize {
        let l = match self.below(4) {
            0 => 0,
            1 => n.saturating_sub(1 + self.below(n.max(1))),
            2 => n + 1 + self.below(64),
            _ => self.below(2 * n + 2),
        };
        if l == n { n + 1 } else { l }
    }
}

fn iters(default: usize) -> usize {
    std::env::var("UVPQ_PROP_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(default)
}

fn rng() -> Rng {
    let seed = std::env::var("UVPQ_PROP_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x5eed_u64);
    eprintln!("UVPQ_PROP_SEED={seed}");
    Rng(seed | 1)
}

fn no_panic<T>(what: &str, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| panic!("panic in {what}"))
}

const KEMS: [u16; 4] = [KEM_XWING, KEM_MLKEM1024_P384, KEM_MLKEM1024, KEM_FRODO1344_MLKEM1024_P384];

#[test]
fn kem_properties() {
    let mut r = rng();
    for suite in KEMS {
        // FrodoKEM-1344 is ~100x slower than the ML-KEM suites; fewer rounds keep the run short.
        let n = if suite == KEM_FRODO1344_MLKEM1024_P384 { iters(20).div_ceil(10) } else { iters(20) };
        let pk_len = kem_suite::public_key_bytes(suite).unwrap();
        let ct_len = kem_suite::ciphertext_bytes(suite).unwrap();
        for _ in 0..n {
            let (sk, pk) = kem_suite::generate(suite).unwrap();
            assert_eq!(pk.len(), pk_len);
            assert_eq!(kem_suite::public_key(suite, &sk[..]).unwrap(), pk, "public key is deterministic from the seed");
            let (ss, ct) = kem_suite::encapsulate(suite, &pk).unwrap();
            assert_eq!(ct.len(), ct_len);
            assert_eq!(kem_suite::decapsulate(suite, &ct, &sk[..]).unwrap()[..], ss[..], "suite {suite:#06x} round trip");

            let bad = r.flip(&ct);
            if let Ok(s) = no_panic("decapsulate(flipped ct)", || kem_suite::decapsulate(suite, &bad, &sk[..])) {
                assert_ne!(s[..], ss[..], "suite {suite:#06x}: flipped ciphertext gave the honest secret");
            }
            let (sk2, _) = kem_suite::generate(suite).unwrap();
            if let Ok(s) = kem_suite::decapsulate(suite, &ct, &sk2[..]) {
                assert_ne!(s[..], ss[..], "suite {suite:#06x}: another key gave the honest secret");
            }

            let wl = r.wrong_len(ct_len);
            let short_ct = r.bytes(wl);
            assert!(no_panic("decapsulate(wrong ct len)", || kem_suite::decapsulate(suite, &short_ct, &sk[..])).is_err());
            let wl = r.wrong_len(pk_len);
            let bad_pk = r.bytes(wl);
            assert!(no_panic("encapsulate(wrong pk len)", || kem_suite::encapsulate(suite, &bad_pk)).is_err());
            let wl = r.wrong_len(32);
            let bad_sk = r.bytes(wl);
            assert!(no_panic("decapsulate(wrong sk len)", || kem_suite::decapsulate(suite, &ct, &bad_sk)).is_err());
            let rnd_pk = r.bytes(pk_len);
            let _ = no_panic("encapsulate(random pk)", || kem_suite::encapsulate(suite, &rnd_pk));
        }
        eprintln!("KEM {suite:#06x}: {n} rounds");
    }
    assert!(kem_suite::generate(0x7777).is_err(), "unknown suite refused");
}

const SIGS: [u16; 5] = [SIG_MLDSA65_ED25519, SIG_MLDSA87_ED25519, SIG_SLHDSA128S_ED25519, SIG_SLHDSA256S_ED25519, SIG_MLDSA87];

#[test]
fn sig_properties() {
    let mut r = rng();
    for suite in SIGS {
        // SLH-DSA-*s signing takes ~0.1-1 s each in release; fewer rounds there.
        let slow = suite == SIG_SLHDSA128S_ED25519 || suite == SIG_SLHDSA256S_ED25519;
        let n = if slow { iters(20).div_ceil(10) } else { iters(20) };
        for _ in 0..n {
            let (sk, pk) = sig::generate(suite).unwrap();
            assert_eq!(sig::public_from_secret(suite, &sk).unwrap(), pk);
            let ml = r.below(300);
            let msg = r.bytes(ml);
            let cl = r.below(256);
            let ctx = r.bytes(cl);
            let s = sig::sign(suite, &sk, &ctx, &msg).unwrap();
            assert!(sig::verify(suite, &pk, &ctx, &msg, &s), "suite {suite:#06x} sign/verify");

            assert!(!sig::verify(suite, &pk, &ctx, &msg, &r.flip(&s)), "suite {suite:#06x}: flipped signature accepted");
            if !msg.is_empty() {
                assert!(!sig::verify(suite, &pk, &ctx, &r.flip(&msg), &s), "suite {suite:#06x}: flipped message accepted");
            }
            let mut msg2 = msg.clone();
            msg2.push(r.next() as u8);
            assert!(!sig::verify(suite, &pk, &ctx, &msg2, &s), "suite {suite:#06x}: extended message accepted");
            if !ctx.is_empty() {
                assert!(!sig::verify(suite, &pk, &r.flip(&ctx), &msg, &s), "suite {suite:#06x}: flipped context accepted");
            }
            let bad_pk = r.flip(&pk);
            assert!(!no_panic("verify(flipped pk)", || sig::verify(suite, &bad_pk, &ctx, &msg, &s)), "suite {suite:#06x}: flipped public key accepted");

            let wl = r.wrong_len(s.len());
            let short = r.bytes(wl);
            assert!(!no_panic("verify(wrong sig len)", || sig::verify(suite, &pk, &ctx, &msg, &short)));
            let wl = r.wrong_len(pk.len());
            let pkw = r.bytes(wl);
            assert!(!no_panic("verify(wrong pk len)", || sig::verify(suite, &pkw, &ctx, &msg, &s)));
            let wl = r.wrong_len(sk.len());
            let skw = r.bytes(wl);
            assert!(no_panic("sign(wrong sk len)", || sig::sign(suite, &skw, &ctx, &msg)).is_err());
        }
        let (sk, _) = sig::generate(suite).unwrap();
        assert!(sig::sign(suite, &sk, &[0u8; 256], b"m").is_err(), "suite {suite:#06x}: 256-byte context accepted");
        eprintln!("SIG {suite:#06x}: {n} rounds");
    }
}
