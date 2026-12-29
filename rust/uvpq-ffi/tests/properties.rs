//! C ABI property tests (2026-12-27), same reproducible generator as uvpq/tests/properties.rs.
//!   UVPQ_PROP_ITERS=100 UVPQ_PROP_SEED=7 cargo test --release -p uvpq-ffi --test properties
//! Properties: raw KEM round trip for the suites of the default policy (0x0001, 0x0002); the opt-in suites
//! (0x0003 pure ML-KEM-1024, 0x0004 Frodo hybrid) are refused by the raw ABI; a flipped ciphertext bit never yields the honest secret; wrong
//! lengths and NULL pointers return a negative code (never UVPQ_OK, never UVPQ_ERR_PANIC, never a crash); signature
//! objects: sign then verify = 1, any flipped bit in signature, message or context gives 0 or a negative code, never 1.
use uvpq_ffi::*;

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
    fn wrong_len(&mut self, n: usize) -> usize {
        let l = match self.below(3) {
            0 => 0,
            1 => n.saturating_sub(1 + self.below(n.max(1))),
            _ => n + 1 + self.below(64),
        };
        if l == n { n + 1 } else { l }
    }
}

fn setup() -> (Rng, usize) {
    let seed = std::env::var("UVPQ_PROP_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x5eed_u64);
    let n = std::env::var("UVPQ_PROP_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(10);
    eprintln!("UVPQ_PROP_SEED={seed} UVPQ_PROP_ITERS={n}");
    (Rng(seed | 1), n)
}

fn empty() -> UvpqBuf {
    UvpqBuf { ptr: std::ptr::null_mut(), len: 0 }
}

fn take(mut b: UvpqBuf) -> Vec<u8> {
    let v = unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec();
    unsafe { uvpq_buf_free(&mut b) };
    v
}

fn refused(rc: i32, what: &str) {
    assert!(rc < 0 && rc != UVPQ_ERR_PANIC, "{what}: expected a negative error code, got {rc}");
}

#[test]
fn raw_kem_properties_through_the_abi() {
    let (mut r, n) = setup();
    for suite in [0x0001u16, 0x0002] {
        let rounds = n;
        for _ in 0..rounds {
            let (mut s, mut p) = (empty(), empty());
            assert_eq!(unsafe { uvpq_kem_generate_raw(suite, &mut s, &mut p) }, UVPQ_OK);
            let (seed, pk) = (take(s), take(p));
            let (mut ct, mut ss1, mut ss2) = (empty(), [0u8; 32], [0u8; 32]);
            assert_eq!(unsafe { uvpq_kem_encapsulate(suite, pk.as_ptr(), pk.len(), &mut ct, ss1.as_mut_ptr()) }, UVPQ_OK);
            let ct = take(ct);
            assert_eq!(unsafe { uvpq_kem_decapsulate(suite, seed.as_ptr(), 32, ct.as_ptr(), ct.len(), ss2.as_mut_ptr()) }, UVPQ_OK);
            assert_eq!(ss1, ss2, "suite {suite:#06x} round trip");

            let bad = r.flip(&ct);
            let mut ss3 = [0u8; 32];
            let rc = unsafe { uvpq_kem_decapsulate(suite, seed.as_ptr(), 32, bad.as_ptr(), bad.len(), ss3.as_mut_ptr()) };
            assert!(rc != UVPQ_ERR_PANIC);
            if rc == UVPQ_OK {
                assert_ne!(ss3, ss1, "suite {suite:#06x}: flipped ciphertext gave the honest secret");
            }

            let wl = r.wrong_len(ct.len());
            let c2 = r.bytes(wl);
            refused(unsafe { uvpq_kem_decapsulate(suite, seed.as_ptr(), 32, c2.as_ptr(), c2.len(), ss3.as_mut_ptr()) }, "decapsulate wrong ct len");
            let wl = r.wrong_len(32);
            let s2 = r.bytes(wl);
            refused(unsafe { uvpq_kem_decapsulate(suite, s2.as_ptr(), s2.len(), ct.as_ptr(), ct.len(), ss3.as_mut_ptr()) }, "decapsulate wrong seed len");
            let wl = r.wrong_len(pk.len());
            let p2 = r.bytes(wl);
            let mut ct2 = empty();
            refused(unsafe { uvpq_kem_encapsulate(suite, p2.as_ptr(), p2.len(), &mut ct2, ss3.as_mut_ptr()) }, "encapsulate wrong pk len");

            // NULL pointers with non-zero lengths, and NULL outputs.
            refused(unsafe { uvpq_kem_decapsulate(suite, std::ptr::null(), 32, ct.as_ptr(), ct.len(), ss3.as_mut_ptr()) }, "NULL seed");
            refused(unsafe { uvpq_kem_decapsulate(suite, seed.as_ptr(), 32, std::ptr::null(), ct.len(), ss3.as_mut_ptr()) }, "NULL ct");
            refused(unsafe { uvpq_kem_decapsulate(suite, seed.as_ptr(), 32, ct.as_ptr(), ct.len(), std::ptr::null_mut()) }, "NULL ss out");
            refused(unsafe { uvpq_kem_encapsulate(suite, pk.as_ptr(), pk.len(), std::ptr::null_mut(), ss3.as_mut_ptr()) }, "NULL ct out");
            refused(unsafe { uvpq_kem_encapsulate(suite, std::ptr::null(), pk.len(), &mut ct2, ss3.as_mut_ptr()) }, "NULL pk");
        }
        eprintln!("ABI KEM {suite:#06x}: {rounds} rounds");
    }
    let (mut s, mut p) = (empty(), empty());
    for opt_in in [0x0003u16, 0x0004] {
        refused(unsafe { uvpq_kem_generate_raw(opt_in, &mut s, &mut p) }, "opt-in suite outside the default policy");
    }
    refused(unsafe { uvpq_kem_generate_raw(0x7777, &mut s, &mut p) }, "unknown suite");
    refused(unsafe { uvpq_kem_generate_raw(0x0001, std::ptr::null_mut(), &mut p) }, "NULL seed out");
}

#[test]
fn signature_object_properties_through_the_abi() {
    let (mut r, n) = setup();
    for suite in [0x0101u16, 0x0102, 0x0103, 0x0104] {
        let rounds = if suite == 0x0103 || suite == 0x0104 { n.div_ceil(5) } else { n };
        let (mut s, mut p) = (empty(), empty());
        assert_eq!(unsafe { uvpq_sig_generate(suite, &mut s, &mut p) }, UVPQ_OK);
        let (sk, pk) = (take(s), take(p));
        for _ in 0..rounds {
            let ml = 1 + r.below(200);
            let msg = r.bytes(ml);
            let ctx = format!("uvpq-prop-{}", r.next() % 1000);
            let mut sig = empty();
            assert_eq!(unsafe { uvpq_sign(sk.as_ptr(), sk.len(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), &mut sig) }, UVPQ_OK);
            let sig = take(sig);
            let v = |pk: &[u8], c: &[u8], m: &[u8], s: &[u8]| unsafe {
                uvpq_verify(pk.as_ptr(), pk.len(), c.as_ptr(), c.len(), m.as_ptr(), m.len(), s.as_ptr(), s.len())
            };
            assert_eq!(v(&pk, ctx.as_bytes(), &msg, &sig), 1, "suite {suite:#06x} sign/verify");
            for (what, rc) in [
                ("flipped signature", v(&pk, ctx.as_bytes(), &msg, &r.flip(&sig))),
                ("flipped message", v(&pk, ctx.as_bytes(), &r.flip(&msg), &sig)),
                ("other context", v(&pk, b"uvpq-prop-other", &msg, &sig)),
                ("flipped public key", v(&r.flip(&pk), ctx.as_bytes(), &msg, &sig)),
            ] {
                assert!(rc != 1 && rc != UVPQ_ERR_PANIC, "suite {suite:#06x}: {what} gave {rc}");
            }
            let wl = r.wrong_len(sig.len());
            let short = r.bytes(wl);
            let rc = v(&pk, ctx.as_bytes(), &msg, &short);
            assert!(rc != 1 && rc != UVPQ_ERR_PANIC, "wrong signature length gave {rc}");
            refused(unsafe { uvpq_verify(std::ptr::null(), pk.len(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len()) }, "NULL public key");
        }
        eprintln!("ABI SIG {suite:#06x}: {rounds} rounds");
    }
}
