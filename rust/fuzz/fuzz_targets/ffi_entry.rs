//! F-FFI-1 (assurance 2026-12-29): the C ABI entry points that parse caller bytes, with fuzzer-chosen inputs and
//! lengths. Under cargo-fuzz (panic=abort, libfuzzer-sys panic hook) a panic inside the library crashes the run
//! directly; the UVPQ_ERR_PANIC checks are a backstop for a build that unwinds. Pointers and lengths always describe real buffers (lying about a length is undefined
//! behaviour for the caller, not a library bug). Not covered: uvpq_release_verify (filesystem) and the passphrase
//! functions (Argon2id cost per call); they parse through the same decoders fuzzed by release_parse / unprotect_key.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::ptr;
use uvpq_ffi::*;

/// Splits the input into fields: each field is a u16 length prefix (little endian) then that many bytes, cut short
/// at the end of the input. Missing fields are empty.
struct Fields<'a>(&'a [u8]);
impl<'a> Fields<'a> {
    fn next(&mut self) -> &'a [u8] {
        if self.0.len() < 2 {
            return &[];
        }
        let n = u16::from_le_bytes([self.0[0], self.0[1]]) as usize;
        let rest = &self.0[2..];
        let n = n.min(rest.len());
        let (a, b) = rest.split_at(n);
        self.0 = b;
        a
    }
}

/// A slice as (ptr, len); an empty field becomes a null pointer, which every export must accept with len 0.
fn pl(s: &[u8]) -> (*const u8, usize) {
    if s.is_empty() { (ptr::null(), 0) } else { (s.as_ptr(), s.len()) }
}

fn check(rv: i32, what: &str) {
    assert_ne!(rv, UVPQ_ERR_PANIC, "panic inside {what}");
}

fn take(mut b: UvpqBuf) {
    unsafe { uvpq_buf_free(&mut b) };
}

fn empty() -> UvpqBuf {
    UvpqBuf { ptr: ptr::null_mut(), len: 0 }
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else { return };
    let mut f = Fields(rest);
    let (a, b, c, d) = (f.next(), f.next(), f.next(), f.next());
    let suite = u16::from_le_bytes([f.next().first().copied().unwrap_or(0), sel]);
    let (ap, al) = pl(a);
    let (bp, bl) = pl(b);
    let (cp, cl) = pl(c);
    let (dp, dl) = pl(d);
    let mut ss = [0u8; 32];
    let mut kid = [0u8; 16];
    unsafe {
        match sel % 12 {
            0 => {
                let mut o = empty();
                check(uvpq_kem_encapsulate(suite, ap, al, &mut o, ss.as_mut_ptr()), "uvpq_kem_encapsulate");
                take(o);
            }
            1 => check(uvpq_kem_decapsulate(suite, ap, al, bp, bl, ss.as_mut_ptr()), "uvpq_kem_decapsulate"),
            2 => {
                let mut o = empty();
                check(uvpq_kem_generate_derand(suite, ap, al, &mut o), "uvpq_kem_generate_derand");
                take(o);
            }
            3 => {
                let mut o = empty();
                check(uvpq_public_key(ap, al, &mut o), "uvpq_public_key");
                take(o);
                check(uvpq_key_id(ap, al, kid.as_mut_ptr()), "uvpq_key_id");
            }
            4 => {
                let mut o = empty();
                check(uvpq_open(ap, al, bp, bl, cp, cl, dp, dl, (sel >> 4) as i32 & 1, &mut o, kid.as_mut_ptr()), "uvpq_open");
                take(o);
            }
            5 => {
                let mut o = empty();
                check(uvpq_rewrap(ap, al, bp, bl, cp, cl, dp, dl, &mut o), "uvpq_rewrap");
                take(o);
            }
            6 => check(uvpq_verify(ap, al, bp, bl, cp, cl, dp, dl), "uvpq_verify"),
            7 => {
                check(uvpq_verify_cat5(ap, al, bp, bl, cp, cl, dp, dl), "uvpq_verify_cat5");
                check(uvpq_verify_eu_strict(ap, al, bp, bl, cp, cl, dp, dl), "uvpq_verify_eu_strict");
                check(uvpq_verify_cnsa2(ap, al, bp, bl, cp, cl, dp, dl), "uvpq_verify_cnsa2");
            }
            8 => check(uvpq_composite_verify(ap, al, bp, bl, cp, cl, dp, dl), "uvpq_composite_verify"),
            9 => check(uvpq_lms_verify_hss(ap, al, bp, bl, cp, cl), "uvpq_lms_verify_hss"),
            10 => {
                // a 32-byte KEK from field b (zero-padded); the blob is field a
                let mut kek = [0u8; 32];
                kek[..b.len().min(32)].copy_from_slice(&b[..b.len().min(32)]);
                let mut o = empty();
                check(uvpq_unprotect_kek(ap, al, kek.as_ptr(), &mut o), "uvpq_unprotect_kek");
                take(o);
            }
            _ => {
                // signing and sealing parse a secret key / recipient list supplied by the caller
                let mut o = empty();
                check(uvpq_sign(ap, al, bp, bl, cp, cl, &mut o), "uvpq_sign");
                take(o);
                let mut o = empty();
                check(uvpq_composite_sign(ap, al, bp, bl, cp, cl, &mut o), "uvpq_composite_sign");
                take(o);
                let mut o = empty();
                check(uvpq_seal(cp, cl, bp, bl, ap, al, dp, dl, &mut o), "uvpq_seal");
                take(o);
            }
        }
    }
});
