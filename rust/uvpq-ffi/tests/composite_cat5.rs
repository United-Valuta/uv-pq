//! C ABI: RFC 10073 composite export and category-5 verification (2026-12-08, R-06/R-07).
use uvpq_ffi::*;

fn empty() -> UvpqBuf {
    UvpqBuf { ptr: std::ptr::null_mut(), len: 0 }
}
fn take(mut b: UvpqBuf) -> Vec<u8> {
    let v = unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec();
    unsafe { uvpq_buf_free(&mut b) };
    v
}

#[test]
fn composite_through_the_abi() {
    let (mut sk, mut pk) = (empty(), empty());
    assert_eq!(unsafe { uvpq_composite_generate(&mut sk, &mut pk) }, UVPQ_OK);
    let (sk, pk) = (take(sk), take(pk));
    assert_eq!((sk.len(), pk.len()), (64, 1984));
    let (ctx, m) = (b"uv-interop", b"message");
    let mut sig = empty();
    assert_eq!(unsafe { uvpq_composite_sign(sk.as_ptr(), sk.len(), ctx.as_ptr(), ctx.len(), m.as_ptr(), m.len(), &mut sig) }, UVPQ_OK);
    let mut sig = take(sig);
    assert_eq!(sig.len(), 3373);
    let v = |s: &[u8], c: &[u8]| unsafe { uvpq_composite_verify(pk.as_ptr(), pk.len(), c.as_ptr(), c.len(), m.as_ptr(), m.len(), s.as_ptr(), s.len()) };
    assert_eq!(v(&sig, ctx), 1);
    assert_eq!(v(&sig, b""), 0);
    sig[0] ^= 1;
    assert_eq!(v(&sig, ctx), 0);
    // Also matches the Rust core on the TS-made fixture (vectors/uvpq-composite-rfc10073-crosscheck.json via uvpq tests).
    assert!(uvpq::composite::verify(&pk, m, &{ sig[0] ^= 1; sig.clone() }, ctx));
}

#[test]
fn verify_cat5_refuses_category_3() {
    for (suite, want) in [(0x0102u16, 1), (0x0101u16, -5)] {
        let (mut sk, mut pk) = (empty(), empty());
        assert_eq!(unsafe { uvpq_sig_generate(suite, &mut sk, &mut pk) }, UVPQ_OK);
        let (sk, pk) = (take(sk), take(pk));
        let (c, m) = (b"r07", b"m");
        let mut sig = empty();
        assert_eq!(unsafe { uvpq_sign(sk.as_ptr(), sk.len(), c.as_ptr(), c.len(), m.as_ptr(), m.len(), &mut sig) }, UVPQ_OK);
        let sig = take(sig);
        let r = unsafe { uvpq_verify_cat5(pk.as_ptr(), pk.len(), c.as_ptr(), c.len(), m.as_ptr(), m.len(), sig.as_ptr(), sig.len()) };
        assert_eq!(r, want, "suite {suite:#06x}");
        assert_eq!(unsafe { uvpq_verify(pk.as_ptr(), pk.len(), c.as_ptr(), c.len(), m.as_ptr(), m.len(), sig.as_ptr(), sig.len()) }, 1);
    }
}
