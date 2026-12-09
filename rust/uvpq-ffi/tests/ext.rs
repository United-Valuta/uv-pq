//! C ABI for provenance statements and hardware-wrapped keys (2026-12-09): roundtrips through the boundary,
//! error codes, and fail-closed behaviour of the host callbacks.
use std::ffi::c_void;
use std::ptr;

use uvpq_ffi::ext::*;
use uvpq_ffi::*;

fn empty() -> UvpqBuf {
    UvpqBuf { ptr: ptr::null_mut(), len: 0 }
}

fn take(mut b: UvpqBuf) -> Vec<u8> {
    let v = unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec();
    unsafe { uvpq_buf_free(&mut b) };
    v
}

fn sig_key() -> (Vec<u8>, Vec<u8>) {
    let (mut s, mut p) = (empty(), empty());
    assert_eq!(unsafe { uvpq_sig_generate(0x0101, &mut s, &mut p) }, UVPQ_OK);
    (take(s), take(p))
}

#[test]
fn tool_call_and_media_through_the_abi() {
    let (sk, pk) = sig_key();
    let (agent, session, tool, input, output) = (b"uv-agent/support", b"s1", b"wallet.read", b"{\"q\":1}", b"{\"r\":2}");
    let mut signed = empty();
    let prev = [0u8; 64];
    let rc = unsafe {
        uvpq_provenance_sign_tool_call(
            sk.as_ptr(), sk.len(), agent.as_ptr(), agent.len(), session.as_ptr(), session.len(), 0, tool.as_ptr(), tool.len(),
            input.as_ptr(), input.len(), output.as_ptr(), output.len(), 1, prev.as_ptr(), &mut signed,
        )
    };
    assert_eq!(rc, UVPQ_OK);
    let signed = take(signed);
    let ok = unsafe { uvpq_provenance_verify_tool_call(pk.as_ptr(), pk.len(), signed.as_ptr(), signed.len(), input.as_ptr(), input.len(), output.as_ptr(), output.len()) };
    assert_eq!(ok, UVPQ_OK);
    let forged = b"{\"r\":999}";
    let bad = unsafe { uvpq_provenance_verify_tool_call(pk.as_ptr(), pk.len(), signed.as_ptr(), signed.len(), input.as_ptr(), input.len(), forged.as_ptr(), forged.len()) };
    assert_eq!(bad, err_code(&uvpq::Error::Auth));
    let mut l = empty();
    assert_eq!(unsafe { uvpq_provenance_link(signed.as_ptr(), signed.len(), &mut l) }, UVPQ_OK);
    assert_eq!(take(l), uvpq::provenance::link(&signed).to_vec());

    let (mt, content, publisher, assertions) = (b"text/html", b"<h1>UV</h1>", b"United Valuta", b"{}");
    let mut m = empty();
    let rc = unsafe {
        uvpq_provenance_sign_media(sk.as_ptr(), sk.len(), mt.as_ptr(), mt.len(), content.as_ptr(), content.len(), publisher.as_ptr(), publisher.len(), 7, assertions.as_ptr(), assertions.len(), &mut m)
    };
    assert_eq!(rc, UVPQ_OK);
    let m = take(m);
    assert_eq!(unsafe { uvpq_provenance_verify_media(pk.as_ptr(), pk.len(), m.as_ptr(), m.len(), content.as_ptr(), content.len()) }, UVPQ_OK);
    let edited = b"<h1>UW</h1>";
    assert_eq!(unsafe { uvpq_provenance_verify_media(pk.as_ptr(), pk.len(), m.as_ptr(), m.len(), edited.as_ptr(), edited.len()) }, err_code(&uvpq::Error::Auth));
}

// A C-style host: "hardware" = XOR with a key byte + the aad's first byte, plus a tag byte; enough to test the
// boundary (sizes, error propagation, aad passing). Real hosts use Keystore / Secure Enclave.
struct Host {
    key: u8,
    refuse: bool,
}

unsafe extern "C" fn host_wrap(ctx: *mut c_void, dek: *const u8, aad: *const u8, aad_len: usize, out: *mut u8, cap: usize, out_len: *mut usize) -> i32 {
    let h = unsafe { &*(ctx as *const Host) };
    if h.refuse || cap < 33 || aad_len == 0 {
        return 1;
    }
    let (dek, aad) = unsafe { (std::slice::from_raw_parts(dek, 32), std::slice::from_raw_parts(aad, aad_len)) };
    let tag = aad.iter().fold(h.key, |a, b| a.wrapping_add(*b));
    let o = unsafe { std::slice::from_raw_parts_mut(out, 33) };
    for i in 0..32 {
        o[i] = dek[i] ^ h.key;
    }
    o[32] = tag;
    unsafe { *out_len = 33 };
    0
}

unsafe extern "C" fn host_unwrap(ctx: *mut c_void, w: *const u8, wl: usize, aad: *const u8, aad_len: usize, dek_out: *mut u8) -> i32 {
    let h = unsafe { &*(ctx as *const Host) };
    if h.refuse || wl != 33 {
        return 2;
    }
    let (w, aad) = unsafe { (std::slice::from_raw_parts(w, wl), std::slice::from_raw_parts(aad, aad_len)) };
    if aad.iter().fold(h.key, |a, b| a.wrapping_add(*b)) != w[32] {
        return 3;
    }
    let d = unsafe { std::slice::from_raw_parts_mut(dek_out, 32) };
    for i in 0..32 {
        d[i] = w[i] ^ h.key;
    }
    0
}

fn callbacks(h: &mut Host, alias: &'static [u8]) -> UvpqHwCallbacks {
    UvpqHwCallbacks {
        ctx: h as *mut Host as *mut c_void,
        platform: 0xF0,
        alias: alias.as_ptr(),
        alias_len: alias.len(),
        wrap: Some(host_wrap),
        unwrap: Some(host_unwrap),
    }
}

#[test]
fn hardware_wrap_through_the_abi_fails_closed() {
    let (mut s, mut p) = (empty(), empty());
    assert_eq!(unsafe { uvpq_kem_generate(&mut s, &mut p) }, UVPQ_OK);
    let sk = take(s);
    let _ = take(p);
    let mut h = Host { key: 0x5a, refuse: false };
    let cb = callbacks(&mut h, b"uvpq.wallet.v1");
    let label = b"device";
    let mut blob = empty();
    assert_eq!(unsafe { uvpq_protect_hw(sk.as_ptr(), sk.len(), &cb, label.as_ptr(), label.len(), &mut blob) }, UVPQ_OK);
    let blob = take(blob);
    let mut back = empty();
    assert_eq!(unsafe { uvpq_unprotect_hw(blob.as_ptr(), blob.len(), &cb, &mut back) }, UVPQ_OK);
    assert_eq!(take(back), sk);

    let key_err = err_code(&uvpq::Error::Key(""));
    // host refuses
    let mut h2 = Host { key: 0x5a, refuse: true };
    let cb2 = callbacks(&mut h2, b"uvpq.wallet.v1");
    let mut o = empty();
    assert_eq!(unsafe { uvpq_unprotect_hw(blob.as_ptr(), blob.len(), &cb2, &mut o) }, key_err);
    // other hardware key, other alias, missing callbacks, null callbacks
    let mut h3 = Host { key: 0x11, refuse: false };
    let cb3 = callbacks(&mut h3, b"uvpq.wallet.v1");
    assert!(unsafe { uvpq_unprotect_hw(blob.as_ptr(), blob.len(), &cb3, &mut o) } < 0);
    let mut h4 = Host { key: 0x5a, refuse: false };
    let cb4 = callbacks(&mut h4, b"uvpq.wallet.v2");
    assert_eq!(unsafe { uvpq_unprotect_hw(blob.as_ptr(), blob.len(), &cb4, &mut o) }, key_err);
    let mut h5 = Host { key: 0x5a, refuse: false };
    let mut cb5 = callbacks(&mut h5, b"uvpq.wallet.v1");
    cb5.unwrap = None;
    assert_eq!(unsafe { uvpq_unprotect_hw(blob.as_ptr(), blob.len(), &cb5, &mut o) }, key_err);
    assert_eq!(unsafe { uvpq_unprotect_hw(blob.as_ptr(), blob.len(), ptr::null(), &mut o) }, UVPQ_ERR_NULL);
    // a KEK blob is not opened by the hardware path
    let kek = [3u8; 32];
    let mut kb = empty();
    assert_eq!(unsafe { uvpq_protect_kek(sk.as_ptr(), sk.len(), kek.as_ptr(), ptr::null(), 0, &mut kb) }, UVPQ_OK);
    let kb = take(kb);
    assert_eq!(unsafe { uvpq_unprotect_hw(kb.as_ptr(), kb.len(), &cb, &mut o) }, key_err);
}
