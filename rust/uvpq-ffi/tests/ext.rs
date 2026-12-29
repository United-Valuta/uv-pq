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

fn frame(items: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for i in items {
        out.extend_from_slice(&(i.len() as u32).to_be_bytes());
        out.extend_from_slice(i);
    }
    out
}

#[test]
fn verify_many_through_the_abi() {
    let keys: Vec<(Vec<u8>, Vec<u8>)> = (0..5).map(|_| sig_key()).collect();
    let (ctx, vote) = (b"uvn/vote/abi", [7u8; 72]);
    let sigs: Vec<Vec<u8>> = keys
        .iter()
        .map(|(sk, _)| {
            let mut s = empty();
            assert_eq!(unsafe { uvpq_sign(sk.as_ptr(), sk.len(), ctx.as_ptr(), ctx.len(), vote.as_ptr(), vote.len(), &mut s) }, UVPQ_OK);
            take(s)
        })
        .collect();
    let run = |pks: &[&[u8]], ss: &[&[u8]], c: &[u8]| -> (i32, Vec<u8>) {
        let (fp, fs) = (frame(pks), frame(ss));
        let mut o = empty();
        let rc = unsafe { uvpq_verify_many(c.as_ptr(), c.len(), vote.as_ptr(), vote.len(), fp.as_ptr(), fp.len(), fs.as_ptr(), fs.len(), &mut o) };
        (rc, if rc == UVPQ_OK { take(o) } else { Vec::new() })
    };
    let pks: Vec<&[u8]> = keys.iter().map(|(_, p)| p.as_slice()).collect();
    let ss: Vec<&[u8]> = sigs.iter().map(|s| s.as_slice()).collect();
    assert_eq!(run(&pks, &ss, ctx), (UVPQ_OK, vec![1, 1, 1, 1, 1]));
    let mut flipped = sigs[4].clone();
    *flipped.last_mut().unwrap() ^= 1;
    let garbage = [1u8, 2, 3];
    let bad: Vec<&[u8]> = vec![sigs[1].as_slice(), &garbage[..], sigs[2].as_slice(), sigs[3].as_slice(), flipped.as_slice()];
    let mut bad_pks = pks.clone();
    bad_pks[3] = &garbage[..]; // malformed public key is 0, not an error
    assert_eq!(run(&bad_pks, &bad, ctx), (UVPQ_OK, vec![0, 0, 1, 0, 0]));
    assert_eq!(run(&pks, &ss[..4], ctx).0, err_code(&uvpq::Error::Decode("")));
    assert!(run(&pks, &ss, b"uvpq-seal/x").0 < 0);
    assert_eq!(run(&[], &[], ctx), (UVPQ_OK, vec![]));
}

#[test]
fn pure_pq_through_the_abi() {
    // Pure ML-DSA-87 (0x0105): generated and signed like any key, accepted by uvpq_verify_cnsa2 only.
    let (mut s, mut p) = (empty(), empty());
    assert_eq!(unsafe { uvpq_sig_generate(0x0105, &mut s, &mut p) }, UVPQ_OK);
    let (sk, pk) = (take(s), take(p));
    let (ctx, msg) = (b"uv-pure/abi", b"m");
    let mut o = empty();
    assert_eq!(unsafe { uvpq_sign(sk.as_ptr(), sk.len(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), &mut o) }, UVPQ_OK);
    let sig = take(o);
    let cnsa = unsafe { uvpq_verify_cnsa2(pk.as_ptr(), pk.len(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len()) };
    assert_eq!(cnsa, 1);
    let dflt = unsafe { uvpq_verify(pk.as_ptr(), pk.len(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len()) };
    assert_eq!(dflt, err_code(&uvpq::Error::Policy(0x0105)), "default policy refuses pure signatures");
    // A hybrid signature is refused under the CNSA 2.0 policy.
    let (hsk, hpk) = sig_key();
    let mut ho = empty();
    assert_eq!(unsafe { uvpq_sign(hsk.as_ptr(), hsk.len(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), &mut ho) }, UVPQ_OK);
    let hsig = take(ho);
    let r = unsafe { uvpq_verify_cnsa2(hpk.as_ptr(), hpk.len(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), hsig.as_ptr(), hsig.len()) };
    assert_eq!(r, err_code(&uvpq::Error::Policy(0x0101)));
    // Pure ML-KEM-1024 (0x0003) keys can be generated through the ABI.
    let (mut ks, mut kp) = (empty(), empty());
    assert_eq!(unsafe { uvpq_kem_generate_suite(0x0003, &mut ks, &mut kp) }, UVPQ_OK);
    assert_eq!(take(kp).len(), 8 + 4 + 1568);
    let _ = take(ks);
}

#[test]
fn eu_strict_through_the_abi() {
    // Opt-in EU strict policy: 0x0103 (SLH-DSA-128s) refused by uvpq_verify_eu_strict and by uvpq_open with
    // UVPQ_OPEN_EU_STRICT; the default verify/open still accept it; 0x0101 is accepted under both.
    let (ctx, msg) = (b"uv-eu/abi", b"m");
    let (mut s, mut p) = (empty(), empty());
    assert_eq!(unsafe { uvpq_sig_generate(0x0103, &mut s, &mut p) }, UVPQ_OK);
    let (sk, pk) = (take(s), take(p));
    let mut o = empty();
    assert_eq!(unsafe { uvpq_sign(sk.as_ptr(), sk.len(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), &mut o) }, UVPQ_OK);
    let sig = take(o);
    assert_eq!(unsafe { uvpq_verify(pk.as_ptr(), pk.len(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len()) }, 1);
    let eu = unsafe { uvpq_verify_eu_strict(pk.as_ptr(), pk.len(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len()) };
    assert_eq!(eu, err_code(&uvpq::Error::Policy(0x0103)));
    let (hsk, hpk) = sig_key();
    let mut ho = empty();
    assert_eq!(unsafe { uvpq_sign(hsk.as_ptr(), hsk.len(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), &mut ho) }, UVPQ_OK);
    let hsig = take(ho);
    assert_eq!(unsafe { uvpq_verify_eu_strict(hpk.as_ptr(), hpk.len(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), hsig.as_ptr(), hsig.len()) }, 1);

    // Envelope signed with 0x0103.
    let (mut ks, mut kp) = (empty(), empty());
    assert_eq!(unsafe { uvpq_kem_generate(&mut ks, &mut kp) }, UVPQ_OK);
    let (ksec, kpub) = (take(ks), take(kp));
    let rec = frame(&[&kpub]);
    let mut eo = empty();
    assert_eq!(unsafe { uvpq_seal(msg.as_ptr(), msg.len(), ctx.as_ptr(), ctx.len(), rec.as_ptr(), rec.len(), sk.as_ptr(), sk.len(), &mut eo) }, UVPQ_OK);
    let env = take(eo);
    let (keys, signers) = (frame(&[&ksec]), frame(&[&pk]));
    let open = |flags: i32| {
        let mut out = empty();
        let rc = unsafe { uvpq_open(env.as_ptr(), env.len(), ctx.as_ptr(), ctx.len(), keys.as_ptr(), keys.len(), signers.as_ptr(), signers.len(), flags, &mut out, ptr::null_mut()) };
        if rc == UVPQ_OK { (rc, take(out)) } else { (rc, vec![]) }
    };
    assert_eq!(open(1), (UVPQ_OK, msg.to_vec()));
    assert_eq!(open(1 | UVPQ_OPEN_EU_STRICT).0, err_code(&uvpq::Error::Policy(0x0103)));
    assert!(open(16).0 < 0, "unknown flag bit refused");
}
