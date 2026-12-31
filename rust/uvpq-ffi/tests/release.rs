//! C ABI release verification (preview.9): verdict codes, message buffer, framing, NULL handling.
//! Single-root LAB set here to keep the slow SLH-DSA-256s signing to one signature; the k-of-n cases are in
//! rust/uvpq/tests/release.rs and the TS <-> Rust CI comparison.
use std::fs;

use uvpq::objects::sign;
use uvpq::release::*;
use uvpq::{generate_sig_key, SIG_MLDSA87_ED25519, SIG_SLHDSA256S_ED25519};
use uvpq_ffi::*;

fn take(mut b: UvpqBuf) -> Vec<u8> {
    let v = unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec();
    unsafe { uvpq_buf_free(&mut b) };
    v
}

fn framed(items: &[&[u8]]) -> Vec<u8> {
    items.iter().flat_map(|i| [(i.len() as u32).to_be_bytes().to_vec(), i.to_vec()].concat()).collect()
}

#[test]
fn release_verify_through_the_abi() {
    let root = generate_sig_key(SIG_SLHDSA256S_ED25519).unwrap();
    let release = generate_sig_key(SIG_MLDSA87_ED25519).unwrap();
    let set = encode_root_set(1, 1, &[root.public_key.clone()]).unwrap();
    let statement = encode_key_statement(&release.public_key, None, 1, "scheduled").unwrap();
    let cert = encode_bundle(&Bundle {
        kind: BUNDLE_RELEASE_KEY,
        pop: sign(&release, POP_CONTEXT, &statement).unwrap(),
        signatures: vec![sign(&root, KEY_CONTEXT, &statement).unwrap()],
        statement,
    });
    let base = std::env::temp_dir().join(format!("uvpq-ffi-release-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let dir = base.join("dist");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("app.bin"), b"payload").unwrap();
    let (size, sha256, sha3_512) = hash_file(&dir.join("app.bin")).unwrap();
    let m = Manifest {
        product: "uv-cli".into(),
        version: "2.0.0".into(),
        channel: "stable".into(),
        files: vec![ManifestFile { path: "app.bin".into(), size, sha256, sha3_512 }],
        created_at: "2027-01-01T00:00:00.000Z".into(),
        sequence: 3,
    };
    let manifest = canonical_manifest(&m).unwrap();
    let sig = sign(&release, MANIFEST_CONTEXT, &manifest).unwrap();
    let dir_s = dir.to_str().unwrap().to_string();
    let state = base.join("state.json").to_str().unwrap().to_string();
    let now = iso_ms("2027-01-02T00:00:00.000Z").unwrap();

    // Lab R8-13: the verifier's signed revocation state; before any revocation a "baseline" listing no suites.
    let baseline = encode_revocation(&SuiteRevocation {
        root_set_version: 1, sequence: 1, issued_at_ms: 1_800_000_000_000, reason: "baseline".into(), kem: vec![], sig: vec![], aead: vec![],
    })
    .unwrap();
    let call = |updates: &[u8], cert: &[u8], product: &str, max_age: f64, msg: *mut UvpqBuf| unsafe {
        uvpq_release_verify(
            set.as_ptr(), set.len(),
            updates.as_ptr(), updates.len(),
            cert.as_ptr(), cert.len(),
            manifest.as_ptr(), manifest.len(),
            sig.as_ptr(), sig.len(),
            dir_s.as_ptr(), dir_s.len(),
            state.as_ptr(), state.len(),
            product.as_ptr(), product.len(),
            "stable".as_ptr(), 6,
            baseline.as_ptr(), baseline.len(),
            max_age, now, msg,
        )
    };
    // Lab R8-1: the accepted suite revocation (statement bytes as stored) is an argument of the C ABI too
    let call_rev = |rev: &[u8], msg: *mut UvpqBuf| unsafe {
        uvpq_release_verify(
            set.as_ptr(), set.len(), std::ptr::null(), 0, cert.as_ptr(), cert.len(), manifest.as_ptr(), manifest.len(),
            sig.as_ptr(), sig.len(), dir_s.as_ptr(), dir_s.len(), state.as_ptr(), state.len(), b"uv-cli".as_ptr(), 6,
            b"stable".as_ptr(), 6, rev.as_ptr(), rev.len(), -1.0, now, msg,
        )
    };
    let rev = |sig: Vec<u16>| {
        encode_revocation(&SuiteRevocation {
            root_set_version: 1, sequence: 1, issued_at_ms: 1_800_000_000_000, reason: "drill".into(), kem: vec![], sig, aead: vec![],
        })
        .unwrap()
    };
    let mut m = UvpqBuf { ptr: std::ptr::null_mut(), len: 0 };
    assert_eq!(call_rev(&rev(vec![SIG_MLDSA87_ED25519]), &mut m as *mut UvpqBuf), 3, "release suite revoked");
    assert!(String::from_utf8(take(m)).unwrap().contains("release key suite 0x0102 is revoked"));
    assert_eq!(call_rev(&rev(vec![SIG_SLHDSA256S_ED25519]), std::ptr::null_mut()), 3, "root suite revoked");
    let mut m = UvpqBuf { ptr: std::ptr::null_mut(), len: 0 };
    assert_eq!(call_rev(b"{}", &mut m as *mut UvpqBuf), 1, "not a canonical statement");
    assert!(String::from_utf8(take(m)).unwrap().starts_with("revocation: "));
    let r = unsafe {
        uvpq_release_verify(
            set.as_ptr(), set.len(), std::ptr::null(), 0, cert.as_ptr(), cert.len(), manifest.as_ptr(), manifest.len(), sig.as_ptr(), sig.len(),
            dir_s.as_ptr(), dir_s.len(), state.as_ptr(), state.len(), b"uv-cli".as_ptr(), 6, b"stable".as_ptr(), 6, std::ptr::null(), 4, -1.0, now, std::ptr::null_mut(),
        )
    };
    assert_eq!(r, UVPQ_ERR_NULL, "NULL revocation with a non-zero length");
    // Lab R8-13: no revocation state (NULL/0) refuses the release (exit 3), state file untouched.
    let mut m = UvpqBuf { ptr: std::ptr::null_mut(), len: 0 };
    let r = unsafe {
        uvpq_release_verify(
            set.as_ptr(), set.len(), std::ptr::null(), 0, cert.as_ptr(), cert.len(), manifest.as_ptr(), manifest.len(), sig.as_ptr(), sig.len(),
            dir_s.as_ptr(), dir_s.len(), state.as_ptr(), state.len(), b"uv-cli".as_ptr(), 6, b"stable".as_ptr(), 6, std::ptr::null(), 0, -1.0, now, &mut m as *mut UvpqBuf,
        )
    };
    assert_eq!(r, 3, "no revocation state");
    assert!(String::from_utf8(take(m)).unwrap().contains("no revocation state"));
    let mut msg = UvpqBuf { ptr: std::ptr::null_mut(), len: 0 };
    assert_eq!(call(&[], &cert, "uv-cli", -1.0, &mut msg as *mut UvpqBuf), UVPQ_RELEASE_OK_CODE);
    assert_eq!(String::from_utf8(take(msg)).unwrap(), "OK uv-cli/stable 2.0.0 sequence 3, 1 file(s)");
    assert!(fs::read_to_string(&state).unwrap().contains("\"sequence\": 3"));
    assert_eq!(call(&[], &cert, "uv-cli", -1.0, std::ptr::null_mut()), 8, "not newer");
    assert_eq!(call(&[], &cert, "uv-browser", -1.0, std::ptr::null_mut()), 9, "mismatch");
    assert_eq!(call(&[], &cert, "uv-cli", 0.5, std::ptr::null_mut()), 10, "stale");
    assert_eq!(call(&[], &cert, "uv-cli", f64::NAN, std::ptr::null_mut()), 1, "NaN age");
    let no_roots = encode_bundle(&Bundle { signatures: vec![], ..parse_bundle(&cert, BUNDLE_RELEASE_KEY).unwrap() });
    assert_eq!(call(&[], &no_roots, "uv-cli", -1.0, std::ptr::null_mut()), 12, "quorum");
    // a root-set update without any signature: framed correctly -> quorum; badly framed -> decode error
    let set2 = encode_root_set(2, 1, &[root.public_key.clone()]).unwrap();
    let upd = encode_bundle(&Bundle { kind: BUNDLE_ROOT_SET, statement: set2, pop: vec![], signatures: vec![] });
    assert_eq!(call(&framed(&[&upd]), &cert, "uv-cli", -1.0, std::ptr::null_mut()), 12);
    assert!(call(&[0, 0, 0, 9, 1], &cert, "uv-cli", -1.0, std::ptr::null_mut()) < 0, "bad framing");
    // NULL with a non-zero length, and non-UTF-8 text
    let r = unsafe {
        uvpq_release_verify(
            std::ptr::null(), 5, std::ptr::null(), 0, cert.as_ptr(), cert.len(), manifest.as_ptr(), manifest.len(), sig.as_ptr(), sig.len(),
            dir_s.as_ptr(), dir_s.len(), state.as_ptr(), state.len(), b"uv-cli".as_ptr(), 6, b"stable".as_ptr(), 6, std::ptr::null(), 0, -1.0, now, std::ptr::null_mut(),
        )
    };
    assert_eq!(r, UVPQ_ERR_NULL);
    assert_eq!(call(&[], &cert, "uv-cli", -1.0, std::ptr::null_mut()), 8);
    let bad = [0xffu8, 0xfe];
    let r = unsafe {
        uvpq_release_verify(
            set.as_ptr(), set.len(), std::ptr::null(), 0, cert.as_ptr(), cert.len(), manifest.as_ptr(), manifest.len(), sig.as_ptr(), sig.len(),
            dir_s.as_ptr(), dir_s.len(), state.as_ptr(), state.len(), bad.as_ptr(), 2, b"stable".as_ptr(), 6, std::ptr::null(), 0, -1.0, now, std::ptr::null_mut(),
        )
    };
    assert_eq!(r, UVPQ_ERR_ENCODE_CODE);
    let _ = fs::remove_dir_all(&base);
}

const UVPQ_RELEASE_OK_CODE: i32 = 0;
const UVPQ_ERR_ENCODE_CODE: i32 = -1;
