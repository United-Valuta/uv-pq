//! C ABI raw KEM: vectors, roundtrip, implicit rejection, error codes (preview.6).
use uvpq_ffi::*;

const XWING_JSON: &str = include_str!("../../../vectors/xwing-draft11-vector1.json");

fn field(json: &str, key: &str) -> Vec<u8> {
    let k = format!("\"{key}\"");
    let at = json.find(&k).unwrap_or_else(|| panic!("missing {key}")) + k.len();
    let rest = &json[at..];
    let start = rest.find('"').unwrap() + 1;
    let end = start + rest[start..].find('"').unwrap();
    unhex(&rest[start..end])
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn empty() -> UvpqBuf {
    UvpqBuf { ptr: std::ptr::null_mut(), len: 0 }
}

fn take(mut b: UvpqBuf) -> Vec<u8> {
    let v = unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec();
    unsafe { uvpq_buf_free(&mut b) };
    v
}

#[test]
fn xwing_draft11_vector_through_the_abi() {
    let seed = field(XWING_JSON, "sk");
    let mut pk = empty();
    assert_eq!(unsafe { uvpq_kem_generate_derand(0x0001, seed.as_ptr(), seed.len(), &mut pk) }, UVPQ_OK);
    assert_eq!(take(pk), field(XWING_JSON, "pk"));
    let ct = field(XWING_JSON, "ct");
    let mut ss = [0u8; 32];
    assert_eq!(unsafe { uvpq_kem_decapsulate(0x0001, seed.as_ptr(), seed.len(), ct.as_ptr(), ct.len(), ss.as_mut_ptr()) }, UVPQ_OK);
    assert_eq!(ss.to_vec(), field(XWING_JSON, "ss"));
}

#[test]
fn roundtrip_both_suites_and_implicit_rejection() {
    for (suite, pk_len, ct_len) in [(0x0001u16, 1216usize, 1120usize), (0x0002, 1665, 1665)] {
        let (mut s, mut p) = (empty(), empty());
        assert_eq!(unsafe { uvpq_kem_generate_raw(suite, &mut s, &mut p) }, UVPQ_OK);
        let (seed, pk) = (take(s), take(p));
        assert_eq!((seed.len(), pk.len()), (32, pk_len));
        let mut again = empty();
        assert_eq!(unsafe { uvpq_kem_generate_derand(suite, seed.as_ptr(), 32, &mut again) }, UVPQ_OK);
        assert_eq!(take(again), pk, "derand matches generate");

        let (mut ct, mut ss1, mut ss2) = (empty(), [0u8; 32], [0u8; 32]);
        assert_eq!(unsafe { uvpq_kem_encapsulate(suite, pk.as_ptr(), pk.len(), &mut ct, ss1.as_mut_ptr()) }, UVPQ_OK);
        let mut ct = take(ct);
        assert_eq!(ct.len(), ct_len);
        assert_eq!(unsafe { uvpq_kem_decapsulate(suite, seed.as_ptr(), 32, ct.as_ptr(), ct.len(), ss2.as_mut_ptr()) }, UVPQ_OK);
        assert_eq!(ss1, ss2);

        ct[0] ^= 1; // ML-KEM half: implicit rejection, different secret, no error
        let mut ss3 = [0u8; 32];
        assert_eq!(unsafe { uvpq_kem_decapsulate(suite, seed.as_ptr(), 32, ct.as_ptr(), ct.len(), ss3.as_mut_ptr()) }, UVPQ_OK);
        assert_ne!(ss3, ss1);
    }
}

#[test]
fn refusals() {
    let mut b = empty();
    let mut ss = [0u8; 32];
    assert_eq!(unsafe { uvpq_kem_generate_raw(0x00ff, &mut b, &mut empty()) }, -4, "unknown suite");
    assert_eq!(unsafe { uvpq_kem_generate_raw(0x0101, &mut b, &mut empty()) }, -4, "signature suite is not a KEM");
    let short = [0u8; 31];
    assert_eq!(unsafe { uvpq_kem_generate_derand(0x0001, short.as_ptr(), 31, &mut b) }, -13, "seed must be 32 bytes");
    let pk = [0u8; 1215];
    assert_eq!(unsafe { uvpq_kem_encapsulate(0x0001, pk.as_ptr(), pk.len(), &mut b, ss.as_mut_ptr()) }, -14, "pk length");
    let seed = [7u8; 32];
    let ct = [0u8; 1119];
    assert_eq!(unsafe { uvpq_kem_decapsulate(0x0001, seed.as_ptr(), 32, ct.as_ptr(), ct.len(), ss.as_mut_ptr()) }, -14, "ct length");
    assert_eq!(unsafe { uvpq_kem_decapsulate(0x0001, seed.as_ptr(), 32, ct.as_ptr(), ct.len(), std::ptr::null_mut()) }, UVPQ_ERR_NULL);
}

/// Pre-audit B-L4 (2026-12-29): a call with two outputs where one output pointer is NULL fails without writing the
/// other, so the caller is never left holding an allocated, filled half.
#[test]
fn a_missing_second_output_leaves_the_first_untouched() {
    let mut p = empty();
    assert_eq!(unsafe { uvpq_kem_generate(std::ptr::null_mut(), &mut p) }, UVPQ_ERR_NULL);
    assert!(p.ptr.is_null() && p.len == 0, "kem_generate wrote the public key although the secret output was NULL");
    assert_eq!(unsafe { uvpq_sig_generate(uvpq::SIG_MLDSA65_ED25519, std::ptr::null_mut(), &mut p) }, UVPQ_ERR_NULL);
    assert!(p.ptr.is_null() && p.len == 0, "sig_generate wrote the public key although the secret output was NULL");
    assert_eq!(unsafe { uvpq_kem_generate_raw(uvpq::KEM_XWING, std::ptr::null_mut(), &mut p) }, UVPQ_ERR_NULL);
    assert!(p.ptr.is_null() && p.len == 0, "kem_generate_raw wrote the public key although the seed output was NULL");
    let mut s = empty();
    assert_eq!(unsafe { uvpq_kem_generate_raw(uvpq::KEM_XWING, &mut s, std::ptr::null_mut()) }, UVPQ_ERR_NULL);
    assert!(s.ptr.is_null() && s.len == 0, "kem_generate_raw wrote the seed although the public output was NULL");
    // the same buffer for both outputs is refused, and nothing is written
    let mut b = empty();
    let both: *mut UvpqBuf = &mut b;
    assert_eq!(unsafe { uvpq_kem_generate(both, both) }, err_code(&uvpq::Error::Decode("the two output buffers must be different")));
    assert!(b.ptr.is_null() && b.len == 0, "kem_generate wrote an output although both pointers were the same");
}
