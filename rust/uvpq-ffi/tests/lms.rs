//! C ABI `uvpq_lms_verify_hss` (feature `lms`) against RFC 8554 Appendix F (vectors/rfc8554-appendix-f.json).
#![cfg(feature = "lms")]

use uvpq_ffi::uvpq_lms_verify_hss;

fn case(i: usize) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/rfc8554-appendix-f.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let c = &v["cases"][i];
    let h = |k: &str| hex::decode(c[k].as_str().unwrap()).unwrap();
    (h("public_key"), h("message"), h("signature"))
}

fn call(pk: &[u8], m: &[u8], s: &[u8]) -> i32 {
    unsafe { uvpq_lms_verify_hss(pk.as_ptr(), pk.len(), m.as_ptr(), m.len(), s.as_ptr(), s.len()) }
}

#[test]
fn rfc8554_through_the_c_abi() {
    for i in 0..2 {
        let (pk, m, s) = case(i);
        assert_eq!(call(&pk, &m, &s), 1, "case {i}");
        let mut bad = s.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert_eq!(call(&pk, &m, &bad), 0, "case {i} flipped");
        assert_eq!(call(&pk, &m, &s[..n - 1]), -2, "case {i} truncated");
        let mut tall = pk.clone();
        tall[7] = 7; // H15
        assert_eq!(call(&tall, &m, &s), -4, "case {i} H15 unsupported");
    }
    assert_eq!(unsafe { uvpq_lms_verify_hss(std::ptr::null(), 60, std::ptr::null(), 0, std::ptr::null(), 0) }, uvpq_ffi::UVPQ_ERR_NULL);
}
