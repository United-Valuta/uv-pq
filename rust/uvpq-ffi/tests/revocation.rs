//! C ABI suite revocation (Lab R8-8, R8-10): the cross-implementation vectors give the same accept / refuse verdict
//! through `uvpq_revocation_verify` as through Rust `verify_revocation` and TypeScript `verifyRevocation`. Cases whose
//! state sequence differs from the stored statement's (a sequence without a statement, R29-2, and the equivocation
//! vector) cannot be expressed through the C ABI, which reads the sequence from the stored statement; they are skipped.
use serde_json::Value;
use uvpq_ffi::*;

fn take(mut b: UvpqBuf) -> String {
    let v = unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec();
    unsafe { uvpq_buf_free(&mut b) };
    String::from_utf8(v).unwrap()
}
fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}
fn framed(items: &[Vec<u8>]) -> Vec<u8> {
    items.iter().flat_map(|i| [(i.len() as u32).to_be_bytes().to_vec(), i.clone()].concat()).collect()
}
fn call(set: &[u8], st: &[u8], sigs: &[u8], accepted: Option<&[u8]>) -> (i32, String) {
    let mut msg = UvpqBuf { ptr: std::ptr::null_mut(), len: 0 };
    let (ap, al) = accepted.map_or((std::ptr::null(), 0), |a| (a.as_ptr(), a.len()));
    let code = unsafe { uvpq_revocation_verify(set.as_ptr(), set.len(), st.as_ptr(), st.len(), sigs.as_ptr(), sigs.len(), ap, al, &mut msg) };
    (code, take(msg))
}

#[test]
fn vectors_through_the_c_abi() {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/uvpq-suite-revocation-vectors.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let (set1, set2) = (h(&v["rootSet"]), h(&v["rootSet2"]));
    let table: Vec<Vec<u8>> = v["signatures"].as_array().unwrap().iter().map(h).collect();
    let mut ran = 0;
    for k in v["cases"].as_array().unwrap() {
        let (name, expect) = (k["name"].as_str().unwrap(), k["expect"].as_str().unwrap());
        let accepted = k["state"].get("statement").map(h);
        let seq = k["state"]["sequence"].as_u64().unwrap();
        let stored_seq = accepted.as_deref().map_or(0, |a| uvpq::release::parse_revocation(a).unwrap().sequence);
        if seq != stored_seq {
            continue; // not expressible through the C ABI (see the header of this file)
        }
        let set = if k.get("pinned").and_then(Value::as_u64) == Some(2) { &set2 } else { &set1 };
        let sigs: Vec<Vec<u8>> = k["signatures"].as_array().unwrap().iter().map(|i| table[i.as_u64().unwrap() as usize].clone()).collect();
        let (code, msg) = call(set, &h(&k["statement"]), &framed(&sigs), accepted.as_deref());
        let want = match expect { "accept" => 0, "quorum" => 12, "rollback" => 6, "equivocation" => 7, _ => 3 };
        assert_eq!(code, want, "case {name}: {msg}");
        ran += 1;
    }
    assert_eq!(ran, 30, "33 vectors minus 3 whose state sequence differs from the stored statement's");
}

#[test]
fn accepted_argument_rules() {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/uvpq-suite-revocation-vectors.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let set1 = h(&v["rootSet"]);
    let st = h(&v["cases"][0]["statement"]);
    let sigs = framed(&v["cases"][0]["signatures"].as_array().unwrap().iter()
        .map(|i| h(&v["signatures"][i.as_u64().unwrap() as usize])).collect::<Vec<_>>());
    // R8-10: a non-NULL pointer with length 0 is not "none accepted".
    let empty: [u8; 0] = [];
    let (code, msg) = call(&set1, &st, &sigs, Some(&empty));
    assert_eq!(code, 1, "{msg}");
    assert!(msg.contains("non-NULL pointer with length 0"), "{msg}");
    // Stored bytes that are not a canonical statement: USAGE, not "none".
    let (code, msg) = call(&set1, &st, &sigs, Some(b"{}"));
    assert_eq!(code, 1, "{msg}");
    // NULL with a length: a bad call.
    let mut m = UvpqBuf { ptr: std::ptr::null_mut(), len: 0 };
    let code = unsafe { uvpq_revocation_verify(set1.as_ptr(), set1.len(), st.as_ptr(), st.len(), sigs.as_ptr(), sigs.len(), std::ptr::null(), 4, &mut m) };
    assert_eq!(code, UVPQ_ERR_NULL);
    // Accepted, and the message names the sequence.
    let (code, msg) = call(&set1, &st, &sigs, None);
    assert_eq!(code, 0, "{msg}");
    assert!(msg.starts_with("accepted: revocation sequence 1"), "{msg}");
}
