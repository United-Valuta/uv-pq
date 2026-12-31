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
fn call_chain(set: &[u8], updates: &[u8], st: &[u8], sigs: &[u8], accepted: Option<&[u8]>) -> (i32, String) {
    let mut msg = UvpqBuf { ptr: std::ptr::null_mut(), len: 0 };
    let (ap, al) = accepted.map_or((std::ptr::null(), 0), |a| (a.as_ptr(), a.len()));
    let code = unsafe {
        uvpq_revocation_verify(set.as_ptr(), set.len(), updates.as_ptr(), updates.len(), st.as_ptr(), st.len(), sigs.as_ptr(), sigs.len(), ap, al, &mut msg)
    };
    (code, take(msg))
}
fn call(set: &[u8], st: &[u8], sigs: &[u8], accepted: Option<&[u8]>) -> (i32, String) {
    call_chain(set, &[], st, sigs, accepted)
}

#[test]
fn vectors_through_the_c_abi() {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/uvpq-suite-revocation-vectors.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let set1 = h(&v["rootSet"]);
    // Lab R8-14: the C ABI is pinned to set 1; set 2 is reached only through the signed update.
    let update12 = framed(&[h(&v["rootSet2Update"])]);
    let set_r = h(&v["rootSetReserve"]); // Lab R8 reserve root suite: pinned: 3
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
        let updates: &[u8] = if k.get("pinned").and_then(Value::as_u64) == Some(2) { &update12 } else { &[] };
        let set1 = if k.get("pinned").and_then(Value::as_u64) == Some(3) { &set_r } else { &set1 };
        let sigs: Vec<Vec<u8>> = k["signatures"].as_array().unwrap().iter().map(|i| table[i.as_u64().unwrap() as usize].clone()).collect();
        let (code, msg) = call_chain(set1, updates, &h(&k["statement"]), &framed(&sigs), accepted.as_deref());
        let want = match expect { "accept" => 0, "quorum" => 12, "rollback" => 6, "equivocation" => 7, _ => 3 };
        assert_eq!(code, want, "case {name}: {msg}");
        ran += 1;
    }
    assert_eq!(ran, 42, "45 vectors minus 3 whose state sequence differs from the stored statement's");
}

/// Lab R8-14: the C ABI does not take a newer root set on the caller's word. A forged set 2 in an update signed only
/// by its own root is refused (quorum of the update, exit 12), and so is the same update signed by one root of set 1;
/// an update that skips a version is refused (exit 3); the real signed update is accepted.
#[test]
fn forged_root_set_through_the_c_abi() {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/uvpq-suite-revocation-vectors.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let set1 = h(&v["rootSet"]);
    let table: Vec<Vec<u8>> = v["signatures"].as_array().unwrap().iter().map(h).collect();
    let case = |prefix: &str| v["cases"].as_array().unwrap().iter().find(|k| k["name"].as_str().unwrap().starts_with(prefix)).unwrap().clone();
    let sigs_of = |k: &Value| framed(&k["signatures"].as_array().unwrap().iter().map(|i| table[i.as_u64().unwrap() as usize].clone()).collect::<Vec<_>>());
    let forged = case("R8-14");
    let accepted = h(&forged["state"]["statement"]);
    let (code, msg) = call_chain(&set1, &framed(&[h(&v["forgedUpdate"])]), &h(&forged["statement"]), &sigs_of(&forged), Some(&accepted));
    assert_eq!(code, 12, "{msg}");
    assert!(msg.contains("root quorum not met for root set 2"), "{msg}");
    // Without any update the restore is for root set 2 while the pinned set is 1: exit 3.
    let restore = case("R8-9 restore under a newer root set restores every suite");
    let (code, msg) = call(&set1, &h(&restore["statement"]), &sigs_of(&restore), Some(&accepted));
    assert_eq!(code, 3, "{msg}");
    // The same update twice (version 3 expected after 2): exit 3.
    let u = h(&v["rootSet2Update"]);
    let (code, msg) = call_chain(&set1, &framed(&[u.clone(), u.clone()]), &h(&restore["statement"]), &sigs_of(&restore), Some(&accepted));
    assert_eq!(code, 3, "{msg}");
    // The real signed update: accepted.
    let (code, msg) = call_chain(&set1, &framed(&[u]), &h(&restore["statement"]), &sigs_of(&restore), Some(&accepted));
    assert_eq!(code, 0, "{msg}");
    // Badly framed updates: a bad call.
    let (code, _) = call_chain(&set1, &[0, 0, 0, 9, 1], &h(&restore["statement"]), &sigs_of(&restore), Some(&accepted));
    assert!(code < 0);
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
    let code = unsafe { uvpq_revocation_verify(set1.as_ptr(), set1.len(), std::ptr::null(), 0, st.as_ptr(), st.len(), sigs.as_ptr(), sigs.len(), std::ptr::null(), 4, &mut m) };
    assert_eq!(code, UVPQ_ERR_NULL);
    // Accepted, and the message names the sequence.
    let (code, msg) = call(&set1, &st, &sigs, None);
    assert_eq!(code, 0, "{msg}");
    assert!(msg.starts_with("accepted: revocation sequence 1"), "{msg}");
}
