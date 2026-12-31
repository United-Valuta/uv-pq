//! Signed suite revocation, Rust port (frontrunner U2, 2026-12-24): the cross-implementation vectors made and
//! self-checked by ts/tools/gen-revocation-vectors.ts must give the same accept / refuse class here, and an accepted
//! revocation must make objects of the revoked suite fail with POLICY.
use serde_json::Value;
use uvpq::objects::{generate_sig_key, sign, verify};
use uvpq::release::{apply_revocation, encode_revocation, parse_revocation, verify_revocation, verify_revocation_chain, Exit, RevocationState, SuiteRevocation};
use uvpq::{Policy, SIG_MLDSA65_ED25519, SIG_MLDSA87_ED25519};

fn load() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/uvpq-suite-revocation-vectors.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn cross_implementation_vectors_agree_with_typescript() {
    let v = load();
    let (root_set, root_set2) = (h(&v["rootSet"]), h(&v["rootSet2"]));
    let table: Vec<Vec<u8>> = v["signatures"].as_array().unwrap().iter().map(h).collect();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 45);
    let root_set_r = h(&v["rootSetReserve"]);
    let update12 = h(&v["rootSet2Update"]);
    for k in cases {
        let name = k["name"].as_str().unwrap();
        let sigs: Vec<Vec<u8>> = k["signatures"].as_array().unwrap().iter().map(|i| table[i.as_u64().unwrap() as usize].clone()).collect();
        let state = RevocationState {
            sequence: k["state"]["sequence"].as_u64().unwrap(),
            statement: k["state"].get("statement").map(h),
        };
        let pinned = match k.get("pinned").and_then(Value::as_u64) { Some(2) => &root_set2, Some(3) => &root_set_r, _ => &root_set };
        let got = match verify_revocation(pinned, &h(&k["statement"]), &sigs, &state) {
            Ok(_) => "accept".to_string(),
            Err(e) => {
                let m = e.message.as_str();
                let by_msg = if m.starts_with("quorum") { "quorum" } else if m.starts_with("rollback") { "rollback" }
                    else if m.starts_with("equivocation") { "equivocation" } else if m.starts_with("un-revoke") { "un-revoke" }
                    else if m.starts_with("restore") { "restore" }
                    else if m.starts_with("state has") || m.starts_with("root suite 0x0104 and reserve root suite 0x0102 are both revoked") { "state" } else if m.starts_with("statement is for root set") { "version" }
                    else if m.starts_with("too many signatures") || m.starts_with("statement too large") { "size" } else { "parse" };
                // Exit classes must agree with the message class (TS uses the same exits).
                match e.exit {
                    Exit::Quorum => assert_eq!(by_msg, "quorum", "case {name}"),
                    Exit::Rollback => assert_eq!(by_msg, "rollback", "case {name}"),
                    Exit::Replay => assert_eq!(by_msg, "equivocation", "case {name}"),
                    _ => {}
                }
                by_msg.to_string()
            }
        };
        assert_eq!(got, k["expect"].as_str().unwrap(), "case {name}");
        // Lab R8-14: pinned-2 cases give the same accept / refuse through the pinned set 1 plus the signed update.
        if k.get("pinned").and_then(Value::as_u64) == Some(2) {
            let r = verify_revocation_chain(&root_set, &[&update12[..]], &h(&k["statement"]), &sigs, &state);
            assert_eq!(r.is_ok(), got == "accept", "case {name} through the chain: {:?}", r.err().map(|e| e.message));
        }
    }
}

/// Lab R8-14: a forged root set 2 (one outsider root) reached through an update it signed itself is refused (quorum
/// of the update), so its restore never verifies through the chain; handed in directly it would.
#[test]
fn forged_root_set_is_refused_through_the_chain() {
    let v = load();
    let root_set = h(&v["rootSet"]);
    let (forged, forged_update) = (h(&v["forgedRootSet2"]), h(&v["forgedUpdate"]));
    let table: Vec<Vec<u8>> = v["signatures"].as_array().unwrap().iter().map(h).collect();
    let k = v["cases"].as_array().unwrap().iter().find(|k| k["name"].as_str().unwrap().starts_with("R8-14")).unwrap();
    let sigs: Vec<Vec<u8>> = k["signatures"].as_array().unwrap().iter().map(|i| table[i.as_u64().unwrap() as usize].clone()).collect();
    let state = RevocationState { sequence: 2, statement: k["state"].get("statement").map(h) };
    let st = h(&k["statement"]);
    let e = verify_revocation_chain(&root_set, &[&forged_update[..]], &st, &sigs, &state).unwrap_err();
    assert_eq!(e.exit, Exit::Quorum, "{}", e.message);
    assert!(e.message.contains("root quorum not met for root set 2"), "{}", e.message);
    assert!(verify_revocation(&forged, &st, &sigs, &state).is_ok(), "the raw form trusts the set it is given");
}

#[test]
fn canonical_bytes_match_typescript_and_revoked_suite_is_refused() {
    let v = load();
    let r1 = h(&v["cases"][0]["statement"]);
    let parsed = parse_revocation(&r1).unwrap();
    assert_eq!(encode_revocation(&parsed).unwrap(), r1, "Rust encoding must equal the TypeScript bytes");
    assert_eq!(parsed.sig, vec![SIG_MLDSA65_ED25519]);
    let policy = apply_revocation(&Policy::default(), &parsed);
    let k65 = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let k87 = generate_sig_key(SIG_MLDSA87_ED25519).unwrap();
    let s65 = sign(&k65, "drill", b"m").unwrap();
    assert!(verify(&k65.public_key, "drill", b"m", &s65, &Policy::default()).unwrap());
    assert_eq!(verify(&k65.public_key, "drill", b"m", &s65, &policy).unwrap_err().code(), "POLICY");
    assert!(verify(&k87.public_key, "drill", b"m", &sign(&k87, "drill", b"m").unwrap(), &policy).unwrap());
}

#[test]
fn encoder_refuses_empty_unknown_and_unordered() {
    let base = SuiteRevocation { root_set_version: 1, sequence: 1, issued_at_ms: 1, reason: "drill".into(), kem: vec![], sig: vec![], aead: vec![] };
    assert!(encode_revocation(&base).is_err(), "at least one suite");
    assert!(encode_revocation(&SuiteRevocation { reason: "restore".into(), ..base.clone() }).is_ok(), "restore may list none (R8-9)");
    assert!(encode_revocation(&SuiteRevocation { reason: "baseline".into(), ..base.clone() }).is_ok(), "baseline may list none (R8-13)");
    assert!(encode_revocation(&SuiteRevocation { kem: vec![0x7777], ..base.clone() }).is_err(), "unknown id");
    assert!(encode_revocation(&SuiteRevocation { kem: vec![4, 1], ..base.clone() }).is_err(), "ascending");
    assert!(encode_revocation(&SuiteRevocation { reason: "other".into(), sig: vec![0x0101], ..base.clone() }).is_err(), "reason");
    let full = SuiteRevocation { kem: vec![1, 2, 3, 4], sig: vec![0x0101], ..base };
    assert!(apply_revocation(&Policy::all_suites(), &full).kem.is_empty(), "every KEM revoked: empty list, fail closed");
}
