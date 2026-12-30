//! Sequenced rotation statements (kind 0x31, SPEC §7.2a, Lab R4-1), Rust port: the cross-implementation vectors made
//! and self-checked by ts/tools/gen-rotation-vectors.ts must give the same accept / refuse class and, for an accepted
//! case, the same next state here.
use uvpq::*;

fn hexv(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn kid(v: &serde_json::Value) -> [u8; 16] {
    hexv(v).try_into().unwrap()
}

fn class(e: &Error) -> &'static str {
    match e {
        Error::SignerUnknown => "authority",
        Error::BadSignature => "signature",
        Error::Key(m) => ["state", "equivocation", "rollback", "chain", "re-activation", "downgrade"].into_iter().find(|c| m.starts_with(&format!("{c}:"))).unwrap_or("parse"),
        _ => "parse",
    }
}

#[test]
fn r4_1_rotation_seq_vectors_agree_with_typescript() {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/uvpq-rotation-seq-vectors.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let line_authority = kid(&v["lineAuthorityKid"]);
    let policy = Policy::default();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 23, "at least as many cases as suite revocation");
    for c in cases {
        let s = &c["state"];
        let authority = objects::decode_public_key(&hexv(&s["authority"]), suites::KIND::SIG_PUBLIC_KEY, &policy).unwrap();
        let state = RotationState {
            authority_kid: line_authority,
            current_kid: kid(&s["current"]),
            sequence: s["sequence"].as_str().unwrap().parse().unwrap(),
            statement: s.get("statement").map(hexv),
            retired: s["retired"].as_array().unwrap().iter().map(kid).collect(),
        };
        let name = c["name"].as_str().unwrap();
        let got = match verify_rotation_ordered(&hexv(&c["statement"]), &authority, &policy, &state) {
            Ok((_, next)) => {
                assert_eq!(next.current_kid, kid(&c["next"]["current"]), "{name}: next current");
                assert_eq!(next.sequence.to_string(), c["next"]["sequence"].as_str().unwrap(), "{name}: next sequence");
                "accept"
            }
            Err(e) => class(&e),
        };
        assert_eq!(got, c["expect"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn r4_1_ordered_rotation_end_to_end() {
    let p = Policy::default();
    let auth = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let (a, b, c) = (generate_kem_key(), generate_kem_key(), generate_kem_key());
    let rot = |o: &PublicKey, n: &PublicKey, seq: u64, reason: u8| {
        issue_rotation_sequenced(&SequencedRotationArgs {
            rotation: RotationArgs { authority: &auth, old_key: o, new_key: n, new_secret: None, issued_at_ms: 1_000 + seq, old_key_not_after_ms: 2_000 + seq, reason },
            sequence: seq,
        })
        .unwrap()
    };
    assert!(issue_rotation_sequenced(&SequencedRotationArgs {
        rotation: RotationArgs { authority: &auth, old_key: &a.public_key, new_key: &b.public_key, new_secret: None, issued_at_ms: 1, old_key_not_after_ms: 2, reason: 1 },
        sequence: 0,
    })
    .is_err());
    let s0 = RotationState::new(auth.public_key.kid, a.public_key.kid);
    let ab = rot(&a.public_key, &b.public_key, 1, 1);
    let (_, s1) = verify_rotation_ordered(&ab, &auth.public_key, &p, &s0).unwrap();
    let (_, s2) = verify_rotation_ordered(&rot(&b.public_key, &c.public_key, 2, 2), &auth.public_key, &p, &s1).unwrap();
    assert_eq!(s2.current_kid, c.public_key.kid);
    assert_eq!(s0, RotationState::new(auth.public_key.kid, a.public_key.kid), "input state unchanged");
    let e = verify_rotation_ordered(&ab, &auth.public_key, &p, &s2).unwrap_err();
    assert!(matches!(e, Error::Key(m) if m.starts_with("rollback:")));
    // Standalone 0x30: no anti-rollback guarantee, and refused on the state path (downgrade replay).
    let old = issue_rotation(&RotationArgs { authority: &auth, old_key: &a.public_key, new_key: &b.public_key, new_secret: None, issued_at_ms: 1, old_key_not_after_ms: 2, reason: 1 }).unwrap();
    assert!(!verify_rotation(&old, &auth.public_key, &p).unwrap().anti_rollback);
    let e = verify_rotation_ordered(&old, &auth.public_key, &p, &s2).unwrap_err();
    assert!(matches!(e, Error::Key(m) if m.starts_with("downgrade:")));
    // The new context is reserved: an application signature cannot be passed off as a rotation.
    assert!(matches!(objects::sign(&auth, "uvpq-rotation/seq", b"m"), Err(Error::Context)));
}
