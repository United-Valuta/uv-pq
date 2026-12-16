// Regression tests for the 2026-12-07 attack-lab findings; same behaviour as ts/test/hardening.test.ts.
use uvpq::objects::{sign, verify};
use uvpq::*;

fn code<T>(r: Result<T, Error>) -> &'static str {
    match r {
        Ok(_) => "NO_ERROR",
        Err(e) => e.code(),
    }
}

#[test]
fn signers_imply_signature_required() {
    let alice = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let bob = generate_kem_key();
    let forged = seal(b"pay Mallory", &SealOptions { context: "uv-mail/body", recipients: &[bob.public_key.clone()], signer: None }).unwrap();
    let signers = [alice.public_key.clone()];
    let mut o = OpenOptions { allow_v1: true, context: "uv-mail/body", keys: &[&bob], signers: &signers, require_signature: false, allow_unsigned: false, policy: Policy::default() };
    assert_eq!(code(open(&forged, &o)), "UNSIGNED");
    o.allow_unsigned = true;
    assert!(open(&forged, &o).unwrap().signer.is_none());
    let real = seal(b"hi", &SealOptions { context: "uv-mail/body", recipients: &[bob.public_key.clone()], signer: Some(&alice) }).unwrap();
    o.allow_unsigned = false;
    assert_eq!(open(&real, &o).unwrap().signer.unwrap().kid, alice.public_key.kid);
}

#[test]
fn context_cap_and_reserved_contexts() {
    let k = generate_kem_key();
    let s = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let ok = "a".repeat(245);
    let env = seal(b"x", &SealOptions { context: &ok, recipients: &[k.public_key.clone()], signer: Some(&s) }).unwrap();
    let signers = [s.public_key.clone()];
    let o = OpenOptions { allow_v1: true, context: &ok, keys: &[&k], signers: &signers, require_signature: true, allow_unsigned: false, policy: Policy::default() };
    assert_eq!(&open(&env, &o).unwrap().plaintext[..], b"x");
    assert_eq!(code(seal(b"x", &SealOptions { context: &"a".repeat(246), recipients: &[k.public_key.clone()], signer: None })), "ENCODE");
    assert_eq!(code(sign(&s, "uvpq-rotation", b"x")), "CONTEXT");
    assert_eq!(code(sign(&s, "uvpq-seal/uv-mail/body", b"x")), "CONTEXT");
    let sig = sign(&s, "app/ctx", b"m").unwrap();
    assert!(verify(&s.public_key, "app/ctx", b"m", &sig, &Policy::default()).unwrap());
    assert_eq!(code(verify(&s.public_key, "uvpq-rotation", b"m", &sig, &Policy::default())), "CONTEXT");
}

#[test]
fn argon2_range_and_rotation_validation() {
    let k = generate_kem_key();
    for p in [
        Argon2Params { memory_kib: 8, passes: 1, parallelism: 1 },
        Argon2Params { memory_kib: 2 * 1024 * 1024, passes: 3, parallelism: 1 },
        Argon2Params { memory_kib: 64 * 1024, passes: 11, parallelism: 1 },
        Argon2Params { memory_kib: 64 * 1024, passes: 3, parallelism: 9 },
    ] {
        assert_eq!(code(protect_secret_key(&k, &Protector::Passphrase("pw", p), "")), "POLICY");
    }
    let auth = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let (a, b) = (generate_kem_key(), generate_kem_key());
    let args = |issued: u64, not_after: u64| RotationArgs { authority: &auth, old_key: &a.public_key, new_key: &b.public_key, new_secret: None, issued_at_ms: issued, old_key_not_after_ms: not_after, reason: 1 };
    assert_eq!(code(issue_rotation(&args(10, 5))), "ENCODE");
    let stmt = issue_rotation(&args(10, 20)).unwrap();
    assert_eq!(verify_rotation(&stmt, &auth.public_key, &Policy::default()).unwrap().new_key.kid, b.public_key.kid);
    let mut t = stmt.clone();
    t[6..8].copy_from_slice(&SIG_MLDSA87_ED25519.to_be_bytes());
    assert_eq!(code(verify_rotation(&t, &auth.public_key, &Policy::default())), "DECODE");
}

// ---- F-01: envelope v2 key commitment (SPEC §6.1) ----

fn load(name: &str) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{}/../../vectors/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()).unwrap()
}

/// Cross-implementation fixture made by a malicious sender (ts/tools/gen-keycommit-vectors.ts):
/// v1 opens to two different plaintexts (legacy weakness, documented); v2 refuses the uncommitted recipient.
#[test]
fn f01_keycommit_vectors_v1_equivocates_v2_refuses() {
    let v = load("uvpq-keycommit-vectors.json");
    let keys = load("uvpq-v1-vectors.json");
    let p = Policy::default();
    let key = |n: &str| objects::decode_secret_key(&hex::decode(keys["keys"][n]["secret_object"].as_str().unwrap()).unwrap(), KIND::KEM_SECRET_KEY, &p).unwrap();
    let (mut n, mut v1_pts, mut v2_refused) = (0, Vec::new(), 0);
    for c in v["cases"].as_array().unwrap() {
        let obj = hex::decode(c["object"].as_str().unwrap()).unwrap();
        let mut pts = Vec::new();
        for o in c["opens"].as_array().unwrap() {
            let k = key(o["key"].as_str().unwrap());
            let ks = [&k];
            let oo = OpenOptions { allow_v1: true, context: c["context"].as_str().unwrap(), keys: &ks, signers: &[], require_signature: false, allow_unsigned: true, policy: p.clone() };
            match o.get("plaintext") {
                Some(pt) => {
                    let r = open(&obj, &oo).unwrap();
                    assert_eq!(hex::encode(&*r.plaintext), pt.as_str().unwrap(), "{}", c["name"]);
                    pts.push(r.plaintext.to_vec());
                }
                None => {
                    assert_eq!(code(open(&obj, &oo)), o["error"].as_str().unwrap(), "{}", c["name"]);
                    let carol = generate_kem_key();
                    assert_eq!(code(rewrap(&obj, &[&k], &[carol.public_key.clone()], &[], &p)), "AUTH", "rewrap refuses the uncommitted DEK");
                    v2_refused += 1;
                }
            }
            n += 1;
        }
        if obj[4] == ENVELOPE_V1 {
            assert_eq!(pts.len(), 2);
            assert_ne!(pts[0], pts[1], "v1 equivocation reproduced");
            v1_pts.push(pts);
        }
    }
    assert!(n >= 6 && !v1_pts.is_empty() && v2_refused >= 2);
}

#[test]
fn envelope_v2_default_v1_legacy_and_commitment_binding() {
    let a = generate_kem_key();
    let s = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let rec = [a.public_key.clone()];
    let v2 = seal(b"x", &SealOptions { context: "c", recipients: &rec, signer: None }).unwrap();
    #[allow(deprecated)]
    let v1 = seal_v1(b"x", &SealOptions { context: "c", recipients: &rec, signer: None }).unwrap();
    assert_eq!((v2[4], v1[4]), (ENVELOPE_V2, ENVELOPE_V1));
    assert_eq!(v2.len() - v1.len(), 32, "v2 overhead = one 32-byte commitment");
    let p = Policy::default();
    assert_eq!((envelope_version(&v2, &p).unwrap(), envelope_version(&v1, &p).unwrap()), (2, 1));
    let o = OpenOptions { allow_v1: true, context: "c", keys: &[&a], signers: &[], require_signature: false, allow_unsigned: true, policy: p.clone() };
    assert_eq!(open(&v2, &o).unwrap().version, 2);
    assert_eq!(open(&v1, &o).unwrap().version, 1);
    // unknown version, downgrade v2 -> v1 and upgrade v1 -> v2 of the header byte all fail closed
    let mut t = v2.clone();
    t[4] = 3;
    assert_eq!(code(open(&t, &o)), "VERSION");
    t[4] = 1;
    assert!(open(&t, &o).is_err());
    let mut u = v1.clone();
    u[4] = 2;
    assert!(open(&u, &o).is_err());
    // rewrap keeps the version
    let b = generate_kem_key();
    assert_eq!(rewrap(&v1, &[&a], &[b.public_key.clone()], &[], &p).unwrap()[4], 1);
    assert_eq!(rewrap(&v2, &[&a], &[b.public_key.clone()], &[], &p).unwrap()[4], 2);
    // the commitment is in the core: changing it breaks every stanza (signed and unsigned)
    let signers = [s.public_key.clone()];
    for signer in [None, Some(&s)] {
        let env = seal(b"same for everyone", &SealOptions { context: "uv-mail/body", recipients: &rec, signer }).unwrap();
        let at = 8 + 2 + 1 + "uv-mail/body".len() + 32;
        for off in [at, at + 31] {
            let mut t = env.clone();
            t[off] ^= 1;
            let o = OpenOptions { allow_v1: true, context: "uv-mail/body", keys: &[&a], signers: &signers, require_signature: signer.is_some(), allow_unsigned: true, policy: p.clone() };
            assert_eq!(code(open(&t, &o)), "NO_KEY");
        }
    }
}

// Research round 2026-12-08 (R-01): verify-after-sign fault countermeasure (SPEC §5.2.1).
#[test]
fn r01_verify_after_sign_refuses_mismatched_secret() {
    for suite in [SIG_MLDSA65_ED25519, SIG_MLDSA87_ED25519] {
        let sk = generate_sig_key(suite).unwrap();
        let s = sign(&sk, "r01", b"m").unwrap();
        assert!(verify(&sk.public_key, "r01", b"m", &s, &Policy::default()).unwrap());
        for at in [0usize, sk.key.len() - 1] {
            let mut k = sk.key.to_vec();
            k[at] ^= 1; // ML-DSA seed / Ed25519 seed: signs validly, but for another key
            let bad = SecretKey { kind: sk.kind, suite: sk.suite, key: zeroize::Zeroizing::new(k), public_key: sk.public_key.clone() };
            assert_eq!(code(sign(&bad, "r01", b"m")), "BACKEND");
        }
    }
}

#[test]
#[allow(deprecated)]
fn v1_refused_unless_explicitly_allowed() {
    // Red team U1 (2026-12-16): v1 is not key-committing and the sender picks the version.
    let a = generate_kem_key();
    let rec = [a.public_key.clone()];
    let v1 = seal_v1(b"x", &SealOptions { context: "c", recipients: &rec, signer: None }).unwrap();
    let mut o = OpenOptions { allow_v1: false, context: "c", keys: &[&a], signers: &[], require_signature: false, allow_unsigned: true, policy: Policy::default() };
    assert_eq!(code(open(&v1, &o)), "VERSION");
    o.allow_v1 = true;
    assert_eq!(open(&v1, &o).unwrap().version, ENVELOPE_V1);
    let v2 = seal(b"x", &SealOptions { context: "c", recipients: &rec, signer: None }).unwrap();
    o.allow_v1 = false;
    assert_eq!(open(&v2, &o).unwrap().version, ENVELOPE_V2);
}
