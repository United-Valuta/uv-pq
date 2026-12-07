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
    let mut o = OpenOptions { context: "uv-mail/body", keys: &[&bob], signers: &signers, require_signature: false, allow_unsigned: false, policy: Policy::default() };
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
    let o = OpenOptions { context: &ok, keys: &[&k], signers: &signers, require_signature: true, allow_unsigned: false, policy: Policy::default() };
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
