//! Key-rotation statements (SPEC §7.2, uvpq::verify_rotation). Must never panic.
//! 1. Arbitrary bytes verified under each v1 signer as the authority.
//! 2. Input = u64 issued_at_ms || u64 old_key_not_after_ms || reason byte || selector || tail. A rotation of KEM
//!    keys (no proof) or of signing keys (with the new key's proof of possession) is issued by the fixture
//!    authority: it is issued iff reason is 1..=3 and the times are ordered; an issued statement must verify to
//!    exactly its fields under the authority, must NOT verify under another authority, and must stop verifying
//!    after a one-bit change at a tail-chosen position.
#![no_main]
use libfuzzer_sys::fuzz_target;
use uvpq::{issue_rotation, verify_rotation, RotationArgs};

fuzz_target!(|data: &[u8]| {
    let f = uvpq_fuzz::fixtures();
    for a in &f.sig_publics {
        let _ = verify_rotation(data, a, &f.policy);
    }
    if data.len() < 18 {
        return;
    }
    let issued = u64::from_be_bytes(data[..8].try_into().unwrap());
    let not_after = u64::from_be_bytes(data[8..16].try_into().unwrap());
    let reason = data[16] % 5;
    let sel = data[17] as usize;
    let tail = &data[18..];
    let authority = &f.sig_secret;
    let n = f.kem_keys.len();
    let (old, new, new_secret) = if sel & 1 == 0 {
        (&f.kem_keys[(sel / 2) % n].public_key, &f.kem_keys[(sel / 2 + 1) % n].public_key, None)
    } else {
        (&f.sig_publics[1], &f.sig_secret.public_key, Some(&f.sig_secret))
    };
    let args = RotationArgs { authority, old_key: old, new_key: new, new_secret, issued_at_ms: issued, old_key_not_after_ms: not_after, reason };
    let issued_ok = (1..=3).contains(&reason) && not_after >= issued;
    let stmt = match issue_rotation(&args) {
        Ok(s) => s,
        Err(_) => {
            assert!(!issued_ok, "a well-formed rotation was not issued");
            return;
        }
    };
    assert!(issued_ok, "a malformed rotation was issued");
    let r = verify_rotation(&stmt, &authority.public_key, &f.policy).expect("a fresh rotation must verify");
    assert_eq!(&r.old_key, old);
    assert_eq!(&r.new_key, new);
    assert_eq!((r.issued_at_ms, r.old_key_not_after_ms, r.reason, r.authority_kid), (issued, not_after, reason, authority.public_key.kid));
    assert!(verify_rotation(&stmt, &f.sig_publics[1], &f.policy).is_err(), "rotation verified under another authority");
    if let Some(&b) = tail.first() {
        let mut bad = stmt.clone();
        let at = (b as usize * 257 + tail.get(1).copied().unwrap_or(0) as usize) % bad.len();
        bad[at] ^= 1 << (tail.get(2).copied().unwrap_or(0) % 8);
        assert!(verify_rotation(&bad, &authority.public_key, &f.policy).is_err(), "modified rotation statement still verifies (byte {at})");
    }
});
