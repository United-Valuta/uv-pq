//! Lab R1-2 / R2-2: k-of-n quorum over one (context, message), counting distinct signers (release::count_quorum rule).
use uvpq::objects::{sign, verify_quorum, MAX_QUORUM_SIGNATURES};
use uvpq::*;

fn code<T>(r: Result<T, Error>) -> &'static str {
    match r {
        Ok(_) => "NO_ERROR",
        Err(e) => e.code(),
    }
}

#[test]
fn r2_2_quorum_counts_distinct_listed_signers_only() {
    let p = Policy::default();
    let ks: Vec<SecretKey> = (0..4).map(|_| generate_sig_key(SIG_MLDSA65_ED25519).unwrap()).collect();
    let set: Vec<PublicKey> = ks[..3].iter().map(|k| k.public_key.clone()).collect();
    let (ctx, msg) = ("app/treasury-policy", b"policy v7".as_slice());
    let s: Vec<Vec<u8>> = ks.iter().map(|k| sign(k, ctx, msg).unwrap()).collect();
    let r = |sigs: &[&Vec<u8>], k: usize| verify_quorum(&set, k, ctx, msg, &sigs.iter().map(|v| v.as_slice()).collect::<Vec<_>>(), &p);
    assert_eq!(r(&[&s[0], &s[1]], 2).unwrap().len(), 2);
    assert_eq!(r(&[&s[0], &s[1], &s[2]], 2).unwrap().len(), 3);
    // The same signer twice counts once; an outsider does not count.
    assert_eq!(code(r(&[&s[0], &s[0]], 2)), "AUTH");
    assert_eq!(code(r(&[&s[0], &s[3]], 2)), "AUTH");
    // Another message or another context does not count; garbage is skipped, not an error.
    let other_msg = sign(&ks[1], ctx, b"policy v8").unwrap();
    let other_ctx = sign(&ks[1], "app/other", msg).unwrap();
    let junk = vec![0u8; 40];
    assert_eq!(code(r(&[&s[0], &other_msg], 2)), "AUTH");
    assert_eq!(code(r(&[&s[0], &other_ctx], 2)), "AUTH");
    assert_eq!(r(&[&junk, &s[0], &s[2]], 2).unwrap().len(), 2);
    // Parameters: k out of range, a key listed twice, too many signatures, reserved context.
    assert_eq!(code(r(&[&s[0]], 0)), "POLICY");
    assert_eq!(code(r(&[&s[0]], 4)), "POLICY");
    let dup = vec![set[0].clone(), set[0].clone()];
    assert_eq!(code(verify_quorum(&dup, 1, ctx, msg, &[s[0].as_slice()], &p)), "POLICY");
    let many: Vec<&[u8]> = (0..=MAX_QUORUM_SIGNATURES).map(|_| s[0].as_slice()).collect();
    assert_eq!(code(verify_quorum(&set, 1, ctx, msg, &many, &p)), "DECODE");
    assert_eq!(code(verify_quorum(&set, 1, "uvpq-rotation", msg, &[s[0].as_slice()], &p)), "CONTEXT");
}
