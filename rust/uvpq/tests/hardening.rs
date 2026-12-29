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

// T-HEDGE-1, Rust counterpart of ts/test/sidechannel.test.ts (2026/1344, 2026/2567, arXiv 2612.08803).
// Signing must be hedged: repeated signatures of one message under one key differ in the PQ part. Built-in negative
// control: the Ed25519 half of a hybrid signature IS deterministic (RFC 8032), so the same check must see it repeat.
#[test]
fn t_hedge_1_repeated_signatures_differ_in_the_pq_part() {
    use std::collections::HashSet;
    for (suite, n) in [(SIG_MLDSA65_ED25519, 16), (SIG_MLDSA87_ED25519, 16), (SIG_MLDSA87, 16), (SIG_SLHDSA128S_ED25519, 3)] {
        let p = uvpq::suites::sig_params(suite).unwrap();
        let (sk, _pk) = uvpq::sig::generate(suite).unwrap();
        let sigs: Vec<Vec<u8>> = (0..n).map(|_| uvpq::sig::sign(suite, &sk, b"thedge", b"m").unwrap()).collect();
        let pq: HashSet<&[u8]> = sigs.iter().map(|s| &s[..p.pq_signature_bytes]).collect();
        assert_eq!(pq.len(), n, "suite {suite:#06x}: {} repeated PQ signatures", n - pq.len());
        if p.ed25519 {
            let ed: HashSet<&[u8]> = sigs.iter().map(|s| &s[p.pq_signature_bytes..]).collect();
            assert_eq!(ed.len(), 1, "control: the deterministic Ed25519 half must be seen as repeated");
        }
    }
    // Composite ML-DSA-65 + Ed25519 (draft-ietf-lamps-pq-composite-sigs), same rule.
    let (csk, _) = uvpq::composite::generate();
    let cs: HashSet<Vec<u8>> = (0..16).map(|_| uvpq::composite::sign(&csk, b"m", b"thedge").unwrap()[..3309].to_vec()).collect();
    assert_eq!(cs.len(), 16, "composite: repeated PQ signatures");
}

// T-VAS-SLH, Rust counterpart (SLasH-DSA, arXiv 2509.13048). verify-after-sign releases no SLH-DSA signature made
// with a flipped SK.seed, PK.seed or PK.root; a flipped SK.prf only changes the randomiser and stays valid (harmless,
// FIPS 205 section 9.2), asserted so the behaviour is known. Pure ML-DSA-87 (0x0105) is covered too.
#[test]
fn t_vas_slh_verify_after_sign_refuses_faulty_slh_and_pure_mldsa() {
    for (suite, parts) in [(SIG_SLHDSA128S_ED25519, &["SK.seed", "PK.seed", "PK.root"][..]), (SIG_SLHDSA256S_ED25519, &["SK.seed"][..])] {
        let p = uvpq::suites::sig_params(suite).unwrap();
        let n = p.pq_secret_bytes / 4;
        let at = |part: &str| match part { "SK.seed" => 0, "SK.prf" => n, "PK.seed" => 2 * n, _ => 3 * n };
        let sk = generate_sig_key(suite).unwrap();
        for part in parts {
            let mut k = sk.key.to_vec();
            k[at(part) + n - 1] ^= 1;
            let bad = SecretKey { kind: sk.kind, suite, key: zeroize::Zeroizing::new(k), public_key: sk.public_key.clone() };
            assert_eq!(code(sign(&bad, "tvas", b"m")), "BACKEND", "{suite:#06x} {part}");
        }
        if suite == SIG_SLHDSA128S_ED25519 {
            let mut k = sk.key.to_vec();
            k[at("SK.prf")] ^= 1;
            let prf = SecretKey { kind: sk.kind, suite, key: zeroize::Zeroizing::new(k), public_key: sk.public_key.clone() };
            let s = sign(&prf, "tvas", b"m").expect("SK.prf flip: still a valid signature");
            assert!(verify(&sk.public_key, "tvas", b"m", &s, &Policy::default()).unwrap());
        }
    }
    let md = generate_sig_key(SIG_MLDSA87).unwrap();
    let mut k = md.key.to_vec();
    k[0] ^= 1;
    let bad = SecretKey { kind: md.kind, suite: SIG_MLDSA87, key: zeroize::Zeroizing::new(k), public_key: md.public_key.clone() };
    assert_eq!(code(sign(&bad, "tvas", b"m")), "BACKEND");
}

// ---- pre-audit 2026-12-29: a stanza injected under the NEW kid must not make rewrap skip the new recipient ----

fn find(h: &[u8], n: &[u8]) -> usize {
    h.windows(n.len()).position(|w| w == n).expect("kid present")
}

#[test]
fn preaudit_rewrap_injected_stanza_under_new_kid() {
    let p = Policy::default();
    let (old, new) = (generate_kem_key(), generate_kem_key());
    let env = seal(b"precious backup", &SealOptions { context: "uv-backup/archive", recipients: &[old.public_key.clone()], signer: None }).unwrap();
    // A well-formed stanza for the NEW kid that wraps an unrelated DEK: cut it out of another envelope.
    let other = seal(b"junk", &SealOptions { context: "uv-backup/archive", recipients: &[new.public_key.clone()], signer: None }).unwrap();
    let s0 = find(&other, &new.public_key.kid) - 2;
    let ct_len = u32::from_be_bytes(other[s0 + 18..s0 + 22].try_into().unwrap()) as usize;
    let w0 = s0 + 22 + ct_len;
    let w_len = u32::from_be_bytes(other[w0..w0 + 4].try_into().unwrap()) as usize;
    let junk = &other[s0..w0 + 4 + w_len];
    // Insert it before the genuine stanza and bump the recipient count.
    let k0 = find(&env, &old.public_key.kid) - 2;
    let mut t = env[..k0].to_vec();
    t.extend_from_slice(junk);
    t.extend_from_slice(&env[k0..]);
    let c = u16::from_be_bytes(t[k0 - 2..k0].try_into().unwrap()) + 1;
    t[k0 - 2..k0].copy_from_slice(&c.to_be_bytes());
    let ks = [&old];
    let opened = open(&t, &OpenOptions { allow_v1: false, context: "uv-backup/archive", keys: &ks, signers: &[], require_signature: false, allow_unsigned: true, policy: p.clone() }).unwrap();
    assert_eq!(&opened.plaintext[..], b"precious backup", "the injected stanza does not block opening");
    let moved = rewrap(&t, &[&old], &[new.public_key.clone(), new.public_key.clone()], &[old.public_key.kid], &p).unwrap();
    let kn = [&new];
    let got = open(&moved, &OpenOptions { allow_v1: false, context: "uv-backup/archive", keys: &kn, signers: &[], require_signature: false, allow_unsigned: true, policy: p }).unwrap();
    assert_eq!(&got.plaintext[..], b"precious backup", "rewrap wrapped the real DEK for the new key");
}

/// Pre-audit 2026-12-29 (C-F4), Rust side: decapsulations per open are capped at MAX_DECAP_ATTEMPTS. Stanzas cut from
/// another envelope sealed to the same key (same suite and kid, unrelated DEK) are inserted before the genuine one.
#[test]
fn preaudit_decapsulations_per_open_are_capped() {
    let p = Policy::default();
    let k = generate_kem_key();
    let env = seal(b"x", &SealOptions { context: "uv-backup/archive", recipients: &[k.public_key.clone()], signer: None }).unwrap();
    let other = seal(b"junk", &SealOptions { context: "uv-backup/archive", recipients: &[k.public_key.clone()], signer: None }).unwrap();
    let s0 = find(&other, &k.public_key.kid) - 2;
    let ct_len = u32::from_be_bytes(other[s0 + 18..s0 + 22].try_into().unwrap()) as usize;
    let w0 = s0 + 22 + ct_len;
    let w_len = u32::from_be_bytes(other[w0..w0 + 4].try_into().unwrap()) as usize;
    let junk = other[s0..w0 + 4 + w_len].to_vec();
    let pad = |n: usize| -> Vec<u8> {
        let k0 = find(&env, &k.public_key.kid) - 2;
        let mut t = env[..k0].to_vec();
        for _ in 0..n {
            t.extend_from_slice(&junk);
        }
        t.extend_from_slice(&env[k0..]);
        let c = u16::from_be_bytes(t[k0 - 2..k0].try_into().unwrap()) + n as u16;
        t[k0 - 2..k0].copy_from_slice(&c.to_be_bytes());
        t
    };
    let ks = [&k];
    let o = |t: &[u8]| open(t, &OpenOptions { allow_v1: false, context: "uv-backup/archive", keys: &ks, signers: &[], require_signature: false, allow_unsigned: true, policy: p.clone() });
    // 7 injected + the genuine stanza = 8 attempts: still opens
    assert_eq!(&o(&pad(uvpq::envelope::MAX_DECAP_ATTEMPTS - 1)).unwrap().plaintext[..], b"x");
    // one more and the genuine stanza is never reached
    assert!(matches!(o(&pad(uvpq::envelope::MAX_DECAP_ATTEMPTS)), Err(uvpq::Error::Auth)));
}
