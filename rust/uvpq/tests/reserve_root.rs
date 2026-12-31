//! Reserve root suite (Lab R8 item 3, 2026-12-31): 0x0102 reserve roots in a format /2 root set. They count only
//! together with the 0x0104 quorum in the revocation of 0x0104 (activation), and alone once that revocation is
//! accepted. Same cases as ts/test/reserve-root.test.ts; vectors with pinned: 3 in tests/revocation.rs.
use std::fs;

use uvpq::objects::sign;
use uvpq::release::*;
use uvpq::{generate_sig_key, SecretKey, SIG_MLDSA65_ED25519, SIG_MLDSA87_ED25519, SIG_SLHDSA256S_ED25519};

fn rev(sequence: u64, sig: Vec<u16>) -> Vec<u8> {
    encode_revocation(&SuiteRevocation { root_set_version: 1, sequence, issued_at_ms: 1_800_000_000_000 + sequence, reason: "break".into(), kem: vec![], sig, aead: vec![] }).unwrap()
}
fn sigs(keys: &[&SecretKey], st: &[u8]) -> Vec<Vec<u8>> {
    keys.iter().map(|k| sign_revocation(k, st).unwrap()).collect()
}

#[test]
fn reserve_root_suite_activation_and_release_modes() {
    let (a, b, c) = (generate_sig_key(SIG_SLHDSA256S_ED25519).unwrap(), generate_sig_key(SIG_SLHDSA256S_ED25519).unwrap(), generate_sig_key(SIG_SLHDSA256S_ED25519).unwrap());
    let (x, y, z) = (generate_sig_key(RESERVE_ROOT_SUITE).unwrap(), generate_sig_key(RESERVE_ROOT_SUITE).unwrap(), generate_sig_key(RESERVE_ROOT_SUITE).unwrap());
    assert_eq!(RESERVE_ROOT_SUITE, SIG_MLDSA87_ED25519);
    let primary = [a.public_key.clone(), b.public_key.clone(), c.public_key.clone()];
    let reserve = [x.public_key.clone(), y.public_key.clone(), z.public_key.clone()];
    let set_r = encode_root_set_reserve(1, 2, &primary, 2, &reserve).unwrap();
    let plain = encode_root_set(1, 2, &primary).unwrap();
    assert!(set_r.starts_with(format!("{{\"format\":\"{ROOTSET_FORMAT_RESERVE}\"").as_bytes()));
    assert!(plain.starts_with(b"{\"format\":\"uv-release-rootset/1\""));
    let parsed = parse_root_set(&set_r).unwrap();
    assert_eq!((parsed.reserve_k, parsed.reserve_roots.len()), (2, 3));
    assert_eq!(encode_set(&parsed).unwrap(), set_r);
    assert!(encode_root_set_reserve(1, 2, &primary, 4, &reserve).is_err(), "reserveK > n");
    assert!(encode_root_set_reserve(1, 2, &primary[..2], 1, &primary[2..]).is_err(), "reserve root must be 0x0102");

    // Activation: revoking 0x0104 needs both quorums; the reserve alone cannot act before it.
    let base = encode_revocation(&SuiteRevocation { root_set_version: 1, sequence: 1, issued_at_ms: 1_800_000_000_000, reason: "baseline".into(), kem: vec![], sig: vec![], aead: vec![] }).unwrap();
    let s0 = RevocationState { sequence: 1, statement: Some(base.clone()) };
    let act = rev(2, vec![SIG_SLHDSA256S_ED25519]);
    let e = verify_revocation(&set_r, &act, &sigs(&[&a, &b], &act), &s0).unwrap_err();
    assert_eq!(e.exit, Exit::Quorum, "{}", e.message);
    assert!(e.message.contains("needs both quorums"), "{}", e.message);
    assert_eq!(verify_revocation(&set_r, &act, &sigs(&[&x, &y], &act), &s0).unwrap_err().exit, Exit::Quorum);
    let r1 = rev(2, vec![SIG_MLDSA65_ED25519]);
    assert_eq!(verify_revocation(&set_r, &r1, &sigs(&[&x, &y], &r1), &s0).unwrap_err().exit, Exit::Quorum, "reserve alone before activation");
    assert!(verify_revocation(&set_r, &act, &sigs(&[&a, &b, &x, &y], &act), &s0).is_ok());
    assert!(verify_revocation(&plain, &act, &sigs(&[&a, &b], &act), &s0).is_ok(), "no reserve: 0x0104 quorum as before");
    let s1 = RevocationState { sequence: 2, statement: Some(act.clone()) };
    let next = rev(3, vec![SIG_MLDSA65_ED25519, SIG_SLHDSA256S_ED25519]);
    assert_eq!(verify_revocation(&set_r, &next, &sigs(&[&a, &c], &next), &s1).unwrap_err().exit, Exit::Quorum, "0x0104 roots no longer count");
    assert!(verify_revocation(&set_r, &next, &sigs(&[&y, &z], &next), &s1).is_ok(), "reserve alone after activation");
    let both = rev(3, vec![SIG_MLDSA87_ED25519, SIG_SLHDSA256S_ED25519]);
    assert!(matches!(root_mode(Some(&parse_revocation(&both).unwrap())), Err(e) if e.message.contains("both revoked")));

    // Releases.
    let base_dir = std::env::temp_dir().join(format!("uvpq-reserve-root-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base_dir);
    let dir = base_dir.join("dist");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("app.bin"), vec![3u8; 1000]).unwrap();
    let (size, sha256, sha3_512) = hash_file(&dir.join("app.bin")).unwrap();
    let release = generate_sig_key(SIG_MLDSA87_ED25519).unwrap();
    let cert_by = |key: &SecretKey, roots: &[&SecretKey], at: u64| {
        let st = encode_key_statement(&key.public_key, None, at, "scheduled").unwrap();
        encode_bundle(&Bundle { kind: BUNDLE_RELEASE_KEY, pop: sign(key, POP_CONTEXT, &st).unwrap(), signatures: roots.iter().map(|r| sign(r, KEY_CONTEXT, &st).unwrap()).collect(), statement: st })
    };
    let cert_p = cert_by(&release, &[&a, &b], 1_800_000_000_000);
    let cert_r = cert_by(&release, &[&x, &y], 1_800_000_000_001);
    let mut seq = 0u64;
    let mut run = |cert: &[u8], key: &SecretKey, revocation: &[u8], set: &[u8], updates: &[&[u8]]| {
        seq += 1;
        let m = canonical_manifest(&Manifest {
            product: "uv-lab".into(), version: format!("1.0.{seq}"), channel: "lab".into(),
            files: vec![ManifestFile { path: "app.bin".into(), size, sha256: sha256.clone(), sha3_512: sha3_512.clone() }],
            created_at: "2027-01-01T00:00:00.000Z".into(), sequence: seq,
        }).unwrap();
        let s = sign(key, MANIFEST_CONTEXT, &m).unwrap();
        let state = RevocationState { sequence: parse_revocation(revocation).unwrap().sequence, statement: Some(revocation.to_vec()) };
        verify_release(&VerifyArgs {
            root_set: set, root_updates: updates, cert, manifest: &m, signature: &s, dir: &dir, state_path: &base_dir.join(format!("s{seq}.json")),
            product: "uv-lab", channel: "lab", max_age_days: None, min_quorum: None, now_ms: Some(iso_ms("2027-01-02T00:00:00.000Z").unwrap()), revocation: &state,
        })
    };
    assert_eq!(run(&cert_p, &release, &base, &set_r, &[]).exit, Exit::Ok, "primary mode: 0x0104 roots");
    assert_eq!(run(&cert_r, &release, &base, &set_r, &[]).exit, Exit::Quorum, "primary mode: reserve alone does not count");
    assert_eq!(run(&cert_r, &release, &act, &set_r, &[]).exit, Exit::Ok, "reserve mode: reserve roots certify");
    assert_eq!(run(&cert_p, &release, &act, &set_r, &[]).exit, Exit::Quorum, "reserve mode: 0x0104 roots no longer count");
    let v = run(&cert_r, &release, &act, &plain, &[]);
    assert_eq!(v.exit, Exit::Chain);
    assert!(v.message.contains("root suite 0x0104 is revoked"), "{}", v.message);
    let v = run(&cert_r, &release, &both, &set_r, &[]);
    assert_eq!(v.exit, Exit::Chain);
    assert!(v.message.contains("both revoked"), "{}", v.message);
    let cert_x = cert_by(&x, &[&x, &y], 1_800_000_000_002);
    let v = run(&cert_x, &x, &act, &set_r, &[]);
    assert_eq!(v.exit, Exit::Chain);
    assert!(v.message.contains("a root key cannot be the release key"), "{}", v.message);
    // Root-set updates in reserve mode are signed by the reserve roots of the current set.
    let set_r2 = encode_root_set_reserve(2, 2, &primary, 2, &reserve).unwrap();
    let upd = |signers: &[&SecretKey]| encode_bundle(&Bundle { kind: BUNDLE_ROOT_SET, statement: set_r2.clone(), pop: vec![], signatures: signers.iter().map(|r| sign(r, ROOTSET_CONTEXT, &set_r2).unwrap()).collect() });
    let (u_res, u_pri) = (upd(&[&y, &z]), upd(&[&a, &b]));
    assert_eq!(run(&cert_r, &release, &act, &set_r, &[&u_res]).exit, Exit::Ok, "reserve mode: update by reserve roots");
    assert_eq!(run(&cert_r, &release, &act, &set_r, &[&u_pri]).exit, Exit::Quorum, "reserve mode: update by 0x0104 roots");
    let _ = fs::remove_dir_all(&base_dir);
}
