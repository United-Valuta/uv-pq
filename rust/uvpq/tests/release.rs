// Release verification (src/release.rs) end to end with generated keys: k-of-n root quorum, root-set change,
// manifest signature, file hashes, anti-rollback state. Same cases as ts/test/release-sign.test.ts; the CI job
// `release` additionally checks verdict equality against the TS tool on TS-made fixtures.
// One test function: SLH-DSA-256s signing is slow, so the keys and root signatures are made once.
use std::fs;
use std::path::{Path, PathBuf};

use uvpq::objects::sign;
use uvpq::release::*;
use uvpq::{generate_sig_key, SecretKey, SIG_MLDSA87_ED25519, SIG_SLHDSA256S_ED25519};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("uvpq-release-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn manifest_for(dir: &Path, files: &[&str], product: &str, sequence: u64, created_at: &str) -> Vec<u8> {
    let files = files
        .iter()
        .map(|p| {
            let (size, sha256, sha3_512) = hash_file(&dir.join(p)).unwrap();
            ManifestFile { path: p.to_string(), size, sha256, sha3_512 }
        })
        .collect();
    let m = Manifest { product: product.into(), version: format!("1.{sequence}.0"), channel: "stable".into(), files, created_at: created_at.into(), sequence };
    canonical_manifest(&m).unwrap()
}

#[test]
fn quorum_chain_files_and_state() {
    let [a, b, c, d]: [SecretKey; 4] = std::array::from_fn(|_| generate_sig_key(SIG_SLHDSA256S_ED25519).unwrap());
    let release = generate_sig_key(SIG_MLDSA87_ED25519).unwrap();
    let set1 = encode_root_set(1, 2, &[a.public_key.clone(), b.public_key.clone(), c.public_key.clone()]).unwrap();
    let statement = encode_key_statement(&release.public_key, None, 1_800_000_000_000, "scheduled").unwrap();
    let pop = sign(&release, POP_CONTEXT, &statement).unwrap();
    let [sa, sb, sd] = [&a, &b, &d].map(|k| sign(k, KEY_CONTEXT, &statement).unwrap());
    let cert = |sigs: &[&Vec<u8>]| {
        encode_bundle(&Bundle { kind: BUNDLE_RELEASE_KEY, statement: statement.clone(), pop: pop.clone(), signatures: sigs.iter().map(|s| (*s).clone()).collect() })
    };

    let dir = tmp("dist");
    fs::create_dir_all(dir.join("docs")).unwrap();
    fs::write(dir.join("app.bin"), vec![7u8; 100_000]).unwrap();
    fs::write(dir.join("docs").join("a.txt"), b"hello").unwrap();
    let names = ["app.bin", "docs/a.txt"];
    let created = "2027-01-01T00:00:00.000Z";
    let now = iso_ms("2027-01-02T00:00:00.000Z").unwrap();
    let m1 = manifest_for(&dir, &names, "uv-browser", 1, created);
    let s1 = sign(&release, MANIFEST_CONTEXT, &m1).unwrap();
    let states = tmp("state");
    let mut n = 0;
    let mut fresh = || {
        n += 1;
        states.join(format!("s{n}.json"))
    };

    // Lab R8-13: a verifier holds a signed revocation state before it verifies anything; before any revocation that
    // is a "baseline" statement listing no suites (the installer ships the current one).
    let baseline_bytes = encode_revocation(&SuiteRevocation {
        root_set_version: 1, sequence: 1, issued_at_ms: 1_800_000_000_000, reason: "baseline".into(), kem: vec![], sig: vec![], aead: vec![],
    })
    .unwrap();
    let baseline = RevocationState { sequence: 1, statement: Some(baseline_bytes) };
    let run = |set: &[u8], updates: &[&[u8]], cert: &[u8], manifest: &[u8], sig: &[u8], state: &Path, product: &str, max_age: Option<f64>, now_ms: i64| {
        verify_release(&VerifyArgs {
            root_set: set,
            root_updates: updates,
            cert,
            manifest,
            signature: sig,
            dir: &dir,
            state_path: state,
            product,
            channel: "stable",
            max_age_days: max_age,
            min_quorum: None,
            now_ms: Some(now_ms),
            revocation: &baseline,
        })
    };
    let cert_ab = cert(&[&sa, &sb]);
    let ok = |cert: &[u8], state: &Path| run(&set1, &[], cert, &m1, &s1, state, "uv-browser", None, now).exit;

    // 2 of 3 accepted; state written exactly as the TS tool writes it
    let st = fresh();
    let v = run(&set1, &[], &cert_ab, &m1, &s1, &st, "uv-browser", Some(30.0), now);
    assert_eq!(v.exit, Exit::Ok, "{}", v.message);
    let text = fs::read_to_string(&st).unwrap();
    let parsed = parse_state(&text).unwrap();
    assert_eq!((parsed.root_set_version, parsed.cert_issued_at_ms.as_str()), (1, "1800000000000"));
    assert_eq!(parsed.channels[0].0, "uv-browser/stable");
    assert_eq!(parsed.channels[0].1.manifest_sha256, sha256_hex(&m1));
    assert_eq!(text, encode_state(&parsed));
    assert_eq!(ok(&cert_ab, &st), Exit::NotNewer);

    // Lab R8-1: an accepted suite revocation is honoured. Revoking the release suite (0x0102) or the root suite
    // (0x0104) refuses every release; revoking another suite changes nothing; an inconsistent state is refused.
    let rev = |sig: Vec<u16>| {
        encode_revocation(&SuiteRevocation {
            root_set_version: 1, sequence: 3, issued_at_ms: 1_800_000_000_000, reason: "drill".into(), kem: vec![], sig, aead: vec![],
        })
        .unwrap()
    };
    let with_rev = |state: &RevocationState, path: &Path| {
        verify_release(&VerifyArgs {
            root_set: &set1, root_updates: &[], cert: &cert_ab, manifest: &m1, signature: &s1, dir: &dir, state_path: path,
            product: "uv-browser", channel: "stable", max_age_days: None, min_quorum: None, now_ms: Some(now), revocation: state,
        })
    };
    let accepted = |b: Vec<u8>| RevocationState { sequence: 3, statement: Some(b) };
    let v = with_rev(&accepted(rev(vec![SIG_MLDSA87_ED25519])), &fresh());
    assert_eq!(v.exit, Exit::Chain, "{}", v.message);
    assert!(v.message.contains("release key suite 0x0102 is revoked"), "{}", v.message);
    // Lab R8 retest: after a revocation of 0x0102 the installed verifier still accepts the recovery update, signed by
    // a release key in the pre-installed reserve suite 0x0104 that the unrevoked roots certify.
    let reserve = generate_sig_key(RESERVE_RELEASE_SUITE).unwrap();
    let rst = encode_key_statement(&reserve.public_key, Some(&release.public_key), 1_800_000_000_001, "suite-migration").unwrap();
    let rcert = encode_bundle(&Bundle {
        kind: BUNDLE_RELEASE_KEY, pop: sign(&reserve, POP_CONTEXT, &rst).unwrap(),
        signatures: vec![sign(&a, KEY_CONTEXT, &rst).unwrap(), sign(&b, KEY_CONTEXT, &rst).unwrap()], statement: rst,
    });
    let rsig = sign(&reserve, MANIFEST_CONTEXT, &m1).unwrap();
    let ctr = std::cell::Cell::new(0u32);
    let with = |cert: &[u8], sig: &[u8], state: &RevocationState| verify_release(&VerifyArgs {
        root_set: &set1, root_updates: &[], cert, manifest: &m1, signature: sig, dir: &dir,
        state_path: &{ ctr.set(ctr.get() + 1); states.join(format!("reserve{}.json", ctr.get())) },
        product: "uv-browser", channel: "stable", max_age_days: None, min_quorum: None, now_ms: Some(now), revocation: state,
    });
    let v = with(&rcert, &rsig, &accepted(rev(vec![SIG_MLDSA87_ED25519])));
    assert_eq!(v.exit, Exit::Ok, "reserve recovery: {}", v.message);
    assert_eq!(with(&rcert, &rsig, &baseline).exit, Exit::Ok, "reserve also valid without a revocation");
    // A 0x0102-signed manifest under the reserve cert is refused (signature from another key).
    assert_eq!(with(&rcert, &s1, &accepted(rev(vec![SIG_MLDSA87_ED25519]))).exit, Exit::Signature);
    // A root key certified as release key is refused.
    let ast = encode_key_statement(&a.public_key, None, 1_800_000_000_002, "scheduled").unwrap();
    let acert = encode_bundle(&Bundle {
        kind: BUNDLE_RELEASE_KEY, pop: sign(&a, POP_CONTEXT, &ast).unwrap(),
        signatures: vec![sign(&a, KEY_CONTEXT, &ast).unwrap(), sign(&b, KEY_CONTEXT, &ast).unwrap()], statement: ast,
    });
    let v = with(&acert, &sign(&a, MANIFEST_CONTEXT, &m1).unwrap(), &baseline);
    assert_eq!(v.exit, Exit::Chain, "{}", v.message);
    assert!(v.message.contains("a root key cannot be the release key"), "{}", v.message);
    // Revoking both release suites (0x0104 is also the root suite) refuses everything.
    assert_eq!(with(&rcert, &rsig, &accepted(rev(vec![SIG_MLDSA87_ED25519, SIG_SLHDSA256S_ED25519]))).exit, Exit::Chain);
    let v = with_rev(&accepted(rev(vec![SIG_SLHDSA256S_ED25519])), &fresh());
    assert_eq!(v.exit, Exit::Chain, "{}", v.message);
    assert!(v.message.contains("root suite 0x0104 is revoked"), "{}", v.message);
    assert_eq!(with_rev(&accepted(rev(vec![0x0101])), &fresh()).exit, Exit::Ok);
    assert_eq!(with_rev(&RevocationState { sequence: 3, statement: None }, &fresh()).exit, Exit::Chain);
    // Lab R8-13: an empty state (fresh install that never accepted a statement) refuses every release.
    let v = with_rev(&RevocationState::default(), &fresh());
    assert_eq!(v.exit, Exit::Chain, "{}", v.message);
    assert!(v.message.contains("no revocation state"), "{}", v.message);
    assert_eq!(with_rev(&RevocationState { sequence: 2, statement: Some(rev(vec![0x0101])) }, &fresh()).exit, Exit::Chain);
    assert_eq!(with_rev(&RevocationState { sequence: 3, statement: Some(b"{}".to_vec()) }, &fresh()).exit, Exit::Chain);

    // quorum: 1 of 3, duplicate, unknown root, none
    assert_eq!(ok(&cert(&[&sa]), &fresh()), Exit::Quorum);
    assert_eq!(ok(&cert(&[&sa, &sa]), &fresh()), Exit::Quorum);
    assert_eq!(ok(&cert(&[&sa, &sa, &sa]), &fresh()), Exit::Quorum);
    assert_eq!(ok(&cert(&[&sa, &sd]), &fresh()), Exit::Quorum);
    assert_eq!(ok(&cert(&[]), &fresh()), Exit::Quorum);
    let junk = b"junk".to_vec();
    assert_eq!(ok(&cert(&[&junk, &sd, &sb, &sa]), &fresh()), Exit::Ok);
    let mut flipped = sb.clone();
    let at = flipped.len() - 70;
    flipped[at] ^= 1;
    assert_eq!(ok(&cert(&[&sa, &flipped]), &fresh()), Exit::Quorum);

    // malformed chain objects: exit 3
    let no_pop = encode_bundle(&Bundle { kind: BUNDLE_RELEASE_KEY, statement: statement.clone(), pop: vec![], signatures: vec![sa.clone(), sb.clone()] });
    assert_eq!(ok(&no_pop, &fresh()), Exit::Chain);
    assert_eq!(ok(&[cert_ab.clone(), vec![0]].concat(), &fresh()), Exit::Chain);
    let pretty = String::from_utf8(set1.clone()).unwrap().replace(",\"k\"", ", \"k\"");
    assert_eq!(run(pretty.as_bytes(), &[], &cert_ab, &m1, &s1, &fresh(), "uv-browser", None, now).exit, Exit::Chain);

    // wrong root set, and the single-root LAB set
    let only_d = encode_root_set(1, 1, &[d.public_key.clone()]).unwrap();
    assert_eq!(run(&only_d, &[], &cert_ab, &m1, &s1, &fresh(), "uv-browser", None, now).exit, Exit::Quorum);
    let only_a = encode_root_set(1, 1, &[a.public_key.clone()]).unwrap();
    assert_eq!(run(&only_a, &[], &cert(&[&sa]), &m1, &s1, &fresh(), "uv-browser", None, now).exit, Exit::Ok);

    // root-set change {A,B,C} -> {B,C,D}: 1 of old refused, 2 of old accepted; B+D certifies only under set 2
    let set2 = encode_root_set(2, 2, &[b.public_key.clone(), c.public_key.clone(), d.public_key.clone()]).unwrap();
    let [ua, ub] = [&a, &b].map(|k| sign(k, ROOTSET_CONTEXT, &set2).unwrap());
    let update = |sigs: Vec<Vec<u8>>| encode_bundle(&Bundle { kind: BUNDLE_ROOT_SET, statement: set2.clone(), pop: vec![], signatures: sigs });
    let (upd1, upd12, upd_dup) = (update(vec![ua.clone()]), update(vec![ua.clone(), ub.clone()]), update(vec![ua.clone(), ua.clone()]));
    let cert_bd = cert(&[&sb, &sd]);
    assert_eq!(run(&set1, &[], &cert_bd, &m1, &s1, &fresh(), "uv-browser", None, now).exit, Exit::Quorum);
    assert_eq!(run(&set1, &[&upd1[..]], &cert_bd, &m1, &s1, &fresh(), "uv-browser", None, now).exit, Exit::Quorum);
    assert_eq!(run(&set1, &[&upd_dup[..]], &cert_bd, &m1, &s1, &fresh(), "uv-browser", None, now).exit, Exit::Quorum);
    assert_eq!(run(&set1, &[&upd12[..], &upd12[..]], &cert_bd, &m1, &s1, &fresh(), "uv-browser", None, now).exit, Exit::Chain);
    let st2 = fresh();
    let v = run(&set1, &[&upd12[..]], &cert_bd, &m1, &s1, &st2, "uv-browser", None, now);
    assert_eq!(v.exit, Exit::Ok, "{}", v.message);
    assert_eq!(parse_state(&fs::read_to_string(&st2).unwrap()).unwrap().root_set_version, 2);
    assert_eq!(run(&set1, &[&upd12[..]], &cert_ab, &m1, &s1, &fresh(), "uv-browser", None, now).exit, Exit::Quorum, "A left the set");
    let m2 = manifest_for(&dir, &names, "uv-browser", 2, created);
    let s2 = sign(&release, MANIFEST_CONTEXT, &m2).unwrap();
    assert_eq!(run(&set1, &[], &cert_ab, &m2, &s2, &st2, "uv-browser", None, now).exit, Exit::KeyRollback, "root-set rollback");

    // pre-audit 2026-12-29 (release F1): a second, different set under the SAME version 2, signed by
    // the same two old roots (equivocation), is a fork; the state pins the digest of the set it saw.
    let fork2 = encode_root_set(2, 2, &[a.public_key.clone(), b.public_key.clone(), d.public_key.clone()]).unwrap();
    let fork_upd = encode_bundle(&Bundle {
        kind: BUNDLE_ROOT_SET,
        statement: fork2.clone(),
        pop: vec![],
        signatures: vec![sign(&a, ROOTSET_CONTEXT, &fork2).unwrap(), sign(&b, ROOTSET_CONTEXT, &fork2).unwrap()],
    });
    assert_eq!(run(&set1, &[&fork_upd[..]], &cert_ab, &m2, &s2, &fresh(), "uv-browser", None, now).exit, Exit::Ok, "fork alone is well-formed");
    let seen = parse_state(&fs::read_to_string(&st2).unwrap()).unwrap();
    assert_eq!(seen.root_set_sha256.as_deref(), Some(sha256_hex(&set2).as_str()));
    let v = run(&set1, &[&fork_upd[..]], &cert_ab, &m2, &s2, &st2, "uv-browser", None, now);
    assert_eq!(v.exit, Exit::KeyRollback, "root-set fork under the same version: {}", v.message);
    // an old state file without rootSetSha256 adopts the digest on first use (as before), then pins it
    let legacy = fresh();
    fs::write(&legacy, fs::read_to_string(&st2).unwrap().replace(&format!("\n  \"rootSetSha256\": \"{}\",", sha256_hex(&set2)), "")).unwrap();
    assert!(parse_state(&fs::read_to_string(&legacy).unwrap()).unwrap().root_set_sha256.is_none());
    assert_eq!(run(&set1, &[&upd12[..]], &cert_bd, &m2, &s2, &legacy, "uv-browser", None, now).exit, Exit::Ok);
    assert_eq!(parse_state(&fs::read_to_string(&legacy).unwrap()).unwrap().root_set_sha256.as_deref(), Some(sha256_hex(&set2).as_str()));

    // manifest, files, product, freshness, sequence rules, corrupt state
    let mut tampered = m1.clone();
    let i = tampered.iter().position(|&x| x == b'1').unwrap();
    tampered[i] = b'2';
    assert_eq!(run(&set1, &[], &cert_ab, &tampered, &s1, &fresh(), "uv-browser", None, now).exit, Exit::Signature);
    let mut bad_sig = s1.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x80;
    assert_eq!(run(&set1, &[], &cert_ab, &m1, &bad_sig, &fresh(), "uv-browser", None, now).exit, Exit::Signature);
    assert_eq!(run(&set1, &[], &cert_ab, &m1, &s1, &fresh(), "uv-cli", None, now).exit, Exit::Mismatch);
    assert_eq!(run(&set1, &[], &cert_ab, &m1, &s1, &fresh(), "uv-browser", Some(0.5), now).exit, Exit::Stale);
    assert_eq!(run(&set1, &[], &cert_ab, &m1, &s1, &fresh(), "uv-browser", None, now - 3 * 86_400_000).exit, Exit::Stale);
    assert_eq!(run(&set1, &[], &cert_ab, &m1, &s1, &fresh(), "uv-browser", Some(f64::NAN), now).exit, Exit::Usage);

    let st3 = fresh();
    assert_eq!(run(&set1, &[], &cert_ab, &m2, &s2, &st3, "uv-browser", None, now).exit, Exit::Ok);
    assert_eq!(ok(&cert_ab, &st3), Exit::Rollback);
    let m2b = manifest_for(&dir, &names, "uv-browser", 2, "2027-01-01T00:00:00.001Z");
    let s2b = sign(&release, MANIFEST_CONTEXT, &m2b).unwrap();
    assert_eq!(run(&set1, &[], &cert_ab, &m2b, &s2b, &st3, "uv-browser", None, now).exit, Exit::Replay);
    fs::write(&st3, "{\"format\":\"uv-release-state/1\"").unwrap();
    assert_eq!(ok(&cert_ab, &st3), Exit::Usage);

    let st4 = fresh();
    fs::write(dir.join("docs").join("a.txt"), b"hellO").unwrap();
    assert_eq!(ok(&cert_ab, &st4), Exit::File);
    assert!(!st4.exists(), "a refused release must not advance the state");
    fs::remove_file(dir.join("app.bin")).unwrap();
    assert_eq!(ok(&cert_ab, &st4), Exit::File);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&states);
}
