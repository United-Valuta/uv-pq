// Opt-in EU strict policy (docs/EU_PROFILE.md): hybrid suites whose components ECCG ACM v3.0 lists.
// 0x0103 (SLH-DSA-128s, ACM v3 Note 53) and the standalone 0x0003/0x0105 are refused fail-closed (POLICY).
// The default policy and default key generation are unchanged.
use uvpq::objects::{sign, verify};
use uvpq::*;

fn code<T>(r: Result<T, Error>) -> &'static str {
    match r {
        Ok(_) => "NO_ERROR",
        Err(e) => e.code(),
    }
}

fn open_opts<'a>(context: &'a str, keys: &'a [&'a SecretKey], signers: &'a [PublicKey], policy: Policy) -> OpenOptions<'a> {
    OpenOptions { allow_v1: true, context, keys, signers, require_signature: !signers.is_empty(), allow_unsigned: false, policy }
}

#[test]
fn eu_strict_is_opt_in_and_default_unchanged() {
    let e = Policy::eu_strict();
    assert_eq!(e.kem, vec![KEM_XWING, KEM_MLKEM1024_P384, KEM_FRODO1344_MLKEM1024_P384]);
    assert_eq!(e.sig, vec![SIG_MLDSA65_ED25519, SIG_MLDSA87_ED25519, SIG_SLHDSA256S_ED25519]);
    assert_eq!(e.aead, vec![AEAD_AES256GCM]);
    let d = Policy::default();
    assert!(d.sig.contains(&SIG_SLHDSA128S_ED25519), "default policy still accepts 0x0103");
    assert_eq!(generate_kem_key().suite, KEM_XWING, "default KEM unchanged");
}

#[test]
fn eu_strict_refuses_every_non_agreed_suite_with_policy() {
    let e = Policy::eu_strict();
    for id in [SIG_SLHDSA128S_ED25519, SIG_MLDSA87] {
        assert_eq!(code(e.require_sig(id)), "POLICY", "sig {id:#06x}");
    }
    assert_eq!(code(e.require_kem(KEM_MLKEM1024)), "POLICY");
    // unknown ids stay SUITE, not POLICY
    assert_eq!(code(e.require_sig(0x01ff)), "SUITE");
    assert_eq!(code(e.require_kem(0x00ff)), "SUITE");
}

#[test]
fn slhdsa128s_signature_and_key_refused_under_eu_strict() {
    let k = generate_sig_key(SIG_SLHDSA128S_ED25519).unwrap();
    let s = sign(&k, "uv-eu/doc", b"m").unwrap();
    assert!(verify(&k.public_key, "uv-eu/doc", b"m", &s, &Policy::default()).unwrap(), "valid under default");
    assert_eq!(code(verify(&k.public_key, "uv-eu/doc", b"m", &s, &Policy::eu_strict())), "POLICY");
    let pk = encode_public_key(&k.public_key);
    assert_eq!(code(decode_public_key(&pk, KIND::SIG_PUBLIC_KEY, &Policy::eu_strict())), "POLICY");
    let sk = encode_secret_key(&k);
    assert_eq!(code(decode_secret_key(&sk, KIND::SIG_SECRET_KEY, &Policy::eu_strict())), "POLICY");
}

#[test]
fn envelope_signed_with_0x0103_refused_under_eu_strict() {
    let r = generate_kem_key();
    let s = generate_sig_key(SIG_SLHDSA128S_ED25519).unwrap();
    let env = seal(b"eu", &SealOptions { context: "uv-eu/msg", recipients: &[r.public_key.clone()], signer: Some(&s) }).unwrap();
    let keys = [&r];
    let signers = [s.public_key.clone()];
    assert_eq!(&open(&env, &open_opts("uv-eu/msg", &keys, &signers, Policy::default())).unwrap().plaintext[..], b"eu");
    assert_eq!(code(open(&env, &open_opts("uv-eu/msg", &keys, &signers, Policy::eu_strict()))), "POLICY");
}

#[test]
fn pure_mlkem1024_envelope_refused_under_eu_strict() {
    let k = generate_kem_key_suite(KEM_MLKEM1024).unwrap();
    let env = seal(b"pure", &SealOptions { context: "uv-eu/pure", recipients: &[k.public_key.clone()], signer: None }).unwrap();
    let keys = [&k];
    assert_eq!(code(open(&env, &open_opts("uv-eu/pure", &keys, &[], Policy::eu_strict()))), "POLICY");
}

#[test]
fn agreed_suites_work_under_eu_strict() {
    for kem in [KEM_XWING, KEM_MLKEM1024_P384] {
        let r = generate_kem_key_suite(kem).unwrap();
        for sig in [SIG_MLDSA65_ED25519, SIG_MLDSA87_ED25519, SIG_SLHDSA256S_ED25519] {
            let s = generate_sig_key(sig).unwrap();
            let env = seal(b"ok", &SealOptions { context: "uv-eu/ok", recipients: &[r.public_key.clone()], signer: Some(&s) }).unwrap();
            let keys = [&r];
            let signers = [s.public_key.clone()];
            let got = open(&env, &open_opts("uv-eu/ok", &keys, &signers, Policy::eu_strict())).unwrap();
            assert_eq!(&got.plaintext[..], b"ok", "kem {kem:#06x} sig {sig:#06x}");
        }
    }
}
