// Research round 2026-12-08 (research/PQ_FRONTRUNNER_2026-12.md); same behaviour as ts/test/research.test.ts.
use uvpq::objects::sign;
use uvpq::*;

fn code<T>(r: Result<T, Error>) -> &'static str {
    match r {
        Ok(_) => "NO_ERROR",
        Err(e) => e.code(),
    }
}

fn kem_pub(suite: u16, key: Vec<u8>) -> PublicKey {
    PublicKey { kind: KIND::KEM_PUBLIC_KEY, suite, kid: key_id(KIND::KEM_PUBLIC_KEY, suite, &key), key }
}

// R-02: FIPS 203 §7.2 encapsulation-key modulus check on both KEM suites.
#[test]
fn r02_mlkem_modulus_check_both_suites() {
    for suite in [KEM_XWING, KEM_MLKEM1024_P384] {
        let good = generate_kem_key_suite(suite).unwrap().public_key.key.clone();
        let ok = [kem_pub(suite, good.clone())];
        assert_eq!(code(seal(b"x", &SealOptions { context: "r02", recipients: &ok, signer: None })), "NO_ERROR");
        for at in [0usize, 600] {
            let mut bad = good.clone();
            bad[at] = 0xff; // 12-bit coefficient 0xFFF = 4095 >= q = 3329
            bad[at + 1] |= 0x0f;
            let r = [kem_pub(suite, bad)];
            assert_eq!(code(seal(b"x", &SealOptions { context: "r02", recipients: &r, signer: None })), "KEY", "suite {suite} byte {at}");
        }
    }
}

// R-03: decoded signing keys re-derive their public key; pairing a secret with a foreign
// public key cannot produce a signature (verify-after-sign refuses it).
#[test]
fn r03_decoded_keys_rederive_public_key() {
    let a = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let b = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let back = decode_secret_key(&encode_secret_key(&a), KIND::SIG_SECRET_KEY, &Policy::default()).unwrap();
    assert_eq!(back.public_key.key, a.public_key.key);
    let mixed = SecretKey { kind: a.kind, suite: a.suite, key: a.key.clone(), public_key: b.public_key.clone() };
    assert_eq!(code(sign(&mixed, "r03", b"m")), "BACKEND");
}

fn load(name: &str) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{}/../../vectors/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()).unwrap()
}
fn hex(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

// R-06: RFC 10073 composite export, TS -> Rust cross-check and Rust round trip.
#[test]
fn r06_composite_rfc10073_crosscheck() {
    use uvpq::composite;
    let v = load("uvpq-composite-rfc10073-crosscheck.json");
    let m = hex(&v["m"]);
    for c in v["cases"].as_array().unwrap() {
        let (ctx, sk, pk) = (hex(&c["ctx"]), hex(&c["sk"]), hex(&c["pk"]));
        assert_eq!(composite::public_from_secret(&sk).unwrap(), pk);
        assert!(composite::verify(&pk, &m, &hex(&c["s"]), &ctx));
        assert!(!composite::verify(&pk, &m, &hex(&c["sBad"]), &ctx));
        assert!(!composite::verify(&pk, b"other", &hex(&c["s"]), &ctx));
        let s = composite::sign(&sk, &m, &ctx).unwrap();
        assert_eq!(s.len(), composite::SIGNATURE_BYTES);
        assert!(composite::verify(&pk, &m, &s, &ctx));
    }
    let (sk, pk) = composite::generate();
    assert_eq!(pk.len(), 1984);
    let s = composite::sign(&sk, b"m", b"").unwrap();
    assert!(composite::verify(&pk, b"m", &s, b""));
    assert!(!composite::verify(&pk, b"m", &s, b"x"));
    assert_eq!(code(composite::sign(&sk, b"m", &[0u8; 256])), "ENCODE");
}

// R-07: category-5 policy.
#[test]
fn r07_cat5_policy() {
    let p = Policy::cat5();
    let k5 = generate_kem_key_suite(KEM_MLKEM1024_P384).unwrap();
    let k3 = generate_kem_key_suite(KEM_XWING).unwrap();
    let s5 = generate_sig_key(SIG_MLDSA87_ED25519).unwrap();
    let s3 = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let r5 = [k5.public_key.clone()];
    let e5 = seal(b"x", &SealOptions { context: "r07", recipients: &r5, signer: Some(&s5) }).unwrap();
    let signers = [s5.public_key.clone()];
    let o = OpenOptions { allow_v1: true, context: "r07", keys: &[&k5], signers: &signers, require_signature: true, allow_unsigned: false, policy: Policy::cat5() };
    assert_eq!(&open(&e5, &o).unwrap().plaintext[..], b"x");
    let r3 = [k3.public_key.clone()];
    let e3 = seal(b"x", &SealOptions { context: "r07", recipients: &r3, signer: None }).unwrap();
    let o3 = OpenOptions { allow_v1: true, context: "r07", keys: &[&k3], signers: &[], require_signature: false, allow_unsigned: true, policy: Policy::cat5() };
    assert_eq!(code(open(&e3, &o3)), "POLICY");
    assert!(uvpq::objects::verify(&s5.public_key, "r07", b"m", &sign(&s5, "r07", b"m").unwrap(), &p).unwrap());
    assert_eq!(code(uvpq::objects::verify(&s3.public_key, "r07", b"m", &sign(&s3, "r07", b"m").unwrap(), &p)), "POLICY");
}
