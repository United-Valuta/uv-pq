// Pure PQ suites (SPEC §3.2, CNSA 2.0 end state): KEM 0x0003 ML-KEM-1024, SIG 0x0105 ML-DSA-87.
// Same behaviour as ts/test/pure-pq.test.ts; hybrid stays the default.
use uvpq::objects::{parse_signature, sign, verify};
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
fn pure_suites_are_opt_in() {
    let d = Policy::default();
    assert!(!d.kem.contains(&KEM_MLKEM1024));
    assert!(!d.sig.contains(&SIG_MLDSA87));
    assert_eq!(Policy::cnsa2().kem, vec![KEM_MLKEM1024]);
    assert_eq!(Policy::cnsa2().sig, vec![SIG_MLDSA87]);
    assert_eq!(Profile::PurePq.kem_suite(), KEM_MLKEM1024);
    assert_eq!(Profile::PurePq.sig_suite(), SIG_MLDSA87);
    assert_eq!(generate_kem_key().suite, KEM_XWING, "default KEM unchanged");
}

#[test]
fn pure_mldsa87_sign_verify_and_policy() {
    let k = generate_sig_key(SIG_MLDSA87).unwrap();
    assert_eq!(k.public_key.key.len(), 2592);
    assert_eq!(k.key.len(), 32);
    let s = sign(&k, "uv-pure/sig", b"m").unwrap();
    assert_eq!(parse_signature(&s, &Policy::cnsa2()).unwrap().signature.len(), 4627, "no Ed25519 part");
    assert!(verify(&k.public_key, "uv-pure/sig", b"m", &s, &Policy::cnsa2()).unwrap());
    assert!(!verify(&k.public_key, "uv-pure/other", b"m", &s, &Policy::cnsa2()).unwrap());
    assert!(!verify(&k.public_key, "uv-pure/sig", b"n", &s, &Policy::cnsa2()).unwrap());
    assert_eq!(code(verify(&k.public_key, "uv-pure/sig", b"m", &s, &Policy::default())), "POLICY");
    let h = generate_sig_key(SIG_MLDSA87_ED25519).unwrap();
    let hs = sign(&h, "x", b"m").unwrap();
    assert_eq!(code(verify(&h.public_key, "x", b"m", &hs, &Policy::cnsa2())), "POLICY");
}

#[test]
fn pure_mlkem1024_seal_open_and_policy() {
    let k = generate_kem_key_suite(KEM_MLKEM1024).unwrap();
    assert_eq!(k.public_key.key.len(), 1568);
    let env = seal(b"pure", &SealOptions { context: "uv-pure/msg", recipients: &[k.public_key.clone()], signer: None }).unwrap();
    let keys = [&k];
    assert_eq!(&open(&env, &open_opts("uv-pure/msg", &keys, &[], Policy::cnsa2())).unwrap().plaintext[..], b"pure");
    assert_eq!(code(open(&env, &open_opts("uv-pure/msg", &keys, &[], Policy::default()))), "POLICY");
    let other = generate_kem_key_suite(KEM_MLKEM1024).unwrap();
    let ok = [&other];
    assert!(open(&env, &open_opts("uv-pure/msg", &ok, &[], Policy::cnsa2())).is_err());
}

#[test]
fn pure_profile_signed_envelope() {
    let r = generate_kem_key_for(Profile::PurePq);
    let s = generate_sig_key_for(Profile::PurePq, false);
    let env = seal(b"signed", &SealOptions { context: "uv-pure/signed", recipients: &[r.public_key.clone()], signer: Some(&s) }).unwrap();
    let keys = [&r];
    let signers = [s.public_key.clone()];
    assert_eq!(&open(&env, &open_opts("uv-pure/signed", &keys, &signers, Policy::cnsa2())).unwrap().plaintext[..], b"signed");
}

fn hex(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

// Cross-language: TypeScript (OpenSSL 3.5) made the keys, signature and envelope; Rust must agree.
#[test]
fn typescript_pure_vectors() {
    let p = format!("{}/../../vectors/uvpq-pure-pq-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let c = Policy::cnsa2();
    let kem = decode_secret_key(&hex(&v["kem_secret_object"]), KIND::KEM_SECRET_KEY, &c).unwrap();
    assert_eq!(encode_public_key(&kem.public_key), hex(&v["kem_public_object"]), "seed -> ML-KEM-1024 ek agrees with OpenSSL");
    let sig = decode_secret_key(&hex(&v["sig_secret_object"]), KIND::SIG_SECRET_KEY, &c).unwrap();
    assert_eq!(encode_public_key(&sig.public_key), hex(&v["sig_public_object"]), "xi -> ML-DSA-87 pk agrees with OpenSSL");
    let ctx = v["context"].as_str().unwrap();
    let msg = hex(&v["message"]);
    assert!(verify(&sig.public_key, ctx, &msg, &hex(&v["signature"]), &c).unwrap());
    let keys = [&kem];
    let signers = [sig.public_key.clone()];
    let o = open(&hex(&v["envelope_signed"]), &open_opts(ctx, &keys, &signers, c)).unwrap();
    assert_eq!(&o.plaintext[..], &msg[..]);
}
