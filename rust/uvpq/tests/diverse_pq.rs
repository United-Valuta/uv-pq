// KEM suite 0x0004 FRODO1344-MLKEM1024-P384 (SPEC §3.2): a second PQ anchor from different mathematics.
// Opt-in (Profile::DiversePq, Policy::diverse_pq()); hybrid 0x0001/0x0002 stay the defaults.
use uvpq::frodo1344_mlkem1024_p384 as frodo;
use uvpq::primitives::sha3_256;
use uvpq::*;

fn code<T>(r: Result<T, Error>) -> &'static str {
    match r {
        Ok(_) => "NO_ERROR",
        Err(e) => e.code(),
    }
}

fn hex(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn open_opts<'a>(context: &'a str, keys: &'a [&'a SecretKey], signers: &'a [PublicKey], policy: Policy) -> OpenOptions<'a> {
    OpenOptions { allow_v1: true, context, keys, signers, require_signature: !signers.is_empty(), allow_unsigned: false, policy }
}

/// The FrodoKEM component reproduces the FrodoKEM team's official known answer (KAT 0 of
/// PQCkemKAT_43088_shake.rsp) through the same key-generation-from-randomness path the suite uses.
#[test]
fn frodo_component_matches_the_official_kat() {
    let p = format!("{}/../../vectors/frodokem1344shake-kat0.json", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let (pk, sk, ct, ss_enc, ss_dec) = frodo::frodo_component_kat(&hex(&v["keygen_randomness"]), &hex(&v["encaps_randomness"])).unwrap();
    assert_eq!((pk.len(), sk.len(), ct.len()), (21_520, 43_088, 21_696));
    assert_eq!(sha3_256(&[&pk]).to_vec(), hex(&v["pk_sha3_256"]), "pk");
    assert_eq!(sha3_256(&[&sk]).to_vec(), hex(&v["sk_sha3_256"]), "sk");
    assert_eq!(sha3_256(&[&ct]).to_vec(), hex(&v["ct_sha3_256"]), "ct");
    assert_eq!(ss_enc, hex(&v["ss"]), "encapsulated shared secret");
    assert_eq!(ss_dec, hex(&v["ss"]), "decapsulated shared secret");
}

#[test]
fn diverse_suite_is_opt_in() {
    assert!(!Policy::default().kem.contains(&KEM_FRODO1344_MLKEM1024_P384));
    assert_eq!(Policy::diverse_pq().kem, vec![KEM_FRODO1344_MLKEM1024_P384]);
    assert_eq!(Policy::diverse_pq().sig, vec![SIG_MLDSA87_ED25519, SIG_SLHDSA256S_ED25519]);
    assert!(Policy::cat5().kem.contains(&KEM_FRODO1344_MLKEM1024_P384), "all components are category 5");
    assert!(!Policy::cnsa2().kem.contains(&KEM_FRODO1344_MLKEM1024_P384), "FrodoKEM is not a CNSA 2.0 algorithm");
    assert_eq!(Profile::DiversePq.kem_suite(), KEM_FRODO1344_MLKEM1024_P384);
    assert_eq!(Profile::DiversePq.root_sig_suite(), SIG_SLHDSA256S_ED25519, "roots on hash-based signatures");
    assert_eq!(generate_kem_key().suite, KEM_XWING, "default KEM unchanged");
}

#[test]
fn diverse_seal_open_policy_and_wrong_key() {
    let r = generate_kem_key_for(Profile::DiversePq);
    assert_eq!(r.suite, KEM_FRODO1344_MLKEM1024_P384);
    assert_eq!((r.key.len(), r.public_key.key.len()), (32, frodo::PUBLIC_KEY_BYTES));
    let s = generate_sig_key_for(Profile::DiversePq, true);
    assert_eq!(s.suite, SIG_SLHDSA256S_ED25519);
    let env = seal(b"archive", &SealOptions { context: "uv-diverse/archive", recipients: &[r.public_key.clone()], signer: Some(&s) }).unwrap();
    let keys = [&r];
    let signers = [s.public_key.clone()];
    let got = open(&env, &open_opts("uv-diverse/archive", &keys, &signers, Policy::diverse_pq())).unwrap();
    assert_eq!(&got.plaintext[..], b"archive");
    assert_eq!(&open(&env, &open_opts("uv-diverse/archive", &keys, &signers, Policy::cat5())).unwrap().plaintext[..], b"archive");
    assert_eq!(code(open(&env, &open_opts("uv-diverse/archive", &keys, &signers, Policy::default()))), "POLICY");
    let other = generate_kem_key_suite(KEM_FRODO1344_MLKEM1024_P384).unwrap();
    let wrong = [&other];
    assert!(open(&env, &open_opts("uv-diverse/archive", &wrong, &signers, Policy::diverse_pq())).is_err());
    // The secret key object round-trips (32-byte seed) and re-derives the same 23 KB public key.
    let enc = encode_secret_key(&r);
    let back = decode_secret_key(&enc, KIND::KEM_SECRET_KEY, &Policy::diverse_pq()).unwrap();
    assert_eq!(back.public_key.key, r.public_key.key);
}

#[test]
fn diverse_envelope_tamper_is_refused() {
    let r = generate_kem_key_suite(KEM_FRODO1344_MLKEM1024_P384).unwrap();
    let env = seal(b"x", &SealOptions { context: "uv-diverse/t", recipients: &[r.public_key.clone()], signer: None }).unwrap();
    let keys = [&r];
    let o = OpenOptions { allow_v1: true, context: "uv-diverse/t", keys: &keys, signers: &[], require_signature: false, allow_unsigned: true, policy: Policy::diverse_pq() };
    assert!(open(&env, &o).is_ok());
    // Any single changed byte anywhere (header, the FrodoKEM / ML-KEM / P-384 ciphertext parts, wrapped key,
    // payload) is refused: a FrodoKEM or ML-KEM change gives a different key (implicit rejection), the rest fails
    // decoding or authentication.
    for pos in (0..env.len()).step_by(997).chain([env.len() - 1]) {
        let mut bad = env.clone();
        bad[pos] ^= 1;
        assert!(open(&bad, &o).is_err(), "byte {pos} of {}", env.len());
    }
}

/// Pre-audit 2026-12-29: the streaming reader used to refuse every 0x0004 stanza (kemCt 23 361 > 4096) with DECODE,
/// while the in-memory `open` reads it. Now both openers read it, and under the default policy both say POLICY.
#[test]
fn diverse_stream_round_trip_and_same_code_as_open() {
    let r = generate_kem_key_suite(KEM_FRODO1344_MLKEM1024_P384).unwrap();
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let so = SealOptions { context: "uv-diverse/archive", recipients: &[r.public_key.clone()], signer: None };
    let mut env = Vec::new();
    seal_stream(&data[..], &mut env, &so).unwrap();
    let keys = [&r];
    let uo = |pol: Policy| OpenOptions { allow_v1: false, context: "uv-diverse/archive", keys: &keys, signers: &[], require_signature: false, allow_unsigned: true, policy: pol };
    let mut out = Vec::new();
    open_stream(&env[..], &mut out, &uo(Policy::diverse_pq())).unwrap();
    assert_eq!(out, data);
    assert_eq!(&open(&env, &uo(Policy::diverse_pq())).unwrap().plaintext[..], &data[..]);
    let mut sink = Vec::new();
    assert_eq!(code(open_stream(&env[..], &mut sink, &uo(Policy::default()))), "POLICY");
    assert_eq!(code(open(&env, &uo(Policy::default()))), "POLICY");
}
