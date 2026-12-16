//! Rust core against the shared vectors in uv-pq/vectors/ (produced by the TS reference and liboqs).

use serde_json::Value;
use uvpq::suites::Policy;
use uvpq::{kem, mlkem1024_p384, objects, open, recipients, rewrap, sig, OpenOptions, KIND};

fn load(name: &str) -> Value {
    let p = format!("{}/../../vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn xwing_draft11_vector() {
    let v = load("xwing-draft11-vector1.json");
    let sk = hx(&v["sk"]);
    assert_eq!(sk, hx(&v["seed"]));
    assert_eq!(kem::public_key(&sk).unwrap(), hx(&v["pk"]));
    let eseed: [u8; 64] = hx(&v["eseed"]).try_into().unwrap();
    let (ss, ct) = kem::encapsulate_derand(&hx(&v["pk"]), &eseed).unwrap();
    assert_eq!(ct, hx(&v["ct"]));
    assert_eq!(ss.to_vec(), hx(&v["ss"]));
    assert_eq!(kem::decapsulate(&ct, &sk).unwrap().to_vec(), hx(&v["ss"]));
}

/// draft-ietf-hpke-pq-05 Appendix A, KEM layer only: HPKE KEM 0x0051 = UV-PQ 0x0002 (MLKEM1024-P384),
/// HPKE KEM 0x647a = UV-PQ 0x0001 (X-Wing). skRm is the 32-byte seed.
#[test]
fn hpke_pq_05_kem_vectors() {
    let v = load("hpke-pq-05-kem-vectors.json");
    let vs = v["vectors"].as_array().unwrap();
    assert_eq!(vs.len(), 3);
    for (i, c) in vs.iter().enumerate() {
        let suite = c["uvpq_kem_suite"].as_u64().unwrap() as u16;
        let seed = hx(&c["seed"]);
        assert_eq!(uvpq::kem_suite::public_key(suite, &seed).unwrap(), hx(&c["public_key"]), "pk #{i}");
        assert_eq!(uvpq::kem_suite::decapsulate(suite, &hx(&c["ciphertext"]), &seed).unwrap().to_vec(), hx(&c["shared_secret"]), "ss #{i}");
    }
}

/// draft-irtf-cfrg-concrete-hybrid-kems-04 Appendix B.3 (MLKEM1024-P384): all vectors, byte-exact,
/// including deterministic encapsulation (randomness = ML-KEM m || P-384 RandomScalar seed).
#[test]
fn mlkem1024_p384_draft04_vectors() {
    let v = load("mlkem1024-p384-draft04-vectors.json");
    let vs = v["vectors"].as_array().unwrap();
    assert_eq!(vs.len(), 10);
    for (i, c) in vs.iter().enumerate() {
        let seed = hx(&c["seed"]);
        assert_eq!(hx(&c["decapsulation_key"]), seed, "dk is the seed #{i}");
        let pk = mlkem1024_p384::public_key(&seed).unwrap();
        assert_eq!(pk.len(), 1665);
        assert_eq!(pk, hx(&c["encapsulation_key"]), "ek #{i}");
        let rnd: [u8; 80] = hx(&c["randomness"]).try_into().unwrap();
        let (ss, ct) = mlkem1024_p384::encapsulate_derand(&pk, &rnd).unwrap();
        assert_eq!(ct, hx(&c["ciphertext"]), "ct #{i}");
        assert_eq!(ss.to_vec(), hx(&c["shared_secret"]), "ss #{i}");
        assert_eq!(mlkem1024_p384::decapsulate(&ct, &seed).unwrap().to_vec(), hx(&c["shared_secret"]), "decaps #{i}");
    }
}

#[test]
fn mlkem1024_p384_roundtrip_and_rejections() {
    let (sk, pk) = mlkem1024_p384::generate();
    let (ss, ct) = mlkem1024_p384::encapsulate(&pk).unwrap();
    assert_eq!(ct.len(), 1665);
    assert_eq!(*mlkem1024_p384::decapsulate(&ct, &sk[..]).unwrap(), *ss);
    let mut bad = ct.clone();
    bad[10] ^= 1; // ML-KEM part: implicit rejection
    assert_ne!(*mlkem1024_p384::decapsulate(&bad, &sk[..]).unwrap(), *ss);
    let mut off_curve = ct.clone();
    off_curve[1664] ^= 1; // P-384 point off the curve: explicit rejection
    assert_eq!(mlkem1024_p384::decapsulate(&off_curve, &sk[..]).err().unwrap().code(), "KEM");
    let mut hybrid_form = ct.clone();
    hybrid_form[1568] = 0x06;
    assert_eq!(mlkem1024_p384::decapsulate(&hybrid_form, &sk[..]).err().unwrap().code(), "KEM");
    assert_eq!(mlkem1024_p384::decapsulate(&ct[1..], &sk[..]).err().unwrap().code(), "KEM");
    let mut bad_pk = pk.clone();
    bad_pk[1664] ^= 1;
    assert_eq!(mlkem1024_p384::encapsulate(&bad_pk).err().unwrap().code(), "KEY");
    // P-384 RandomScalar rejection (seed half >= n) is an error, never a silent reduction.
    let mut rnd = [0u8; 80];
    rnd[32..].fill(0xff);
    assert_eq!(mlkem1024_p384::encapsulate_derand(&pk, &rnd).err().unwrap().code(), "KEY");
}

#[test]
fn profiles_and_suite_0002_objects() {
    use uvpq::{Profile, KEM_MLKEM1024_P384};
    assert_eq!((Profile::LongLived.kem_suite(), Profile::LongLived.sig_suite(), Profile::LongLived.root_sig_suite()), (0x0002, 0x0102, 0x0104));
    assert_eq!((Profile::Interactive.kem_suite(), Profile::Interactive.sig_suite()), (0x0001, 0x0101));
    assert_eq!(objects::generate_kem_key().suite, uvpq::KEM_XWING, "default suite unchanged");
    let lk = uvpq::generate_kem_key_for(Profile::LongLived);
    assert_eq!(lk.suite, KEM_MLKEM1024_P384);
    assert_eq!(uvpq::generate_kem_key_for(Profile::Interactive).suite, uvpq::KEM_XWING);
    assert_eq!(uvpq::generate_sig_key_for(Profile::LongLived, false).suite, uvpq::SIG_MLDSA87_ED25519);
    let p = Policy::default();
    let pub_obj = objects::encode_public_key(&lk.public_key);
    assert_eq!(objects::decode_public_key(&pub_obj, KIND::KEM_PUBLIC_KEY, &p).unwrap().kid, lk.public_key.kid);
    let back = objects::decode_secret_key(&objects::encode_secret_key(&lk), KIND::KEM_SECRET_KEY, &p).unwrap();
    assert_eq!(back.public_key.key, lk.public_key.key);
    let only_xwing = Policy { kem: vec![uvpq::KEM_XWING], ..Policy::default() };
    assert_eq!(objects::decode_public_key(&pub_obj, KIND::KEM_PUBLIC_KEY, &only_xwing).err().unwrap().code(), "POLICY");
    assert_eq!(objects::generate_kem_key_suite(0x00ff).err().unwrap().code(), "SUITE");
    let xk = objects::generate_kem_key();
    let env = uvpq::seal(b"backup", &uvpq::SealOptions { context: "uv-backup/archive", recipients: &[lk.public_key.clone(), xk.public_key.clone()], signer: None }).unwrap();
    assert_eq!(recipients(&env, &p).unwrap().iter().map(|r| r.0).collect::<Vec<_>>(), vec![0x0002, 0x0001]);
    for k in [&lk, &xk] {
        let keys = [k];
        let o = OpenOptions { allow_v1: true, context: "uv-backup/archive", keys: &keys, signers: &[], require_signature: false, allow_unsigned: true, policy: p.clone() };
        assert_eq!(&open(&env, &o).unwrap().plaintext[..], b"backup");
    }
    let keys = [&xk];
    let o = OpenOptions { allow_v1: true, context: "uv-backup/archive", keys: &keys, signers: &[], require_signature: false, allow_unsigned: true, policy: only_xwing };
    assert_eq!(open(&env, &o).err().unwrap().code(), "POLICY");
}

macro_rules! mlkem_case {
    ($p:ty, $c:expr) => {{
        use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, Seed, B32};
        let mut seed = Seed::default();
        seed.copy_from_slice(&hx(&$c["dz"]));
        let dk = DecapsulationKey::<$p>::from_seed(seed);
        let pk = dk.encapsulation_key().to_bytes().to_vec();
        assert_eq!(pk, hx(&$c["pk"]));
        let ek = EncapsulationKey::<$p>::new(pk.as_slice().try_into().unwrap()).unwrap();
        let mut m = B32::default();
        m.copy_from_slice(&hx(&$c["m"]));
        let (ct, ss) = ek.encapsulate_deterministic(&m);
        assert_eq!(ct.to_vec(), hx(&$c["ct"]));
        assert_eq!(ss.to_vec(), hx(&$c["ss"]));
        assert_eq!(dk.decapsulate_slice(&ct).unwrap().to_vec(), hx(&$c["ss"]));
    }};
}

/// Same liboqs case on the SHIPPING path (libcrux through uvpq::mlkem_backend, since 2026-12-11).
macro_rules! mlkem_shipping_case {
    ($w:ident, $c:expr) => {{
        let seed: [u8; 64] = hx(&$c["dz"]).try_into().unwrap();
        let dk = uvpq::mlkem_backend::$w::from_seed(&seed);
        assert_eq!(dk.public_key()[..], hx(&$c["pk"])[..], "shipping ML-KEM keygen");
        let m: [u8; 32] = hx(&$c["m"]).try_into().unwrap();
        let (ct, ss) = uvpq::mlkem_backend::$w::encapsulate(&hx(&$c["pk"]), &m).unwrap();
        assert_eq!(ct, hx(&$c["ct"]), "shipping ML-KEM encaps");
        assert_eq!(ss.to_vec(), hx(&$c["ss"]));
        assert_eq!(uvpq::mlkem_backend::$w::decapsulate(&dk, &ct).unwrap().to_vec(), hx(&$c["ss"]), "shipping ML-KEM decaps");
    }};
}

fn mldsa_case<P: ml_dsa::MlDsaParams>(c: &Value) {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, Signature, VerifyingKey};
    let xi = ml_dsa::B32::try_from(hx(&c["xi"]).as_slice()).unwrap();
    let pk = ExpandedSigningKey::<P>::from_seed(&xi).verifying_key().encode().to_vec();
    assert_eq!(pk, hx(&c["pk"]), "ML-DSA keygen from xi");
    let vk = VerifyingKey::<P>::decode(&EncodedVerifyingKey::<P>::try_from(pk.as_slice()).unwrap());
    let s = Signature::<P>::decode(&EncodedSignature::<P>::try_from(hx(&c["sig"]).as_slice()).unwrap()).unwrap();
    assert!(vk.verify_with_context(&hx(&c["msg"]), &hx(&c["ctx"]), &s), "liboqs ML-DSA signature");
    assert!(!vk.verify_with_context(&hx(&c["msg"]), b"other", &s));
    // shipping path (libcrux through uvpq::mldsa_backend)
    use uvpq::mldsa_backend::Level;
    let xi: [u8; 32] = hx(&c["xi"]).try_into().unwrap();
    let ship = |pk_of: fn(&[u8; 32]) -> Vec<u8>, verify: fn(&[u8], &[u8], &[u8], &[u8]) -> bool| {
        assert_eq!(pk_of(&xi), hx(&c["pk"]), "shipping ML-DSA keygen from xi");
        assert!(verify(&hx(&c["pk"]), &hx(&c["msg"]), &hx(&c["ctx"]), &hx(&c["sig"])), "shipping ML-DSA verifies liboqs signature");
        assert!(!verify(&hx(&c["pk"]), &hx(&c["msg"]), b"other", &hx(&c["sig"])));
    };
    match hx(&c["pk"]).len() {
        1952 => ship(uvpq::mldsa_backend::MlDsa65::public_from_seed, uvpq::mldsa_backend::MlDsa65::verify),
        2592 => ship(uvpq::mldsa_backend::MlDsa87::public_from_seed, uvpq::mldsa_backend::MlDsa87::verify),
        n => panic!("unexpected ML-DSA public key length {n}"),
    }
}

#[test]
fn liboqs_crosscheck() {
    let v = load("liboqs-0.16.0-crosscheck.json");
    let mut n = 0;
    for c in v["kem"].as_array().unwrap() {
        match c["alg"].as_str().unwrap() {
            "ml_kem_768" => {
                mlkem_case!(ml_kem::MlKem768, c);
                mlkem_shipping_case!(l768, c);
            }
            "ml_kem_1024" => {
                mlkem_case!(ml_kem::MlKem1024, c);
                mlkem_shipping_case!(l1024, c);
            }
            a => panic!("unknown {a}"),
        }
        n += 1;
    }
    for c in v["sig"].as_array().unwrap() {
        match c["alg"].as_str().unwrap() {
            "ml_dsa_65" => mldsa_case::<ml_dsa::MlDsa65>(c),
            "ml_dsa_87" => mldsa_case::<ml_dsa::MlDsa87>(c),
            "slh_dsa_pure_sha2_128s" => {
                use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};
                let sk = SigningKey::<Sha2_128s>::try_from(hx(&c["sk"]).as_slice()).unwrap();
                let vk: &VerifyingKey<Sha2_128s> = sk.as_ref();
                assert_eq!(vk.to_bytes().to_vec(), hx(&c["pk"]));
                let s = Signature::<Sha2_128s>::try_from(hx(&c["sig"]).as_slice()).unwrap();
                assert!(vk.try_verify_with_context(&hx(&c["msg"]), &hx(&c["ctx"]), &s).is_ok(), "liboqs SLH-DSA signature");
            }
            a => panic!("unknown {a}"),
        }
        n += 1;
    }
    assert_eq!(n, 20);
}

/// FrodoKEM-1344-SHAKE (salted ISO variant) against liboqs 0.16.0, bit for bit: liboqs drew kr for key generation
/// and mu || salt for encapsulation from a fixed RNG (crosscheck/liboqs_crosscheck.py). The list is optional: a
/// vector file generated before 2026-12-10 has none, and then this test checks nothing (it prints the count).
#[test]
fn liboqs_frodokem_crosscheck() {
    let v = load("liboqs-0.16.0-crosscheck.json");
    let cases = v.get("frodo_kem").and_then(|c| c.as_array()).cloned().unwrap_or_default();
    for c in &cases {
        assert_eq!(c["alg"].as_str().unwrap(), "frodokem_1344_shake");
        let (pk, sk, ct, ss, ss2) = uvpq::frodo1344_mlkem1024_p384::frodo_component_kat(&hx(&c["kr"]), &hx(&c["mu_salt"])).unwrap();
        assert_eq!(pk, hx(&c["pk"]), "FrodoKEM pk");
        assert_eq!(sk, hx(&c["sk"]), "FrodoKEM sk");
        assert_eq!(ct.len(), 21696, "salted ISO ciphertext length");
        assert_eq!(ct, hx(&c["ct"]), "FrodoKEM ct");
        assert_eq!(ss, hx(&c["ss"]), "FrodoKEM ss (encaps)");
        assert_eq!(ss2, ss, "FrodoKEM ss (decaps)");
    }
    println!("liboqs FrodoKEM-1344-SHAKE cases: {}", cases.len());
}

struct Keys {
    v: Value,
}
impl Keys {
    fn secret(&self, name: &str, kind: u8) -> objects::SecretKey {
        let k = &self.v["keys"][name];
        let sk = objects::decode_secret_key(&hx(&k["secret_object"]), kind, &Policy::default()).unwrap();
        assert_eq!(objects::encode_public_key(&sk.public_key), hx(&k["public_object"]), "{name} public rebuilds");
        assert_eq!(sk.public_key.kid.to_vec(), hx(&k["kid"]));
        sk
    }
    fn public(&self, name: &str, kind: u8) -> objects::PublicKey {
        let pk = objects::decode_public_key(&hx(&self.v["keys"][name]["public_object"]), kind, &Policy::default()).unwrap();
        assert_eq!(objects::encode_public_key(&pk), hx(&self.v["keys"][name]["public_object"]));
        pk
    }
}

#[test]
fn uvpq_v1_signatures() {
    let k = Keys { v: load("uvpq-v1-vectors.json") };
    let sigs = k.v["signatures"].as_array().unwrap().clone();
    for s in &sigs {
        let name = s["signer"].as_str().unwrap();
        k.secret(name, KIND::SIG_SECRET_KEY);
        let pk = k.public(name, KIND::SIG_PUBLIC_KEY);
        let ctx = s.get("verify_context").and_then(Value::as_str).unwrap_or(s["context"].as_str().unwrap());
        let ok = objects::verify(&pk, ctx, &hx(&s["message"]), &hx(&s["object"]), &Policy::default()).unwrap();
        assert_eq!(ok, s["expect"].as_bool().unwrap(), "{name}");
    }
}

#[test]
fn uvpq_v1_envelopes() {
    let k = Keys { v: load("uvpq-v1-vectors.json") };
    let alice = k.secret("alice_kem", KIND::KEM_SECRET_KEY);
    let bob = k.secret("bob_kem", KIND::KEM_SECRET_KEY);
    let carol = k.secret("carol_kem", KIND::KEM_SECRET_KEY);
    assert_eq!(carol.suite, uvpq::KEM_MLKEM1024_P384);
    let signers = vec![k.public("signer_mldsa65_ed25519", KIND::SIG_PUBLIC_KEY)];
    let envs = k.v["envelopes"].as_array().unwrap().clone();
    assert!(envs.len() >= 12, "6 v1 + 6 v2 envelopes");
    for e in &envs {
        let key = match e["open_with"].as_str().unwrap() {
            "alice_kem" => &alice,
            "bob_kem" => &bob,
            "carol_kem" => &carol,
            other => panic!("unknown key {other}"),
        };
        let obj = hx(&e["object"]);
        let ctx = e["context"].as_str().unwrap();
        let keys = [key];
        let mut o = OpenOptions { allow_v1: true, context: ctx, keys: &keys, signers: &signers, require_signature: e.get("signer").is_some(), allow_unsigned: true, policy: Policy::default() };
        let r = open(&obj, &o).unwrap();
        assert_eq!(*r.plaintext, hx(&e["plaintext"]), "{}", e["name"]);
        let want_version = if e["name"].as_str().unwrap().starts_with("v2-") { uvpq::ENVELOPE_V2 } else { uvpq::ENVELOPE_V1 };
        assert_eq!((r.version, obj[4]), (want_version, want_version), "{}: envelope version", e["name"]);
        assert_eq!(r.signer.is_some(), e.get("signer").is_some());
        o.context = "uv-test/wrong";
        assert_eq!(open(&obj, &o).err().unwrap().code(), "CONTEXT");
        // a tampered byte anywhere must fail closed
        let mut bad = obj.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        o.context = ctx;
        assert!(open(&bad, &o).is_err());
        // rewrap to the other key keeps the payload bytes and opens for the new recipient only
        let other = if std::ptr::eq(key, &alice) { &bob } else { &alice };
        let old_kids: Vec<[u8; 16]> = recipients(&obj, &Policy::default()).unwrap().iter().map(|r| r.1).collect();
        let re = rewrap(&obj, &[key], &[other.public_key.clone()], &old_kids, &Policy::default()).unwrap();
        // smallest payload (empty plaintext) is u32 len + 16-byte tag = 20 bytes
        assert!(re.ends_with(&obj[obj.len() - 20..]), "{}: payload changed by rewrap", e["name"]);
        let ko = [other];
        let r2 = open(&re, &OpenOptions { keys: &ko, ..o.clone() }).unwrap();
        assert_eq!(*r2.plaintext, hx(&e["plaintext"]));
        assert_eq!(open(&re, &OpenOptions { keys: &[key], ..o.clone() }).err().unwrap().code(), "NO_KEY");
    }
}

#[test]
fn sig_suites_roundtrip_and_negatives() {
    for suite in [uvpq::SIG_MLDSA65_ED25519, uvpq::SIG_MLDSA87_ED25519, uvpq::SIG_SLHDSA128S_ED25519, uvpq::SIG_SLHDSA256S_ED25519] {
        let sk = objects::generate_sig_key(suite).unwrap();
        let s = objects::sign(&sk, "uv-test/rt", b"hello").unwrap();
        let p = Policy::default();
        assert!(objects::verify(&sk.public_key, "uv-test/rt", b"hello", &s, &p).unwrap());
        assert!(!objects::verify(&sk.public_key, "uv-test/rt", b"hellp", &s, &p).unwrap());
        assert!(!objects::verify(&sk.public_key, "uv-test/x", b"hello", &s, &p).unwrap());
        // flipping a byte in the PQ part and in the Ed25519 part must each fail (both are required)
        for off in [s.len() - 70, s.len() - 1] {
            let mut b = s.clone();
            b[off] ^= 0x80;
            assert!(!objects::verify(&sk.public_key, "uv-test/rt", b"hello", &b, &p).unwrap());
        }
        let raw = sig::sign(suite, &sk.key, b"c", b"m").unwrap();
        assert!(sig::verify(suite, &sk.public_key.key, b"c", b"m", &raw));
    }
}
