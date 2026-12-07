//! Rust core against the shared vectors in uv-pq/vectors/ (produced by the TS reference and liboqs).

use serde_json::Value;
use uvpq::suites::Policy;
use uvpq::{kem, objects, open, recipients, rewrap, sig, OpenOptions, KIND};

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

fn mldsa_case<P: ml_dsa::MlDsaParams>(c: &Value) {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, Signature, VerifyingKey};
    let xi = ml_dsa::B32::try_from(hx(&c["xi"]).as_slice()).unwrap();
    let pk = ExpandedSigningKey::<P>::from_seed(&xi).verifying_key().encode().to_vec();
    assert_eq!(pk, hx(&c["pk"]), "ML-DSA keygen from xi");
    let vk = VerifyingKey::<P>::decode(&EncodedVerifyingKey::<P>::try_from(pk.as_slice()).unwrap());
    let s = Signature::<P>::decode(&EncodedSignature::<P>::try_from(hx(&c["sig"]).as_slice()).unwrap()).unwrap();
    assert!(vk.verify_with_context(&hx(&c["msg"]), &hx(&c["ctx"]), &s), "liboqs ML-DSA signature");
    assert!(!vk.verify_with_context(&hx(&c["msg"]), b"other", &s));
}

#[test]
fn liboqs_crosscheck() {
    let v = load("liboqs-0.16.0-crosscheck.json");
    let mut n = 0;
    for c in v["kem"].as_array().unwrap() {
        match c["alg"].as_str().unwrap() {
            "ml_kem_768" => mlkem_case!(ml_kem::MlKem768, c),
            "ml_kem_1024" => mlkem_case!(ml_kem::MlKem1024, c),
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
    let signers = vec![k.public("signer_mldsa65_ed25519", KIND::SIG_PUBLIC_KEY)];
    let envs = k.v["envelopes"].as_array().unwrap().clone();
    for e in &envs {
        let key = if e["open_with"] == "alice_kem" { &alice } else { &bob };
        let obj = hx(&e["object"]);
        let ctx = e["context"].as_str().unwrap();
        let keys = [key];
        let mut o = OpenOptions { context: ctx, keys: &keys, signers: &signers, require_signature: e.get("signer").is_some(), allow_unsigned: true, policy: Policy::default() };
        let r = open(&obj, &o).unwrap();
        assert_eq!(*r.plaintext, hx(&e["plaintext"]), "{}", e["name"]);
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
