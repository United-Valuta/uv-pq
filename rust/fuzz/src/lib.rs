//! Shared fixtures for the fuzz targets: keys rebuilt from the UV-PQ v1 vectors (no secrets of
//! value; these are public test keys).
use std::sync::OnceLock;

use serde_json::Value;
use uvpq::suites::Policy;
use uvpq::{objects, KIND};

pub struct Fixtures {
    pub policy: Policy,
    pub kem_keys: Vec<objects::SecretKey>,
    pub sig_secret: objects::SecretKey,
    pub sig_publics: Vec<objects::PublicKey>,
}

pub fn fixtures() -> &'static Fixtures {
    static F: OnceLock<Fixtures> = OnceLock::new();
    F.get_or_init(|| {
        let v: Value = serde_json::from_str(include_str!("../../../vectors/uvpq-v1-vectors.json")).unwrap();
        let policy = Policy::default();
        let sk = |n: &str, k| objects::decode_secret_key(&hex::decode(v["keys"][n]["secret_object"].as_str().unwrap()).unwrap(), k, &policy).unwrap();
        let kem_keys = ["alice_kem", "bob_kem", "carol_kem"].iter().map(|n| sk(n, KIND::KEM_SECRET_KEY)).collect();
        let sig_secret = sk("signer_mldsa65_ed25519", KIND::SIG_SECRET_KEY);
        let sig_publics = ["signer_mldsa65_ed25519", "signer_mldsa87_ed25519", "signer_slhdsa256s_ed25519"]
            .iter()
            .map(|n| objects::decode_public_key(&hex::decode(v["keys"][n]["public_object"].as_str().unwrap()).unwrap(), KIND::SIG_PUBLIC_KEY, &policy).unwrap())
            .collect();
        Fixtures { policy: policy.clone(), kem_keys, sig_secret, sig_publics }
    })
}
