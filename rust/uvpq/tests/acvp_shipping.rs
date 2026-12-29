//! NIST ACVP vectors against the backends UV-PQ ships (2026-12-27): libcrux-ml-kem 0.0.12 for ML-KEM-768/1024 and
//! libcrux-ml-dsa 0.0.12 for ML-DSA-65/87. `examples/acvp.rs` drives the RustCrypto crates (ml-kem, ml-dsa,
//! slh-dsa); slh-dsa is also the shipping SLH-DSA backend, so SLH-DSA is covered there and not repeated here.
//!
//! The vectors are not committed (ACVP-Server has no LICENSE file; clone or download only). Run with
//!   UVPQ_ACVP_DIR=<ACVP-Server>/gen-val/json-files cargo test --release --test acvp_shipping -- --ignored
//! `--ignored` without UVPQ_ACVP_DIR fails: an absent vector set must never look like a pass.
//!
//! Driven: ML-KEM keyGen (d||z), encapsulation (ek, m), decapsulation (expanded dk, c; including the invalid
//! ciphertexts of the VAL groups), encapsulationKeyCheck; ML-DSA keyGen (seed), sigGen pure external and internal
//! (deterministic: rnd = 0^32, hedged: the vector's rnd), sigVer pure external and internal (valid and invalid).
//! Counted as skipped, with the reason: parameter sets UV-PQ does not ship (ML-KEM-512, ML-DSA-44), preHash groups
//! (HashML-DSA, not used by UV-PQ), external-mu groups (not exposed by libcrux 0.0.12), decapsulationKeyCheck
//! (no dk-only check in the libcrux 0.0.12 top-level API), deferred cases. Every test case is either checked or
//! counted in a skip bucket; the test fails if a shipped parameter set has zero checked cases.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::Value;

fn dir() -> PathBuf {
    PathBuf::from(std::env::var("UVPQ_ACVP_DIR").expect("set UVPQ_ACVP_DIR to <ACVP-Server>/gen-val/json-files"))
}

fn load(set: &str) -> Value {
    let p = dir().join(set).join("internalProjection.json");
    serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("valid hex")
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    hx(v).try_into().unwrap_or_else(|b: Vec<u8>| panic!("expected {N} bytes, got {}", b.len()))
}

#[derive(Default)]
struct Tally {
    checked: BTreeMap<String, usize>,
    skipped: BTreeMap<String, usize>,
}

impl Tally {
    fn ok(&mut self, k: &str) {
        *self.checked.entry(k.to_string()).or_default() += 1;
    }
    fn skip(&mut self, why: &str, n: usize) {
        *self.skipped.entry(why.to_string()).or_default() += n;
    }
    fn report(&self, name: &str) {
        eprintln!("[{name}] checked: {:?}", self.checked);
        eprintln!("[{name}] skipped: {:?}", self.skipped);
    }
}

macro_rules! mlkem_level {
    ($m:ident, $b:ident, $sk:expr, $pk:expr, $ct:expr) => {
        mod $m {
            use super::*;
            use libcrux_ml_kem::{$m as lc, MlKemCiphertext, MlKemPrivateKey, MlKemPublicKey};

            pub fn keygen(t: &Value) {
                let mut seed = [0u8; 64];
                seed[..32].copy_from_slice(&hx(&t["d"]));
                seed[32..].copy_from_slice(&hx(&t["z"]));
                let (sk, pk) = lc::generate_key_pair(seed).into_parts();
                assert_eq!(pk.as_slice()[..], hx(&t["ek"])[..], "tcId {} ek", t["tcId"]);
                assert_eq!(sk.as_slice()[..], hx(&t["dk"])[..], "tcId {} dk", t["tcId"]);
                // The UV-PQ wrapper over the same backend gives the same encapsulation key.
                assert_eq!(uvpq::mlkem_backend::$b::from_seed(&seed).public_key()[..], hx(&t["ek"])[..]);
            }

            pub fn encaps(t: &Value) {
                let (ct, ss) = uvpq::mlkem_backend::$b::encapsulate(&hx(&t["ek"]), &arr::<32>(&t["m"])).unwrap();
                assert_eq!(ct, hx(&t["c"]), "tcId {} c", t["tcId"]);
                assert_eq!(ss[..], hx(&t["k"])[..], "tcId {} k", t["tcId"]);
            }

            pub fn decaps(t: &Value) {
                let sk = MlKemPrivateKey::<$sk>::from(&arr::<$sk>(&t["dk"]));
                let c = MlKemCiphertext::<$ct>::from(&arr::<$ct>(&t["c"]));
                let k = lc::decapsulate(&sk, &c);
                // VAL decapsulation cases include modified ciphertexts: the expected k is then the implicit
                // rejection value, so equality is required in both the valid and the invalid case.
                assert_eq!(k[..], hx(&t["k"])[..], "tcId {} k ({})", t["tcId"], t["reason"]);
            }

            /// FIPS 203 §7.2 encapsulation key check; true = accepted.
            pub fn ek_check(t: &Value) -> bool {
                let ek = hx(&t["ek"]);
                let Ok(a) = <[u8; $pk]>::try_from(&ek[..]) else { return false };
                lc::validate_public_key(&MlKemPublicKey::<$pk>::from(&a))
            }
        }
    };
}

mlkem_level!(mlkem768, l768, 2400, 1184, 1088);
mlkem_level!(mlkem1024, l1024, 3168, 1568, 1568);

#[test]
#[ignore = "needs UVPQ_ACVP_DIR (NIST ACVP-Server vectors, not committed)"]
fn acvp_ml_kem_on_libcrux() {
    let mut t = Tally::default();
    for g in load("ML-KEM-keyGen-FIPS203")["testGroups"].as_array().unwrap() {
        let ps = g["parameterSet"].as_str().unwrap();
        for c in g["tests"].as_array().unwrap() {
            match ps {
                "ML-KEM-768" => mlkem768::keygen(c),
                "ML-KEM-1024" => mlkem1024::keygen(c),
                _ => {
                    t.skip(&format!("{ps} not shipped"), 1);
                    continue;
                }
            }
            t.ok(&format!("{ps} keyGen"));
        }
    }
    for g in load("ML-KEM-encapDecap-FIPS203")["testGroups"].as_array().unwrap() {
        let ps = g["parameterSet"].as_str().unwrap();
        let f = g["function"].as_str().unwrap();
        let tests = g["tests"].as_array().unwrap();
        if ps != "ML-KEM-768" && ps != "ML-KEM-1024" {
            t.skip(&format!("{ps} not shipped"), tests.len());
            continue;
        }
        for c in tests {
            match (ps, f) {
                ("ML-KEM-768", "encapsulation") => mlkem768::encaps(c),
                ("ML-KEM-1024", "encapsulation") => mlkem1024::encaps(c),
                ("ML-KEM-768", "decapsulation") => mlkem768::decaps(c),
                ("ML-KEM-1024", "decapsulation") => mlkem1024::decaps(c),
                (_, "encapsulationKeyCheck") => {
                    let got = if ps == "ML-KEM-768" { mlkem768::ek_check(c) } else { mlkem1024::ek_check(c) };
                    assert_eq!(got, c["testPassed"].as_bool().unwrap(), "tcId {} ek check ({})", c["tcId"], c["reason"]);
                }
                (_, "decapsulationKeyCheck") => {
                    t.skip("decapsulationKeyCheck: no dk-only check in libcrux 0.0.12 API", 1);
                    continue;
                }
                _ => panic!("unknown ML-KEM function {f}"),
            }
            t.ok(&format!("{ps} {f}"));
        }
    }
    t.report("ML-KEM");
    for k in ["ML-KEM-768 keyGen", "ML-KEM-1024 keyGen", "ML-KEM-768 encapsulation", "ML-KEM-1024 encapsulation",
              "ML-KEM-768 decapsulation", "ML-KEM-1024 decapsulation"] {
        assert!(t.checked.get(k).copied().unwrap_or(0) > 0, "no checked cases for {k}");
    }
}

macro_rules! mldsa_level {
    ($m:ident, $sk:expr, $pk:expr, $sig:expr) => {
        mod $m {
            use super::*;
            use libcrux_ml_dsa::$m as lc;
            use libcrux_ml_dsa::{MLDSASignature, MLDSASigningKey, MLDSAVerificationKey};

            pub fn keygen(t: &Value) {
                let kp = lc::generate_key_pair(arr::<32>(&t["seed"]));
                assert_eq!(kp.verification_key.as_slice(), &hx(&t["pk"])[..], "tcId {} pk", t["tcId"]);
                assert_eq!(kp.signing_key.as_slice(), &hx(&t["sk"])[..], "tcId {} sk", t["tcId"]);
            }

            fn rnd(det: bool, t: &Value) -> [u8; 32] {
                if det { [0u8; 32] } else { arr::<32>(&t["rnd"]) }
            }

            pub fn sign(t: &Value, det: bool, internal: bool) {
                let sk = MLDSASigningKey::<$sk>::new(arr::<$sk>(&t["sk"]));
                let msg = hx(&t["message"]);
                let sig = if internal {
                    lc::sign_internal(&sk, &msg, rnd(det, t))
                } else {
                    lc::sign(&sk, &msg, &hx(&t["context"]), rnd(det, t))
                }
                .unwrap_or_else(|e| panic!("tcId {} sign: {e:?}", t["tcId"]));
                assert_eq!(sig.as_slice(), &hx(&t["signature"])[..], "tcId {} signature", t["tcId"]);
            }

            pub fn verify(t: &Value, internal: bool) -> bool {
                let (Ok(pk), Ok(sig)) = (<[u8; $pk]>::try_from(&hx(&t["pk"])[..]), <[u8; $sig]>::try_from(&hx(&t["signature"])[..])) else {
                    return false;
                };
                let pk = MLDSAVerificationKey::<$pk>::new(pk);
                let sig = MLDSASignature::<$sig>::new(sig);
                let msg = hx(&t["message"]);
                if internal {
                    lc::verify_internal(&pk, &msg, &sig).is_ok()
                } else {
                    lc::verify(&pk, &msg, &hx(&t["context"]), &sig).is_ok()
                }
            }
        }
    };
}

mldsa_level!(ml_dsa_65, 4032, 1952, 3309);
mldsa_level!(ml_dsa_87, 4896, 2592, 4627);

#[test]
#[ignore = "needs UVPQ_ACVP_DIR (NIST ACVP-Server vectors, not committed)"]
fn acvp_ml_dsa_on_libcrux() {
    let mut t = Tally::default();
    for g in load("ML-DSA-keyGen-FIPS204")["testGroups"].as_array().unwrap() {
        let ps = g["parameterSet"].as_str().unwrap();
        for c in g["tests"].as_array().unwrap() {
            match ps {
                "ML-DSA-65" => ml_dsa_65::keygen(c),
                "ML-DSA-87" => ml_dsa_87::keygen(c),
                _ => {
                    t.skip(&format!("{ps} not shipped"), 1);
                    continue;
                }
            }
            t.ok(&format!("{ps} keyGen"));
        }
    }
    for (set, is_gen) in [("ML-DSA-sigGen-FIPS204", true), ("ML-DSA-sigVer-FIPS204", false)] {
        for g in load(set)["testGroups"].as_array().unwrap() {
            let ps = g["parameterSet"].as_str().unwrap();
            let tests = g["tests"].as_array().unwrap();
            if ps != "ML-DSA-65" && ps != "ML-DSA-87" {
                t.skip(&format!("{ps} not shipped"), tests.len());
                continue;
            }
            if g["preHash"].as_str() == Some("preHash") {
                t.skip("preHash (HashML-DSA) not used by UV-PQ", tests.len());
                continue;
            }
            if g["externalMu"].as_bool() == Some(true) {
                t.skip("external mu not exposed by libcrux 0.0.12", tests.len());
                continue;
            }
            let internal = g["signatureInterface"].as_str() == Some("internal");
            let mode = if internal { "internal" } else { "pure" };
            for c in tests {
                if c["deferred"].as_bool() == Some(true) {
                    t.skip("deferred", 1);
                    continue;
                }
                if is_gen {
                    let det = g["deterministic"].as_bool().unwrap();
                    if ps == "ML-DSA-65" { ml_dsa_65::sign(c, det, internal) } else { ml_dsa_87::sign(c, det, internal) }
                    t.ok(&format!("{ps} sigGen {mode} {}", if det { "deterministic" } else { "hedged" }));
                } else {
                    let got = if ps == "ML-DSA-65" { ml_dsa_65::verify(c, internal) } else { ml_dsa_87::verify(c, internal) };
                    let want = c["testPassed"].as_bool().unwrap();
                    assert_eq!(got, want, "tcId {} sigVer ({})", c["tcId"], c["reason"]);
                    t.ok(&format!("{ps} sigVer {mode} {}", if want { "valid" } else { "invalid" }));
                }
            }
        }
    }
    t.report("ML-DSA");
    for ps in ["ML-DSA-65", "ML-DSA-87"] {
        // assurance V-2 (2026-12-29): "sigGen internal hedged" and "sigVer internal valid" were missing here
        for k in ["keyGen", "sigGen pure deterministic", "sigGen pure hedged", "sigGen internal deterministic",
                  "sigGen internal hedged", "sigVer pure valid", "sigVer pure invalid", "sigVer internal valid",
                  "sigVer internal invalid"] {
            let key = format!("{ps} {k}");
            assert!(t.checked.get(&key).copied().unwrap_or(0) > 0, "no checked cases for {key}");
        }
    }
}
