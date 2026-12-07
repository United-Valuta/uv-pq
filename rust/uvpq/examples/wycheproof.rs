//! Runs C2SP/wycheproof ML-KEM and ML-DSA vectors (testvectors_v1, Apache-2.0) against the raw
//! FIPS 203/204 backends under UV-PQ (RustCrypto ml-kem 0.3.4 / ml-dsa 0.1.2). The vectors are
//! cloned in CI (.github/workflows/conformance.yml), not committed here.
//!
//!   cargo run --release --example wycheproof -- <wycheproof>/testvectors_v1
//!
//! Files: mlkem_{512,768,1024}_test.json (seed -> ek, decaps), mlkem_*_encaps_test.json (ek check,
//! derandomized encaps), mldsa_{44,65,87}_verify_test.json (verify with context). "valid" must
//! succeed with the exact outputs, "invalid" must be refused, "acceptable" may go either way.
//! Exit 1 on any disagreement.

use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, Seed, B32};
use serde_json::Value;

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap_or("")).unwrap_or_default()
}

/// Ok(true) = accepted with matching outputs, Ok(false) = refused, Err = accepted with wrong outputs.
macro_rules! kem_decaps_case {
    ($p:ty, $t:expr) => {{
        (|| -> Result<bool, String> {
            let Ok(seed) = Seed::try_from(hx(&$t["seed"]).as_slice()) else { return Ok(false) };
            let dk = DecapsulationKey::<$p>::from_seed(seed);
            if $t.get("ek").is_some() && dk.encapsulation_key().to_bytes().to_vec() != hx(&$t["ek"]) {
                return Err("ek differs".into());
            }
            let Ok(k) = dk.decapsulate_slice(&hx(&$t["c"])) else { return Ok(false) };
            if k.to_vec() == hx(&$t["K"]) { Ok(true) } else { Err("K differs".into()) }
        })()
    }};
}

macro_rules! kem_encaps_case {
    ($p:ty, $t:expr) => {{
        (|| -> Result<bool, String> {
            let ek = hx(&$t["ek"]);
            let Ok(arr) = ek.as_slice().try_into() else { return Ok(false) };
            let Ok(key) = EncapsulationKey::<$p>::new(arr) else { return Ok(false) };
            let Ok(m) = B32::try_from(hx(&$t["m"]).as_slice()) else { return Ok(false) };
            let (c, k) = key.encapsulate_deterministic(&m);
            if c.to_vec() == hx(&$t["c"]) && k.to_vec() == hx(&$t["K"]) { Ok(true) } else { Err("c/K differ".into()) }
        })()
    }};
}

fn dsa_verify<P: ml_dsa::MlDsaParams>(pk: &[u8], t: &Value) -> Result<bool, String> {
    let ok = (|| {
        let epk = ml_dsa::EncodedVerifyingKey::<P>::try_from(pk).ok()?;
        let es = ml_dsa::EncodedSignature::<P>::try_from(hx(&t["sig"]).as_slice()).ok()?;
        let s = ml_dsa::Signature::<P>::decode(&es)?;
        Some(ml_dsa::VerifyingKey::<P>::decode(&epk).verify_with_context(&hx(&t["msg"]), &hx(&t["ctx"]), &s))
    })()
    .unwrap_or(false);
    Ok(ok)
}

fn main() {
    let dir = std::env::args().nth(1).expect("usage: wycheproof <testvectors_v1 dir>");
    let files: &[&str] = &[
        "mlkem_512_test.json", "mlkem_768_test.json", "mlkem_1024_test.json",
        "mlkem_512_encaps_test.json", "mlkem_768_encaps_test.json", "mlkem_1024_encaps_test.json",
        "mldsa_44_verify_test.json", "mldsa_65_verify_test.json", "mldsa_87_verify_test.json",
    ];
    let (mut total, mut failed) = (0usize, 0usize);
    for f in files {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{f}")).expect(f)).expect(f);
        let (mut n, mut bad) = (0usize, 0usize);
        for g in v["testGroups"].as_array().expect("testGroups") {
            let ps = g["parameterSet"].as_str().unwrap_or("");
            let pk = hx(&g["publicKey"]);
            for t in g["tests"].as_array().expect("tests") {
                let r = match (*f, ps) {
                    (f, "ML-KEM-512") if f.ends_with("encaps_test.json") => kem_encaps_case!(ml_kem::MlKem512, t),
                    (f, "ML-KEM-768") if f.ends_with("encaps_test.json") => kem_encaps_case!(ml_kem::MlKem768, t),
                    (f, "ML-KEM-1024") if f.ends_with("encaps_test.json") => kem_encaps_case!(ml_kem::MlKem1024, t),
                    (_, "ML-KEM-512") => kem_decaps_case!(ml_kem::MlKem512, t),
                    (_, "ML-KEM-768") => kem_decaps_case!(ml_kem::MlKem768, t),
                    (_, "ML-KEM-1024") => kem_decaps_case!(ml_kem::MlKem1024, t),
                    (f, _) if f.starts_with("mldsa_44") => dsa_verify::<ml_dsa::MlDsa44>(&pk, t),
                    (f, _) if f.starts_with("mldsa_65") => dsa_verify::<ml_dsa::MlDsa65>(&pk, t),
                    (f, _) if f.starts_with("mldsa_87") => dsa_verify::<ml_dsa::MlDsa87>(&pk, t),
                    _ => Err(format!("unhandled group {ps}")),
                };
                let expect = t["result"].as_str().unwrap_or("");
                let agree = match (expect, &r) {
                    ("valid", Ok(true)) | ("invalid", Ok(false)) | ("acceptable", Ok(_)) => true,
                    _ => false,
                };
                n += 1;
                if !agree {
                    bad += 1;
                    println!("FAIL {f} tcId {}: expected {expect}, got {r:?} ({})", t["tcId"], t["comment"].as_str().unwrap_or(""));
                }
            }
        }
        println!("{f}: {}/{n} agree", n - bad);
        total += n;
        failed += bad;
    }
    println!("Wycheproof total: {}/{total} agree", total - failed);
    if failed > 0 || total == 0 {
        std::process::exit(1);
    }
}
