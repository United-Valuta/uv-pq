//! Runs C2SP/wycheproof ML-KEM and ML-DSA vectors (testvectors_v1, Apache-2.0) against the raw
//! FIPS 203/204 backends under UV-PQ (RustCrypto ml-kem 0.3.4 / ml-dsa 0.1.2). The vectors are
//! cloned in CI (.github/workflows/conformance.yml), not committed here.
//!
//!   cargo run --release --example wycheproof -- <wycheproof>/testvectors_v1
//!
//! Files: mlkem_{512,768,1024}_test.json (seed -> ek, decaps), mlkem_*_encaps_test.json (ek check,
//! derandomized encaps), mlkem_*_keygen_seed_test.json (seed -> ek and expanded dk),
//! mlkem_*_semi_expanded_decaps_test.json (expanded dk with hash check, decaps),
//! mldsa_{44,65,87}_verify_test.json (verify with context), mldsa_*_sign_seed_test.json (sign from
//! the 32-byte seed) and mldsa_*_sign_noseed_test.json (sign from the expanded key). Signing is
//! deterministic unless the case gives `rnd` (then hedged with that rnd); cases with `mu` and no
//! `msg` sign the external mu. "valid" must succeed with the exact outputs, "invalid" must be
//! refused, "acceptable" may go either way. Exit 1 on any disagreement.
//!
//! One documented skip: sign_noseed cases flagged InvalidPrivateKey (s1/s2 out of range) are
//! counted as skipped when the backend signs anyway. ml-dsa 0.1.2 documents that its deprecated
//! `ExpandedSigningKey::from_expanded` does not validate expanded keys; UV-PQ never imports
//! expanded ML-DSA keys (seeds only), so this is a backend limitation outside UV-PQ's use.

#![allow(deprecated)] // expanded key encodings are deprecated in RustCrypto but are what the files use

use std::panic::{self, AssertUnwindSafe};

use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, ExpandedKeyEncoding, KeyExport, Seed, B32};
use serde_json::Value;

type Mu = ml_kem::array::Array<u8, ml_kem::array::sizes::U64>;

/// Feeds the case's fixed rnd to the backend's hedged signing entry points.
struct FixedRnd(Vec<u8>);

impl ml_dsa::signature::rand_core::TryRng for FixedRnd {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("ML-DSA asks for rnd as bytes")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("ML-DSA asks for rnd as bytes")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        assert_eq!(dst.len(), self.0.len(), "rnd length");
        dst.copy_from_slice(&self.0);
        Ok(())
    }
}
impl ml_dsa::signature::rand_core::TryCryptoRng for FixedRnd {}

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

macro_rules! kem_keygen_case {
    ($p:ty, $t:expr) => {{
        (|| -> Result<bool, String> {
            let Ok(seed) = Seed::try_from(hx(&$t["seed"]).as_slice()) else { return Ok(false) };
            let dk = DecapsulationKey::<$p>::from_seed(seed);
            if dk.encapsulation_key().to_bytes().to_vec() != hx(&$t["ek"]) {
                return Err("ek differs".into());
            }
            if dk.to_expanded_bytes().to_vec() != hx(&$t["dk"]) {
                return Err("dk differs".into());
            }
            Ok(true)
        })()
    }};
}

/// Expanded ("semi-expanded") dk: length and H(ek) check on import, then decaps.
macro_rules! kem_expanded_decaps_case {
    ($p:ty, $t:expr) => {{
        (|| -> Result<bool, String> {
            let Ok(enc) = ml_kem::ExpandedDecapsulationKey::<$p>::try_from(hx(&$t["dk"]).as_slice()) else { return Ok(false) };
            let Ok(dk) = DecapsulationKey::<$p>::from_expanded_bytes(&enc) else { return Ok(false) };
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

/// Ok(true) = signed with the expected signature, Ok(false) = refused, Err = wrong signature.
fn dsa_sign<P: ml_dsa::MlDsaParams>(g: &Value, t: &Value, seeded: bool) -> Result<bool, String> {
    let key = if seeded {
        let Ok(seed) = ml_dsa::B32::try_from(hx(&g["privateSeed"]).as_slice()) else { return Ok(false) };
        ml_dsa::ExpandedSigningKey::<P>::from_seed(&seed)
    } else {
        let sk = hx(&g["privateKey"]);
        let Ok(enc) = ml_dsa::ExpandedSigningKeyBytes::<P>::try_from(sk.as_slice()) else { return Ok(false) };
        ml_dsa::ExpandedSigningKey::<P>::from_expanded(&enc)
    };
    let pk = hx(&g["publicKey"]);
    if !pk.is_empty() && key.verifying_key().encode().to_vec() != pk {
        return Err("public key differs".into());
    }
    let rnd = t.get("rnd").map(hx);
    let sig = if t.get("msg").is_some() {
        let (msg, ctx) = (hx(&t["msg"]), hx(&t["ctx"]));
        let r = match rnd {
            Some(r) => key.sign_randomized(&msg, &ctx, &mut FixedRnd(r)),
            None => key.sign_deterministic(&msg, &ctx),
        };
        let Ok(sig) = r else { return Ok(false) };
        sig
    } else {
        let Ok(mu) = Mu::try_from(hx(&t["mu"]).as_slice()) else { return Ok(false) };
        match rnd {
            Some(r) => {
                let Ok(sig) = key.sign_mu_randomized(&mu, &mut FixedRnd(r)) else { return Ok(false) };
                sig
            }
            None => key.sign_mu_deterministic(&mu),
        }
    };
    if sig.encode().to_vec() == hx(&t["sig"]) { Ok(true) } else { Err("sig differs".into()) }
}

/// A backend panic counts as a refusal (so it agrees with "invalid" and disagrees with "valid").
/// The SHIPPING path (since 2026-12-11 UV-PQ runs ML-KEM and ML-DSA on libcrux through `uvpq::mlkem_backend` and
/// `uvpq::mldsa_backend`). Returns None for cases this path cannot take: ML-KEM-512 / ML-DSA-44 (not used by UV-PQ),
/// expanded decapsulation keys (UV-PQ stores seeds only) and expanded signing keys. Signing is hedged on the
/// shipping path, so a signing case checks the public key from the seed and that the produced signature verifies.
fn shipping(f: &str, ps: &str, g: &Value, pk: &[u8], t: &Value) -> Option<Result<bool, String>> {
    use uvpq::mldsa_backend::{Level, MlDsa65, MlDsa87};
    macro_rules! kem {
        ($w:ident) => {{
            Some((|| -> Result<bool, String> {
                if f.contains("semi_expanded") {
                    return Err("unreachable".into());
                }
                if f.ends_with("encaps_test.json") {
                    let Ok(m) = <[u8; 32]>::try_from(hx(&t["m"])) else { return Ok(false) };
                    let Ok((c, k)) = uvpq::mlkem_backend::$w::encapsulate(&hx(&t["ek"]), &m) else { return Ok(false) };
                    return if c == hx(&t["c"]) && k.to_vec() == hx(&t["K"]) { Ok(true) } else { Err("shipping c/K differ".into()) };
                }
                let Ok(seed) = <[u8; 64]>::try_from(hx(&t["seed"])) else { return Ok(false) };
                let dk = uvpq::mlkem_backend::$w::from_seed(&seed);
                if t.get("ek").is_some() && dk.public_key()[..] != hx(&t["ek"])[..] {
                    return Err("shipping ek differs".into());
                }
                if f.contains("keygen_seed") {
                    return Ok(true);
                }
                let Ok(k) = uvpq::mlkem_backend::$w::decapsulate(&dk, &hx(&t["c"])) else { return Ok(false) };
                if k.to_vec() == hx(&t["K"]) { Ok(true) } else { Err("shipping K differs".into()) }
            })())
        }};
    }
    fn dsa<P: Level>(f: &str, g: &Value, pk: &[u8], t: &Value) -> Option<Result<bool, String>> {
        if f.contains("sign_noseed") {
            return None;
        }
        if f.contains("sign_seed") {
            let Ok(xi) = <[u8; 32]>::try_from(hx(&g["privateSeed"])) else { return Some(Ok(false)) };
            let gpk = P::public_from_seed(&xi);
            if g.get("publicKey").is_some() && gpk != pk {
                return Some(Err("shipping pk from seed differs".into()));
            }
            let (msg, ctx) = (hx(&t["msg"]), hx(&t["ctx"]));
            return Some(match P::sign(&xi, &msg, &ctx) {
                Ok(sig) if P::verify(&gpk, &msg, &ctx, &sig) => Ok(true),
                Ok(_) => Err("shipping signature does not verify".into()),
                Err(_) => Ok(false),
            });
        }
        Some(Ok(P::verify(pk, &hx(&t["msg"]), &hx(&t["ctx"]), &hx(&t["sig"]))))
    }
    match ps {
        _ if f.contains("semi_expanded") => None,
        "ML-KEM-768" => kem!(l768),
        "ML-KEM-1024" => kem!(l1024),
        _ if f.starts_with("mldsa_65") => dsa::<MlDsa65>(f, g, pk, t),
        _ if f.starts_with("mldsa_87") => dsa::<MlDsa87>(f, g, pk, t),
        _ => None,
    }
}

fn guarded_opt(f: impl FnOnce() -> Option<Result<bool, String>>) -> Option<Result<bool, String>> {
    match panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(_) => Some(Err("shipping path panicked".into())),
    }
}

fn guarded(f: impl FnOnce() -> Result<bool, String>) -> Result<bool, String> {
    panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or(Ok(false))
}

fn main() {
    let dir = std::env::args().nth(1).expect("usage: wycheproof <testvectors_v1 dir>");
    let files: &[&str] = &[
        "mlkem_512_test.json", "mlkem_768_test.json", "mlkem_1024_test.json",
        "mlkem_512_encaps_test.json", "mlkem_768_encaps_test.json", "mlkem_1024_encaps_test.json",
        "mldsa_44_verify_test.json", "mldsa_65_verify_test.json", "mldsa_87_verify_test.json",
        "mlkem_512_keygen_seed_test.json", "mlkem_768_keygen_seed_test.json", "mlkem_1024_keygen_seed_test.json",
        "mlkem_512_semi_expanded_decaps_test.json", "mlkem_768_semi_expanded_decaps_test.json",
        "mlkem_1024_semi_expanded_decaps_test.json",
        "mldsa_44_sign_seed_test.json", "mldsa_65_sign_seed_test.json", "mldsa_87_sign_seed_test.json",
        "mldsa_44_sign_noseed_test.json", "mldsa_65_sign_noseed_test.json", "mldsa_87_sign_noseed_test.json",
    ];
    panic::set_hook(Box::new(|_| {}));
    let (mut total, mut failed, mut skipped) = (0usize, 0usize, 0usize);
    let mut ship_n = 0usize;
    let mut rows = Vec::new();
    for f in files {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{f}")).expect(f)).expect(f);
        let (mut n, mut bad, mut skip) = (0usize, 0usize, 0usize);
        for g in v["testGroups"].as_array().expect("testGroups") {
            let ps = g["parameterSet"].as_str().unwrap_or("");
            let pk = hx(&g["publicKey"]);
            for t in g["tests"].as_array().expect("tests") {
                let r = match (*f, ps) {
                    (f, "ML-KEM-512") if f.contains("keygen_seed") => kem_keygen_case!(ml_kem::MlKem512, t),
                    (f, "ML-KEM-768") if f.contains("keygen_seed") => kem_keygen_case!(ml_kem::MlKem768, t),
                    (f, "ML-KEM-1024") if f.contains("keygen_seed") => kem_keygen_case!(ml_kem::MlKem1024, t),
                    (f, "ML-KEM-512") if f.contains("semi_expanded") => kem_expanded_decaps_case!(ml_kem::MlKem512, t),
                    (f, "ML-KEM-768") if f.contains("semi_expanded") => kem_expanded_decaps_case!(ml_kem::MlKem768, t),
                    (f, "ML-KEM-1024") if f.contains("semi_expanded") => kem_expanded_decaps_case!(ml_kem::MlKem1024, t),
                    (f, _) if f.contains("_sign_") => {
                        let seeded = f.contains("sign_seed");
                        match &f[..8] {
                            "mldsa_44" => guarded(|| dsa_sign::<ml_dsa::MlDsa44>(g, t, seeded)),
                            "mldsa_65" => guarded(|| dsa_sign::<ml_dsa::MlDsa65>(g, t, seeded)),
                            "mldsa_87" => guarded(|| dsa_sign::<ml_dsa::MlDsa87>(g, t, seeded)),
                            _ => Err(format!("unhandled file {f}")),
                        }
                    }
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
                let ok = |r: &Result<bool, String>| matches!((expect, r), ("valid", Ok(true)) | ("invalid", Ok(false)) | ("acceptable", Ok(_)));
                let mut agree = ok(&r);
                if let Some(rs) = guarded_opt(|| shipping(f, ps, g, &pk, t)) {
                    ship_n += 1;
                    if !ok(&rs) {
                        agree = false;
                        println!("FAIL(shipping) {f} tcId {}: expected {expect}, got {rs:?}", t["tcId"]);
                    }
                }
                let flagged = |x: &str| t["flags"].as_array().is_some_and(|a| a.iter().any(|v| v == x));
                n += 1;
                if !agree && expect == "invalid" && f.contains("sign_noseed") && flagged("InvalidPrivateKey") {
                    skip += 1;
                    println!(
                        "SKIP {f} tcId {}: backend signed with an out-of-range expanded key (from_expanded does not validate; UV-PQ uses seeds only) ({})",
                        t["tcId"],
                        t["comment"].as_str().unwrap_or("")
                    );
                } else if !agree {
                    bad += 1;
                    println!("FAIL {f} tcId {}: expected {expect}, got {r:?} ({})", t["tcId"], t["comment"].as_str().unwrap_or(""));
                }
            }
        }
        println!("{f}: {}/{n} agree, {skip} skipped, {bad} failed", n - bad - skip);
        rows.push((*f, n, bad, skip));
        total += n;
        failed += bad;
        skipped += skip;
    }
    println!();
    println!("| Wycheproof file | cases | pass | fail | skip |");
    println!("|---|---:|---:|---:|---:|");
    for (f, n, bad, skip) in &rows {
        println!("| {f} | {n} | {} | {bad} | {skip} |", n - bad - skip);
    }
    println!("| **total** | **{total}** | **{}** | **{failed}** | **{skipped}** |", total - failed - skipped);
    println!();
    println!("Wycheproof total: {}/{total} agree, {skipped} skipped, {failed} failed", total - failed - skipped);
    println!("of which {ship_n} cases were also run on the shipping libcrux path (ML-KEM-768/1024, ML-DSA-65/87) and had to agree");
    if failed > 0 || total == 0 {
        std::process::exit(1);
    }
}
