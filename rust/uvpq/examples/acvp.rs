//! Runs NIST ACVP JSON vectors (usnistgov/ACVP-Server, gen-val/json-files) against the raw
//! FIPS 203/204/205 backends under UV-PQ: RustCrypto ml-kem 0.3.4, ml-dsa 0.1.2, slh-dsa 0.2.0
//! (exact pins in Cargo.toml). The vectors are cloned in CI at a pinned commit
//! (.github/workflows/conformance.yml) and never committed here. ACVP-Server has no LICENSE file;
//! its README carries the NIST software notice. Treat redistribution as UNVERIFIED: clone-only.
//!
//!   cargo run --release --example acvp -- <ACVP-Server>/gen-val/json-files
//!
//! Each vector set is read from `<set>/internalProjection.json` (inputs and expected outputs in
//! one file). Only the FIPS "internal" / deterministic entry points are driven, where the backend
//! exposes them:
//!   ML-KEM keyGen       (d||z)            -> DecapsulationKey::from_seed; ek and expanded dk compared
//!   ML-KEM encapsulation (ek, m)          -> EncapsulationKey::new + encapsulate_deterministic
//!   ML-KEM decapsulation (dk|d||z, c)     -> from_expanded_bytes / from_seed + decapsulate_slice
//!   ML-KEM ek / dk check                  -> EncapsulationKey::new / from_expanded_bytes accept or refuse
//!   ML-DSA keyGen        (seed)           -> SigningKey::from_seed; pk and expanded sk compared
//!   ML-DSA sigGen  internal (M', rnd)     -> ExpandedSigningKey::sign_internal
//!                  internal, external mu  -> sign_mu_deterministic / sign_mu_randomized(fixed rnd)
//!                  external pure (M, ctx) -> sign_deterministic / sign_randomized(fixed rnd)
//!   ML-DSA sigVer                         -> verify_internal / verify_mu / verify_with_context
//!   SLH-DSA keyGen (skSeed, skPrf, pkSeed)-> SigningKey::slh_keygen_internal; sk and pk compared
//!   SLH-DSA sigGen internal / external    -> slh_sign_internal / try_sign_with_context
//!                                            (opt_rand = None when deterministic, else additionalRandomness)
//!   SLH-DSA sigVer                        -> slh_verify_internal / try_verify_with_context
//!
//! Skipped, with the reason counted in the report:
//!   - preHash groups (HashML-DSA, HashSLH-DSA): not exposed by the backends, not used by UV-PQ;
//!   - SLH-DSA parameter sets other than SLH-DSA-SHA2-128s / SLH-DSA-SHA2-256s (the two UV-PQ uses);
//!   - the "-24" SLH-DSA parameter sets in the tr1 files (not FIPS 205 sets, not in slh-dsa 0.2.0);
//!   - deferred test cases (no expected value in the file).
//! Exit 1 on any failure, on a missing vector set, or if nothing passed.

#![allow(deprecated)] // expanded key encodings are deprecated in RustCrypto but are what ACVP uses

use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};

use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, ExpandedKeyEncoding, KeyExport, Seed, B32};
use serde_json::Value;

type Mu = ml_kem::array::Array<u8, ml_kem::array::sizes::U64>;

const SETS: &[&str] = &[
    "ML-KEM-keyGen-FIPS203",
    "ML-KEM-encapDecap-FIPS203",
    "ML-KEM-encapDecap-FIPS203-tr1",
    "ML-DSA-keyGen-FIPS204",
    "ML-DSA-sigGen-FIPS204",
    "ML-DSA-sigGen-FIPS204-tr1",
    "ML-DSA-sigVer-FIPS204",
    "SLH-DSA-keyGen-FIPS205",
    "SLH-DSA-sigGen-FIPS205",
    "SLH-DSA-sigGen-FIPS205-tr1",
    "SLH-DSA-sigVer-FIPS205",
    "SLH-DSA-sigVer-FIPS205-tr1",
];

const PREHASH: &str = "preHash (HashML-DSA/HashSLH-DSA) not exposed by backend, not used by UV-PQ";
const SLH_UNUSED: &str = "SLH-DSA parameter set not used by UV-PQ (only SHA2-128s/256s run)";
const SLH_24: &str = "SLH-DSA-*-24 set: not a FIPS 205 parameter set, not in slh-dsa 0.2.0";

enum R {
    Pass,
    Skip(&'static str),
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap_or("")).unwrap_or_default()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

/// Field from the test case, falling back to the group (ACVP puts pk/sk in either place).
fn tg<'a>(g: &'a Value, t: &'a Value, k: &str) -> &'a Value {
    if t.get(k).is_some() { &t[k] } else { &g[k] }
}

fn cmp(what: &str, got: &[u8], want: &[u8]) -> Result<(), String> {
    if got == want { Ok(()) } else { Err(format!("{what} differs")) }
}

/// Feeds a fixed 32-byte rnd to the backend's randomized (hedged) signing entry points.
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

// ---------------------------------------------------------------- ML-KEM

macro_rules! kem_case {
    ($p:ty, $mode:expr, $g:expr, $t:expr) => {{
        (|| -> Result<R, String> {
            let (g, t) = ($g, $t);
            let seed_of = || {
                let mut v = hx(&t["d"]);
                v.extend(hx(&t["z"]));
                Seed::try_from(v.as_slice()).map_err(|_| "d||z must be 64 bytes".to_string())
            };
            let expanded = |b: &[u8]| -> Option<DecapsulationKey<$p>> {
                let enc = ml_kem::ExpandedDecapsulationKey::<$p>::try_from(b).ok()?;
                DecapsulationKey::<$p>::from_expanded_bytes(&enc).ok()
            };
            match ($mode, s(g, "function")) {
                ("keyGen", _) => {
                    let dk = DecapsulationKey::<$p>::from_seed(seed_of()?);
                    cmp("ek", &dk.encapsulation_key().to_bytes(), &hx(&t["ek"]))?;
                    cmp("dk", &dk.to_expanded_bytes(), &hx(&t["dk"]))?;
                    Ok(R::Pass)
                }
                (_, "encapsulation") => {
                    let ek = hx(&t["ek"]);
                    let Ok(arr) = ek.as_slice().try_into() else { return Err("ek length".into()) };
                    let key = EncapsulationKey::<$p>::new(arr).map_err(|_| "ek refused".to_string())?;
                    let m = B32::try_from(hx(&t["m"]).as_slice()).map_err(|_| "m length".to_string())?;
                    let (c, k) = key.encapsulate_deterministic(&m);
                    cmp("c", &c, &hx(&t["c"]))?;
                    cmp("k", &k, &hx(&t["k"]))?;
                    Ok(R::Pass)
                }
                (_, "decapsulation") => {
                    let dk = if s(g, "keyFormat") == "seed" {
                        DecapsulationKey::<$p>::from_seed(seed_of()?)
                    } else {
                        expanded(&hx(&t["dk"])).ok_or("expanded dk refused")?
                    };
                    let k = dk.decapsulate_slice(&hx(&t["c"])).map_err(|_| "c refused".to_string())?;
                    cmp("k", &k, &hx(&t["k"]))?;
                    Ok(R::Pass)
                }
                (_, "encapsulationKeyCheck") => {
                    let ek = hx(&t["ek"]);
                    let ok = match ek.as_slice().try_into() {
                        Ok(a) => EncapsulationKey::<$p>::new(a).is_ok(),
                        Err(_) => false,
                    };
                    let want = t["testPassed"].as_bool().ok_or("no testPassed")?;
                    if ok == want { Ok(R::Pass) } else { Err(format!("ek check gave {ok}, expected {want}")) }
                }
                (_, "decapsulationKeyCheck") => {
                    let ok = expanded(&hx(&t["dk"])).is_some();
                    let want = t["testPassed"].as_bool().ok_or("no testPassed")?;
                    if ok == want { Ok(R::Pass) } else { Err(format!("dk check gave {ok}, expected {want}")) }
                }
                (m, f) => Err(format!("unhandled ML-KEM {m}/{f}")),
            }
        })()
    }};
}

// Since 2026-12-11 the library ships ML-KEM through libcrux (src/mlkem_backend.rs). For ML-KEM-768/1024 every case
// is therefore run twice: against RustCrypto (above) and against the SHIPPING path, i.e. UV-PQ's own wrapper
// `uvpq::mlkem_backend` (seed keys, encapsulation with the FIPS 203 ek check), and libcrux directly where ACVP hands
// over an expanded dk (the wrapper only takes seeds, as UV-PQ stores seeds). A case passes only if both agree.
macro_rules! kem_shipping {
    ($w:ident, $lc:ident, $sk:expr, $mode:expr, $g:expr, $t:expr) => {{
        (|| -> Result<(), String> {
            let (g, t) = ($g, $t);
            let seed = || -> Result<[u8; 64], String> {
                let mut v = hx(&t["d"]);
                v.extend(hx(&t["z"]));
                v.try_into().map_err(|_| "d||z must be 64 bytes".to_string())
            };
            match ($mode, s(g, "function")) {
                ("keyGen", _) => {
                    let sd = seed()?;
                    cmp("libcrux ek", &uvpq::mlkem_backend::$w::from_seed(&sd).public_key()[..], &hx(&t["ek"]))?;
                    let (lsk, _) = libcrux_ml_kem::$lc::generate_key_pair(sd).into_parts();
                    cmp("libcrux dk", lsk.as_slice(), &hx(&t["dk"]))
                }
                (_, "encapsulation") => {
                    let m: [u8; 32] = hx(&t["m"]).try_into().map_err(|_| "m length".to_string())?;
                    let (c, k) = uvpq::mlkem_backend::$w::encapsulate(&hx(&t["ek"]), &m).map_err(|e| format!("libcrux encaps: {e:?}"))?;
                    cmp("libcrux c", &c, &hx(&t["c"]))?;
                    cmp("libcrux k", &k[..], &hx(&t["k"]))
                }
                (_, "decapsulation") => {
                    let k = if s(g, "keyFormat") == "seed" {
                        uvpq::mlkem_backend::$w::decapsulate(&uvpq::mlkem_backend::$w::from_seed(&seed()?), &hx(&t["c"])).map_err(|e| format!("libcrux decaps: {e:?}"))?.to_vec()
                    } else {
                        let dk: [u8; $sk] = hx(&t["dk"]).try_into().map_err(|_| "dk length".to_string())?;
                        let c = hx(&t["c"]);
                        let ct = libcrux_ml_kem::MlKemCiphertext::try_from(c.as_slice()).map_err(|_| "c length".to_string())?;
                        libcrux_ml_kem::$lc::decapsulate(&dk.into(), &ct).to_vec()
                    };
                    cmp("libcrux k", &k, &hx(&t["k"]))
                }
                (_, "encapsulationKeyCheck") => {
                    let ok = uvpq::mlkem_backend::$w::encapsulate(&hx(&t["ek"]), &[0u8; 32]).is_ok();
                    let want = t["testPassed"].as_bool().ok_or("no testPassed")?;
                    if ok == want { Ok(()) } else { Err(format!("libcrux ek check gave {ok}, expected {want}")) }
                }
                (_, "decapsulationKeyCheck") => {
                    let ok = match <[u8; $sk]>::try_from(hx(&t["dk"])) {
                        Ok(a) => libcrux_ml_kem::$lc::portable::validate_private_key_only(&a.into()),
                        Err(_) => false,
                    };
                    let want = t["testPassed"].as_bool().ok_or("no testPassed")?;
                    if ok == want { Ok(()) } else { Err(format!("libcrux dk check gave {ok}, expected {want}")) }
                }
                (m, f) => Err(format!("unhandled ML-KEM {m}/{f}")),
            }
        })()
    }};
}

fn kem(mode: &str, g: &Value, t: &Value) -> Result<R, String> {
    let rc = match s(g, "parameterSet") {
        "ML-KEM-512" => kem_case!(ml_kem::MlKem512, mode, g, t),
        "ML-KEM-768" => kem_case!(ml_kem::MlKem768, mode, g, t),
        "ML-KEM-1024" => kem_case!(ml_kem::MlKem1024, mode, g, t),
        p => Err(format!("unknown parameter set {p}")),
    }?;
    match s(g, "parameterSet") {
        "ML-KEM-768" => kem_shipping!(l768, mlkem768, 2400, mode, g, t)?,
        "ML-KEM-1024" => kem_shipping!(l1024, mlkem1024, 3168, mode, g, t)?,
        _ => {} // ML-KEM-512 is not used by UV-PQ
    }
    Ok(rc)
}

// ---------------------------------------------------------------- ML-DSA

fn dsa_keygen<P: ml_dsa::MlDsaParams>(t: &Value) -> Result<R, String> {
    let seed = ml_dsa::B32::try_from(hx(&t["seed"]).as_slice()).map_err(|_| "seed length".to_string())?;
    let sk = ml_dsa::SigningKey::<P>::from_seed(&seed);
    cmp("pk", &sk.expanded_key().verifying_key().encode(), &hx(&t["pk"]))?;
    cmp("sk", &sk.expanded_key().to_expanded(), &hx(&t["sk"]))?;
    Ok(R::Pass)
}

fn dsa_siggen<P: ml_dsa::MlDsaParams>(g: &Value, t: &Value) -> Result<R, String> {
    if s(g, "preHash") == "preHash" {
        return Ok(R::Skip(PREHASH));
    }
    let key = if s(g, "keyFormat") == "seed" {
        let seed = ml_dsa::B32::try_from(hx(&t["seed"]).as_slice()).map_err(|_| "seed length".to_string())?;
        ml_dsa::ExpandedSigningKey::<P>::from_seed(&seed)
    } else {
        let sk = hx(tg(g, t, "sk"));
        let enc = ml_dsa::ExpandedSigningKeyBytes::<P>::try_from(sk.as_slice()).map_err(|_| "sk length".to_string())?;
        ml_dsa::ExpandedSigningKey::<P>::from_expanded(&enc)
    };
    let pk = hx(tg(g, t, "pk"));
    if !pk.is_empty() {
        cmp("pk", &key.verifying_key().encode(), &pk)?;
    }
    let det = g["deterministic"].as_bool().ok_or("no deterministic flag")?;
    let rnd = if det { vec![0u8; 32] } else { hx(&t["rnd"]) };
    let (msg, ctx) = (hx(&t["message"]), hx(&t["context"]));
    let sig = match (s(g, "signatureInterface"), g["externalMu"].as_bool().unwrap_or(false)) {
        ("internal", true) => {
            let mu = Mu::try_from(hx(&t["mu"]).as_slice()).map_err(|_| "mu length".to_string())?;
            if det {
                key.sign_mu_deterministic(&mu)
            } else {
                key.sign_mu_randomized(&mu, &mut FixedRnd(rnd)).map_err(|_| "sign_mu refused".to_string())?
            }
        }
        ("internal", false) => {
            let rnd = ml_dsa::B32::try_from(rnd.as_slice()).map_err(|_| "rnd length".to_string())?;
            key.sign_internal(&[msg.as_slice()], &rnd)
        }
        ("external", false) => {
            let r = if det {
                key.sign_deterministic(&msg, &ctx)
            } else {
                key.sign_randomized(&msg, &ctx, &mut FixedRnd(rnd))
            };
            r.map_err(|_| "sign refused".to_string())?
        }
        (i, m) => return Err(format!("unhandled ML-DSA interface {i}, externalMu {m}")),
    };
    cmp("signature", &sig.encode(), &hx(&t["signature"]))?;
    Ok(R::Pass)
}

fn dsa_sigver<P: ml_dsa::MlDsaParams>(g: &Value, t: &Value) -> Result<R, String> {
    if s(g, "preHash") == "preHash" {
        return Ok(R::Skip(PREHASH));
    }
    let want = t["testPassed"].as_bool().ok_or("no testPassed")?;
    let (msg, ctx) = (hx(&t["message"]), hx(&t["context"]));
    let iface = (s(g, "signatureInterface"), g["externalMu"].as_bool().unwrap_or(false));
    if !matches!(iface, ("internal", _) | ("external", false)) {
        return Err(format!("unhandled ML-DSA interface {iface:?}"));
    }
    let got = (|| {
        let epk = ml_dsa::EncodedVerifyingKey::<P>::try_from(hx(tg(g, t, "pk")).as_slice()).ok()?;
        let vk = ml_dsa::VerifyingKey::<P>::decode(&epk);
        let es = ml_dsa::EncodedSignature::<P>::try_from(hx(&t["signature"]).as_slice()).ok()?;
        let sig = ml_dsa::Signature::<P>::decode(&es)?;
        Some(match iface {
            ("internal", true) => vk.verify_mu(&Mu::try_from(hx(&t["mu"]).as_slice()).ok()?, &sig),
            ("internal", false) => vk.verify_internal(&msg, &sig),
            _ => vk.verify_with_context(&msg, &ctx, &sig),
        })
    })()
    .unwrap_or(false);
    if got == want { Ok(R::Pass) } else { Err(format!("verify gave {got}, expected {want} ({})", s(t, "reason"))) }
}

fn dsa(mode: &str, g: &Value, t: &Value) -> Result<R, String> {
    macro_rules! go {
        ($p:ty) => {
            match mode {
                "keyGen" => dsa_keygen::<$p>(t),
                "sigGen" => dsa_siggen::<$p>(g, t),
                "sigVer" => dsa_sigver::<$p>(g, t),
                m => Err(format!("unhandled ML-DSA mode {m}")),
            }
        };
    }
    match s(g, "parameterSet") {
        "ML-DSA-44" => go!(ml_dsa::MlDsa44),
        "ML-DSA-65" => go!(ml_dsa::MlDsa65),
        "ML-DSA-87" => go!(ml_dsa::MlDsa87),
        p => Err(format!("unknown parameter set {p}")),
    }
}

// ---------------------------------------------------------------- SLH-DSA

fn slh_keygen<P: slh_dsa::ParameterSet>(t: &Value) -> Result<R, String> {
    let sk = slh_dsa::SigningKey::<P>::slh_keygen_internal(&hx(&t["skSeed"]), &hx(&t["skPrf"]), &hx(&t["pkSeed"]));
    cmp("sk", &sk.to_bytes(), &hx(&t["sk"]))?;
    let vk: &slh_dsa::VerifyingKey<P> = sk.as_ref();
    cmp("pk", &vk.to_bytes(), &hx(&t["pk"]))?;
    Ok(R::Pass)
}

fn slh_siggen<P: slh_dsa::ParameterSet>(g: &Value, t: &Value) -> Result<R, String> {
    if s(g, "preHash") == "preHash" {
        return Ok(R::Skip(PREHASH));
    }
    let sk = slh_dsa::SigningKey::<P>::try_from(hx(tg(g, t, "sk")).as_slice()).map_err(|_| "sk refused".to_string())?;
    let det = g["deterministic"].as_bool().ok_or("no deterministic flag")?;
    let add = hx(&t["additionalRandomness"]);
    let opt_rand = if det { None } else { Some(add.as_slice()) };
    let msg = hx(&t["message"]);
    let sig = match s(g, "signatureInterface") {
        "internal" => sk.slh_sign_internal(&[msg.as_slice()], opt_rand),
        "external" => sk
            .try_sign_with_context(&msg, &hx(&t["context"]), opt_rand)
            .map_err(|_| "sign refused".to_string())?,
        i => return Err(format!("unhandled SLH-DSA interface {i}")),
    };
    cmp("signature", &sig.to_bytes(), &hx(&t["signature"]))?;
    Ok(R::Pass)
}

fn slh_sigver<P: slh_dsa::ParameterSet>(g: &Value, t: &Value) -> Result<R, String> {
    if s(g, "preHash") == "preHash" {
        return Ok(R::Skip(PREHASH));
    }
    let want = t["testPassed"].as_bool().ok_or("no testPassed")?;
    let iface = s(g, "signatureInterface");
    if iface != "internal" && iface != "external" {
        return Err(format!("unhandled SLH-DSA interface {iface}"));
    }
    let msg = hx(&t["message"]);
    let got = (|| {
        let vk = slh_dsa::VerifyingKey::<P>::try_from(hx(tg(g, t, "pk")).as_slice()).ok()?;
        let sig = slh_dsa::Signature::<P>::try_from(hx(&t["signature"]).as_slice()).ok()?;
        Some(if iface == "internal" {
            vk.slh_verify_internal(&[msg.as_slice()], &sig).is_ok()
        } else {
            vk.try_verify_with_context(&msg, &hx(&t["context"]), &sig).is_ok()
        })
    })()
    .unwrap_or(false);
    if got == want { Ok(R::Pass) } else { Err(format!("verify gave {got}, expected {want} ({})", s(t, "reason"))) }
}

fn slh(mode: &str, g: &Value, t: &Value) -> Result<R, String> {
    macro_rules! go {
        ($p:ty) => {
            match mode {
                "keyGen" => slh_keygen::<$p>(t),
                "sigGen" => slh_siggen::<$p>(g, t),
                "sigVer" => slh_sigver::<$p>(g, t),
                m => Err(format!("unhandled SLH-DSA mode {m}")),
            }
        };
    }
    match s(g, "parameterSet") {
        "SLH-DSA-SHA2-128s" => go!(slh_dsa::Sha2_128s),
        "SLH-DSA-SHA2-256s" => go!(slh_dsa::Sha2_256s),
        p if p.ends_with("-24") => Ok(R::Skip(SLH_24)),
        p if p.starts_with("SLH-DSA-") => Ok(R::Skip(SLH_UNUSED)),
        p => Err(format!("unknown parameter set {p}")),
    }
}

// ---------------------------------------------------------------- driver

#[derive(Default)]
struct Tally {
    pass: usize,
    fail: usize,
    skip: BTreeMap<&'static str, usize>,
}

fn main() {
    let dir = std::env::args().nth(1).expect("usage: acvp <ACVP-Server>/gen-val/json-files");
    // A panicking backend is reported as a failure of that case, not a crash of the run.
    panic::set_hook(Box::new(|_| {}));
    let mut rows = Vec::new();
    let mut bad_sets = 0usize;
    for set in SETS {
        let path = format!("{dir}/{set}/internalProjection.json");
        let Ok(text) = std::fs::read_to_string(&path) else {
            println!("MISSING {path}");
            bad_sets += 1;
            continue;
        };
        let v: Value = serde_json::from_str(&text).expect(&path);
        drop(text);
        let (alg, mode) = (s(&v, "algorithm").to_string(), s(&v, "mode").to_string());
        let mut tally = Tally::default();
        let mut shown = 0usize;
        for g in v["testGroups"].as_array().expect("testGroups") {
            for t in g["tests"].as_array().expect("tests") {
                let r = if t["deferred"].as_bool() == Some(true) {
                    Ok(R::Skip("deferred case (no expected value)"))
                } else {
                    match panic::catch_unwind(AssertUnwindSafe(|| match alg.as_str() {
                        "ML-KEM" => kem(&mode, g, t),
                        "ML-DSA" => dsa(&mode, g, t),
                        "SLH-DSA" => slh(&mode, g, t),
                        a => Err(format!("unknown algorithm {a}")),
                    })) {
                        Ok(r) => r,
                        Err(e) => Err(format!(
                            "panic: {}",
                            e.downcast_ref::<&str>().copied().or(e.downcast_ref::<String>().map(|x| x.as_str())).unwrap_or("?")
                        )),
                    }
                };
                match r {
                    Ok(R::Pass) => tally.pass += 1,
                    Ok(R::Skip(why)) => *tally.skip.entry(why).or_default() += 1,
                    Err(e) => {
                        tally.fail += 1;
                        if shown < 20 {
                            shown += 1;
                            println!("FAIL {set} tgId {} tcId {} ({}): {e}", g["tgId"], t["tcId"], s(g, "parameterSet"));
                        }
                    }
                }
            }
        }
        let skipped: usize = tally.skip.values().sum();
        println!("{set}: pass {}, fail {}, skip {skipped}", tally.pass, tally.fail);
        rows.push((set, tally));
    }

    let (mut p, mut f, mut k) = (0usize, 0usize, 0usize);
    println!();
    println!("| ACVP vector set | pass | fail | skip | skip reasons |");
    println!("|---|---:|---:|---:|---|");
    for (set, t) in &rows {
        let skipped: usize = t.skip.values().sum();
        let why: Vec<String> = t.skip.iter().map(|(w, n)| format!("{n}: {w}")).collect();
        println!("| {set} | {} | {} | {skipped} | {} |", t.pass, t.fail, why.join("; "));
        p += t.pass;
        f += t.fail;
        k += skipped;
    }
    println!("| **total** | **{p}** | **{f}** | **{k}** | |");
    if bad_sets > 0 {
        println!("\n{bad_sets} vector set(s) missing");
    }
    if f > 0 || bad_sets > 0 || p == 0 {
        std::process::exit(1);
    }
}
