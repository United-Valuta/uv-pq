//! Harness for the Crucible conformance suite (https://github.com/symbolicsoft/crucible).
//!
//! Crucible talks to a harness over stdin/stdout, one JSON object per line (protocol as
//! described in Crucible's README, "Harness Protocol"). This file is UV-PQ's own code; no
//! Crucible code is copied here. Crucible itself is cloned and built only in CI
//! (.github/workflows/conformance.yml).
//!
//! What is tested: the ML-KEM (FIPS 203) and ML-DSA (FIPS 204) code that UV-PQ uses inside
//! its hybrids, i.e. RustCrypto `ml-kem` 0.3.4 and `ml-dsa` 0.1.2 (exact pins in Cargo.toml).
//! UV-PQ itself only uses ML-KEM-768/1024 and ML-DSA-65/87 and never imports expanded
//! (legacy-format) secret keys; the harness also exposes ML-KEM-512, ML-DSA-44 and the
//! expanded-key formats because Crucible's batteries address the FIPS functions directly.
//!
//! Function map (FIPS "internal" algorithms, as Crucible requires):
//!   ML_KEM_KeyGen  (d||z)        -> DecapsulationKey::from_seed, dk in the FIPS 203 expanded form
//!   ML_KEM_Encaps  (ek, m)       -> EncapsulationKey::new (modulus check, §7.2) + encapsulate_deterministic
//!   ML_KEM_Decaps  (c, dk)       -> from_expanded_bytes (hash check, §7.3) + decapsulate_slice
//!   ML_DSA_KeyGen  (xi)          -> SigningKey::from_seed, sk in the FIPS 204 encoded form
//!   ML_DSA_Sign    (sk, M', rnd) -> ExpandedSigningKey::sign_internal (Algorithm 7)
//!   ML_DSA_Verify  (pk, M', sig) -> VerifyingKey::verify_internal (Algorithm 8)
//! The low-level functions (Compress_d, NTT, SampleNTT, ...) are not public in RustCrypto and are
//! answered with {"unsupported":true}; Crucible then skips those tests.
//!
//! Robustness: every request runs under catch_unwind, so a panic inside a backend (for example
//! `ExpandedSigningKey::from_expanded` on a malformed key, which the crate documents as
//! possibly panicking) becomes {"error":...} and is visible in Crucible's output instead of
//! killing the harness.
//!
//! Run: cargo build --release --example crucible_harness
//!      crucible target/release/examples/crucible_harness [--battery ml-dsa]

#![allow(deprecated)] // the expanded key encodings are deprecated in RustCrypto but are what FIPS/Crucible use

use std::io::{self, BufRead, Write};
use std::panic::{self, AssertUnwindSafe};

use serde_json::{json, Map, Value};

type Out = Result<Map<String, Value>, String>;

fn hx(req: &Value, key: &str) -> Result<Vec<u8>, String> {
    let s = req["inputs"][key].as_str().ok_or_else(|| format!("missing input '{key}'"))?;
    hex::decode(s).map_err(|e| format!("bad hex in '{key}': {e}"))
}

fn param(req: &Value, key: &str) -> Option<i64> {
    req["params"][key].as_i64()
}

fn outputs(pairs: &[(&str, &[u8])]) -> Out {
    Ok(pairs.iter().map(|(k, v)| (k.to_string(), Value::String(hex::encode(v)))).collect())
}

// ---------------------------------------------------------------- ML-KEM

macro_rules! kem_keygen {
    ($p:ty, $rand:expr) => {{
        use ml_kem::{DecapsulationKey, ExpandedKeyEncoding, KeyExport, Seed};
        let seed = Seed::try_from($rand.as_slice()).map_err(|_| "randomness must be 64 bytes (d||z)".to_string())?;
        let dk = DecapsulationKey::<$p>::from_seed(seed);
        let ek = dk.encapsulation_key().to_bytes();
        let dk_bytes = dk.to_expanded_bytes();
        outputs(&[("ek", ek.as_slice()), ("dk", dk_bytes.as_slice())])
    }};
}

macro_rules! kem_encaps {
    ($p:ty, $ek:expr, $m:expr) => {{
        use ml_kem::{EncapsulationKey, B32};
        let key = EncapsulationKey::<$p>::new($ek.as_slice().try_into().map_err(|_| "ek length".to_string())?)
            .map_err(|_| "encapsulation key rejected (FIPS 203 §7.2 modulus check)".to_string())?;
        let m = B32::try_from($m.as_slice()).map_err(|_| "randomness must be 32 bytes".to_string())?;
        let (c, k) = key.encapsulate_deterministic(&m);
        outputs(&[("c", c.as_slice()), ("K", k.as_slice())])
    }};
}

macro_rules! kem_decaps {
    ($p:ty, $dk:expr, $c:expr) => {{
        use ml_kem::{array::Array, Decapsulate, DecapsulationKey, ExpandedKeyEncoding};
        let enc = Array::try_from($dk.as_slice()).map_err(|_| "dk length".to_string())?;
        let dk = DecapsulationKey::<$p>::from_expanded_bytes(&enc)
            .map_err(|_| "decapsulation key rejected (FIPS 203 §7.3 hash check)".to_string())?;
        let k = dk.decapsulate_slice($c.as_slice()).map_err(|_| "ciphertext length".to_string())?;
        outputs(&[("K", k.as_slice())])
    }};
}

fn ml_kem_keygen(req: &Value) -> Out {
    let rand = hx(req, "randomness")?;
    match param(req, "param_set").ok_or("missing param 'param_set'")? {
        512 => kem_keygen!(ml_kem::MlKem512, rand),
        768 => kem_keygen!(ml_kem::MlKem768, rand),
        1024 => kem_keygen!(ml_kem::MlKem1024, rand),
        p => Err(format!("unsupported param_set {p}")),
    }
}

fn ml_kem_encaps(req: &Value) -> Out {
    let ek = hx(req, "ek")?;
    let m = hx(req, "randomness")?;
    // Crucible sends no param_set here; FIPS 203 sizes are distinct, so the length selects it.
    match ek.len() {
        800 => kem_encaps!(ml_kem::MlKem512, ek, m),
        1184 => kem_encaps!(ml_kem::MlKem768, ek, m),
        1568 => kem_encaps!(ml_kem::MlKem1024, ek, m),
        n => Err(format!("invalid encapsulation key length {n}")),
    }
}

fn ml_kem_decaps(req: &Value) -> Out {
    let c = hx(req, "c")?;
    let dk = hx(req, "dk")?;
    match dk.len() {
        1632 => kem_decaps!(ml_kem::MlKem512, dk, c),
        2400 => kem_decaps!(ml_kem::MlKem768, dk, c),
        3168 => kem_decaps!(ml_kem::MlKem1024, dk, c),
        n => Err(format!("invalid decapsulation key length {n}")),
    }
}

// ---------------------------------------------------------------- ML-DSA

fn dsa_keygen<P: ml_dsa::MlDsaParams>(xi: &[u8]) -> Out {
    let seed = ml_dsa::B32::try_from(xi).map_err(|_| "seed must be 32 bytes".to_string())?;
    let sk = ml_dsa::SigningKey::<P>::from_seed(&seed);
    let pk = sk.expanded_key().verifying_key().encode();
    let sk_bytes = sk.expanded_key().to_expanded();
    outputs(&[("pk", pk.as_slice()), ("sk", sk_bytes.as_slice())])
}

fn dsa_sign<P: ml_dsa::MlDsaParams>(sk: &[u8], msg: &[u8], rnd: &[u8]) -> Out {
    let enc = ml_dsa::ExpandedSigningKeyBytes::<P>::try_from(sk).map_err(|_| "sk length".to_string())?;
    let key = ml_dsa::ExpandedSigningKey::<P>::from_expanded(&enc);
    let rnd = ml_dsa::B32::try_from(rnd).map_err(|_| "rnd must be 32 bytes".to_string())?;
    let sig = key.sign_internal(&[msg], &rnd).encode();
    outputs(&[("signature", sig.as_slice())])
}

fn dsa_verify<P: ml_dsa::MlDsaParams>(pk: &[u8], msg: &[u8], sig: &[u8]) -> Out {
    // FIPS 204 §3.6.2: wrong-length or undecodable inputs verify as false, not as an error.
    let valid = (|| {
        let epk = ml_dsa::EncodedVerifyingKey::<P>::try_from(pk).ok()?;
        let esig = ml_dsa::EncodedSignature::<P>::try_from(sig).ok()?;
        let s = ml_dsa::Signature::<P>::decode(&esig)?;
        Some(ml_dsa::VerifyingKey::<P>::decode(&epk).verify_internal(msg, &s))
    })()
    .unwrap_or(false);
    outputs(&[("valid", &[valid as u8][..])])
}

/// param_set if Crucible sent one, otherwise from a FIPS 204 size (pk or sk).
fn dsa_set(req: &Value, len: usize, sizes: [usize; 3]) -> Result<i64, String> {
    if let Some(p) = param(req, "param_set") {
        return Ok(p);
    }
    match sizes.iter().position(|&s| s == len) {
        Some(0) => Ok(44),
        Some(1) => Ok(65),
        Some(2) => Ok(87),
        _ => Err(format!("cannot infer ML-DSA parameter set from length {len}")),
    }
}

fn ml_dsa_keygen(req: &Value) -> Out {
    let xi = hx(req, "seed")?;
    match param(req, "param_set").ok_or("missing param 'param_set'")? {
        44 => dsa_keygen::<ml_dsa::MlDsa44>(&xi),
        65 => dsa_keygen::<ml_dsa::MlDsa65>(&xi),
        87 => dsa_keygen::<ml_dsa::MlDsa87>(&xi),
        p => Err(format!("unsupported param_set {p}")),
    }
}

fn ml_dsa_sign(req: &Value) -> Out {
    let (sk, msg, rnd) = (hx(req, "sk")?, hx(req, "message")?, hx(req, "rnd")?);
    match dsa_set(req, sk.len(), [2560, 4032, 4896])? {
        44 => dsa_sign::<ml_dsa::MlDsa44>(&sk, &msg, &rnd),
        65 => dsa_sign::<ml_dsa::MlDsa65>(&sk, &msg, &rnd),
        87 => dsa_sign::<ml_dsa::MlDsa87>(&sk, &msg, &rnd),
        p => Err(format!("unsupported param_set {p}")),
    }
}

fn ml_dsa_verify(req: &Value) -> Out {
    let (pk, msg) = (hx(req, "pk")?, hx(req, "message")?);
    // Crucible's batteries send the signature as "sigma"; the README table says "signature".
    let sig = hx(req, "sigma").or_else(|_| hx(req, "signature"))?;
    match dsa_set(req, pk.len(), [1312, 1952, 2592]) {
        Ok(44) => dsa_verify::<ml_dsa::MlDsa44>(&pk, &msg, &sig),
        Ok(65) => dsa_verify::<ml_dsa::MlDsa65>(&pk, &msg, &sig),
        Ok(87) => dsa_verify::<ml_dsa::MlDsa87>(&pk, &msg, &sig),
        Ok(p) => Err(format!("unsupported param_set {p}")),
        Err(_) => outputs(&[("valid", &[0u8][..])]),
    }
}

// ---------------------------------------------------------------- loop

const FUNCTIONS: [&str; 6] =
    ["ML_KEM_KeyGen", "ML_KEM_Encaps", "ML_KEM_Decaps", "ML_DSA_KeyGen", "ML_DSA_Sign", "ML_DSA_Verify"];

fn handle(req: &Value) -> Value {
    let f: fn(&Value) -> Out = match req["function"].as_str().unwrap_or("") {
        "ML_KEM_KeyGen" => ml_kem_keygen,
        "ML_KEM_Encaps" => ml_kem_encaps,
        "ML_KEM_Decaps" => ml_kem_decaps,
        "ML_DSA_KeyGen" => ml_dsa_keygen,
        "ML_DSA_Sign" => ml_dsa_sign,
        "ML_DSA_Verify" => ml_dsa_verify,
        _ => return json!({ "unsupported": true }),
    };
    match panic::catch_unwind(AssertUnwindSafe(|| f(req))) {
        Ok(Ok(o)) => json!({ "outputs": o }),
        Ok(Err(e)) => json!({ "error": e }),
        Err(_) => json!({ "error": "backend panicked on this input" }),
    }
}

fn main() {
    // A backend panic is reported as an error response; keep stderr to one short line.
    panic::set_hook(Box::new(|i| eprintln!("crucible_harness: caught panic: {i}")));
    let mut out = io::stdout().lock();
    let hello = json!({
        "implementation": format!("uvpq-{} (RustCrypto ml-kem 0.3.4, ml-dsa 0.1.2)", env!("CARGO_PKG_VERSION")),
        "functions": FUNCTIONS,
    });
    writeln!(out, "{hello}").expect("stdout");
    out.flush().expect("stdout");
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(line) {
            Ok(req) => handle(&req),
            Err(e) => json!({ "error": format!("invalid JSON: {e}") }),
        };
        writeln!(out, "{resp}").expect("stdout");
        out.flush().expect("stdout");
    }
}
