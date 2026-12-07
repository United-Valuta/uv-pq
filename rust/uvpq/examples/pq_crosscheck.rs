//! Differential check of the raw FIPS 203/204 primitives under UV-PQ (RustCrypto ml-kem / ml-dsa)
//! against other implementations (liboqs, OpenSSL via the TS core, Go crypto/mlkem). Raw keys and
//! ciphertexts only, not the UV-PQ envelope format. Shared JSON shape (as in
//! vectors/liboqs-0.16.0-crosscheck.json):
//!   kem: {alg: ml_kem_768|ml_kem_1024, dz (d||z), m?, pk, ct, ss}
//!   sig: {alg: ml_dsa_65|ml_dsa_87|slh_dsa_pure_sha2_128s, xi?, sk?, pk, msg, ctx, sig}
//!
//!   cargo run --release --example pq_crosscheck -- produce <out.json> [n]
//!   cargo run --release --example pq_crosscheck -- consume <in.json>   (exit 1 on any mismatch)
//! Throwaway random keys only.

use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, Seed, B32};
use serde_json::{json, Value};
use uvpq::primitives::random;

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap_or("")).unwrap_or_default()
}

macro_rules! kem_produce {
    ($p:ty, $alg:expr, $n:expr, $out:expr) => {{
        for _ in 0..$n {
            let (dz, m) = (random::<64>(), random::<32>());
            let dk = DecapsulationKey::<$p>::from_seed(Seed::from(dz));
            let pk = dk.encapsulation_key().to_bytes();
            let (ct, ss) = dk.encapsulation_key().encapsulate_deterministic(&B32::from(m));
            $out.push(json!({"alg": $alg, "dz": hex::encode(dz), "m": hex::encode(m),
                "pk": hex::encode(pk), "ct": hex::encode(ct), "ss": hex::encode(ss)}));
        }
    }};
}

/// Returns a list of failure descriptions for one KEM case.
macro_rules! kem_consume {
    ($p:ty, $c:expr) => {{
        let mut bad = Vec::new();
        let dz = hx(&$c["dz"]);
        match Seed::try_from(dz.as_slice()) {
            Err(_) => bad.push("dz length".to_string()),
            Ok(seed) => {
                let dk = DecapsulationKey::<$p>::from_seed(seed);
                let pk = dk.encapsulation_key().to_bytes().to_vec();
                if pk != hx(&$c["pk"]) {
                    bad.push("keygen(d||z): pk differs".into());
                }
                // Encapsulation key import must accept the producer's pk (modulus check passes).
                let pk_in = hx(&$c["pk"]);
                let imported = match pk_in.as_slice().try_into() {
                    Ok(arr) => EncapsulationKey::<$p>::new(arr).is_ok(),
                    Err(_) => false,
                };
                if !imported {
                    bad.push("pk rejected on import".into());
                }
                let (ct, ss) = (hx(&$c["ct"]), hx(&$c["ss"]));
                if $c.get("m").is_some() {
                    match B32::try_from(hx(&$c["m"]).as_slice()) {
                        Ok(m) => {
                            let (ct2, ss2) = dk.encapsulation_key().encapsulate_deterministic(&m);
                            if ct2.to_vec() != ct || ss2.to_vec() != ss {
                                bad.push("encaps_derand(m): ct/ss differ".into());
                            }
                        }
                        Err(_) => bad.push("m length".into()),
                    }
                }
                match dk.decapsulate_slice(&ct) {
                    Ok(k) if k.to_vec() == ss => {}
                    Ok(_) => bad.push("decaps: ss differs".into()),
                    Err(_) => bad.push("decaps: ct length".into()),
                }
                // Implicit rejection: a flipped ciphertext byte gives a different key, not an error.
                let mut t = ct.clone();
                if let Some(b) = t.get_mut(ct.len() / 2) {
                    *b ^= 1;
                }
                match dk.decapsulate_slice(&t) {
                    Ok(k) if k.to_vec() != ss => {}
                    _ => bad.push("implicit rejection on tampered ct".into()),
                }
            }
        }
        bad
    }};
}

fn dsa_produce<P: ml_dsa::MlDsaParams>(alg: &str, n: usize, out: &mut Vec<Value>) {
    for i in 0..n {
        let xi = random::<32>();
        let sk = ml_dsa::ExpandedSigningKey::<P>::from_seed(&ml_dsa::B32::from(xi));
        let msg = random::<64>()[..(33 + i)].to_vec();
        let ctx = format!("UVPQ-crosscheck-rs-{i}").into_bytes();
        let mut rng = getrandom::SysRng;
        let sig = sk.sign_randomized(&msg, &ctx, &mut rng).expect("sign").encode();
        out.push(json!({"alg": alg, "xi": hex::encode(xi), "pk": hex::encode(sk.verifying_key().encode()),
            "msg": hex::encode(&msg), "ctx": hex::encode(&ctx), "sig": hex::encode(sig)}));
    }
}

fn dsa_consume<P: ml_dsa::MlDsaParams>(c: &Value) -> Vec<String> {
    let mut bad = Vec::new();
    let pk = hx(&c["pk"]);
    if c.get("xi").is_some() {
        match ml_dsa::B32::try_from(hx(&c["xi"]).as_slice()) {
            Ok(xi) => {
                if ml_dsa::ExpandedSigningKey::<P>::from_seed(&xi).verifying_key().encode().to_vec() != pk {
                    bad.push("keygen(xi): pk differs".into());
                }
            }
            Err(_) => bad.push("xi length".into()),
        }
    }
    let (msg, ctx, sig) = (hx(&c["msg"]), hx(&c["ctx"]), hx(&c["sig"]));
    let verify = |s: &[u8]| -> bool {
        let Ok(epk) = ml_dsa::EncodedVerifyingKey::<P>::try_from(pk.as_slice()) else { return false };
        let Ok(es) = ml_dsa::EncodedSignature::<P>::try_from(s) else { return false };
        let Some(s) = ml_dsa::Signature::<P>::decode(&es) else { return false };
        ml_dsa::VerifyingKey::<P>::decode(&epk).verify_with_context(&msg, &ctx, &s)
    };
    if !verify(&sig) {
        bad.push("signature rejected".into());
    }
    let mut t = sig.clone();
    if let Some(b) = t.get_mut(sig.len() / 2) {
        *b ^= 1;
    }
    if verify(&t) {
        bad.push("tampered signature accepted".into());
    }
    bad
}

fn slh_consume(c: &Value) -> Vec<String> {
    use slh_dsa::{Sha2_128s, Signature, VerifyingKey};
    let (pk, msg, ctx, sig) = (hx(&c["pk"]), hx(&c["msg"]), hx(&c["ctx"]), hx(&c["sig"]));
    let ok = |s: &[u8]| {
        let (Ok(vk), Ok(s)) = (VerifyingKey::<Sha2_128s>::try_from(pk.as_slice()), Signature::<Sha2_128s>::try_from(s)) else {
            return false;
        };
        vk.try_verify_with_context(&msg, &ctx, &s).is_ok()
    };
    let mut bad = Vec::new();
    if !ok(&sig) {
        bad.push("signature rejected".into());
    }
    let mut t = sig.clone();
    if let Some(b) = t.get_mut(sig.len() / 2) {
        *b ^= 1;
    }
    if ok(&t) {
        bad.push("tampered signature accepted".into());
    }
    bad
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (mode, path) = (args.get(1).map(String::as_str), args.get(2));
    match (mode, path) {
        (Some("produce"), Some(path)) => {
            let n: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(8);
            let (mut kem, mut sig) = (Vec::new(), Vec::new());
            kem_produce!(ml_kem::MlKem768, "ml_kem_768", n, kem);
            kem_produce!(ml_kem::MlKem1024, "ml_kem_1024", n, kem);
            dsa_produce::<ml_dsa::MlDsa65>("ml_dsa_65", n / 2, &mut sig);
            dsa_produce::<ml_dsa::MlDsa87>("ml_dsa_87", n / 2, &mut sig);
            let doc = json!({"producer": format!("uvpq-rust {} (ml-kem 0.3.4, ml-dsa 0.1.2)", env!("CARGO_PKG_VERSION")), "kem": kem, "sig": sig});
            std::fs::write(path, doc.to_string()).expect("write");
            println!("uvpq-rust: wrote {} KEM + {} signature cases", kem.len(), sig.len());
        }
        (Some("consume"), Some(path)) => {
            let v: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("read")).expect("json");
            let empty = Vec::new();
            let (mut n, mut failed) = (0usize, 0usize);
            let cases = v["kem"].as_array().unwrap_or(&empty).iter().chain(v["sig"].as_array().unwrap_or(&empty));
            for c in cases {
                let alg = c["alg"].as_str().unwrap_or("?");
                let bad = match alg {
                    "ml_kem_768" => kem_consume!(ml_kem::MlKem768, c),
                    "ml_kem_1024" => kem_consume!(ml_kem::MlKem1024, c),
                    "ml_dsa_65" => dsa_consume::<ml_dsa::MlDsa65>(c),
                    "ml_dsa_87" => dsa_consume::<ml_dsa::MlDsa87>(c),
                    "slh_dsa_pure_sha2_128s" => slh_consume(c),
                    _ => vec![format!("unknown alg {alg}")],
                };
                n += 1;
                if !bad.is_empty() {
                    failed += 1;
                    println!("FAIL case {n} {alg}: {}", bad.join("; "));
                }
            }
            let producer = v["producer"].as_str().or(v["liboqs"].as_str()).unwrap_or("unknown");
            println!("uvpq-rust consumed {path} (producer {producer}): {}/{n} cases agree", n - failed);
            if failed > 0 || n == 0 {
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!("usage: pq_crosscheck produce <out.json> [n] | consume <in.json>");
            std::process::exit(2);
        }
    }
}
