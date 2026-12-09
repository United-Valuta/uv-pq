//! Runs C2SP/wycheproof vectors (testvectors_v1, Apache-2.0) for the classical half of UV-PQ's hybrids
//! and its symmetric layer: AES-256-GCM, HKDF-SHA-256/384/512, X25519, Ed25519 and ECDH P-384 (raw
//! points). The PQ half is covered by `examples/wycheproof.rs`. Vectors are cloned in CI
//! (conformance.yml, pinned commit), not committed.
//!
//!   cargo run --release --example wycheproof_classic -- <wycheproof>/testvectors_v1
//!
//! What runs through UV-PQ itself: AES-256-GCM via `uvpq::primitives::aes_gcm_{seal,open}` and
//! HKDF-SHA-512 via `uvpq::primitives::hkdf`. The rest drives the pinned backends exactly the way
//! the core does (x25519-dalek with the contributory check, ed25519-dalek `verify_strict`, p384 with
//! uncompressed 97-byte points only).
//!
//! Rules: "valid" must succeed with the exact output, "invalid" must be refused, "acceptable" may go
//! either way (UV-PQ refuses low-order X25519 points and compressed P-384 points by design).
//! Out-of-scope parameters (AES-128/192, IVs other than 96 bits, tags other than 128 bits) are counted
//! as skipped, not passed. A missing file fails the run. Exit 1 on any disagreement.

use std::panic::{self, AssertUnwindSafe};

use hkdf::Hkdf;
use p384::elliptic_curve::sec1::FromSec1Point;
use serde_json::Value;
use x25519_dalek::{PublicKey as XPub, StaticSecret};

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap_or("")).unwrap_or_default()
}

/// Ok(Some(true)) = accepted with matching output, Ok(Some(false)) = refused, Ok(None) = skipped,
/// Err = accepted with a wrong output.
type Outcome = Result<Option<bool>, String>;

fn aes_gcm(g: &Value, t: &Value) -> Outcome {
    if g["keySize"] != 256 || g["ivSize"] != 96 || g["tagSize"] != 128 {
        return Ok(None);
    }
    let key: [u8; 32] = hx(&t["key"]).try_into().map_err(|_| "key length")?;
    let iv: [u8; 12] = hx(&t["iv"]).try_into().map_err(|_| "iv length")?;
    let (aad, msg) = (hx(&t["aad"]), hx(&t["msg"]));
    let mut ct = hx(&t["ct"]);
    ct.extend(hx(&t["tag"]));
    let opened = uvpq::primitives::aes_gcm_open(&key, &iv, &aad, &ct);
    match opened {
        Err(_) => Ok(Some(false)),
        Ok(pt) if pt != msg => Err("decrypt output differs".into()),
        Ok(_) => {
            // Encryption is deterministic for a fixed (key, iv): it must give the same ct || tag.
            if uvpq::primitives::aes_gcm_seal(&key, &iv, &aad, &msg) != ct {
                return Err("encrypt output differs".into());
            }
            Ok(Some(true))
        }
    }
}

fn hkdf_case(hash: &str, t: &Value) -> Outcome {
    let (ikm, salt, info) = (hx(&t["ikm"]), hx(&t["salt"]), hx(&t["info"]));
    let size = t["size"].as_u64().ok_or("size")? as usize;
    let mut out = vec![0u8; size];
    // Wycheproof treats an empty salt as "no salt", which RFC 5869 defines as HashLen zero bytes; the
    // hkdf crate does the same for Some(&[]) (HMAC pads the key), so both spellings must agree.
    let ok = match hash {
        "SHA-256" => Hkdf::<sha2::Sha256>::new(Some(&salt), &ikm).expand(&info, &mut out).is_ok(),
        "SHA-384" => Hkdf::<sha2::Sha384>::new(Some(&salt), &ikm).expand(&info, &mut out).is_ok(),
        "SHA-512" => {
            if size > 255 * 64 {
                false
            } else {
                // Through UV-PQ's own HKDF (SHA-512 is what the envelope uses).
                panic::catch_unwind(AssertUnwindSafe(|| uvpq::primitives::hkdf(&ikm, &salt, &info, &mut out))).is_ok()
            }
        }
        _ => return Err(format!("unknown hash {hash}")),
    };
    if !ok {
        return Ok(Some(false));
    }
    if out != hx(&t["okm"]) {
        return Err("okm differs".into());
    }
    Ok(Some(true))
}

fn x25519(t: &Value) -> Outcome {
    let (Ok(sk), Ok(pk)) = (<[u8; 32]>::try_from(hx(&t["private"])), <[u8; 32]>::try_from(hx(&t["public"]))) else {
        return Ok(Some(false));
    };
    let ss = StaticSecret::from(sk).diffie_hellman(&XPub::from(pk));
    if !ss.was_contributory() {
        return Ok(Some(false)); // UV-PQ's X-Wing / KEM path refuses this
    }
    if ss.as_bytes()[..] != hx(&t["shared"])[..] {
        return Err("shared secret differs".into());
    }
    Ok(Some(true))
}

fn ed25519(g: &Value, t: &Value) -> Outcome {
    let Ok(pk) = <[u8; 32]>::try_from(hx(&g["publicKey"]["pk"])) else { return Ok(Some(false)) };
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else { return Ok(Some(false)) };
    let Ok(sig) = <[u8; 64]>::try_from(hx(&t["sig"])) else { return Ok(Some(false)) };
    Ok(Some(vk.verify_strict(&hx(&t["msg"]), &ed25519_dalek::Signature::from_bytes(&sig)).is_ok()))
}

fn ecdh_p384(t: &Value) -> Outcome {
    let public = hx(&t["public"]);
    if public.len() != 97 || public[0] != 0x04 {
        return Ok(Some(false)); // UV-PQ accepts only uncompressed points
    }
    let Ok(pt) = p384::Sec1Point::from_bytes(&public[..]) else { return Ok(Some(false)) };
    let Some(peer) = p384::PublicKey::from_sec1_point(&pt).into_option() else { return Ok(Some(false)) };
    let mut d = hx(&t["private"]);
    while d.len() > 48 && d[0] == 0 {
        d.remove(0);
    }
    if d.len() < 48 {
        let mut p = vec![0u8; 48 - d.len()];
        p.extend(d);
        d = p;
    }
    let Ok(sk) = p384::SecretKey::from_slice(&d) else { return Ok(Some(false)) };
    let z = sk.diffie_hellman(&peer); // as the core's mlkem1024_p384::dh
    if z.raw_secret_bytes()[..] != hx(&t["shared"])[..] {
        return Err("shared secret differs".into());
    }
    Ok(Some(true))
}

fn main() {
    let dir = std::env::args().nth(1).expect("usage: wycheproof_classic <testvectors_v1 dir>");
    let files: &[&str] = &[
        "aes_gcm_test.json",
        "hkdf_sha256_test.json", "hkdf_sha384_test.json", "hkdf_sha512_test.json",
        "x25519_test.json",
        "ed25519_test.json",
        "ecdh_secp384r1_ecpoint_test.json",
    ];
    panic::set_hook(Box::new(|_| {}));
    let (mut total, mut failed, mut skipped) = (0usize, 0usize, 0usize);
    println!("| file | cases | skipped (out of scope) | disagreements |\n|---|---|---|---|");
    for f in files {
        let text = std::fs::read_to_string(format!("{dir}/{f}")).unwrap_or_else(|e| panic!("{f}: {e}"));
        let v: Value = serde_json::from_str(&text).expect(f);
        let (mut n, mut bad, mut skip) = (0usize, 0usize, 0usize);
        for g in v["testGroups"].as_array().expect("testGroups") {
            for t in g["tests"].as_array().expect("tests") {
                n += 1;
                let r = panic::catch_unwind(AssertUnwindSafe(|| match *f {
                    "aes_gcm_test.json" => aes_gcm(g, t),
                    "hkdf_sha256_test.json" => hkdf_case("SHA-256", t),
                    "hkdf_sha384_test.json" => hkdf_case("SHA-384", t),
                    "hkdf_sha512_test.json" => hkdf_case("SHA-512", t),
                    "x25519_test.json" => x25519(t),
                    "ed25519_test.json" => ed25519(g, t),
                    "ecdh_secp384r1_ecpoint_test.json" => ecdh_p384(t),
                    _ => Err(format!("unhandled file {f}")),
                }))
                .unwrap_or_else(|_| Err("panicked".into()));
                let want = t["result"].as_str().unwrap_or("");
                let agree = match (&r, want) {
                    (Ok(None), _) => {
                        skip += 1;
                        true
                    }
                    (Err(_), _) => false,
                    (Ok(Some(true)), "valid") | (Ok(Some(false)), "invalid") | (Ok(Some(_)), "acceptable") => true,
                    _ => false,
                };
                if !agree {
                    bad += 1;
                    eprintln!("{f} tcId {} ({want}): {:?}", t["tcId"], r);
                }
            }
        }
        println!("| {f} | {n} | {skip} | {bad} |");
        total += n;
        failed += bad;
        skipped += skip;
    }
    println!("\nTotal {total}, skipped {skipped}, disagreements {failed}.");
    if failed > 0 || total == 0 {
        std::process::exit(1);
    }
}
