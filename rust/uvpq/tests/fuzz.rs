//! Mutation fuzzer over every decoder (no extra toolchain needed; cargo-fuzz needs a C++
//! compiler this laptop lacks). Seeds = the shared vectors + fresh protected keys/rotations.
//! Properties: never panic; a mutated signature/rotation/protected key is never accepted;
//! a mutated envelope either fails or yields exactly the original plaintext and signer
//! (the only accepted case: bytes inside another recipient's stanza).
//!   UVPQ_FUZZ_ITERS=20000 UVPQ_FUZZ_SEED=7 cargo test --release --test fuzz

use serde_json::Value;
use uvpq::keys::{protect_secret_key, unprotect_secret_key, Protector, RotationArgs};
use uvpq::suites::Policy;
use uvpq::{objects, open, OpenOptions, KIND};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*: deterministic, reproducible from UVPQ_FUZZ_SEED
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// Always returns bytes different from `b`.
fn mutate(r: &mut Rng, b: &[u8]) -> Vec<u8> {
    loop {
        let mut m = b.to_vec();
        match r.below(6) {
            0 => {
                let i = r.below(m.len());
                m[i] ^= 1 << r.below(8);
            }
            1 => {
                let i = r.below(m.len());
                m[i] = r.next() as u8;
            }
            2 => m.truncate(r.below(m.len())),
            3 => {
                let i = r.below(m.len() + 1);
                m.insert(i, r.next() as u8);
            }
            4 => {
                let i = r.below(m.len());
                m.remove(i);
            }
            _ => {
                // length-field attack: overwrite 4 bytes with a big/small value
                if m.len() >= 4 {
                    let i = r.below(m.len() - 3);
                    let v: u32 = if r.below(2) == 0 { u32::MAX - r.below(16) as u32 } else { r.below(64) as u32 };
                    m[i..i + 4].copy_from_slice(&v.to_be_bytes());
                }
            }
        }
        if m != b {
            return m;
        }
    }
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn fuzz_all_decoders() {
    let iters: usize = std::env::var("UVPQ_FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(1500);
    let seed: u64 = std::env::var("UVPQ_FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x5556_5051);
    let mut r = Rng(seed | 1);
    let p = Policy::default();
    let v: Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/../../vectors/uvpq-v1-vectors.json", env!("CARGO_MANIFEST_DIR"))).unwrap()).unwrap();
    let key = |n: &str, k| objects::decode_secret_key(&hx(&v["keys"][n]["secret_object"]), k, &p).unwrap();
    let alice = key("alice_kem", KIND::KEM_SECRET_KEY);
    let bob = key("bob_kem", KIND::KEM_SECRET_KEY);
    let carol = key("carol_kem", KIND::KEM_SECRET_KEY); // KEM suite 0x0002
    let n_env = v["envelopes"].as_array().unwrap().len();
    let signer = key("signer_mldsa65_ed25519", KIND::SIG_SECRET_KEY);
    let signers = vec![signer.public_key.clone()];
    let kek = [7u8; 32];
    let protected = protect_secret_key(&signer, &Protector::Kek(&kek), "fuzz").unwrap();
    let new_kem = objects::generate_kem_key();
    let rotation = uvpq::issue_rotation(&RotationArgs {
        authority: &signer, old_key: &alice.public_key, new_key: &new_kem.public_key, new_secret: None,
        issued_at_ms: 1, old_key_not_after_ms: 2, reason: 1,
    })
    .unwrap();
    let (mut env_ok, mut env_same, mut sig_n, mut other_n) = (0, 0, 0, 0);

    for i in 0..iters {
        match i % 5 {
            0 | 1 => {
                let e = &v["envelopes"][r.below(n_env)];
                let orig = hx(&e["object"]);
                let m = mutate(&mut r, &orig);
                let k = match e["open_with"].as_str().unwrap() {
                    "alice_kem" => &alice,
                    "carol_kem" => &carol,
                    _ => &bob,
                };
                let keys = [k];
                let o = OpenOptions { allow_v1: true, context: e["context"].as_str().unwrap(), keys: &keys, signers: &signers, require_signature: false, allow_unsigned: true, policy: p.clone() };
                if let Ok(got) = open(&m, &o) {
                    // only possible change: the stanza of the recipient who is not opening
                    let name = e["name"].as_str().unwrap().trim_start_matches("v2-");
                    let multi = name == "two-recipients-two-chunks" || name == "mixed-suites-signed";
                    assert!(multi, "iter {i}: mutated single-recipient envelope accepted");
                    assert_eq!(*got.plaintext, hx(&e["plaintext"]), "iter {i}: mutated envelope opened to different plaintext");
                    assert_eq!(got.signer.is_some(), e.get("signer").is_some(), "iter {i}: signer status changed");
                    env_same += 1;
                }
                env_ok += 1;
            }
            2 => {
                let s = &v["signatures"][r.below(2)];
                let pk = objects::decode_public_key(&hx(&v["keys"][s["signer"].as_str().unwrap()]["public_object"]), KIND::SIG_PUBLIC_KEY, &p).unwrap();
                let (msg, obj) = (hx(&s["message"]), hx(&s["object"]));
                let ctx = s["context"].as_str().unwrap();
                if r.below(4) == 0 {
                    assert!(!objects::verify(&pk, ctx, &mutate(&mut r, &msg), &obj, &p).unwrap(), "iter {i}: mutated message accepted");
                } else {
                    let m = mutate(&mut r, &obj);
                    assert!(!objects::verify(&pk, ctx, &msg, &m, &p).unwrap_or(false), "iter {i}: mutated signature accepted");
                }
                sig_n += 1;
            }
            3 => {
                let m = mutate(&mut r, &protected);
                assert!(unprotect_secret_key(&m, &Protector::Kek(&kek), KIND::SIG_SECRET_KEY, &p).is_err(), "iter {i}: mutated protected key accepted");
                let kn = if r.below(2) == 0 { "alice_kem" } else { "carol_kem" };
                let pk = mutate(&mut r, &hx(&v["keys"][kn]["public_object"]));
                let _ = objects::decode_public_key(&pk, KIND::KEM_PUBLIC_KEY, &p);
                let _ = objects::decode_secret_key(&pk, KIND::KEM_SECRET_KEY, &p);
                other_n += 1;
            }
            _ => {
                let m = mutate(&mut r, &rotation);
                assert!(uvpq::verify_rotation(&m, &signer.public_key, &p).is_err(), "iter {i}: mutated rotation accepted");
                other_n += 1;
            }
        }
    }
    println!("fuzz seed {seed}: {iters} iterations; envelopes {env_ok} ({env_same} accepted with identical plaintext), signatures {sig_n}, keys/rotations {other_n}; 0 failures");
}
