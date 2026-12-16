//! Adaptive, structure-aware fuzzer (research round 2026-12-09). It models what an automated (AI-assisted)
//! attacker does beyond random bit flips:
//! * it knows the wire grammar: it finds candidate length fields (u8/u16/u32 big-endian values that fit the
//!   remaining bytes) and drives them to boundary values;
//! * it uses a dictionary of format tokens (magics, suite ids, kinds, reserved contexts);
//! * it splices objects of different kinds into each other (type confusion) and duplicates/swaps chunks;
//! * it stacks 1..8 mutations;
//! * it is feedback-driven: a mutant that produces an error not seen before for that target is kept in the
//!   corpus and mutated further (error variant + message as a cheap coverage signal).
//! Properties: never panic; no mutant of a signature, rotation, protected key (KEK or hardware), provenance statement or
//! single-recipient envelope is ever accepted.
//!   UVPQ_AFUZZ_ITERS=50000 UVPQ_AFUZZ_SEED=7 cargo test --release --test fuzz_adaptive -- --nocapture

use std::collections::{HashMap, HashSet};
use uvpq::keys::{protect_secret_key, unprotect_secret_key_any, Protector, RotationArgs};
use uvpq::primitives::{aes_gcm_open, aes_gcm_seal};
use zeroize::Zeroizing;
use uvpq::provenance::*;
use uvpq::*;

// Software double for a hardware wrapping key (SPEC §8 method 3): wrapped = nonce || AES-256-GCM(key, nonce, aad, DEK).
// Deterministic nonce so the run stays reproducible for a seed.
struct FuzzHw;
impl HardwareWrap for FuzzHw {
    fn platform(&self) -> u8 {
        hw_platform::SOFTWARE_TEST
    }
    fn alias(&self) -> &str {
        "uvpq.fuzz.v1"
    }
    fn wrap(&self, dek: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut out = vec![7u8; 12];
        out.extend(aes_gcm_seal(&[4u8; 32], &[7u8; 12], aad, dek));
        Ok(out)
    }
    fn unwrap(&self, wrapped: &[u8], aad: &[u8]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        let n: [u8; 12] = wrapped.get(..12).ok_or("short")?.try_into().unwrap();
        let pt = aes_gcm_open(&[4u8; 32], &n, aad, &wrapped[12..]).map_err(|_| "unwrap failed")?;
        let mut k = Zeroizing::new([0u8; 32]);
        if pt.len() != 32 {
            return Err("len");
        }
        k.copy_from_slice(&pt);
        Ok(k)
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const DICT: &[&[u8]] = &[
    b"UVPQ", b"UVPQPROV", &[0x00, 0x01], &[0x00, 0x02], &[0x01, 0x01], &[0x01, 0x02], &[0x01, 0x03], &[0x01, 0x04], &[0x02, 0x01],
    &[0x01], &[0x02], &[0x03], &[0x10], &[0x11], &[0x20], &[0x30], &[0x40], &[0xFF], &[0x00, 0x00, 0x00, 0x00], &[0xFF, 0xFF, 0xFF, 0xFF],
    b"uvpq-rotation", b"uvpq-seal/", b"uvpq-provenance/tool-call", b"uvpq-provenance/media", b"UVPQ-v1-PROTECT\0",
];

/// Offsets and widths of bytes that look like a length prefix: value v at offset i with i + w + v <= len.
fn length_fields(b: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for w in [1usize, 2, 4] {
        for i in 0..b.len().saturating_sub(w) {
            let mut v: usize = 0;
            for k in 0..w {
                v = (v << 8) | b[i + k] as usize;
            }
            if v > 0 && i + w + v <= b.len() {
                out.push((i, w));
            }
        }
    }
    out
}

fn put_be(m: &mut [u8], i: usize, w: usize, v: u64) {
    for k in 0..w {
        m[i + k] = (v >> (8 * (w - 1 - k))) as u8;
    }
}

fn mutate_once(r: &mut Rng, m: &mut Vec<u8>, others: &[&Vec<u8>]) {
    if m.is_empty() {
        m.push(r.next() as u8);
        return;
    }
    match r.below(9) {
        0 => {
            let i = r.below(m.len());
            m[i] ^= 1 << r.below(8);
        }
        1 => {
            // grammar: boundary value in a candidate length field
            let f = length_fields(m);
            if f.is_empty() {
                return;
            }
            let (i, w) = f[r.below(f.len())];
            let mut cur: u64 = 0;
            for k in 0..w {
                cur = (cur << 8) | m[i + k] as u64;
            }
            let max = if w == 4 { u32::MAX as u64 } else { (1u64 << (8 * w)) - 1 };
            let v = match r.below(5) {
                0 => 0,
                1 => cur.saturating_sub(1),
                2 => (cur + 1).min(max),
                3 => max,
                _ => (m.len() as u64).min(max),
            };
            put_be(m, i, w, v);
        }
        2 => {
            // dictionary overwrite
            let d = DICT[r.below(DICT.len())];
            let i = r.below(m.len());
            for (k, b) in d.iter().enumerate() {
                if i + k < m.len() {
                    m[i + k] = *b;
                }
            }
        }
        3 => {
            let d = DICT[r.below(DICT.len())];
            let i = r.below(m.len() + 1);
            m.splice(i..i, d.iter().copied());
        }
        4 => {
            // splice: our prefix + another object's suffix (cross-type confusion)
            let o = others[r.below(others.len())];
            let a = r.below(m.len() + 1);
            let b = r.below(o.len() + 1);
            m.truncate(a);
            m.extend_from_slice(&o[b..]);
        }
        5 => {
            // duplicate a chunk
            let a = r.below(m.len());
            let l = 1 + r.below((m.len() - a).min(64));
            let chunk = m[a..a + l].to_vec();
            let at = r.below(m.len() + 1);
            m.splice(at..at, chunk);
        }
        6 => {
            // swap two chunks of equal length
            let l = 1 + r.below(32.min(m.len()));
            if m.len() >= 2 * l {
                let a = r.below(m.len() - l + 1);
                let b = r.below(m.len() - l + 1);
                for k in 0..l {
                    m.swap(a + k, b + k);
                }
            }
        }
        7 => m.truncate(r.below(m.len())),
        _ => {
            let a = r.below(m.len());
            let l = 1 + r.below((m.len() - a).min(64));
            m.drain(a..a + l);
        }
    }
}

fn mutate(r: &mut Rng, b: &[u8], others: &[&Vec<u8>]) -> Vec<u8> {
    loop {
        let mut m = b.to_vec();
        for _ in 0..1 + r.below(8) {
            mutate_once(r, &mut m, others);
        }
        if m != b {
            return m;
        }
    }
}

fn sig(e: &Error) -> String {
    format!("{e:?}")
}

#[test]
fn adaptive_structure_aware_fuzz() {
    let iters: usize = std::env::var("UVPQ_AFUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(3000);
    let seed: u64 = std::env::var("UVPQ_AFUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x4146_5A5A);
    let mut r = Rng(seed | 1);
    let p = Policy::default();

    let kem = generate_kem_key();
    let kem2 = generate_kem_key_suite(KEM_MLKEM1024_P384).unwrap();
    let signer = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let signers = vec![signer.public_key.clone()];
    let kek = [9u8; 32];
    let (input, output, content) = (b"{\"q\":1}".to_vec(), b"{\"r\":2}".to_vec(), vec![5u8; 777]);

    let envelope = seal(b"pay 10 to Alice", &SealOptions { context: "uv-mail/body", recipients: &[kem.public_key.clone()], signer: Some(&signer) }).unwrap();
    let envelope_p384 = seal(b"archive", &SealOptions { context: "uv-backup/v1", recipients: &[kem2.public_key.clone()], signer: None }).unwrap();
    let signature = objects::sign(&signer, "uv-token/v1", b"claims").unwrap();
    let protected = protect_secret_key(&signer, &Protector::Kek(&kek), "fuzz").unwrap();
    let rotation = issue_rotation(&RotationArgs {
        authority: &signer, old_key: &kem.public_key, new_key: &kem2.public_key, new_secret: None,
        issued_at_ms: 1, old_key_not_after_ms: 2, reason: 1,
    })
    .unwrap();
    let tool = sign_tool_call(&signer, &ToolCall::new("agent", "s1", 0, "wallet.read", &input, &output, 1, GENESIS)).unwrap();
    let media = sign_media(&signer, &MediaManifest::new("image/png", &content, "United Valuta", 1, b"{}")).unwrap();
    let hw = FuzzHw;
    let protected_hw = protect_secret_key(&kem, &Protector::Hardware(&hw), "fuzz-hw").unwrap();
    let originals: Vec<Vec<u8>> =
        vec![envelope.clone(), envelope_p384.clone(), signature.clone(), protected.clone(), rotation.clone(), tool.clone(), media.clone(), protected_hw.clone()];
    let others: Vec<&Vec<u8>> = originals.iter().collect();
    let names = ["envelope", "envelope_p384", "signature", "protected", "rotation", "tool_call", "media", "protected_hw"];

    // corpus per target, grown by novelty of the error it produces
    let mut corpus: Vec<Vec<Vec<u8>>> = originals.iter().map(|o| vec![o.clone()]).collect();
    let mut seen: Vec<HashSet<String>> = vec![HashSet::new(); originals.len()];
    let mut rejected: HashMap<&str, usize> = HashMap::new();

    for i in 0..iters {
        let t = i % originals.len();
        let base = corpus[t][r.below(corpus[t].len())].clone();
        let m = mutate(&mut r, &base, &others);
        if m == originals[t] {
            continue;
        }
        let err: Option<Error> = match t {
            0 | 1 => {
                let k = if t == 0 { &kem } else { &kem2 };
                let keys = [k];
                let ctx = if t == 0 { "uv-mail/body" } else { "uv-backup/v1" };
                let signed = t == 0;
                let o = OpenOptions { allow_v1: true, context: ctx, keys: &keys, signers: &signers, require_signature: signed, allow_unsigned: !signed, policy: p.clone() };
                match open(&m, &o) {
                    Ok(_) => panic!("iter {i}: mutated single-recipient {} accepted (seed {seed})", names[t]),
                    Err(e) => Some(e),
                }
            }
            2 => match objects::verify(&signer.public_key, "uv-token/v1", b"claims", &m, &p) {
                Ok(true) => panic!("iter {i}: mutated signature accepted (seed {seed})"),
                Ok(false) => None,
                Err(e) => Some(e),
            },
            3 => match unprotect_secret_key_any(&m, &Protector::Kek(&kek), &p) {
                Ok(_) => panic!("iter {i}: mutated protected key accepted (seed {seed})"),
                Err(e) => Some(e),
            },
            4 => match verify_rotation(&m, &signer.public_key, &p) {
                Ok(_) => panic!("iter {i}: mutated rotation accepted (seed {seed})"),
                Err(e) => Some(e),
            },
            5 => match verify_tool_call(&signer.public_key, &m, &input, &output, &p) {
                Ok(_) => panic!("iter {i}: mutated tool-call statement accepted (seed {seed})"),
                Err(e) => Some(e),
            },
            6 => match verify_media(&signer.public_key, &m, &content, &p) {
                Ok(_) => panic!("iter {i}: mutated media manifest accepted (seed {seed})"),
                Err(e) => Some(e),
            },
            _ => match unprotect_secret_key_any(&m, &Protector::Hardware(&hw), &p) {
                Ok(_) => panic!("iter {i}: mutated hardware-protected key accepted (seed {seed})"),
                Err(e) => Some(e),
            },
        };
        *rejected.entry(names[t]).or_default() += 1;
        if let Some(e) = err {
            if seen[t].insert(sig(&e)) && corpus[t].len() < 256 {
                corpus[t].push(m);
            }
        }
    }
    let mut summary: Vec<String> = names.iter().enumerate().map(|(t, n)| format!("{n}: {} rejected, {} distinct errors, corpus {}", rejected.get(n).unwrap_or(&0), seen[t].len(), corpus[t].len())).collect();
    summary.sort();
    println!("adaptive fuzz seed {seed}: {iters} iterations, 0 accepted mutants\n  {}", summary.join("\n  "));
}
