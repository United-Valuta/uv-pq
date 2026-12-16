//! Zeroization evidence for heap memory (R-07c). A test-only global allocator inspects every block the
//! library frees while the check is armed and counts blocks that still contain a known secret seed.
//! The test decodes secret keys, opens an envelope, seals a signed one, signs, protects/unprotects a key
//! and drops everything; afterwards no freed heap block may still hold a seed.
//!
//! Scope, stated honestly: this covers the HEAP only. Stack copies and registers are not inspected (Rust
//! gives no portable way to); nor are blocks freed outside the armed window, or memory the OS pages out.
//! It shows what the `Zeroizing` / `ZeroizeOnDrop` wrappers achieve for heap copies, not more.
//!   cargo test --release --test zeroize_heap
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde_json::Value;
use uvpq::suites::Policy;
use uvpq::{objects, open, seal, OpenOptions, SealOptions, KIND};
use zeroize::Zeroizing;

const MAX_NEEDLES: usize = 8;
static ARMED: AtomicBool = AtomicBool::new(false);
static HITS: AtomicUsize = AtomicUsize::new(0);
static FREED: AtomicUsize = AtomicUsize::new(0);
static N_NEEDLES: AtomicUsize = AtomicUsize::new(0);
/// Tests in one binary run on parallel threads; the armed window is global, so they take turns.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
static IN_HOOK: AtomicBool = AtomicBool::new(false);
static DETAILS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
static mut NEEDLES: [[u8; 32]; MAX_NEEDLES] = [[0; 32]; MAX_NEEDLES];

struct Inspecting;

unsafe impl GlobalAlloc for Inspecting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if ARMED.load(Ordering::SeqCst) && !IN_HOOK.load(Ordering::SeqCst) && l.size() >= 32 {
            FREED.fetch_add(1, Ordering::Relaxed);
            let block = unsafe { std::slice::from_raw_parts(p, l.size()) };
            let n = N_NEEDLES.load(Ordering::SeqCst);
            // SAFETY: NEEDLES is written only before arming, single-threaded (see `arm`).
            let needles = unsafe { &*std::ptr::addr_of!(NEEDLES) };
            if let Some(i) = needles[..n].iter().position(|nd| block.windows(32).any(|w| w == nd)) {
                HITS.fetch_add(1, Ordering::SeqCst);
                // Diagnostics (2026-12-11): where was the block freed? Capturing a backtrace allocates, so the
                // hook is re-entered; IN_HOOK makes nested frees skip inspection.
                if !IN_HOOK.swap(true, Ordering::SeqCst) {
                    let bt = std::backtrace::Backtrace::force_capture().to_string();
                    let frames: Vec<&str> = bt.lines().filter(|l| l.contains("uvpq") || l.contains("ml_dsa") || l.contains("ml_kem") || l.contains("aes_gcm") || l.contains("aead") || l.contains("ed25519") || l.contains("x25519") || l.contains("sha3") || l.contains("alloc::")).take(24).collect();
                    let msg = format!("needle {i} in a freed block of {} bytes; frames:\n{}", l.size(), frames.join("\n"));
                    if let Ok(mut d) = DETAILS.lock() {
                        d.push(msg);
                    }
                    IN_HOOK.store(false, Ordering::SeqCst);
                }
            }
        }
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Inspecting = Inspecting;

fn arm(needles: &[[u8; 32]]) {
    assert!(needles.len() <= MAX_NEEDLES);
    unsafe {
        for (i, n) in needles.iter().enumerate() {
            (*std::ptr::addr_of_mut!(NEEDLES))[i] = *n;
        }
    }
    N_NEEDLES.store(needles.len(), Ordering::SeqCst);
    HITS.store(0, Ordering::SeqCst);
    if let Ok(mut d) = DETAILS.lock() {
        d.clear();
    }
    FREED.store(0, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
}

fn disarm() -> (usize, usize) {
    ARMED.store(false, Ordering::SeqCst);
    (HITS.load(Ordering::SeqCst), FREED.load(Ordering::SeqCst))
}

fn hx(v: &Value) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(hex::decode(v.as_str().unwrap()).unwrap())
}

#[test]
fn no_freed_heap_block_keeps_a_seed() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let v: Value = serde_json::from_str(include_str!("../../../vectors/uvpq-v1-vectors.json")).unwrap();
    let p = Policy::default();
    let kem_obj = hx(&v["keys"]["alice_kem"]["secret_object"]);
    let sig_obj = hx(&v["keys"]["signer_mldsa65_ed25519"]["secret_object"]);
    // Object layout: 12-byte header (magic, version, kind, suite, u32 length), then the seed(s).
    let kem_seed: [u8; 32] = kem_obj[12..44].try_into().unwrap();
    let mldsa_xi: [u8; 32] = sig_obj[12..44].try_into().unwrap();
    let ed_seed: [u8; 32] = sig_obj[44..76].try_into().unwrap();
    let env = v["envelopes"].as_array().unwrap().iter().find(|e| e["open_with"] == "alice_kem").expect("an envelope for alice");
    let env_obj = hex::decode(env["object"].as_str().unwrap()).unwrap();
    let ctx = env["context"].as_str().unwrap().to_string();
    let signer_pub = objects::decode_public_key(&hex::decode(v["keys"]["signer_mldsa65_ed25519"]["public_object"].as_str().unwrap()).unwrap(), KIND::SIG_PUBLIC_KEY, &p).unwrap();
    let signers = vec![signer_pub];
    let kek = [9u8; 32];

    arm(&[kem_seed, mldsa_xi, ed_seed]);
    {
        let alice = objects::decode_secret_key(&kem_obj, KIND::KEM_SECRET_KEY, &p).unwrap();
        let signer = objects::decode_secret_key(&sig_obj, KIND::SIG_SECRET_KEY, &p).unwrap();
        let keys = [&alice];
        let o = OpenOptions { allow_v1: true, context: &ctx, keys: &keys, signers: &signers, require_signature: false, allow_unsigned: true, policy: p.clone() };
        let opened = open(&env_obj, &o).expect("vector opens");
        assert!(!opened.plaintext.is_empty());
        let sealed = seal(b"zeroize check", &SealOptions { context: "uv-zeroize/test", recipients: &[alice.public_key.clone()], signer: Some(&signer) }).unwrap();
        let o2 = OpenOptions { allow_v1: true, context: "uv-zeroize/test", keys: &keys, signers: &signers, require_signature: true, allow_unsigned: false, policy: p.clone() };
        assert_eq!(&open(&sealed, &o2).unwrap().plaintext[..], b"zeroize check");
        let _sig = objects::sign(&signer, "uv-zeroize/sig", b"m").unwrap();
        let blob = uvpq::protect_secret_key(&signer, &uvpq::Protector::Kek(&kek), "zeroize").unwrap();
        let (back, _) = uvpq::unprotect_secret_key(&blob, &uvpq::Protector::Kek(&kek), KIND::SIG_SECRET_KEY, &p).unwrap();
        let re = objects::encode_secret_key(&back); // Zeroizing<Vec<u8>>
        assert_eq!(&re[..], &sig_obj[..]);
    }
    let (hits, freed) = disarm();
    eprintln!("heap blocks >= 32 bytes freed while armed: {freed}; still holding a seed: {hits}");
    for d in DETAILS.lock().map(|d| d.clone()).unwrap_or_default() {
        eprintln!("--- {d}");
    }
    assert!(freed > 0, "the allocator saw no frees: the check did not run");
    assert_eq!(hits, 0, "{hits} freed heap block(s) still contained a secret seed");
}

/// Structural check (2026-12-11, after the ml-dsa finding): EVERY implemented KEM and signature suite. For each
/// suite a fresh key is generated outside the armed window; inside it the secret object is decoded (which re-runs
/// key expansion, the code path key generation uses), used (seal + open for KEM suites, sign + verify for signature
/// suites) and dropped. No freed heap block may still contain the secret's first or last 32 bytes. A new suite or a
/// backend without zeroize therefore fails here, not in a review.
#[test]
fn every_suite_leaves_no_secret_on_the_heap() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let p = Policy::all_suites();
    let signer = objects::generate_sig_key(uvpq::SIG_MLDSA65_ED25519).unwrap();
    let signers = vec![signer.public_key.clone()];
    let needles_of = |k: &[u8]| -> Vec<[u8; 32]> {
        let first: [u8; 32] = k[..32].try_into().unwrap();
        let last: [u8; 32] = k[k.len() - 32..].try_into().unwrap();
        if first == last { vec![first] } else { vec![first, last] }
    };
    let mut report = Vec::new();
    for suite in [uvpq::KEM_XWING, uvpq::KEM_MLKEM1024_P384, uvpq::KEM_MLKEM1024, uvpq::KEM_FRODO1344_MLKEM1024_P384] {
        let sk = objects::generate_kem_key_suite(suite).unwrap();
        let obj = objects::encode_secret_key(&sk);
        let pk = sk.public_key.clone();
        let needles = needles_of(&sk.key[..]);
        drop(sk);
        arm(&needles);
        {
            let k = objects::decode_secret_key(&obj, KIND::KEM_SECRET_KEY, &p).unwrap();
            let env = seal(b"per-suite zeroize check", &SealOptions { context: "uv-zeroize/suite", recipients: &[pk.clone()], signer: None }).unwrap();
            let keys = [&k];
            let o = OpenOptions { allow_v1: true, context: "uv-zeroize/suite", keys: &keys, signers: &signers, require_signature: false, allow_unsigned: true, policy: p.clone() };
            assert_eq!(&open(&env, &o).unwrap().plaintext[..], b"per-suite zeroize check");
        }
        let (hits, freed) = disarm();
        report.push(format!("KEM 0x{suite:04x}: freed {freed}, hits {hits}"));
        for d in DETAILS.lock().map(|d| d.clone()).unwrap_or_default() {
            eprintln!("--- KEM 0x{suite:04x}: {d}");
        }
    }
    for suite in [uvpq::SIG_MLDSA65_ED25519, uvpq::SIG_MLDSA87_ED25519, uvpq::SIG_SLHDSA128S_ED25519, uvpq::SIG_SLHDSA256S_ED25519, uvpq::SIG_MLDSA87] {
        let sk = objects::generate_sig_key(suite).unwrap();
        let obj = objects::encode_secret_key(&sk);
        let pk = sk.public_key.clone();
        let needles = needles_of(&sk.key[..]);
        drop(sk);
        arm(&needles);
        {
            let k = objects::decode_secret_key(&obj, KIND::SIG_SECRET_KEY, &p).unwrap();
            let sig = objects::sign(&k, "uv-zeroize/sig", b"m").unwrap();
            assert!(objects::verify(&pk, "uv-zeroize/sig", b"m", &sig, &p).unwrap());
        }
        let (hits, freed) = disarm();
        report.push(format!("SIG 0x{suite:04x}: freed {freed}, hits {hits}"));
        for d in DETAILS.lock().map(|d| d.clone()).unwrap_or_default() {
            eprintln!("--- SIG 0x{suite:04x}: {d}");
        }
    }
    for r in &report {
        eprintln!("{r}");
    }
    assert!(report.iter().all(|r| r.ends_with("hits 0")), "a suite left secret bytes in freed heap memory: {report:?}");
}

/// Positive control: a plain Vec holding a seed, dropped without zeroizing, MUST be caught.
#[test]
fn control_a_plain_vec_is_caught() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let seed = [0x5au8; 32];
    arm(&[seed]);
    {
        let v = std::hint::black_box(seed.to_vec());
        drop(v);
    }
    let (hits, _) = disarm();
    assert!(hits >= 1, "the inspecting allocator failed to see a leaked seed");
}
