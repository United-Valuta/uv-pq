//! Zeroization evidence for heap memory at the C ABI boundary (assurance Z-3 dynamic half, 2026-12-29). Same method as
//! rust/uvpq/tests/zeroize_heap.rs: a test-only global allocator inspects every block freed while the check is armed and
//! counts blocks that still hold a known secret. Here the secrets cross the C ABI: raw KEM seeds (generate_raw,
//! derand, decapsulate) and secret key objects (public_key, seal with a signer, open, sign, protect_kek), and every
//! `UvpqBuf` that carried a secret is released with `uvpq_buf_free` inside the armed window.
//!
//! Needles: the serialized seeds (first and last 32 bytes of each secret object), the raw KEM seed, the KEM shared
//! secret and a random KEK. Derived state that is never serialized (expanded keys, per-envelope content keys) is not a
//! needle, here or in rust/uvpq/tests/zeroize_heap.rs: for that the library relies on the primitives' own `zeroize`
//! support, which tools/zeroize-gate.py enforces statically. Out of scope for this test.
//!
//! Creation (key generation, encapsulation) runs under a quarantine: blocks freed there are parked, scanned once the
//! needles are known, then freed (assurance R7-1).
//!
//! Scope, stated honestly: HEAP only. Stack copies, registers, blocks freed outside the armed window and memory the OS
//! pages out are not inspected. The test's own copies of secrets are held in `Zeroizing` so a hit means the library.
//!   cargo test --release -p uvpq-ffi --test zeroize_heap
use std::alloc::{GlobalAlloc, Layout, System};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use uvpq_ffi::*;
use zeroize::Zeroizing;

const MAX_NEEDLES: usize = 8;
static ARMED: AtomicBool = AtomicBool::new(false);
static HITS: AtomicUsize = AtomicUsize::new(0);
static FREED: AtomicUsize = AtomicUsize::new(0);
static N_NEEDLES: AtomicUsize = AtomicUsize::new(0);
/// Tests in one binary run on parallel threads; the armed window is global, so they take turns.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
static mut NEEDLES: [[u8; 32]; MAX_NEEDLES] = [[0; 32]; MAX_NEEDLES];

/// Quarantine (assurance R7-1): seeds and shared secrets only exist after key generation / encapsulation, so the needles
/// are unknown while those calls run. During them `dealloc` parks each block (pointer and layout, in this fixed array,
/// no allocation) instead of freeing it; once the needles are known the parked blocks are scanned and then freed.
const QCAP: usize = 4096;
static QUARANTINE: AtomicBool = AtomicBool::new(false);
static Q_N: AtomicUsize = AtomicUsize::new(0);
static Q_PTR: [AtomicUsize; QCAP] = [const { AtomicUsize::new(0) }; QCAP];
static Q_SIZE: [AtomicUsize; QCAP] = [const { AtomicUsize::new(0) }; QCAP];
static Q_ALIGN: [AtomicUsize; QCAP] = [const { AtomicUsize::new(0) }; QCAP];

struct Inspecting;

unsafe impl GlobalAlloc for Inspecting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if QUARANTINE.load(Ordering::SeqCst) && l.size() >= 32 {
            let i = Q_N.fetch_add(1, Ordering::SeqCst);
            if i < QCAP {
                Q_SIZE[i].store(l.size(), Ordering::SeqCst);
                Q_ALIGN[i].store(l.align(), Ordering::SeqCst);
                Q_PTR[i].store(p as usize, Ordering::SeqCst);
                return;
            }
        }
        if ARMED.load(Ordering::SeqCst) && l.size() >= 32 {
            FREED.fetch_add(1, Ordering::Relaxed);
            let block = unsafe { std::slice::from_raw_parts(p, l.size()) };
            let n = N_NEEDLES.load(Ordering::SeqCst);
            // SAFETY: NEEDLES is written only before arming, under SERIAL (see `arm`).
            let needles = unsafe { &*ptr::addr_of!(NEEDLES) };
            if needles[..n].iter().any(|nd| block.windows(32).any(|w| w == nd)) {
                HITS.fetch_add(1, Ordering::SeqCst);
            }
        }
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Inspecting = Inspecting;

fn arm(needles: &[[u8; 32]]) {
    assert!(!needles.is_empty() && needles.len() <= MAX_NEEDLES);
    unsafe {
        for (i, n) in needles.iter().enumerate() {
            (*ptr::addr_of_mut!(NEEDLES))[i] = *n;
        }
    }
    N_NEEDLES.store(needles.len(), Ordering::SeqCst);
    HITS.store(0, Ordering::SeqCst);
    FREED.store(0, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
}

fn quarantine_begin() {
    for s in &Q_PTR {
        s.store(0, Ordering::SeqCst);
    }
    Q_N.store(0, Ordering::SeqCst);
    QUARANTINE.store(true, Ordering::SeqCst);
}

fn quarantine_end() {
    QUARANTINE.store(false, Ordering::SeqCst);
}

/// Scan the parked blocks for the needles, then free them. Allocates nothing. Returns (requested slots, parked, hits).
fn quarantine_scan(needles: &[[u8; 32]]) -> (usize, usize, usize) {
    assert!(!QUARANTINE.load(Ordering::SeqCst));
    let n = Q_N.load(Ordering::SeqCst);
    let (mut parked, mut hits) = (0usize, 0usize);
    for i in 0..n.min(QCAP) {
        let p = Q_PTR[i].load(Ordering::SeqCst) as *mut u8;
        if p.is_null() {
            continue; // a slot another thread had not finished writing: that block is leaked, not freed unscanned
        }
        let (size, align) = (Q_SIZE[i].load(Ordering::SeqCst), Q_ALIGN[i].load(Ordering::SeqCst));
        let block = unsafe { std::slice::from_raw_parts(p, size) };
        if needles.iter().any(|nd| block.windows(32).any(|w| w == nd)) {
            hits += 1;
        }
        parked += 1;
        unsafe { System.dealloc(p, Layout::from_size_align_unchecked(size, align)) };
    }
    (n, parked, hits)
}

/// `quarantine_scan`, asserting that the quarantine saw blocks, did not overflow (an overflow would free blocks
/// unscanned), and that none still holds a needle.
fn quarantine_release(label: &str, needles: &[[u8; 32]]) {
    let (n, parked, hits) = quarantine_scan(needles);
    eprintln!("{label}: blocks freed during creation (quarantined): {parked}; still holding a secret: {hits}");
    assert!(n <= QCAP, "{label}: quarantine overflow ({n} > {QCAP}); raise QCAP");
    assert!(parked > 0, "{label}: the quarantine saw no frees: the check did not run");
    assert_eq!(hits, 0, "{label}: {hits} block(s) freed during key generation / encapsulation still held a secret");
}

fn disarm() -> (usize, usize) {
    ARMED.store(false, Ordering::SeqCst);
    (HITS.load(Ordering::SeqCst), FREED.load(Ordering::SeqCst))
}

fn empty() -> UvpqBuf {
    UvpqBuf { ptr: ptr::null_mut(), len: 0 }
}

fn take(mut b: UvpqBuf) -> Vec<u8> {
    let v = unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec();
    unsafe { uvpq_buf_free(&mut b) };
    v
}

/// Framed list `u32 BE length || object`, held zeroizing because it may carry secret objects.
fn frame(items: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    for it in items {
        out.extend_from_slice(&(it.len() as u32).to_be_bytes());
        out.extend_from_slice(it);
    }
    out
}

/// First and last 32 bytes of a secret object's key material (12-byte object header, SPEC §4).
fn needles_of_object(obj: &[u8]) -> Vec<[u8; 32]> {
    let first: [u8; 32] = obj[12..44].try_into().unwrap();
    let last: [u8; 32] = obj[obj.len() - 32..].try_into().unwrap();
    if first == last { vec![first] } else { vec![first, last] }
}

fn report(label: &str) {
    let (hits, freed) = disarm();
    eprintln!("{label}: heap blocks >= 32 bytes freed while armed: {freed}; still holding a secret: {hits}");
    assert!(freed > 0, "{label}: the allocator saw no frees: the check did not run");
    assert_eq!(hits, 0, "{label}: {hits} freed heap block(s) still contained a secret");
}

#[test]
fn raw_kem_seed_leaves_no_copy_on_the_heap() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let suite = uvpq::KEM_XWING;
    // The seed is generated through the ABI outside the window and kept on the stack; the window covers using it.
    let (mut sb, mut pb) = (empty(), empty());
    quarantine_begin();
    assert_eq!(unsafe { uvpq_kem_generate_raw(suite, &mut sb, &mut pb) }, UVPQ_OK);
    quarantine_end();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(unsafe { std::slice::from_raw_parts(sb.ptr, sb.len) });
    let pk = take(pb);
    // The shared secret is a needle too (R6-1): encapsulate once outside the window; decapsulation is deterministic,
    // so the decapsulation inside the window re-derives exactly this secret.
    let (mut ct, mut ss_a) = (empty(), [0u8; 32]);
    let parked_keygen = Q_N.load(Ordering::SeqCst);
    QUARANTINE.store(true, Ordering::SeqCst); // continue the same quarantine: keygen blocks stay parked
    assert_eq!(unsafe { uvpq_kem_encapsulate(suite, pk.as_ptr(), pk.len(), &mut ct, ss_a.as_mut_ptr()) }, UVPQ_OK);
    quarantine_end();
    assert!(Q_N.load(Ordering::SeqCst) >= parked_keygen);
    quarantine_release("raw KEM creation", &[seed, ss_a]);
    let ct = take(ct);

    arm(&[seed, ss_a]);
    {
        // The library's own seed buffer is released inside the window: uvpq_buf_free must wipe it.
        unsafe { uvpq_buf_free(&mut sb) };
        let mut pb3 = empty();
        assert_eq!(unsafe { uvpq_kem_generate_derand(suite, seed.as_ptr(), 32, &mut pb3) }, UVPQ_OK);
        assert_eq!(take(pb3), pk);
        let mut ss_b = [0u8; 32];
        assert_eq!(unsafe { uvpq_kem_decapsulate(suite, seed.as_ptr(), 32, ct.as_ptr(), ct.len(), ss_b.as_mut_ptr()) }, UVPQ_OK);
        assert_eq!(ss_a, ss_b);
        ss_b.fill(0);
    }
    report("raw KEM");
    seed.fill(0);
    ss_a.fill(0);
}

#[test]
fn secret_key_objects_leave_no_copy_on_the_heap() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (mut ks, mut kp, mut ss, mut sp) = (empty(), empty(), empty(), empty());
    quarantine_begin();
    assert_eq!(unsafe { uvpq_kem_generate(&mut ks, &mut kp) }, UVPQ_OK);
    assert_eq!(unsafe { uvpq_sig_generate(uvpq::SIG_MLDSA65_ED25519, &mut ss, &mut sp) }, UVPQ_OK);
    quarantine_end();
    // Test-owned zeroizing copies; the library's secret buffers `ks`/`ss` stay alive until inside the window.
    let copy = |b: &UvpqBuf| Zeroizing::new(unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec());
    let (ksec, kpub, ssec, spub) = (copy(&ks), take(kp), copy(&ss), take(sp));
    // A random KEK (R6-1): a fresh raw KEM seed from the library's CSPRNG, kept on the stack, is a needle as well.
    let (mut kb, mut kpb) = (empty(), empty());
    QUARANTINE.store(true, Ordering::SeqCst); // same quarantine as the two key generations above
    assert_eq!(unsafe { uvpq_kem_generate_raw(uvpq::KEM_XWING, &mut kb, &mut kpb) }, UVPQ_OK);
    quarantine_end();
    let mut kek = [0u8; 32];
    kek.copy_from_slice(unsafe { std::slice::from_raw_parts(kb.ptr, kb.len) });
    unsafe { uvpq_buf_free(&mut kb) };
    unsafe { uvpq_buf_free(&mut kpb) };
    let mut needles = needles_of_object(&ksec);
    needles.extend(needles_of_object(&ssec));
    needles.push(kek);
    quarantine_release("key object creation", &needles);
    let (rec, keys, signers) = (frame(&[&kpub]), frame(&[&ksec]), frame(&[&spub]));
    let (msg, ctx, label) = (b"boundary zeroize check", b"uv-zeroize/ffi", b"zeroize");

    arm(&needles);
    {
        let mut pb = empty();
        assert_eq!(unsafe { uvpq_public_key(ssec.as_ptr(), ssec.len(), &mut pb) }, UVPQ_OK);
        assert_eq!(take(pb), spub);
        let mut eo = empty();
        let rc = unsafe { uvpq_seal(msg.as_ptr(), msg.len(), ctx.as_ptr(), ctx.len(), rec.as_ptr(), rec.len(), ssec.as_ptr(), ssec.len(), &mut eo) };
        assert_eq!(rc, UVPQ_OK);
        let env = take(eo);
        let mut out = empty();
        let rc = unsafe { uvpq_open(env.as_ptr(), env.len(), ctx.as_ptr(), ctx.len(), keys.as_ptr(), keys.len(), signers.as_ptr(), signers.len(), 1, &mut out, ptr::null_mut()) };
        assert_eq!(rc, UVPQ_OK);
        assert_eq!(take(out), msg.to_vec());
        let mut so = empty();
        assert_eq!(unsafe { uvpq_sign(ssec.as_ptr(), ssec.len(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), &mut so) }, UVPQ_OK);
        let sig = take(so);
        assert_eq!(unsafe { uvpq_verify(spub.as_ptr(), spub.len(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len()) }, 1);
        let mut po = empty();
        assert_eq!(unsafe { uvpq_protect_kek(ssec.as_ptr(), ssec.len(), kek.as_ptr(), label.as_ptr(), label.len(), &mut po) }, UVPQ_OK);
        let blob = take(po);
        // A secret-returning call inside the window (R6-2): unprotect hands the secret object back through `give`.
        let mut uo = empty();
        assert_eq!(unsafe { uvpq_unprotect_kek(blob.as_ptr(), blob.len(), kek.as_ptr(), &mut uo) }, UVPQ_OK);
        let back = copy(&uo);
        unsafe { uvpq_buf_free(&mut uo) };
        assert_eq!(&back[..], &ssec[..]);
        // The library's secret object buffers are released inside the window: uvpq_buf_free must wipe them.
        unsafe { uvpq_buf_free(&mut ks) };
        unsafe { uvpq_buf_free(&mut ss) };
    }
    report("secret key objects");
    kek.fill(0);
}

/// Positive control at the boundary: a secret `UvpqBuf` released WITHOUT `uvpq_buf_free` (plain Box drop, no
/// zeroize) MUST be caught, so a green run above means `uvpq_buf_free` and the library wiped, not a blind allocator.
#[test]
fn control_a_buffer_freed_without_wiping_is_caught() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (mut sb, mut pb) = (empty(), empty());
    assert_eq!(unsafe { uvpq_kem_generate_raw(uvpq::KEM_XWING, &mut sb, &mut pb) }, UVPQ_OK);
    unsafe { uvpq_buf_free(&mut pb) };
    let mut seed = [0u8; 32];
    seed.copy_from_slice(unsafe { std::slice::from_raw_parts(sb.ptr, sb.len) });
    arm(&[seed]);
    // SAFETY: sb came from the library's `give` (a Box<[u8]>); dropped here deliberately without zeroizing.
    drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(sb.ptr, sb.len)) });
    let (hits, _) = disarm();
    seed.fill(0);
    assert!(hits >= 1, "the inspecting allocator failed to see an unwiped secret buffer");
}

/// Positive control for the quarantine path (assurance R8-1): a plain Vec holding a known secret, freed while the
/// quarantine is on, MUST be found by the scan.
#[test]
fn control_quarantine_finds_an_unwiped_block() {
    let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let secret = [0xa5u8; 32];
    quarantine_begin();
    drop(std::hint::black_box(secret.to_vec()));
    quarantine_end();
    let (_, parked, hits) = quarantine_scan(&[secret]);
    assert!(parked >= 1 && hits >= 1, "the quarantine failed to see an unwiped secret block (parked {parked}, hits {hits})");
}
