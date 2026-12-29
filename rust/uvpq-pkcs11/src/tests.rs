//! Through the exported interface, as a PKCS #11 consumer would call it. The token is process-global, so the tests
//! take one lock and initialise / finalise around each test.
use super::*;
use std::sync::MutexGuard;

static SERIAL: Mutex<()> = Mutex::new(());

type Init = unsafe extern "C" fn(*mut c_void) -> CK_RV;
type Fin = unsafe extern "C" fn(*mut c_void) -> CK_RV;
type Open = unsafe extern "C" fn(Ul, Ul, *mut c_void, *mut c_void, *mut Ul) -> CK_RV;
type GenKp = unsafe extern "C" fn(Ul, *const CK_MECHANISM, *const CK_ATTRIBUTE, Ul, *const CK_ATTRIBUTE, Ul, *mut Ul, *mut Ul) -> CK_RV;
type OpInit = unsafe extern "C" fn(Ul, *const CK_MECHANISM, Ul) -> CK_RV;
type Sign = unsafe extern "C" fn(Ul, *const u8, Ul, *mut u8, *mut Ul) -> CK_RV;
type Verify = unsafe extern "C" fn(Ul, *const u8, Ul, *const u8, Ul) -> CK_RV;
type Encap = unsafe extern "C" fn(Ul, *const CK_MECHANISM, Ul, *const CK_ATTRIBUTE, Ul, *mut u8, *mut Ul, *mut Ul) -> CK_RV;
type Decap = unsafe extern "C" fn(Ul, *const CK_MECHANISM, Ul, *const CK_ATTRIBUTE, Ul, *const u8, Ul, *mut Ul) -> CK_RV;
type GetAttr = unsafe extern "C" fn(Ul, Ul, *mut CK_ATTRIBUTE, Ul) -> CK_RV;
type Close = unsafe extern "C" fn(Ul) -> CK_RV;

/// The 3.2 function list, obtained the way a consumer does (C_GetInterface "PKCS 11" 3.2).
fn list() -> &'static FnList {
    let mut p: *const CK_INTERFACE = ptr::null();
    let v = CK_VERSION { major: 3, minor: 2 };
    assert_eq!(unsafe { C_GetInterface(c"PKCS 11".as_ptr() as *const u8, &v, &mut p, 0) }, CKR_OK);
    unsafe { &*((*p).function_list as *const FnList) }
}

fn get<T: Copy>(i: usize) -> T {
    let f = list().f[i].expect("slot filled");
    assert_eq!(size_of::<T>(), size_of::<unsafe extern "C" fn()>());
    unsafe { std::mem::transmute_copy::<unsafe extern "C" fn(), T>(&f) }
}

struct Token<'a> {
    _g: MutexGuard<'a, ()>,
    h: Ul,
}

impl Drop for Token<'_> {
    fn drop(&mut self) {
        unsafe { get::<Fin>(1)(ptr::null_mut()) };
    }
}

fn token() -> Token<'static> {
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    unsafe {
        let _ = get::<Fin>(1)(ptr::null_mut());
        assert_eq!(get::<Init>(0)(ptr::null_mut()), CKR_OK);
        let mut h = 0;
        assert_eq!(get::<Open>(12)(SLOT, CKF_SERIAL_SESSION | CKF_RW_SESSION, ptr::null_mut(), ptr::null_mut(), &mut h), CKR_OK);
        Token { _g: g, h }
    }
}

fn ul_attr(t: Ul, v: &Ul) -> CK_ATTRIBUTE {
    CK_ATTRIBUTE { type_: t, value: v as *const Ul as *mut c_void, value_len: size_of::<Ul>() as Ul }
}
fn bool_attr(t: Ul, v: &u8) -> CK_ATTRIBUTE {
    CK_ATTRIBUTE { type_: t, value: v as *const u8 as *mut c_void, value_len: 1 }
}
fn mech(m: Ul) -> CK_MECHANISM {
    CK_MECHANISM { mechanism: m, parameter: ptr::null_mut(), parameter_len: 0 }
}

fn keypair(h: Ul, gen_mech: Ul, pset: Ul) -> (Ul, Ul) {
    let ps = [ul_attr(CKA_PARAMETER_SET, &pset)];
    let (mut a, mut b) = (0, 0);
    let rv = unsafe { get::<GenKp>(59)(h, &mech(gen_mech), ps.as_ptr(), 1, ptr::null(), 0, &mut a, &mut b) };
    assert_eq!(rv, CKR_OK);
    (a, b)
}

fn read(h: Ul, o: Ul, t: Ul) -> Result<Vec<u8>, CK_RV> {
    let mut a = [CK_ATTRIBUTE { type_: t, value: ptr::null_mut(), value_len: 0 }];
    let rv = unsafe { get::<GetAttr>(24)(h, o, a.as_mut_ptr(), 1) };
    if rv != CKR_OK {
        return Err(rv);
    }
    let mut buf = vec![0u8; a[0].value_len as usize];
    a[0].value = buf.as_mut_ptr() as *mut c_void;
    let rv = unsafe { get::<GetAttr>(24)(h, o, a.as_mut_ptr(), 1) };
    if rv != CKR_OK { Err(rv) } else { Ok(buf) }
}

#[test]
fn interfaces_and_lists() {
    let mut n: Ul = 0;
    assert_eq!(unsafe { C_GetInterfaceList(ptr::null_mut(), &mut n) }, CKR_OK);
    assert_eq!(n, 3);
    let mut p: *const FnList = ptr::null();
    assert_eq!(unsafe { C_GetFunctionList(&mut p) }, CKR_OK);
    let l = unsafe { &*p };
    assert_eq!((l.version.major, l.version.minor), (2, 40));
    assert_eq!((list().version.major, list().version.minor), (3, 2));
    let mut i: *const CK_INTERFACE = ptr::null();
    assert_eq!(unsafe { C_GetInterface(c"PKCS 12".as_ptr() as *const u8, ptr::null(), &mut i, 0) }, CKR_ARGUMENTS_BAD);
    let f = list().f; // copied: the list is packed on Windows
    assert!(f.iter().all(Option::is_some), "no NULL slot");
}

#[test]
fn ml_dsa_sign_verify_with_context() {
    let t = token();
    for (ps, len) in [(CKP_ML_DSA_65, 3309usize), (CKP_ML_DSA_87, 4627)] {
        let (pubk, privk) = keypair(t.h, CKM_ML_DSA_KEY_PAIR_GEN, ps);
        let ctx = *b"uv-pq-p11";
        let mut prm = CK_SIGN_ADDITIONAL_CONTEXT { hedge_variant: CKH_HEDGE_PREFERRED, context: ctx.as_ptr() as *mut u8, context_len: 9 };
        let m = CK_MECHANISM { mechanism: CKM_ML_DSA, parameter: &mut prm as *mut _ as *mut c_void, parameter_len: size_of::<CK_SIGN_ADDITIONAL_CONTEXT>() as Ul };
        let msg = b"message";
        unsafe {
            assert_eq!(get::<OpInit>(42)(t.h, &m, privk), CKR_OK);
            let mut sl: Ul = 0;
            assert_eq!(get::<Sign>(43)(t.h, msg.as_ptr(), 7, ptr::null_mut(), &mut sl), CKR_OK);
            assert_eq!(sl as usize, len);
            let mut sig = vec![0u8; len];
            assert_eq!(get::<Sign>(43)(t.h, msg.as_ptr(), 7, sig.as_mut_ptr(), &mut sl), CKR_OK);
            assert_eq!(get::<OpInit>(48)(t.h, &m, pubk), CKR_OK);
            assert_eq!(get::<Verify>(49)(t.h, msg.as_ptr(), 7, sig.as_ptr(), sl), CKR_OK);
            // pre-audit B-L5: bad arguments end the operation (sign and verify)
            assert_eq!(get::<OpInit>(42)(t.h, &m, privk), CKR_OK);
            assert_eq!(get::<Sign>(43)(t.h, msg.as_ptr(), 7, sig.as_mut_ptr(), ptr::null_mut()), CKR_ARGUMENTS_BAD);
            assert_eq!(get::<Sign>(43)(t.h, msg.as_ptr(), 7, sig.as_mut_ptr(), &mut sl), CKR_OPERATION_NOT_INITIALIZED);
            assert_eq!(get::<OpInit>(48)(t.h, &m, pubk), CKR_OK);
            assert_eq!(get::<Verify>(49)(t.h, ptr::null(), 7, sig.as_ptr(), sl), CKR_ARGUMENTS_BAD);
            assert_eq!(get::<Verify>(49)(t.h, msg.as_ptr(), 7, sig.as_ptr(), sl), CKR_OPERATION_NOT_INITIALIZED);
            // wrong context, flipped signature byte, wrong length
            let mut prm2 = CK_SIGN_ADDITIONAL_CONTEXT { hedge_variant: CKH_HEDGE_PREFERRED, context: ptr::null_mut(), context_len: 0 };
            let m2 = CK_MECHANISM { mechanism: CKM_ML_DSA, parameter: &mut prm2 as *mut _ as *mut c_void, parameter_len: m.parameter_len };
            assert_eq!(get::<OpInit>(48)(t.h, &m2, pubk), CKR_OK);
            assert_eq!(get::<Verify>(49)(t.h, msg.as_ptr(), 7, sig.as_ptr(), sl), CKR_SIGNATURE_INVALID);
            sig[100] ^= 1;
            assert_eq!(get::<OpInit>(48)(t.h, &m, pubk), CKR_OK);
            assert_eq!(get::<Verify>(49)(t.h, msg.as_ptr(), 7, sig.as_ptr(), sl), CKR_SIGNATURE_INVALID);
            assert_eq!(get::<OpInit>(48)(t.h, &m, pubk), CKR_OK);
            assert_eq!(get::<Verify>(49)(t.h, msg.as_ptr(), 7, sig.as_ptr(), sl - 1), CKR_SIGNATURE_LEN_RANGE);
            // deterministic signing is refused (the backend signs hedged only); a KEM key cannot sign
            // written through the mechanism's own pointer: a direct write to `prm` after taking the raw pointer is
            // not guaranteed to be seen through it (rustc warned the write was never read)
            (*(m.parameter as *mut CK_SIGN_ADDITIONAL_CONTEXT)).hedge_variant = CKH_DETERMINISTIC_REQUIRED;
            assert_eq!(get::<OpInit>(42)(t.h, &m, privk), CKR_MECHANISM_PARAM_INVALID);
            let (_, kem_priv) = keypair(t.h, CKM_ML_KEM_KEY_PAIR_GEN, CKP_ML_KEM_768);
            assert_eq!(get::<OpInit>(42)(t.h, &mech(CKM_ML_DSA), kem_priv), CKR_KEY_TYPE_INCONSISTENT);
        }
        // the private key never shows its seed or value under the default template
        assert_eq!(read(t.h, privk, CKA_SEED), Err(CKR_ATTRIBUTE_SENSITIVE));
        assert_eq!(read(t.h, privk, CKA_VALUE), Err(CKR_ATTRIBUTE_SENSITIVE));
        assert_eq!(read(t.h, pubk, CKA_VALUE).map(|v| v.len()), Ok(if ps == CKP_ML_DSA_65 { 1952 } else { 2592 }));
    }
}

#[test]
fn ml_kem_encapsulate_decapsulate() {
    let t = token();
    for ps in [CKP_ML_KEM_768, CKP_ML_KEM_1024] {
        let (pubk, privk) = keypair(t.h, CKM_ML_KEM_KEY_PAIR_GEN, ps);
        let (yes, no) = (1u8, 0u8);
        let tmpl = [bool_attr(CKA_EXTRACTABLE, &yes), bool_attr(CKA_SENSITIVE, &no)];
        let m = mech(CKM_ML_KEM);
        unsafe {
            let mut cl: Ul = 0;
            let mut k1 = 0;
            assert_eq!(get::<Encap>(92)(t.h, &m, pubk, tmpl.as_ptr(), 2, ptr::null_mut(), &mut cl, &mut k1), CKR_OK);
            let mut ct = vec![0u8; cl as usize];
            assert_eq!(get::<Encap>(92)(t.h, &m, pubk, tmpl.as_ptr(), 2, ct.as_mut_ptr(), &mut cl, &mut k1), CKR_OK);
            let mut k2 = 0;
            assert_eq!(get::<Decap>(93)(t.h, &m, privk, tmpl.as_ptr(), 2, ct.as_ptr(), cl, &mut k2), CKR_OK);
            let (s1, s2) = (read(t.h, k1, CKA_VALUE).unwrap(), read(t.h, k2, CKA_VALUE).unwrap());
            assert_eq!(s1.len(), 32);
            assert_eq!(s1, s2);
            // implicit rejection: a tampered ciphertext gives a different key, not an error
            ct[3] ^= 1;
            let mut k3 = 0;
            assert_eq!(get::<Decap>(93)(t.h, &m, privk, tmpl.as_ptr(), 2, ct.as_ptr(), cl, &mut k3), CKR_OK);
            assert_ne!(read(t.h, k3, CKA_VALUE).unwrap(), s1);
            assert_eq!(get::<Decap>(93)(t.h, &m, privk, tmpl.as_ptr(), 2, ct.as_ptr(), cl - 1, &mut k3), CKR_ENCRYPTED_DATA_LEN_RANGE);
            // default template: the shared secret stays inside the token
            let mut k4 = 0;
            assert_eq!(get::<Decap>(93)(t.h, &m, privk, ptr::null(), 0, ct.as_ptr(), cl, &mut k4), CKR_OK);
            assert_eq!(read(t.h, k4, CKA_VALUE), Err(CKR_ATTRIBUTE_SENSITIVE));
            // public key in the decapsulate slot, private key in the encapsulate slot
            assert_eq!(get::<Decap>(93)(t.h, &m, pubk, ptr::null(), 0, ct.as_ptr(), cl, &mut k4), CKR_KEY_TYPE_INCONSISTENT);
            assert_eq!(get::<Encap>(92)(t.h, &m, privk, ptr::null(), 0, ptr::null_mut(), &mut cl, &mut k4), CKR_KEY_TYPE_INCONSISTENT);
        }
    }
}

#[test]
fn templates_and_sessions() {
    let t = token();
    let (yes, ps) = (1u8, CKP_ML_DSA_65);
    let (mut a, mut b) = (0, 0);
    unsafe {
        // no parameter set; a token (persistent) object; a 44 parameter set (not offered)
        assert_eq!(get::<GenKp>(59)(t.h, &mech(CKM_ML_DSA_KEY_PAIR_GEN), ptr::null(), 0, ptr::null(), 0, &mut a, &mut b), CKR_TEMPLATE_INCOMPLETE);
        let tok = [ul_attr(CKA_PARAMETER_SET, &ps), bool_attr(CKA_TOKEN, &yes)];
        assert_eq!(get::<GenKp>(59)(t.h, &mech(CKM_ML_DSA_KEY_PAIR_GEN), tok.as_ptr(), 2, ptr::null(), 0, &mut a, &mut b), CKR_ATTRIBUTE_VALUE_INVALID);
        let one: Ul = 1;
        let p44 = [ul_attr(CKA_PARAMETER_SET, &one)];
        assert_eq!(get::<GenKp>(59)(t.h, &mech(CKM_ML_DSA_KEY_PAIR_GEN), p44.as_ptr(), 1, ptr::null(), 0, &mut a, &mut b), CKR_ATTRIBUTE_VALUE_INVALID);
        // assurance P11-1: no login, so CKA_PRIVATE = TRUE cannot be enforced and is refused; private keys report FALSE
        let priv_t = [bool_attr(CKA_PRIVATE, &yes)];
        let p65 = [ul_attr(CKA_PARAMETER_SET, &ps)];
        assert_eq!(get::<GenKp>(59)(t.h, &mech(CKM_ML_DSA_KEY_PAIR_GEN), p65.as_ptr(), 1, priv_t.as_ptr(), 1, &mut a, &mut b), CKR_ATTRIBUTE_VALUE_INVALID);
        let (_, privk) = keypair(t.h, CKM_ML_DSA_KEY_PAIR_GEN, ps);
        assert_eq!(read(t.h, privk, CKA_PRIVATE), Ok(vec![0u8]));
        // closing the session destroys its objects
        let (pubk, _) = keypair(t.h, CKM_ML_DSA_KEY_PAIR_GEN, ps);
        assert!(read(t.h, pubk, CKA_VALUE).is_ok());
        let mut h2 = 0;
        assert_eq!(get::<Open>(12)(SLOT, CKF_SERIAL_SESSION, ptr::null_mut(), ptr::null_mut(), &mut h2), CKR_OK);
        assert_eq!(get::<Close>(13)(t.h), CKR_OK);
        assert_eq!(read(h2, pubk, CKA_VALUE), Err(CKR_OBJECT_HANDLE_INVALID));
        // parallel sessions are refused
        assert_eq!(get::<Open>(12)(SLOT, 0, ptr::null_mut(), ptr::null_mut(), &mut h2), CKR_SESSION_PARALLEL_NOT_SUPPORTED);
    }
}

#[test]
fn layout_probe_is_consistent() {
    let mut v = [0usize; 12];
    assert_eq!(unsafe { uvpq_p11_layout(v.as_mut_ptr(), 12) }, 12);
    #[cfg(not(windows))]
    {
        assert_eq!(v[11], size_of::<usize>() + IDX_ENCAPSULATE * size_of::<usize>());
        assert_eq!(v[10], size_of::<usize>() * 105);
    }
    // Windows: 1-byte packed, CK_ULONG = 4 bytes, so each size is the plain sum of its fields (no padding):
    // CK_INFO 2+32+4+32+2, CK_SLOT_INFO 64+32+4+2+2, CK_TOKEN_INFO 96+11*4+2+2+16, CK_SESSION_INFO 4*4,
    // CK_MECHANISM_INFO 3*4, CK_MECHANISM / CK_ATTRIBUTE / CK_SIGN_ADDITIONAL_CONTEXT 4+P+4, CK_INTERFACE 2*P+4,
    // CK_C_INITIALIZE_ARGS 4*P+4+P, the 3.2 function list 2+104*P, C_EncapsulateKey at 2+92*P (P = pointer size).
    #[cfg(windows)]
    {
        let p = size_of::<usize>();
        assert_eq!(size_of::<CK_ULONG>(), 4);
        assert_eq!(
            v,
            [72, 104, 160, 16, 12, 8 + p, 8 + p, 8 + p, 2 * p + 4, 5 * p + 4, 2 + 104 * p, 2 + IDX_ENCAPSULATE * p]
        );
        assert_eq!(IDX_ENCAPSULATE, 92);
    }
}

#[test]
fn a_panic_inside_an_entry_point_becomes_ckr_general_error() {
    // assurance FZ-1: guard() is what every exported C_* function body runs in
    assert_eq!(guard(CKR_GENERAL_ERROR, || -> CK_RV { panic!("injected") }), CKR_GENERAL_ERROR);
    assert_eq!(guard(CKR_GENERAL_ERROR, || CKR_OK), CKR_OK);
}

/// Zeroization evidence for heap memory at the PKCS #11 boundary (assurance Z-3 dynamic half, 2026-12-29). Same method
/// as rust/uvpq/tests/zeroize_heap.rs: a test-only global allocator inspects every block freed while the check is armed
/// and counts blocks that still hold a known secret. Needles: the private-key seeds (ML-DSA-65: 32 bytes; ML-KEM-768:
/// 64 bytes, first and last 32) and the ML-KEM shared secret. Inside the window the token signs, verifies,
/// decapsulates, hands the seed and the secret back through C_GetAttributeValue, destroys objects and is finalized,
/// so every Obj, Attr::Val and session map entry holding a secret is freed while armed.
///
/// Scope, stated honestly: HEAP only (no stack copies, registers, paging), and only frees inside the window. Expanded
/// keys inside the backend are not needles (as in the uvpq test). Key generation and encapsulation run under a
/// quarantine: blocks freed there are parked, scanned once the needles are known, then freed (assurance R7-1).
/// Frees from unit tests on other threads are inspected too; they hold no needle, so they only raise the freed count
/// (or fill quarantine slots). The test's own copies are held in `Zeroizing`.
mod heap {
    use super::*;
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const MAX_NEEDLES: usize = 8;
    static ARMED: AtomicBool = AtomicBool::new(false);
    static HITS: AtomicUsize = AtomicUsize::new(0);
    static FREED: AtomicUsize = AtomicUsize::new(0);
    static N_NEEDLES: AtomicUsize = AtomicUsize::new(0);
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
                // SAFETY: NEEDLES is written only before arming, while the token lock (SERIAL) is held.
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

    type Destroy = unsafe extern "C" fn(Ul, Ul) -> CK_RV;

    /// Like `read`, but the copy is test-owned and zeroizing, so dropping it inside the window is not a hit.
    fn read_z(h: Ul, o: Ul, t: Ul) -> Zeroizing<Vec<u8>> {
        let mut a = [CK_ATTRIBUTE { type_: t, value: ptr::null_mut(), value_len: 0 }];
        assert_eq!(unsafe { get::<GetAttr>(24)(h, o, a.as_mut_ptr(), 1) }, CKR_OK);
        let mut buf = Zeroizing::new(vec![0u8; a[0].value_len as usize]);
        a[0].value = buf.as_mut_ptr() as *mut c_void;
        assert_eq!(unsafe { get::<GetAttr>(24)(h, o, a.as_mut_ptr(), 1) }, CKR_OK);
        buf
    }

    /// Key pair whose private key is extractable and not sensitive, so the test can learn its seed (the needle).
    fn extractable_keypair(h: Ul, gen_mech: Ul, pset: Ul) -> (Ul, Ul) {
        let (yes, no) = (1u8, 0u8);
        let ps = [ul_attr(CKA_PARAMETER_SET, &pset)];
        let st = [bool_attr(CKA_SENSITIVE, &no), bool_attr(CKA_EXTRACTABLE, &yes)];
        let (mut a, mut b) = (0, 0);
        let rv = unsafe { get::<GenKp>(59)(h, &mech(gen_mech), ps.as_ptr(), 1, st.as_ptr(), 2, &mut a, &mut b) };
        assert_eq!(rv, CKR_OK);
        (a, b)
    }

    fn first_last(v: &[u8]) -> Vec<[u8; 32]> {
        let first: [u8; 32] = v[..32].try_into().unwrap();
        let last: [u8; 32] = v[v.len() - 32..].try_into().unwrap();
        if first == last { vec![first] } else { vec![first, last] }
    }

    #[test]
    fn token_operations_leave_no_secret_on_the_heap() {
        let t = token();
        let (yes, no) = (1u8, 0u8);
        let tmpl = [bool_attr(CKA_EXTRACTABLE, &yes), bool_attr(CKA_SENSITIVE, &no)];
        // Key generation and encapsulation run under the quarantine (R7-1); their freed blocks are scanned below.
        quarantine_begin();
        let (dsa_pub, dsa_priv) = extractable_keypair(t.h, CKM_ML_DSA_KEY_PAIR_GEN, CKP_ML_DSA_65);
        let (kem_pub, kem_priv) = extractable_keypair(t.h, CKM_ML_KEM_KEY_PAIR_GEN, CKP_ML_KEM_768);
        let dsa_seed = read_z(t.h, dsa_priv, CKA_SEED);
        let kem_seed = read_z(t.h, kem_priv, CKA_SEED);
        assert_eq!((dsa_seed.len(), kem_seed.len()), (32, 64));
        // The shared secret is a needle too: encapsulate outside the window; decapsulation inside re-derives it.
        let m = mech(CKM_ML_KEM);
        let (mut cl, mut k1): (Ul, Ul) = (0, 0);
        unsafe {
            assert_eq!(get::<Encap>(92)(t.h, &m, kem_pub, tmpl.as_ptr(), 2, ptr::null_mut(), &mut cl, &mut k1), CKR_OK);
        }
        let mut ct = vec![0u8; cl as usize];
        unsafe {
            assert_eq!(get::<Encap>(92)(t.h, &m, kem_pub, tmpl.as_ptr(), 2, ct.as_mut_ptr(), &mut cl, &mut k1), CKR_OK);
        }
        quarantine_end();
        let ss = read_z(t.h, k1, CKA_VALUE);
        let mut needles = first_last(&dsa_seed);
        needles.extend(first_last(&kem_seed));
        needles.extend(first_last(&ss));
        quarantine_release("PKCS #11 creation", &needles);
        let ctx = *b"uv-pq-p11";
        let mut prm = CK_SIGN_ADDITIONAL_CONTEXT { hedge_variant: CKH_HEDGE_PREFERRED, context: ctx.as_ptr() as *mut u8, context_len: 9 };
        let sm = CK_MECHANISM { mechanism: CKM_ML_DSA, parameter: &mut prm as *mut _ as *mut c_void, parameter_len: size_of::<CK_SIGN_ADDITIONAL_CONTEXT>() as Ul };
        let msg = b"zeroize";
        let mut sig = vec![0u8; 3309];

        arm(&needles);
        unsafe {
            assert_eq!(get::<OpInit>(42)(t.h, &sm, dsa_priv), CKR_OK);
            let mut sl = sig.len() as Ul;
            assert_eq!(get::<Sign>(43)(t.h, msg.as_ptr(), msg.len() as Ul, sig.as_mut_ptr(), &mut sl), CKR_OK);
            assert_eq!(get::<OpInit>(48)(t.h, &sm, dsa_pub), CKR_OK);
            assert_eq!(get::<Verify>(49)(t.h, msg.as_ptr(), msg.len() as Ul, sig.as_ptr(), sl), CKR_OK);
            let mut k2 = 0;
            assert_eq!(get::<Decap>(93)(t.h, &m, kem_priv, tmpl.as_ptr(), 2, ct.as_ptr(), cl, &mut k2), CKR_OK);
            assert_eq!(&read_z(t.h, k2, CKA_VALUE)[..], &ss[..]);
            assert_eq!(&read_z(t.h, dsa_priv, CKA_SEED)[..], &dsa_seed[..]);
            // Destroyed objects and, through C_Finalize, the whole token state are freed inside the window.
            assert_eq!(get::<Destroy>(22)(t.h, dsa_priv), CKR_OK);
            assert_eq!(get::<Destroy>(22)(t.h, k1), CKR_OK);
            assert_eq!(get::<Destroy>(22)(t.h, k2), CKR_OK);
            assert_eq!(get::<Fin>(1)(ptr::null_mut()), CKR_OK);
        }
        let (hits, freed) = disarm();
        eprintln!("PKCS #11: heap blocks >= 32 bytes freed while armed: {freed}; still holding a secret: {hits}");
        assert!(freed > 0, "the allocator saw no frees: the check did not run");
        assert_eq!(hits, 0, "{hits} freed heap block(s) still contained a seed or shared secret");
    }

    /// Positive control: the same seed read back into a PLAIN Vec and dropped inside the window MUST be caught.
    #[test]
    fn control_an_unwiped_seed_copy_is_caught() {
        let t = token();
        let (_, privk) = extractable_keypair(t.h, CKM_ML_DSA_KEY_PAIR_GEN, CKP_ML_DSA_65);
        let seed = read_z(t.h, privk, CKA_SEED);
        let needle: [u8; 32] = seed[..].try_into().unwrap();
        arm(&[needle]);
        drop(std::hint::black_box(read(t.h, privk, CKA_SEED).unwrap()));
        let (hits, _) = disarm();
        assert!(hits >= 1, "the inspecting allocator failed to see an unwiped seed copy");
    }

    /// Positive control for the quarantine path (assurance R8-1): a plain Vec holding a known secret, freed while the
    /// quarantine is on, MUST be found by the scan.
    #[test]
    fn control_quarantine_finds_an_unwiped_block() {
        let _t = token();
        let secret = [0xa5u8; 32];
        quarantine_begin();
        drop(std::hint::black_box(secret.to_vec()));
        quarantine_end();
        let (_, parked, hits) = quarantine_scan(&[secret]);
        assert!(parked >= 1 && hits >= 1, "the quarantine failed to see an unwiped secret block (parked {parked}, hits {hits})");
    }
}
