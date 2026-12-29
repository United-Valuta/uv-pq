//! F-P11-1 (assurance 2026-12-29): a call-sequence fuzzer for the UV-PQ PKCS #11 software token, driven through
//! C_GetFunctionList exactly as a consumer would. The input is a small program: each step is one opcode byte plus
//! operands (handles picked from those the token returned, templates built from fuzzer bytes). Run under ASan
//! (`cargo fuzz run pkcs11_sequence -s address`). Must never crash. cargo-fuzz builds with panic=abort and
//! libfuzzer-sys aborts on a panic, so a panic inside the token crashes the run before the entry-point guard could
//! catch it: this target finds panics but does not exercise the guard (the crate's unit test does). The closing
//! `caught_panics() == 0` assertion is a backstop for a build that unwinds. Linux/macOS layout (CK_ULONG = unsigned long, natural alignment);
//! the Windows packed layout is checked by the crate's own tests.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::ffi::{c_ulong, c_void};
use std::ptr;
use uvpq_pkcs11::*;

type Ul = c_ulong;

#[repr(C)]
struct Mech {
    mechanism: Ul,
    parameter: *mut c_void,
    parameter_len: Ul,
}

#[repr(C)]
struct Attr {
    type_: Ul,
    value: *mut c_void,
    value_len: Ul,
}

#[repr(C)]
struct SignCtx {
    hedge_variant: Ul,
    context: *mut u8,
    context_len: Ul,
}

#[repr(C)]
struct List {
    version: [u8; 2],
    f: [Option<unsafe extern "C" fn()>; 104],
}

fn list() -> &'static List {
    let mut p: *const c_void = ptr::null();
    let rv = unsafe { C_GetFunctionList(&mut p as *mut *const c_void as *mut _) };
    assert_eq!(rv, CKR_OK);
    unsafe { &*(p as *const List) }
}

/// Slot `i` as a function of type T (the slot is filled; checked).
unsafe fn f<T: Copy>(i: usize) -> T {
    let g = list().f[i].expect("slot filled");
    unsafe { std::mem::transmute_copy::<unsafe extern "C" fn(), T>(&g) }
}

type Init = unsafe extern "C" fn(*mut c_void) -> Ul;
type Open = unsafe extern "C" fn(Ul, Ul, *mut c_void, *mut c_void, *mut Ul) -> Ul;
type H = unsafe extern "C" fn(Ul) -> Ul;
type HO = unsafe extern "C" fn(Ul, Ul) -> Ul;
type GenKp = unsafe extern "C" fn(Ul, *const Mech, *const Attr, Ul, *const Attr, Ul, *mut Ul, *mut Ul) -> Ul;
type Create = unsafe extern "C" fn(Ul, *const Attr, Ul, *mut Ul) -> Ul;
type GetAttr = unsafe extern "C" fn(Ul, Ul, *mut Attr, Ul) -> Ul;
type FindInit = unsafe extern "C" fn(Ul, *const Attr, Ul) -> Ul;
type Find = unsafe extern "C" fn(Ul, *mut Ul, Ul, *mut Ul) -> Ul;
type OpInit = unsafe extern "C" fn(Ul, *const Mech, Ul) -> Ul;
type Sign = unsafe extern "C" fn(Ul, *const u8, Ul, *mut u8, *mut Ul) -> Ul;
type Verify = unsafe extern "C" fn(Ul, *const u8, Ul, *const u8, Ul) -> Ul;
type Encap = unsafe extern "C" fn(Ul, *const Mech, Ul, *const Attr, Ul, *mut u8, *mut Ul, *mut Ul) -> Ul;
type Decap = unsafe extern "C" fn(Ul, *const Mech, Ul, *const Attr, Ul, *const u8, Ul, *mut Ul) -> Ul;
type Rand = unsafe extern "C" fn(Ul, *mut u8, Ul) -> Ul;

const ATTRS: [Ul; 23] = [
    CKA_CLASS, CKA_TOKEN, CKA_PRIVATE, CKA_LABEL, CKA_VALUE, CKA_KEY_TYPE, CKA_ID, CKA_SENSITIVE, CKA_ENCRYPT,
    CKA_DECRYPT, CKA_SIGN, CKA_VERIFY, CKA_DERIVE, CKA_VALUE_LEN, CKA_EXTRACTABLE, CKA_LOCAL, CKA_NEVER_EXTRACTABLE,
    CKA_ALWAYS_SENSITIVE, CKA_MODIFIABLE, CKA_PARAMETER_SET, CKA_ENCAPSULATE, CKA_DECAPSULATE, CKA_SEED,
];
const MECHS: [Ul; 4] = [CKM_ML_KEM_KEY_PAIR_GEN, CKM_ML_KEM, CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA];
const PSETS: [Ul; 4] = [CKP_ML_KEM_768, CKP_ML_KEM_1024, CKP_ML_DSA_65, CKP_ML_DSA_87];

struct In<'a>(&'a [u8]);
impl<'a> In<'a> {
    fn u8(&mut self) -> u8 {
        let Some((&b, r)) = self.0.split_first() else { return 0 };
        self.0 = r;
        b
    }
    fn bytes(&mut self) -> Vec<u8> {
        let n = (self.u8() as usize).min(self.0.len());
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a.to_vec()
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

/// A template from the input: up to 6 attributes; each either a typical ulong/bool value or raw fuzzer bytes.
/// Returns the attribute array and the owned value buffers it points into (kept alive by the caller).
fn template(i: &mut In) -> (Vec<Attr>, Vec<Vec<u8>>) {
    let n = (i.u8() % 7) as usize;
    let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(n);
    let mut types = Vec::with_capacity(n);
    for _ in 0..n {
        let sel = i.u8();
        let t = ATTRS[(sel as usize) % ATTRS.len()];
        let v = match sel >> 6 {
            0 => (PSETS[(i.u8() as usize) % 4] as Ul).to_ne_bytes().to_vec(),
            1 => vec![i.u8() & 1],
            2 => (i.u8() as Ul).to_ne_bytes().to_vec(),
            _ => i.bytes(),
        };
        bufs.push(v);
        types.push(t);
    }
    let attrs = types
        .iter()
        .zip(bufs.iter_mut())
        .map(|(&t, b)| Attr { type_: t, value: if b.is_empty() { ptr::null_mut() } else { b.as_mut_ptr() as *mut c_void }, value_len: b.len() as Ul })
        .collect();
    (attrs, bufs)
}

fuzz_target!(|data: &[u8]| {
    let mut i = In(data);
    unsafe {
        let _ = f::<Init>(1)(ptr::null_mut()); // C_Finalize leftovers from a previous run
        if f::<Init>(0)(ptr::null_mut()) != CKR_OK {
            return;
        }
        let mut handles: Vec<Ul> = vec![0, Ul::MAX];
        let pick = |i: &mut In, hs: &Vec<Ul>| -> Ul {
            let b = i.u8();
            if b == 0xff { i.u8() as Ul } else { hs[(b as usize) % hs.len()] }
        };
        let mut steps = 0;
        while !i.done() && steps < 64 {
            steps += 1;
            let op = i.u8() % 14;
            let h = pick(&mut i, &handles);
            match op {
                0 => {
                    let mut s = 0;
                    if f::<Open>(12)(1, (i.u8() as Ul) & 0x6, ptr::null_mut(), ptr::null_mut(), &mut s) == CKR_OK {
                        handles.push(s);
                    }
                }
                1 => {
                    let _ = f::<H>(13)(h);
                }
                2 => {
                    let m = Mech { mechanism: MECHS[(i.u8() as usize) % 4], parameter: ptr::null_mut(), parameter_len: 0 };
                    let (pt, _pb) = template(&mut i);
                    let (st, _sb) = template(&mut i);
                    let (mut a, mut b) = (0, 0);
                    if f::<GenKp>(59)(h, &m, pt.as_ptr(), pt.len() as Ul, st.as_ptr(), st.len() as Ul, &mut a, &mut b) == CKR_OK {
                        handles.push(a);
                        handles.push(b);
                    }
                }
                3 => {
                    let (t, _b) = template(&mut i);
                    let mut o = 0;
                    if f::<Create>(20)(h, t.as_ptr(), t.len() as Ul, &mut o) == CKR_OK {
                        handles.push(o);
                    }
                }
                4 => {
                    let o = pick(&mut i, &handles);
                    let _ = f::<HO>(22)(h, o);
                }
                5 => {
                    // GetAttributeValue: size query or a fuzzer-sized buffer per attribute
                    let o = pick(&mut i, &handles);
                    let n = (i.u8() % 5) as usize;
                    let mut bufs: Vec<Vec<u8>> = (0..n).map(|_| vec![0u8; i.u8() as usize]).collect();
                    let mut t: Vec<Attr> = bufs
                        .iter_mut()
                        .map(|b| Attr {
                            type_: ATTRS[(i.u8() as usize) % ATTRS.len()],
                            value: if b.is_empty() { ptr::null_mut() } else { b.as_mut_ptr() as *mut c_void },
                            value_len: b.len() as Ul,
                        })
                        .collect();
                    let _ = f::<GetAttr>(24)(h, o, t.as_mut_ptr(), t.len() as Ul);
                }
                6 => {
                    let (t, _b) = template(&mut i);
                    if f::<FindInit>(26)(h, t.as_ptr(), t.len() as Ul) == CKR_OK {
                        let mut out = [0 as Ul; 8];
                        let mut c = 0;
                        let _ = f::<Find>(27)(h, out.as_mut_ptr(), (i.u8() % 9) as Ul, &mut c);
                        let _ = f::<H>(28)(h);
                    }
                }
                7 | 8 => {
                    // SignInit/VerifyInit with an optional additional context from the input
                    let ctx = i.bytes();
                    let mut prm = SignCtx { hedge_variant: (i.u8() % 4) as Ul, context: ctx.as_ptr() as *mut u8, context_len: ctx.len() as Ul };
                    let with = i.u8() & 1 == 1;
                    let m = Mech {
                        mechanism: MECHS[(i.u8() as usize) % 4],
                        parameter: if with { &mut prm as *mut SignCtx as *mut c_void } else { ptr::null_mut() },
                        parameter_len: if with { std::mem::size_of::<SignCtx>() as Ul } else { 0 },
                    };
                    let k = pick(&mut i, &handles);
                    let _ = f::<OpInit>(if op == 7 { 42 } else { 48 })(h, &m, k);
                }
                9 => {
                    let msg = i.bytes();
                    let mut sig = vec![0u8; [0usize, 16, 3309, 4627, 8192][(i.u8() % 5) as usize]];
                    let mut sl = sig.len() as Ul;
                    let sp = if sig.is_empty() { ptr::null_mut() } else { sig.as_mut_ptr() };
                    let _ = f::<Sign>(43)(h, msg.as_ptr(), msg.len() as Ul, sp, &mut sl);
                }
                10 => {
                    let msg = i.bytes();
                    let sig = i.bytes();
                    let _ = f::<Verify>(49)(h, msg.as_ptr(), msg.len() as Ul, sig.as_ptr(), sig.len() as Ul);
                }
                11 => {
                    let m = Mech { mechanism: MECHS[(i.u8() as usize) % 4], parameter: ptr::null_mut(), parameter_len: 0 };
                    let k = pick(&mut i, &handles);
                    let (t, _b) = template(&mut i);
                    let mut ct = vec![0u8; [0usize, 32, 1088, 1568, 4096][(i.u8() % 5) as usize]];
                    let mut cl = ct.len() as Ul;
                    let cp = if ct.is_empty() { ptr::null_mut() } else { ct.as_mut_ptr() };
                    let mut o = 0;
                    if f::<Encap>(92)(h, &m, k, t.as_ptr(), t.len() as Ul, cp, &mut cl, &mut o) == CKR_OK && o != 0 {
                        handles.push(o);
                    }
                }
                12 => {
                    let m = Mech { mechanism: MECHS[(i.u8() as usize) % 4], parameter: ptr::null_mut(), parameter_len: 0 };
                    let k = pick(&mut i, &handles);
                    let (t, _b) = template(&mut i);
                    let mut ct = i.bytes();
                    if i.u8() & 1 == 1 {
                        ct.resize([1088usize, 1568][(i.u8() & 1) as usize], 0); // exact ML-KEM-768 / -1024 sizes
                    }
                    let mut o = 0;
                    if f::<Decap>(93)(h, &m, k, t.as_ptr(), t.len() as Ul, ct.as_ptr(), ct.len() as Ul, &mut o) == CKR_OK {
                        handles.push(o);
                    }
                }
                _ => {
                    let mut buf = vec![0u8; i.u8() as usize];
                    let _ = f::<Rand>(64)(h, buf.as_mut_ptr(), buf.len() as Ul);
                }
            }
            if handles.len() > 64 {
                handles.truncate(64);
            }
        }
        let _ = f::<Init>(1)(ptr::null_mut());
    }
    assert_eq!(caught_panics(), 0, "the PKCS #11 entry-point guard caught a panic");
});
