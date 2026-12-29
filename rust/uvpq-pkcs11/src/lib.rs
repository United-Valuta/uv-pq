//! UV-PQ PKCS #11 software token, version 0 (pkcs11/DESIGN.md).
//!
//! A **software token, not an HSM**: keys live in this process's memory, as session objects only (no persistent
//! token objects in v0). Mechanisms (PKCS #11 v3.2): CKM_ML_KEM_KEY_PAIR_GEN + CKM_ML_KEM (ML-KEM-768/1024, through
//! C_EncapsulateKey / C_DecapsulateKey) and CKM_ML_DSA_KEY_PAIR_GEN + CKM_ML_DSA (ML-DSA-65/87, pure, hedged, with an
//! optional CK_SIGN_ADDITIONAL_CONTEXT). No cryptography here: every operation calls the UV-PQ core backends, and
//! C_Initialize refuses to start if the UV-PQ power-on self-tests fail. Private keys are kept as their FIPS seeds
//! (ML-KEM d||z, 64 bytes; ML-DSA xi, 32 bytes) and wiped on destruction.
//!
//! The PKCS #11 numbers and structures are declared by hand from the OASIS v3.2 headers; CI compiles
//! `pkcs11/gen_check.py`'s output against the pinned OASIS headers (numbers, struct sizes, the offset of
//! C_EncapsulateKey in CK_FUNCTION_LIST_3_2), so a wrong number fails there. Linux, macOS and Windows: on Windows the
//! PKCS #11 structures are 1-byte packed (`#pragma pack(push, cryptoki, 1)` in the OASIS headers) and CK_ULONG is
//! 32 bits (`c_ulong`), so every structure below is `repr(C, packed)` there. The Windows layout is checked in this
//! crate's tests (no padding anywhere) and against the OASIS headers only where CI compiles the C check on Windows.
//! Preview, not externally audited.
#![cfg(any(unix, windows))]
#![allow(unsafe_op_in_unsafe_fn, clippy::missing_safety_doc, clippy::too_many_arguments, non_camel_case_types)]

use std::collections::HashMap;
use std::ffi::{c_ulong, c_void};
use std::mem::size_of;
use std::ptr;
use std::sync::Mutex;

use uvpq::mldsa_backend::{Level, MlDsa65, MlDsa87};
use uvpq::mlkem_backend::{l1024, l768};
use uvpq::primitives::random;
use zeroize::Zeroizing;

// The entry-point guards need unwinding: a downstream `panic = "abort"` profile would silently turn every caught panic
// back into a process abort (assurance R4-2, 2026-12-29). cargo-fuzz builds with panic=abort on purpose (a panic must
// crash the fuzzer), hence the `fuzzing` exception.
#[cfg(all(panic = "abort", not(fuzzing)))]
compile_error!("uvpq boundary crates require panic = \"unwind\" (their extern \"C\" guards rely on catch_unwind)");

/// Every exported entry point runs its body here (assurance FZ-1, 2026-12-29): a panic must never unwind out of
/// `extern "C"` (since Rust 1.81 that aborts the host process, e.g. a TLS server that loaded this module). A caught
/// panic returns the call's failure value instead. The workspace builds with `panic = "unwind"` (rust/Cargo.toml).
fn guard<T>(fail: T, f: impl FnOnce() -> T) -> T {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|_| {
        CAUGHT_PANICS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        fail
    })
}

static CAUGHT_PANICS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many panics the entry-point guard has caught in this process. Zero in normal operation; the fuzz
/// targets assert it stays zero, so a caught panic is still reported as a bug there.
pub fn caught_panics() -> usize {
    CAUGHT_PANICS.load(std::sync::atomic::Ordering::Relaxed)
}

// ---- types (pkcs11t.h; packed on Windows) ---------------------------------------------------------------------------

pub type CK_ULONG = c_ulong;
pub type CK_RV = CK_ULONG;
type Ul = CK_ULONG;

#[cfg_attr(not(windows), repr(C))]
#[cfg_attr(windows, repr(C, packed))]
#[derive(Clone, Copy)]
pub struct CK_VERSION {
    major: u8,
    minor: u8,
}

#[cfg_attr(not(windows), repr(C))]
#[cfg_attr(windows, repr(C, packed))]
pub struct CK_INFO {
    cryptoki_version: CK_VERSION,
    manufacturer_id: [u8; 32],
    flags: Ul,
    library_description: [u8; 32],
    library_version: CK_VERSION,
}

#[cfg_attr(not(windows), repr(C))]
#[cfg_attr(windows, repr(C, packed))]
pub struct CK_SLOT_INFO {
    slot_description: [u8; 64],
    manufacturer_id: [u8; 32],
    flags: Ul,
    hardware_version: CK_VERSION,
    firmware_version: CK_VERSION,
}

#[cfg_attr(not(windows), repr(C))]
#[cfg_attr(windows, repr(C, packed))]
pub struct CK_TOKEN_INFO {
    label: [u8; 32],
    manufacturer_id: [u8; 32],
    model: [u8; 16],
    serial_number: [u8; 16],
    flags: Ul,
    max_session_count: Ul,
    session_count: Ul,
    max_rw_session_count: Ul,
    rw_session_count: Ul,
    max_pin_len: Ul,
    min_pin_len: Ul,
    total_public_memory: Ul,
    free_public_memory: Ul,
    total_private_memory: Ul,
    free_private_memory: Ul,
    hardware_version: CK_VERSION,
    firmware_version: CK_VERSION,
    utc_time: [u8; 16],
}

#[cfg_attr(not(windows), repr(C))]
#[cfg_attr(windows, repr(C, packed))]
pub struct CK_SESSION_INFO {
    slot_id: Ul,
    state: Ul,
    flags: Ul,
    device_error: Ul,
}

#[cfg_attr(not(windows), repr(C))]
#[cfg_attr(windows, repr(C, packed))]
pub struct CK_MECHANISM_INFO {
    min_key_size: Ul,
    max_key_size: Ul,
    flags: Ul,
}

#[cfg_attr(not(windows), repr(C))]
#[cfg_attr(windows, repr(C, packed))]
pub struct CK_MECHANISM {
    mechanism: Ul,
    parameter: *mut c_void,
    parameter_len: Ul,
}

#[cfg_attr(not(windows), repr(C))]
#[cfg_attr(windows, repr(C, packed))]
pub struct CK_ATTRIBUTE {
    type_: Ul,
    value: *mut c_void,
    value_len: Ul,
}

#[cfg_attr(not(windows), repr(C))]
#[cfg_attr(windows, repr(C, packed))]
pub struct CK_SIGN_ADDITIONAL_CONTEXT {
    hedge_variant: Ul,
    context: *mut u8,
    context_len: Ul,
}

#[cfg_attr(not(windows), repr(C))]
#[cfg_attr(windows, repr(C, packed))]
pub struct CK_INTERFACE {
    interface_name: *const u8,
    function_list: *const c_void,
    flags: Ul,
}

#[cfg_attr(not(windows), repr(C))]
#[cfg_attr(windows, repr(C, packed))]
pub struct CK_C_INITIALIZE_ARGS {
    create_mutex: *const c_void,
    destroy_mutex: *const c_void,
    lock_mutex: *const c_void,
    unlock_mutex: *const c_void,
    flags: Ul,
    reserved: *mut c_void,
}

type Fp = Option<unsafe extern "C" fn()>;

/// CK_FUNCTION_LIST_3_2: version + 104 function pointers. The 2.40 and 3.0 lists are prefixes of the same layout.
#[cfg_attr(not(windows), repr(C))]
#[cfg_attr(windows, repr(C, packed))]
pub struct FnList {
    version: CK_VERSION,
    f: [Fp; 104],
}

// ---- numbers (checked against the OASIS v3.2 headers in CI) ----------------------------------------------------

pub const CKR_OK: Ul = 0x0;
pub const CKR_HOST_MEMORY: Ul = 0x2;
pub const CKR_SLOT_ID_INVALID: Ul = 0x3;
pub const CKR_GENERAL_ERROR: Ul = 0x5;
pub const CKR_FUNCTION_FAILED: Ul = 0x6;
pub const CKR_ARGUMENTS_BAD: Ul = 0x7;
pub const CKR_CANT_LOCK: Ul = 0xA;
pub const CKR_ATTRIBUTE_SENSITIVE: Ul = 0x11;
pub const CKR_ATTRIBUTE_TYPE_INVALID: Ul = 0x12;
pub const CKR_ATTRIBUTE_VALUE_INVALID: Ul = 0x13;
pub const CKR_DATA_LEN_RANGE: Ul = 0x21;
pub const CKR_ENCRYPTED_DATA_LEN_RANGE: Ul = 0x41;
pub const CKR_FUNCTION_NOT_SUPPORTED: Ul = 0x54;
pub const CKR_KEY_HANDLE_INVALID: Ul = 0x60;
pub const CKR_KEY_TYPE_INCONSISTENT: Ul = 0x63;
pub const CKR_KEY_FUNCTION_NOT_PERMITTED: Ul = 0x68;
pub const CKR_MECHANISM_INVALID: Ul = 0x70;
pub const CKR_MECHANISM_PARAM_INVALID: Ul = 0x71;
pub const CKR_OBJECT_HANDLE_INVALID: Ul = 0x82;
pub const CKR_OPERATION_ACTIVE: Ul = 0x90;
pub const CKR_OPERATION_NOT_INITIALIZED: Ul = 0x91;
pub const CKR_SESSION_HANDLE_INVALID: Ul = 0xB3;
pub const CKR_SESSION_PARALLEL_NOT_SUPPORTED: Ul = 0xB4;
pub const CKR_SIGNATURE_INVALID: Ul = 0xC0;
pub const CKR_SIGNATURE_LEN_RANGE: Ul = 0xC1;
pub const CKR_TEMPLATE_INCOMPLETE: Ul = 0xD0;
pub const CKR_TEMPLATE_INCONSISTENT: Ul = 0xD1;
pub const CKR_USER_ALREADY_LOGGED_IN: Ul = 0x100;
pub const CKR_USER_NOT_LOGGED_IN: Ul = 0x101;
pub const CKR_USER_TYPE_INVALID: Ul = 0x103;
pub const CKR_RANDOM_SEED_NOT_SUPPORTED: Ul = 0x120;
pub const CKR_BUFFER_TOO_SMALL: Ul = 0x150;
pub const CKR_CRYPTOKI_NOT_INITIALIZED: Ul = 0x190;
pub const CKR_CRYPTOKI_ALREADY_INITIALIZED: Ul = 0x191;

pub const CKO_PUBLIC_KEY: Ul = 0x2;
pub const CKO_PRIVATE_KEY: Ul = 0x3;
pub const CKO_SECRET_KEY: Ul = 0x4;
pub const CKK_GENERIC_SECRET: Ul = 0x10;
pub const CKK_ML_KEM: Ul = 0x49;
pub const CKK_ML_DSA: Ul = 0x4a;

pub const CKA_CLASS: Ul = 0x0;
pub const CKA_TOKEN: Ul = 0x1;
pub const CKA_PRIVATE: Ul = 0x2;
pub const CKA_LABEL: Ul = 0x3;
pub const CKA_VALUE: Ul = 0x11;
pub const CKA_KEY_TYPE: Ul = 0x100;
pub const CKA_ID: Ul = 0x102;
pub const CKA_SENSITIVE: Ul = 0x103;
pub const CKA_ENCRYPT: Ul = 0x104;
pub const CKA_DECRYPT: Ul = 0x105;
pub const CKA_SIGN: Ul = 0x108;
pub const CKA_VERIFY: Ul = 0x10A;
pub const CKA_DERIVE: Ul = 0x10C;
pub const CKA_VALUE_LEN: Ul = 0x161;
pub const CKA_EXTRACTABLE: Ul = 0x162;
pub const CKA_LOCAL: Ul = 0x163;
pub const CKA_NEVER_EXTRACTABLE: Ul = 0x164;
pub const CKA_ALWAYS_SENSITIVE: Ul = 0x165;
pub const CKA_MODIFIABLE: Ul = 0x170;
pub const CKA_PARAMETER_SET: Ul = 0x61d;
pub const CKA_ENCAPSULATE: Ul = 0x633;
pub const CKA_DECAPSULATE: Ul = 0x634;
pub const CKA_SEED: Ul = 0x637;

pub const CKM_ML_KEM_KEY_PAIR_GEN: Ul = 0xf;
pub const CKM_ML_KEM: Ul = 0x17;
pub const CKM_ML_DSA_KEY_PAIR_GEN: Ul = 0x1c;
pub const CKM_ML_DSA: Ul = 0x1d;

pub const CKP_ML_KEM_768: Ul = 0x2;
pub const CKP_ML_KEM_1024: Ul = 0x3;
pub const CKP_ML_DSA_65: Ul = 0x2;
pub const CKP_ML_DSA_87: Ul = 0x3;

pub const CKH_HEDGE_PREFERRED: Ul = 0x0;
pub const CKH_HEDGE_REQUIRED: Ul = 0x1;
pub const CKH_DETERMINISTIC_REQUIRED: Ul = 0x2;

pub const CKF_TOKEN_PRESENT: Ul = 0x1;
pub const CKF_RNG: Ul = 0x1;
pub const CKF_RW_SESSION: Ul = 0x2;
pub const CKF_SERIAL_SESSION: Ul = 0x4;
pub const CKF_OS_LOCKING_OK: Ul = 0x2;
pub const CKF_TOKEN_INITIALIZED: Ul = 0x400;
pub const CKF_SIGN: Ul = 0x800;
pub const CKF_VERIFY: Ul = 0x2000;
pub const CKF_GENERATE_KEY_PAIR: Ul = 0x10000;
pub const CKF_ENCAPSULATE: Ul = 0x10000000;
pub const CKF_DECAPSULATE: Ul = 0x20000000;

pub const CKU_SO: Ul = 0x0;
pub const CKU_USER: Ul = 0x1;
pub const CKS_RO_PUBLIC_SESSION: Ul = 0x0;
pub const CKS_RO_USER_FUNCTIONS: Ul = 0x1;
pub const CKS_RW_PUBLIC_SESSION: Ul = 0x2;
pub const CKS_RW_USER_FUNCTIONS: Ul = 0x3;

const CK_UNAVAILABLE_INFORMATION: Ul = !0;
const SLOT: Ul = 0;
const SS_LEN: usize = 32;

// ---- state ---------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Alg {
    Kem768,
    Kem1024,
    Dsa65,
    Dsa87,
}

impl Alg {
    fn key_type(self) -> Ul {
        match self {
            Alg::Kem768 | Alg::Kem1024 => CKK_ML_KEM,
            Alg::Dsa65 | Alg::Dsa87 => CKK_ML_DSA,
        }
    }
    fn pset(self) -> Ul {
        match self {
            Alg::Kem768 => CKP_ML_KEM_768,
            Alg::Kem1024 => CKP_ML_KEM_1024,
            Alg::Dsa65 => CKP_ML_DSA_65,
            Alg::Dsa87 => CKP_ML_DSA_87,
        }
    }
    fn from(kt: Ul, pset: Ul) -> Option<Alg> {
        match (kt, pset) {
            (CKK_ML_KEM, CKP_ML_KEM_768) => Some(Alg::Kem768),
            (CKK_ML_KEM, CKP_ML_KEM_1024) => Some(Alg::Kem1024),
            (CKK_ML_DSA, CKP_ML_DSA_65) => Some(Alg::Dsa65),
            (CKK_ML_DSA, CKP_ML_DSA_87) => Some(Alg::Dsa87),
            _ => None,
        }
    }
    fn is_kem(self) -> bool {
        self.key_type() == CKK_ML_KEM
    }
    fn public_len(self) -> usize {
        match self {
            Alg::Kem768 => l768::PUBLIC_KEY_BYTES,
            Alg::Kem1024 => l1024::PUBLIC_KEY_BYTES,
            Alg::Dsa65 => 1952,
            Alg::Dsa87 => 2592,
        }
    }
    fn ct_len(self) -> usize {
        match self {
            Alg::Kem768 => l768::CIPHERTEXT_BYTES,
            Alg::Kem1024 => l1024::CIPHERTEXT_BYTES,
            _ => 0,
        }
    }
    fn sig_len(self) -> usize {
        match self {
            Alg::Dsa65 => 3309,
            Alg::Dsa87 => 4627,
            _ => 0,
        }
    }
}

struct Obj {
    session: Ul,
    class: Ul,
    alg: Option<Alg>, // None for the generic secret produced by decapsulation/encapsulation
    label: Vec<u8>,
    id: Vec<u8>,
    private: bool,
    public: Vec<u8>,                       // encoded public key (public-key objects)
    secret: Option<Zeroizing<Vec<u8>>>,    // seed (private keys) or the shared secret (secret keys)
    usage: bool,                           // VERIFY / ENCAPSULATE / SIGN / DECAPSULATE as fits the class and type
    sensitive: bool,
    extractable: bool,
    local: bool,
}

enum Attr {
    /// Attribute bytes. Zeroizing because CKA_SEED / CKA_VALUE of extractable keys are secrets (assurance Z-2).
    Val(Zeroizing<Vec<u8>>),
    Sensitive,
    Invalid,
}

fn val(v: Vec<u8>) -> Attr {
    Attr::Val(Zeroizing::new(v))
}

fn b(v: bool) -> Attr {
    val(vec![v as u8])
}
fn u(v: Ul) -> Attr {
    val(v.to_ne_bytes().to_vec())
}

impl Obj {
    fn get(&self, t: Ul) -> Attr {
        let kt = self.alg.map(Alg::key_type).unwrap_or(CKK_GENERIC_SECRET);
        let common = match t {
            CKA_CLASS => Some(u(self.class)),
            CKA_TOKEN => Some(b(false)),
            CKA_PRIVATE => Some(b(self.private)),
            CKA_LABEL => Some(val(self.label.clone())),
            CKA_MODIFIABLE => Some(b(false)),
            CKA_KEY_TYPE => Some(u(kt)),
            CKA_ID => Some(val(self.id.clone())),
            CKA_LOCAL => Some(b(self.local)),
            CKA_DERIVE | CKA_ENCRYPT | CKA_DECRYPT => Some(b(false)),
            _ => None,
        };
        if let Some(a) = common {
            return a;
        }
        let hidden = self.sensitive || !self.extractable;
        match (self.class, t) {
            (CKO_PUBLIC_KEY, CKA_VALUE) => val(self.public.clone()),
            (CKO_PUBLIC_KEY | CKO_PRIVATE_KEY, CKA_PARAMETER_SET) => u(self.alg.map(Alg::pset).unwrap_or(0)),
            (CKO_PUBLIC_KEY, CKA_VERIFY) => b(kt == CKK_ML_DSA && self.usage),
            (CKO_PUBLIC_KEY, CKA_ENCAPSULATE) => b(kt == CKK_ML_KEM && self.usage),
            (CKO_PRIVATE_KEY, CKA_SIGN) => b(kt == CKK_ML_DSA && self.usage),
            (CKO_PRIVATE_KEY, CKA_DECAPSULATE) => b(kt == CKK_ML_KEM && self.usage),
            (CKO_PRIVATE_KEY, CKA_VALUE) => Attr::Sensitive, // only the seed is kept
            (CKO_PRIVATE_KEY, CKA_SEED) | (CKO_SECRET_KEY, CKA_VALUE) => match (&self.secret, hidden) {
                (Some(s), false) => val(s.to_vec()),
                _ => Attr::Sensitive,
            },
            (CKO_SECRET_KEY, CKA_VALUE_LEN) => u(SS_LEN as Ul),
            (CKO_PRIVATE_KEY | CKO_SECRET_KEY, CKA_SENSITIVE) => b(self.sensitive),
            (CKO_PRIVATE_KEY | CKO_SECRET_KEY, CKA_EXTRACTABLE) => b(self.extractable),
            (CKO_PRIVATE_KEY | CKO_SECRET_KEY, CKA_ALWAYS_SENSITIVE) => b(self.sensitive && self.local),
            (CKO_PRIVATE_KEY | CKO_SECRET_KEY, CKA_NEVER_EXTRACTABLE) => b(!self.extractable && self.local),
            _ => Attr::Invalid,
        }
    }
}

enum Op {
    None,
    Sign { key: Ul, ctx: Vec<u8> },
    Verify { key: Ul, ctx: Vec<u8> },
}

struct Session {
    rw: bool,
    op: Op,
    find: Option<Vec<Ul>>,
}

struct State {
    sessions: HashMap<Ul, Session>,
    objects: HashMap<Ul, Obj>,
    next: Ul,
    logged_in: bool,
}

impl State {
    /// Session and object handles share one counter. CK_ULONG is 32 bits on Windows, so the counter can wrap:
    /// never hand out 0 (CK_INVALID_HANDLE) or a handle that is still in use (pre-audit B-L1, 2026-12-29).
    fn handle(&mut self) -> Ul {
        loop {
            self.next = self.next.wrapping_add(1);
            if self.next != 0 && !self.sessions.contains_key(&self.next) && !self.objects.contains_key(&self.next) {
                return self.next;
            }
        }
    }
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

/// Run `f` on the initialised state; fail closed on a poisoned lock.
fn with<F: FnOnce(&mut State) -> CK_RV>(f: F) -> CK_RV {
    let Ok(mut g) = STATE.lock() else { return CKR_GENERAL_ERROR };
    match g.as_mut() {
        Some(s) => f(s),
        None => CKR_CRYPTOKI_NOT_INITIALIZED,
    }
}

fn with_session<F: FnOnce(&mut State, Ul) -> CK_RV>(h: Ul, f: F) -> CK_RV {
    with(|s| if s.sessions.contains_key(&h) { f(s, h) } else { CKR_SESSION_HANDLE_INVALID })
}

// ---- helpers -------------------------------------------------------------------------------------------------------

fn pad<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [b' '; N];
    let n = s.len().min(N);
    out[..n].copy_from_slice(&s.as_bytes()[..n]);
    out
}

unsafe fn template<'a>(p: *const CK_ATTRIBUTE, n: Ul) -> Result<&'a [CK_ATTRIBUTE], CK_RV> {
    if n == 0 {
        return Ok(&[]);
    }
    if p.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    Ok(std::slice::from_raw_parts(p, n as usize))
}

unsafe fn bytes<'a>(a: &CK_ATTRIBUTE) -> Result<&'a [u8], CK_RV> {
    if a.value_len == 0 {
        return Ok(&[]);
    }
    if a.value.is_null() || a.value_len == CK_UNAVAILABLE_INFORMATION {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID);
    }
    Ok(std::slice::from_raw_parts(a.value as *const u8, a.value_len as usize))
}

unsafe fn as_bool(a: &CK_ATTRIBUTE) -> Result<bool, CK_RV> {
    match bytes(a)? {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(CKR_ATTRIBUTE_VALUE_INVALID),
    }
}

unsafe fn as_ulong(a: &CK_ATTRIBUTE) -> Result<Ul, CK_RV> {
    let v = bytes(a)?;
    let arr: [u8; size_of::<Ul>()] = v.try_into().map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID)?;
    Ok(Ul::from_ne_bytes(arr))
}

/// Key attributes a caller may set in a generation, import or encapsulation template.
#[derive(Default)]
struct Wanted {
    class: Option<Ul>,
    key_type: Option<Ul>,
    pset: Option<Ul>,
    label: Option<Vec<u8>>,
    id: Option<Vec<u8>>,
    private: Option<bool>,
    sensitive: Option<bool>,
    extractable: Option<bool>,
    value: Option<Vec<u8>>,
    value_len: Option<Ul>,
    verify: Option<bool>,
    sign: Option<bool>,
    encap: Option<bool>,
    decap: Option<bool>,
}

unsafe fn parse(t: &[CK_ATTRIBUTE], w: &mut Wanted) -> Result<(), CK_RV> {
    for a in t {
        match a.type_ {
            CKA_CLASS => w.class = Some(as_ulong(a)?),
            CKA_KEY_TYPE => w.key_type = Some(as_ulong(a)?),
            CKA_PARAMETER_SET => w.pset = Some(as_ulong(a)?),
            CKA_LABEL => w.label = Some(bytes(a)?.to_vec()),
            CKA_ID => w.id = Some(bytes(a)?.to_vec()),
            // assurance P11-1: the token has no login, so it cannot enforce CKA_PRIVATE; TRUE is refused, not ignored
            CKA_PRIVATE => {
                if as_bool(a)? {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID);
                }
                w.private = Some(false);
            }
            CKA_SENSITIVE => w.sensitive = Some(as_bool(a)?),
            CKA_EXTRACTABLE => w.extractable = Some(as_bool(a)?),
            CKA_VALUE => w.value = Some(bytes(a)?.to_vec()),
            CKA_VALUE_LEN => w.value_len = Some(as_ulong(a)?),
            CKA_VERIFY => w.verify = Some(as_bool(a)?),
            CKA_SIGN => w.sign = Some(as_bool(a)?),
            CKA_ENCAPSULATE => w.encap = Some(as_bool(a)?),
            CKA_DECAPSULATE => w.decap = Some(as_bool(a)?),
            // v0 holds session objects only; asking for a token (persistent) object is refused, not ignored.
            CKA_TOKEN => {
                if as_bool(a)? {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID);
                }
            }
            // Accepted only with the values this token gives every object.
            CKA_MODIFIABLE => {
                as_bool(a)?;
            }
            CKA_DERIVE | CKA_ENCRYPT | CKA_DECRYPT => {
                if as_bool(a)? {
                    return Err(CKR_TEMPLATE_INCONSISTENT);
                }
            }
            _ => return Err(CKR_ATTRIBUTE_TYPE_INVALID),
        }
    }
    Ok(())
}

fn public_of(alg: Alg, seed: &[u8]) -> Result<Vec<u8>, CK_RV> {
    Ok(match alg {
        Alg::Kem768 => l768::from_seed(seed.try_into().map_err(|_| CKR_GENERAL_ERROR)?).public_key().to_vec(),
        Alg::Kem1024 => l1024::from_seed(seed.try_into().map_err(|_| CKR_GENERAL_ERROR)?).public_key().to_vec(),
        Alg::Dsa65 => MlDsa65::public_from_seed(seed.try_into().map_err(|_| CKR_GENERAL_ERROR)?),
        Alg::Dsa87 => MlDsa87::public_from_seed(seed.try_into().map_err(|_| CKR_GENERAL_ERROR)?),
    })
}

/// Write `v` into a caller buffer with PKCS #11 length semantics (NULL = length query).
unsafe fn out_buf(v: &[u8], p: *mut u8, len: *mut Ul) -> CK_RV {
    if len.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if p.is_null() {
        *len = v.len() as Ul;
        return CKR_OK;
    }
    if (*len as usize) < v.len() {
        *len = v.len() as Ul;
        return CKR_BUFFER_TOO_SMALL;
    }
    ptr::copy_nonoverlapping(v.as_ptr(), p, v.len());
    *len = v.len() as Ul;
    CKR_OK
}

// ---- general -------------------------------------------------------------------------------------------------------

unsafe extern "C" fn c_initialize(args: *mut c_void) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_initialize_impl(args) })
}

unsafe fn c_initialize_impl(args: *mut c_void) -> CK_RV {
    if !args.is_null() {
        let a = &*(args as *const CK_C_INITIALIZE_ARGS);
        if !a.reserved.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let supplied = !a.create_mutex.is_null();
        let all = supplied && !a.destroy_mutex.is_null() && !a.lock_mutex.is_null() && !a.unlock_mutex.is_null();
        if supplied != all || (a.create_mutex.is_null() && !(a.destroy_mutex.is_null() && a.lock_mutex.is_null() && a.unlock_mutex.is_null())) {
            return CKR_ARGUMENTS_BAD;
        }
        // We lock with the OS; an application that offers only its own mutexes cannot be served.
        if supplied && a.flags & CKF_OS_LOCKING_OK == 0 {
            return CKR_CANT_LOCK;
        }
    }
    let Ok(mut g) = STATE.lock() else { return CKR_GENERAL_ERROR };
    if g.is_some() {
        return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    }
    if uvpq::selftest::ensure().is_err() {
        return CKR_GENERAL_ERROR;
    }
    *g = Some(State { sessions: HashMap::new(), objects: HashMap::new(), next: 0, logged_in: false });
    CKR_OK
}

unsafe extern "C" fn c_finalize(reserved: *mut c_void) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_finalize_impl(reserved) })
}

unsafe fn c_finalize_impl(reserved: *mut c_void) -> CK_RV {
    if !reserved.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let Ok(mut g) = STATE.lock() else { return CKR_GENERAL_ERROR };
    if g.take().is_none() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    CKR_OK // dropping the state wipes every seed and secret (Zeroizing)
}

unsafe extern "C" fn c_get_info(info: *mut CK_INFO) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_get_info_impl(info) })
}

unsafe fn c_get_info_impl(info: *mut CK_INFO) -> CK_RV {
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    with(|_| {
        *info = CK_INFO {
            cryptoki_version: CK_VERSION { major: 3, minor: 2 },
            manufacturer_id: pad("United Valuta"),
            flags: 0,
            library_description: pad("UV-PQ software token (no HSM)"),
            library_version: CK_VERSION { major: 0, minor: 1 },
        };
        CKR_OK
    })
}

unsafe extern "C" fn c_get_slot_list(_token_present: u8, list: *mut Ul, count: *mut Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_get_slot_list_impl(_token_present, list, count) })
}

unsafe fn c_get_slot_list_impl(_token_present: u8, list: *mut Ul, count: *mut Ul) -> CK_RV {
    if count.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    with(|_| {
        if list.is_null() {
            *count = 1;
            return CKR_OK;
        }
        if *count < 1 {
            *count = 1;
            return CKR_BUFFER_TOO_SMALL;
        }
        *list = SLOT;
        *count = 1;
        CKR_OK
    })
}

unsafe extern "C" fn c_get_slot_info(slot: Ul, info: *mut CK_SLOT_INFO) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_get_slot_info_impl(slot, info) })
}

unsafe fn c_get_slot_info_impl(slot: Ul, info: *mut CK_SLOT_INFO) -> CK_RV {
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    with(|_| {
        if slot != SLOT {
            return CKR_SLOT_ID_INVALID;
        }
        *info = CK_SLOT_INFO {
            slot_description: pad("UV-PQ software slot"),
            manufacturer_id: pad("United Valuta"),
            flags: CKF_TOKEN_PRESENT,
            hardware_version: CK_VERSION { major: 0, minor: 0 },
            firmware_version: CK_VERSION { major: 0, minor: 1 },
        };
        CKR_OK
    })
}

unsafe extern "C" fn c_get_token_info(slot: Ul, info: *mut CK_TOKEN_INFO) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_get_token_info_impl(slot, info) })
}

unsafe fn c_get_token_info_impl(slot: Ul, info: *mut CK_TOKEN_INFO) -> CK_RV {
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    with(|s| {
        if slot != SLOT {
            return CKR_SLOT_ID_INVALID;
        }
        let rw = s.sessions.values().filter(|x| x.rw).count() as Ul;
        *info = CK_TOKEN_INFO {
            label: pad("UV-PQ soft token"),
            manufacturer_id: pad("United Valuta"),
            model: pad("software token"),
            serial_number: pad("0"),
            flags: CKF_RNG | CKF_TOKEN_INITIALIZED,
            max_session_count: 0,
            session_count: s.sessions.len() as Ul,
            max_rw_session_count: 0,
            rw_session_count: rw,
            max_pin_len: 0,
            min_pin_len: 0,
            total_public_memory: CK_UNAVAILABLE_INFORMATION,
            free_public_memory: CK_UNAVAILABLE_INFORMATION,
            total_private_memory: CK_UNAVAILABLE_INFORMATION,
            free_private_memory: CK_UNAVAILABLE_INFORMATION,
            hardware_version: CK_VERSION { major: 0, minor: 0 },
            firmware_version: CK_VERSION { major: 0, minor: 1 },
            utc_time: [b' '; 16],
        };
        CKR_OK
    })
}

const MECHS: [(Ul, Ul); 4] = [
    (CKM_ML_KEM_KEY_PAIR_GEN, CKF_GENERATE_KEY_PAIR),
    (CKM_ML_KEM, CKF_ENCAPSULATE | CKF_DECAPSULATE),
    (CKM_ML_DSA_KEY_PAIR_GEN, CKF_GENERATE_KEY_PAIR),
    (CKM_ML_DSA, CKF_SIGN | CKF_VERIFY),
];

unsafe extern "C" fn c_get_mechanism_list(slot: Ul, list: *mut Ul, count: *mut Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_get_mechanism_list_impl(slot, list, count) })
}

unsafe fn c_get_mechanism_list_impl(slot: Ul, list: *mut Ul, count: *mut Ul) -> CK_RV {
    if count.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    with(|_| {
        if slot != SLOT {
            return CKR_SLOT_ID_INVALID;
        }
        let n = MECHS.len() as Ul;
        if list.is_null() {
            *count = n;
            return CKR_OK;
        }
        if *count < n {
            *count = n;
            return CKR_BUFFER_TOO_SMALL;
        }
        for (i, (m, _)) in MECHS.iter().enumerate() {
            *list.add(i) = *m;
        }
        *count = n;
        CKR_OK
    })
}

unsafe extern "C" fn c_get_mechanism_info(slot: Ul, mech: Ul, info: *mut CK_MECHANISM_INFO) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_get_mechanism_info_impl(slot, mech, info) })
}

unsafe fn c_get_mechanism_info_impl(slot: Ul, mech: Ul, info: *mut CK_MECHANISM_INFO) -> CK_RV {
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    with(|_| {
        if slot != SLOT {
            return CKR_SLOT_ID_INVALID;
        }
        match MECHS.iter().find(|(m, _)| *m == mech) {
            // Key sizes: the supported parameter-set range (ML-KEM-768..1024, ML-DSA-65..87).
            Some((_, f)) => {
                *info = CK_MECHANISM_INFO { min_key_size: 2, max_key_size: 3, flags: *f };
                CKR_OK
            }
            None => CKR_MECHANISM_INVALID,
        }
    })
}

// ---- sessions ------------------------------------------------------------------------------------------------------

unsafe extern "C" fn c_open_session(slot: Ul, flags: Ul, _app: *mut c_void, _notify: *mut c_void, ph: *mut Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_open_session_impl(slot, flags, _app, _notify, ph) })
}

unsafe fn c_open_session_impl(slot: Ul, flags: Ul, _app: *mut c_void, _notify: *mut c_void, ph: *mut Ul) -> CK_RV {
    if ph.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    with(|s| {
        if slot != SLOT {
            return CKR_SLOT_ID_INVALID;
        }
        if flags & CKF_SERIAL_SESSION == 0 {
            return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
        }
        let h = s.handle();
        s.sessions.insert(h, Session { rw: flags & CKF_RW_SESSION != 0, op: Op::None, find: None });
        *ph = h;
        CKR_OK
    })
}

fn close(s: &mut State, h: Ul) {
    s.sessions.remove(&h);
    s.objects.retain(|_, o| o.session != h); // session objects die with their session (and are wiped)
    if s.sessions.is_empty() {
        s.logged_in = false;
    }
}

unsafe extern "C" fn c_close_session(h: Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_close_session_impl(h) })
}

unsafe fn c_close_session_impl(h: Ul) -> CK_RV {
    with_session(h, |s, h| {
        close(s, h);
        CKR_OK
    })
}

unsafe extern "C" fn c_close_all_sessions(slot: Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_close_all_sessions_impl(slot) })
}

unsafe fn c_close_all_sessions_impl(slot: Ul) -> CK_RV {
    with(|s| {
        if slot != SLOT {
            return CKR_SLOT_ID_INVALID;
        }
        let hs: Vec<Ul> = s.sessions.keys().copied().collect();
        for h in hs {
            close(s, h);
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_get_session_info(h: Ul, info: *mut CK_SESSION_INFO) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_get_session_info_impl(h, info) })
}

unsafe fn c_get_session_info_impl(h: Ul, info: *mut CK_SESSION_INFO) -> CK_RV {
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    with_session(h, |s, h| {
        let rw = s.sessions[&h].rw;
        let state = match (rw, s.logged_in) {
            (false, false) => CKS_RO_PUBLIC_SESSION,
            (false, true) => CKS_RO_USER_FUNCTIONS,
            (true, false) => CKS_RW_PUBLIC_SESSION,
            (true, true) => CKS_RW_USER_FUNCTIONS,
        };
        let flags = CKF_SERIAL_SESSION | if rw { CKF_RW_SESSION } else { 0 };
        *info = CK_SESSION_INFO { slot_id: SLOT, state, flags, device_error: 0 };
        CKR_OK
    })
}

/// The token has no PIN (CKF_LOGIN_REQUIRED is not set, and no object is protected by a login). C_Login is accepted
/// so that consumers that always log in keep working; it grants nothing. The PIN is not read or stored.
unsafe extern "C" fn c_login(h: Ul, user: Ul, _pin: *mut u8, _len: Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_login_impl(h, user, _pin, _len) })
}

unsafe fn c_login_impl(h: Ul, user: Ul, _pin: *mut u8, _len: Ul) -> CK_RV {
    with_session(h, |s, _| {
        if user != CKU_USER && user != CKU_SO {
            return CKR_USER_TYPE_INVALID;
        }
        if s.logged_in {
            return CKR_USER_ALREADY_LOGGED_IN;
        }
        s.logged_in = true;
        CKR_OK
    })
}

unsafe extern "C" fn c_logout(h: Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_logout_impl(h) })
}

unsafe fn c_logout_impl(h: Ul) -> CK_RV {
    with_session(h, |s, _| {
        if !s.logged_in {
            return CKR_USER_NOT_LOGGED_IN;
        }
        s.logged_in = false;
        CKR_OK
    })
}

// ---- objects -------------------------------------------------------------------------------------------------------

/// Import of public keys only (private keys are generated inside the token in v0).
unsafe extern "C" fn c_create_object(h: Ul, t: *const CK_ATTRIBUTE, n: Ul, ph: *mut Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_create_object_impl(h, t, n, ph) })
}

unsafe fn c_create_object_impl(h: Ul, t: *const CK_ATTRIBUTE, n: Ul, ph: *mut Ul) -> CK_RV {
    if ph.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let t = match template(t, n) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let mut w = Wanted::default();
    if let Err(e) = parse(t, &mut w) {
        return e;
    }
    with_session(h, |s, h| {
        let (Some(class), Some(kt), Some(ps), Some(value)) = (w.class, w.key_type, w.pset, w.value.clone()) else {
            return CKR_TEMPLATE_INCOMPLETE;
        };
        if class != CKO_PUBLIC_KEY || w.sign.is_some() || w.decap.is_some() || w.sensitive.is_some() || w.extractable.is_some() {
            return CKR_TEMPLATE_INCONSISTENT;
        }
        let Some(alg) = Alg::from(kt, ps) else { return CKR_ATTRIBUTE_VALUE_INVALID };
        if value.len() != alg.public_len() {
            return CKR_ATTRIBUTE_VALUE_INVALID;
        }
        let usage = if alg.is_kem() { w.encap.unwrap_or(true) && w.verify != Some(true) } else { w.verify.unwrap_or(true) && w.encap != Some(true) };
        if (alg.is_kem() && w.verify == Some(true)) || (!alg.is_kem() && w.encap == Some(true)) {
            return CKR_TEMPLATE_INCONSISTENT;
        }
        let o = Obj {
            session: h,
            class,
            alg: Some(alg),
            label: w.label.clone().unwrap_or_default(),
            id: w.id.clone().unwrap_or_default(),
            private: w.private.unwrap_or(false),
            public: value,
            secret: None,
            usage,
            sensitive: false,
            extractable: true,
            local: false,
        };
        let oh = s.handle();
        s.objects.insert(oh, o);
        *ph = oh;
        CKR_OK
    })
}

unsafe extern "C" fn c_destroy_object(h: Ul, oh: Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_destroy_object_impl(h, oh) })
}

unsafe fn c_destroy_object_impl(h: Ul, oh: Ul) -> CK_RV {
    with_session(h, |s, _| match s.objects.remove(&oh) {
        Some(_) => CKR_OK,
        None => CKR_OBJECT_HANDLE_INVALID,
    })
}

unsafe extern "C" fn c_get_attribute_value(h: Ul, oh: Ul, t: *mut CK_ATTRIBUTE, n: Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_get_attribute_value_impl(h, oh, t, n) })
}

unsafe fn c_get_attribute_value_impl(h: Ul, oh: Ul, t: *mut CK_ATTRIBUTE, n: Ul) -> CK_RV {
    if t.is_null() && n != 0 {
        return CKR_ARGUMENTS_BAD;
    }
    with_session(h, |s, _| {
        let Some(o) = s.objects.get(&oh) else { return CKR_OBJECT_HANDLE_INVALID };
        let mut rv = CKR_OK;
        for i in 0..n as usize {
            let a = &mut *t.add(i);
            match o.get(a.type_) {
                Attr::Invalid => {
                    a.value_len = CK_UNAVAILABLE_INFORMATION;
                    rv = CKR_ATTRIBUTE_TYPE_INVALID;
                }
                Attr::Sensitive => {
                    a.value_len = CK_UNAVAILABLE_INFORMATION;
                    rv = CKR_ATTRIBUTE_SENSITIVE;
                }
                Attr::Val(v) => {
                    if a.value.is_null() {
                        a.value_len = v.len() as Ul;
                    } else if (a.value_len as usize) < v.len() {
                        a.value_len = CK_UNAVAILABLE_INFORMATION;
                        rv = CKR_BUFFER_TOO_SMALL;
                    } else {
                        ptr::copy_nonoverlapping(v.as_ptr(), a.value as *mut u8, v.len());
                        a.value_len = v.len() as Ul;
                    }
                }
            }
        }
        rv
    })
}

unsafe extern "C" fn c_find_objects_init(h: Ul, t: *const CK_ATTRIBUTE, n: Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_find_objects_init_impl(h, t, n) })
}

unsafe fn c_find_objects_init_impl(h: Ul, t: *const CK_ATTRIBUTE, n: Ul) -> CK_RV {
    let t = match template(t, n) {
        Ok(t) => t,
        Err(e) => return e,
    };
    with_session(h, |s, h| {
        if s.sessions[&h].find.is_some() {
            return CKR_OPERATION_ACTIVE;
        }
        let mut want: Vec<(Ul, Vec<u8>)> = Vec::new();
        for a in t {
            match bytes(a) {
                Ok(v) => want.push((a.type_, v.to_vec())),
                Err(e) => return e,
            }
        }
        let mut hits: Vec<Ul> = s
            .objects
            .iter()
            .filter(|(_, o)| want.iter().all(|(ty, v)| matches!(o.get(*ty), Attr::Val(x) if *x == *v)))
            .map(|(k, _)| *k)
            .collect();
        hits.sort_unstable();
        hits.reverse(); // popped from the end: ascending order
        if let Some(sess) = s.sessions.get_mut(&h) {
            sess.find = Some(hits);
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_find_objects(h: Ul, out: *mut Ul, max: Ul, count: *mut Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_find_objects_impl(h, out, max, count) })
}

unsafe fn c_find_objects_impl(h: Ul, out: *mut Ul, max: Ul, count: *mut Ul) -> CK_RV {
    if count.is_null() || (out.is_null() && max != 0) {
        return CKR_ARGUMENTS_BAD;
    }
    with_session(h, |s, h| {
        let Some(sess) = s.sessions.get_mut(&h) else { return CKR_SESSION_HANDLE_INVALID };
        let Some(list) = sess.find.as_mut() else { return CKR_OPERATION_NOT_INITIALIZED };
        let mut k = 0usize;
        while (k as Ul) < max {
            let Some(x) = list.pop() else { break };
            *out.add(k) = x;
            k += 1;
        }
        *count = k as Ul;
        CKR_OK
    })
}

unsafe extern "C" fn c_find_objects_final(h: Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_find_objects_final_impl(h) })
}

unsafe fn c_find_objects_final_impl(h: Ul) -> CK_RV {
    with_session(h, |s, h| {
        let Some(sess) = s.sessions.get_mut(&h) else { return CKR_SESSION_HANDLE_INVALID };
        if sess.find.take().is_none() {
            return CKR_OPERATION_NOT_INITIALIZED;
        }
        CKR_OK
    })
}

// ---- key generation ------------------------------------------------------------------------------------------------

unsafe extern "C" fn c_generate_key_pair(
    h: Ul,
    mech: *const CK_MECHANISM,
    pt: *const CK_ATTRIBUTE,
    pn: Ul,
    st: *const CK_ATTRIBUTE,
    sn: Ul,
    ph_pub: *mut Ul,
    ph_priv: *mut Ul,
) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_generate_key_pair_impl(h, mech, pt, pn, st, sn, ph_pub, ph_priv) })
}

unsafe fn c_generate_key_pair_impl(
    h: Ul,
    mech: *const CK_MECHANISM,
    pt: *const CK_ATTRIBUTE,
    pn: Ul,
    st: *const CK_ATTRIBUTE,
    sn: Ul,
    ph_pub: *mut Ul,
    ph_priv: *mut Ul,
) -> CK_RV {
    if mech.is_null() || ph_pub.is_null() || ph_priv.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let m = &*mech;
    let kt = match m.mechanism {
        CKM_ML_KEM_KEY_PAIR_GEN => CKK_ML_KEM,
        CKM_ML_DSA_KEY_PAIR_GEN => CKK_ML_DSA,
        _ => return CKR_MECHANISM_INVALID,
    };
    if !m.parameter.is_null() || m.parameter_len != 0 {
        return CKR_MECHANISM_PARAM_INVALID;
    }
    let (mut pw, mut sw) = (Wanted::default(), Wanted::default());
    let r = (|| -> Result<(), CK_RV> {
        parse(template(pt, pn)?, &mut pw)?;
        parse(template(st, sn)?, &mut sw)
    })();
    if let Err(e) = r {
        return e;
    }
    if pw.class.is_some_and(|c| c != CKO_PUBLIC_KEY) || sw.class.is_some_and(|c| c != CKO_PRIVATE_KEY) {
        return CKR_TEMPLATE_INCONSISTENT;
    }
    if pw.key_type.is_some_and(|k| k != kt) || sw.key_type.is_some_and(|k| k != kt) {
        return CKR_TEMPLATE_INCONSISTENT;
    }
    // Private-key-only and public-key-only attributes on the wrong side, a value, or a usage of the other family.
    let kem = kt == CKK_ML_KEM;
    if pw.sign.is_some() || pw.decap.is_some() || pw.sensitive.is_some() || pw.extractable.is_some() || pw.value.is_some()
        || sw.verify.is_some() || sw.encap.is_some() || sw.value.is_some() || pw.value_len.is_some() || sw.value_len.is_some()
        || (kem && (pw.verify == Some(true) || sw.sign == Some(true)))
        || (!kem && (pw.encap == Some(true) || sw.decap == Some(true)))
    {
        return CKR_TEMPLATE_INCONSISTENT;
    }
    let ps = match (pw.pset, sw.pset) {
        (Some(a), Some(b)) if a != b => return CKR_TEMPLATE_INCONSISTENT,
        (Some(a), _) | (None, Some(a)) => a,
        (None, None) => return CKR_TEMPLATE_INCOMPLETE,
    };
    let Some(alg) = Alg::from(kt, ps) else { return CKR_ATTRIBUTE_VALUE_INVALID };
    let seed: Zeroizing<Vec<u8>> = Zeroizing::new(if kem { random::<64>().to_vec() } else { random::<32>().to_vec() });
    let public = match public_of(alg, &seed) {
        Ok(p) => p,
        Err(e) => return e,
    };
    with_session(h, |s, h| {
        let pub_o = Obj {
            session: h,
            class: CKO_PUBLIC_KEY,
            alg: Some(alg),
            label: pw.label.clone().unwrap_or_default(),
            id: pw.id.clone().unwrap_or_default(),
            private: pw.private.unwrap_or(false),
            public: public.clone(),
            secret: None,
            usage: if kem { pw.encap.unwrap_or(true) } else { pw.verify.unwrap_or(true) },
            sensitive: false,
            extractable: true,
            local: true,
        };
        let priv_o = Obj {
            session: h,
            class: CKO_PRIVATE_KEY,
            alg: Some(alg),
            label: sw.label.clone().unwrap_or_default(),
            id: sw.id.clone().unwrap_or_default(),
            private: sw.private.unwrap_or(false),
            public,
            secret: Some(seed.clone()),
            usage: if kem { sw.decap.unwrap_or(true) } else { sw.sign.unwrap_or(true) },
            sensitive: sw.sensitive.unwrap_or(true),
            extractable: sw.extractable.unwrap_or(false),
            local: true,
        };
        let (a, b) = (s.handle(), s.handle());
        s.objects.insert(a, pub_o);
        s.objects.insert(b, priv_o);
        *ph_pub = a;
        *ph_priv = b;
        CKR_OK
    })
}

// ---- ML-DSA --------------------------------------------------------------------------------------------------------

/// CKM_ML_DSA's optional parameter: (context, hedging). The backend signs hedged only.
unsafe fn dsa_params(m: &CK_MECHANISM) -> Result<Vec<u8>, CK_RV> {
    if m.mechanism != CKM_ML_DSA {
        return Err(CKR_MECHANISM_INVALID);
    }
    if m.parameter.is_null() {
        return if m.parameter_len == 0 { Ok(Vec::new()) } else { Err(CKR_MECHANISM_PARAM_INVALID) };
    }
    if m.parameter_len as usize != size_of::<CK_SIGN_ADDITIONAL_CONTEXT>() {
        return Err(CKR_MECHANISM_PARAM_INVALID);
    }
    let p = &*(m.parameter as *const CK_SIGN_ADDITIONAL_CONTEXT);
    match p.hedge_variant {
        CKH_HEDGE_PREFERRED | CKH_HEDGE_REQUIRED => {}
        CKH_DETERMINISTIC_REQUIRED => return Err(CKR_MECHANISM_PARAM_INVALID),
        _ => return Err(CKR_MECHANISM_PARAM_INVALID),
    }
    if p.context_len > 255 || (p.context.is_null() && p.context_len != 0) {
        return Err(CKR_MECHANISM_PARAM_INVALID);
    }
    if p.context_len == 0 {
        return Ok(Vec::new());
    }
    Ok(std::slice::from_raw_parts(p.context, p.context_len as usize).to_vec())
}

fn op_init(s: &mut State, h: Ul, key: Ul, class: Ul, op: impl FnOnce(Vec<u8>) -> Op, ctx: Vec<u8>) -> CK_RV {
    if !matches!(s.sessions[&h].op, Op::None) {
        return CKR_OPERATION_ACTIVE;
    }
    let Some(o) = s.objects.get(&key) else { return CKR_KEY_HANDLE_INVALID };
    if o.class != class || o.alg.is_none_or(|a| a.is_kem()) {
        return CKR_KEY_TYPE_INCONSISTENT;
    }
    if !o.usage {
        return CKR_KEY_FUNCTION_NOT_PERMITTED;
    }
    if let Some(sess) = s.sessions.get_mut(&h) {
        sess.op = op(ctx);
    }
    CKR_OK
}

unsafe extern "C" fn c_sign_init(h: Ul, mech: *const CK_MECHANISM, key: Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_sign_init_impl(h, mech, key) })
}

unsafe fn c_sign_init_impl(h: Ul, mech: *const CK_MECHANISM, key: Ul) -> CK_RV {
    if mech.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let ctx = match dsa_params(&*mech) {
        Ok(c) => c,
        Err(e) => return e,
    };
    with_session(h, |s, h| op_init(s, h, key, CKO_PRIVATE_KEY, |ctx| Op::Sign { key, ctx }, ctx))
}

unsafe extern "C" fn c_sign(h: Ul, data: *const u8, len: Ul, sig: *mut u8, sig_len: *mut Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_sign_impl(h, data, len, sig, sig_len) })
}

unsafe fn c_sign_impl(h: Ul, data: *const u8, len: Ul, sig: *mut u8, sig_len: *mut Ul) -> CK_RV {
    with_session(h, |s, h| {
        let (key, ctx) = match &s.sessions[&h].op {
            Op::Sign { key, ctx } => (*key, ctx.clone()),
            _ => return CKR_OPERATION_NOT_INITIALIZED,
        };
        let end = |s: &mut State| {
            if let Some(x) = s.sessions.get_mut(&h) {
                x.op = Op::None;
            }
        };
        // Any error other than a short buffer ends the operation, bad arguments included (pre-audit B-L5).
        if sig_len.is_null() || (data.is_null() && len != 0) {
            end(s);
            return CKR_ARGUMENTS_BAD;
        }
        let found = s.objects.get(&key).map(|o| {
            let seed = o.secret.as_ref().and_then(|x| <[u8; 32]>::try_from(x.as_slice()).ok()).map(Zeroizing::new);
            (o.alg.unwrap_or(Alg::Dsa65), seed)
        });
        let Some((alg, seed)) = found else {
            end(s);
            return CKR_KEY_HANDLE_INVALID;
        };
        let need = alg.sig_len();
        // Length query or short buffer: the operation stays active (PKCS #11 5.2).
        if sig.is_null() {
            *sig_len = need as Ul;
            return CKR_OK;
        }
        if (*sig_len as usize) < need {
            *sig_len = need as Ul;
            return CKR_BUFFER_TOO_SMALL;
        }
        end(s);
        let Some(seed) = seed else { return CKR_GENERAL_ERROR };
        let msg = if len == 0 { &[][..] } else { std::slice::from_raw_parts(data, len as usize) };
        let r = match alg {
            Alg::Dsa65 => MlDsa65::sign(&seed, msg, &ctx),
            Alg::Dsa87 => MlDsa87::sign(&seed, msg, &ctx),
            _ => Err(uvpq::Error::Backend("not ML-DSA")),
        };
        match r {
            Ok(v) => out_buf(&v, sig, sig_len),
            Err(_) => CKR_FUNCTION_FAILED,
        }
    })
}

unsafe extern "C" fn c_verify_init(h: Ul, mech: *const CK_MECHANISM, key: Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_verify_init_impl(h, mech, key) })
}

unsafe fn c_verify_init_impl(h: Ul, mech: *const CK_MECHANISM, key: Ul) -> CK_RV {
    if mech.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let ctx = match dsa_params(&*mech) {
        Ok(c) => c,
        Err(e) => return e,
    };
    with_session(h, |s, h| op_init(s, h, key, CKO_PUBLIC_KEY, |ctx| Op::Verify { key, ctx }, ctx))
}

unsafe extern "C" fn c_verify(h: Ul, data: *const u8, len: Ul, sig: *const u8, sig_len: Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_verify_impl(h, data, len, sig, sig_len) })
}

unsafe fn c_verify_impl(h: Ul, data: *const u8, len: Ul, sig: *const u8, sig_len: Ul) -> CK_RV {
    with_session(h, |s, h| {
        let Op::Verify { key, ref ctx } = s.sessions[&h].op else { return CKR_OPERATION_NOT_INITIALIZED };
        let ctx = ctx.clone();
        if let Some(x) = s.sessions.get_mut(&h) {
            x.op = Op::None; // C_Verify always ends the operation, bad arguments included (pre-audit B-L5)
        }
        if (data.is_null() && len != 0) || (sig.is_null() && sig_len != 0) {
            return CKR_ARGUMENTS_BAD;
        }
        let Some(o) = s.objects.get(&key) else { return CKR_KEY_HANDLE_INVALID };
        let alg = o.alg.unwrap_or(Alg::Dsa65);
        if sig_len as usize != alg.sig_len() {
            return CKR_SIGNATURE_LEN_RANGE;
        }
        let msg = if len == 0 { &[][..] } else { std::slice::from_raw_parts(data, len as usize) };
        let sig = std::slice::from_raw_parts(sig, sig_len as usize);
        let ok = match alg {
            Alg::Dsa65 => MlDsa65::verify(&o.public, msg, &ctx, sig),
            Alg::Dsa87 => MlDsa87::verify(&o.public, msg, &ctx, sig),
            _ => false,
        };
        if ok { CKR_OK } else { CKR_SIGNATURE_INVALID }
    })
}

// ---- ML-KEM --------------------------------------------------------------------------------------------------------

/// The new secret-key object's attributes from the caller's template (a 32-byte generic secret).
unsafe fn secret_template(t: *const CK_ATTRIBUTE, n: Ul) -> Result<Wanted, CK_RV> {
    let mut w = Wanted::default();
    parse(template(t, n)?, &mut w)?;
    if w.class.is_some_and(|c| c != CKO_SECRET_KEY)
        || w.key_type.is_some_and(|k| k != CKK_GENERIC_SECRET)
        || w.value_len.is_some_and(|l| l != SS_LEN as Ul)
        || w.value.is_some()
        || w.pset.is_some()
        || [w.sign, w.verify, w.encap, w.decap].iter().any(|x| *x == Some(true))
    {
        return Err(CKR_TEMPLATE_INCONSISTENT);
    }
    Ok(w)
}

fn store_secret(s: &mut State, h: Ul, w: &Wanted, ss: Zeroizing<Vec<u8>>) -> Ul {
    let o = Obj {
        session: h,
        class: CKO_SECRET_KEY,
        alg: None,
        label: w.label.clone().unwrap_or_default(),
        id: w.id.clone().unwrap_or_default(),
        private: w.private.unwrap_or(false),
        public: Vec::new(),
        secret: Some(ss),
        usage: false,
        sensitive: w.sensitive.unwrap_or(true),
        extractable: w.extractable.unwrap_or(false),
        local: true,
    };
    let k = s.handle();
    s.objects.insert(k, o);
    k
}

fn kem_key(s: &State, key: Ul, class: Ul) -> Result<Alg, CK_RV> {
    let o = s.objects.get(&key).ok_or(CKR_KEY_HANDLE_INVALID)?;
    match o.alg {
        Some(a) if a.is_kem() && o.class == class => {
            if o.usage { Ok(a) } else { Err(CKR_KEY_FUNCTION_NOT_PERMITTED) }
        }
        _ => Err(CKR_KEY_TYPE_INCONSISTENT),
    }
}

unsafe extern "C" fn c_encapsulate_key(
    h: Ul,
    mech: *const CK_MECHANISM,
    key: Ul,
    t: *const CK_ATTRIBUTE,
    n: Ul,
    ct: *mut u8,
    ct_len: *mut Ul,
    ph_key: *mut Ul,
) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_encapsulate_key_impl(h, mech, key, t, n, ct, ct_len, ph_key) })
}

unsafe fn c_encapsulate_key_impl(
    h: Ul,
    mech: *const CK_MECHANISM,
    key: Ul,
    t: *const CK_ATTRIBUTE,
    n: Ul,
    ct: *mut u8,
    ct_len: *mut Ul,
    ph_key: *mut Ul,
) -> CK_RV {
    if mech.is_null() || ct_len.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let m = &*mech;
    if m.mechanism != CKM_ML_KEM {
        return CKR_MECHANISM_INVALID;
    }
    if !m.parameter.is_null() || m.parameter_len != 0 {
        return CKR_MECHANISM_PARAM_INVALID;
    }
    let w = match secret_template(t, n) {
        Ok(w) => w,
        Err(e) => return e,
    };
    with_session(h, |s, h| {
        let alg = match kem_key(s, key, CKO_PUBLIC_KEY) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let need = alg.ct_len();
        if ct.is_null() {
            *ct_len = need as Ul;
            return CKR_OK;
        }
        if (*ct_len as usize) < need {
            *ct_len = need as Ul;
            return CKR_BUFFER_TOO_SMALL;
        }
        if ph_key.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let pk = &s.objects[&key].public;
        let m32 = Zeroizing::new(random::<32>());
        let r = match alg {
            Alg::Kem768 => l768::encapsulate(pk, &m32),
            Alg::Kem1024 => l1024::encapsulate(pk, &m32),
            _ => return CKR_GENERAL_ERROR,
        };
        let Ok((c, ss)) = r else { return CKR_FUNCTION_FAILED };
        ptr::copy_nonoverlapping(c.as_ptr(), ct, c.len());
        *ct_len = c.len() as Ul;
        *ph_key = store_secret(s, h, &w, Zeroizing::new(ss.to_vec()));
        CKR_OK
    })
}

unsafe extern "C" fn c_decapsulate_key(
    h: Ul,
    mech: *const CK_MECHANISM,
    key: Ul,
    t: *const CK_ATTRIBUTE,
    n: Ul,
    ct: *const u8,
    ct_len: Ul,
    ph_key: *mut Ul,
) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_decapsulate_key_impl(h, mech, key, t, n, ct, ct_len, ph_key) })
}

unsafe fn c_decapsulate_key_impl(
    h: Ul,
    mech: *const CK_MECHANISM,
    key: Ul,
    t: *const CK_ATTRIBUTE,
    n: Ul,
    ct: *const u8,
    ct_len: Ul,
    ph_key: *mut Ul,
) -> CK_RV {
    if mech.is_null() || ph_key.is_null() || ct.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let m = &*mech;
    if m.mechanism != CKM_ML_KEM {
        return CKR_MECHANISM_INVALID;
    }
    if !m.parameter.is_null() || m.parameter_len != 0 {
        return CKR_MECHANISM_PARAM_INVALID;
    }
    let w = match secret_template(t, n) {
        Ok(w) => w,
        Err(e) => return e,
    };
    with_session(h, |s, h| {
        let alg = match kem_key(s, key, CKO_PRIVATE_KEY) {
            Ok(a) => a,
            Err(e) => return e,
        };
        if ct_len as usize != alg.ct_len() {
            return CKR_ENCRYPTED_DATA_LEN_RANGE;
        }
        let c = std::slice::from_raw_parts(ct, ct_len as usize);
        let Some(seed) = s.objects[&key].secret.as_ref().and_then(|x| <&[u8; 64]>::try_from(x.as_slice()).ok()) else {
            return CKR_GENERAL_ERROR;
        };
        // An invalid ciphertext yields the FIPS 203 implicit-rejection key, not an error (no decryption oracle).
        let r = match alg {
            Alg::Kem768 => l768::decapsulate(&l768::from_seed(seed), c),
            Alg::Kem1024 => l1024::decapsulate(&l1024::from_seed(seed), c),
            _ => return CKR_GENERAL_ERROR,
        };
        let Ok(ss) = r else { return CKR_FUNCTION_FAILED };
        *ph_key = store_secret(s, h, &w, Zeroizing::new(ss.to_vec()));
        CKR_OK
    })
}

// ---- random --------------------------------------------------------------------------------------------------------

unsafe extern "C" fn c_seed_random(h: Ul, _p: *const u8, _n: Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_seed_random_impl(h, _p, _n) })
}

unsafe fn c_seed_random_impl(h: Ul, _p: *const u8, _n: Ul) -> CK_RV {
    with_session(h, |_, _| CKR_RANDOM_SEED_NOT_SUPPORTED)
}

unsafe extern "C" fn c_generate_random(h: Ul, p: *mut u8, n: Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_generate_random_impl(h, p, n) })
}

unsafe fn c_generate_random_impl(h: Ul, p: *mut u8, n: Ul) -> CK_RV {
    if p.is_null() && n != 0 {
        return CKR_ARGUMENTS_BAD;
    }
    with_session(h, |_, _| {
        let out = if n == 0 { &mut [][..] } else { std::slice::from_raw_parts_mut(p, n as usize) };
        for chunk in out.chunks_mut(32) {
            let r = random::<32>();
            chunk.copy_from_slice(&r[..chunk.len()]);
        }
        CKR_OK
    })
}

// ---- function lists and interfaces --------------------------------------------------------------------------------

/// Every slot this token does not implement. Calling it with the slot's real arguments is sound on the supported
/// targets (System V x86-64, AAPCS64 and Microsoft x64: in all three the caller owns the argument registers and
/// cleans its own stack, Win64 shadow space included). Not sound for callee-cleanup conventions (32-bit stdcall),
/// which are not a supported target.
unsafe extern "C" fn not_supported() -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

unsafe extern "C" fn c_get_function_list(pp: *mut *const FnList) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_get_function_list_impl(pp) })
}

unsafe fn c_get_function_list_impl(pp: *mut *const FnList) -> CK_RV {
    if pp.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    *pp = &LISTS.0[0];
    CKR_OK
}

unsafe extern "C" fn c_get_interface_list(list: *mut CK_INTERFACE, count: *mut Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_get_interface_list_impl(list, count) })
}

unsafe fn c_get_interface_list_impl(list: *mut CK_INTERFACE, count: *mut Ul) -> CK_RV {
    if count.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let ifs = interfaces();
    if list.is_null() {
        *count = ifs.len() as Ul;
        return CKR_OK;
    }
    if (*count as usize) < ifs.len() {
        *count = ifs.len() as Ul;
        return CKR_BUFFER_TOO_SMALL;
    }
    for (i, x) in ifs.iter().enumerate() {
        *list.add(i) = CK_INTERFACE { interface_name: x.interface_name, function_list: x.function_list, flags: x.flags };
    }
    *count = ifs.len() as Ul;
    CKR_OK
}

unsafe extern "C" fn c_get_interface(name: *const u8, version: *const CK_VERSION, pp: *mut *const CK_INTERFACE, flags: Ul) -> CK_RV {
    guard(CKR_GENERAL_ERROR, || unsafe { c_get_interface_impl(name, version, pp, flags) })
}

unsafe fn c_get_interface_impl(name: *const u8, version: *const CK_VERSION, pp: *mut *const CK_INTERFACE, flags: Ul) -> CK_RV {
    if pp.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if !name.is_null() && std::ffi::CStr::from_ptr(name as *const std::ffi::c_char).to_bytes() != b"PKCS 11" {
        return CKR_ARGUMENTS_BAD;
    }
    let ifs = interfaces();
    let pick = if version.is_null() {
        ifs.last()
    } else {
        let v = *version;
        ifs.iter().zip(LISTS.0.iter()).find(|(_, l)| l.version.major == v.major && l.version.minor == v.minor).map(|(i, _)| i)
    };
    match pick {
        Some(i) if i.flags & flags == flags => {
            *pp = i;
            CKR_OK
        }
        _ => CKR_ARGUMENTS_BAD,
    }
}

macro_rules! f {
    ($fn:expr) => {
        // SAFETY: the consumer casts the pointer back to the CK_C_* prototype of its slot.
        Some(unsafe { std::mem::transmute::<*const (), unsafe extern "C" fn()>($fn as *const ()) })
    };
}

const fn idx() -> [Fp; 104] {
    [None; 104]
}

fn table() -> [Fp; 104] {
    let mut t = idx();
    for x in t.iter_mut() {
        *x = f!(not_supported);
    }
    t[0] = f!(c_initialize);
    t[1] = f!(c_finalize);
    t[2] = f!(c_get_info);
    t[3] = f!(c_get_function_list);
    t[4] = f!(c_get_slot_list);
    t[5] = f!(c_get_slot_info);
    t[6] = f!(c_get_token_info);
    t[7] = f!(c_get_mechanism_list);
    t[8] = f!(c_get_mechanism_info);
    t[12] = f!(c_open_session);
    t[13] = f!(c_close_session);
    t[14] = f!(c_close_all_sessions);
    t[15] = f!(c_get_session_info);
    t[18] = f!(c_login);
    t[19] = f!(c_logout);
    t[20] = f!(c_create_object);
    t[22] = f!(c_destroy_object);
    t[24] = f!(c_get_attribute_value);
    t[26] = f!(c_find_objects_init);
    t[27] = f!(c_find_objects);
    t[28] = f!(c_find_objects_final);
    t[42] = f!(c_sign_init);
    t[43] = f!(c_sign);
    t[48] = f!(c_verify_init);
    t[49] = f!(c_verify);
    t[59] = f!(c_generate_key_pair);
    t[63] = f!(c_seed_random);
    t[64] = f!(c_generate_random);
    t[68] = f!(c_get_interface_list);
    t[69] = f!(c_get_interface);
    t[92] = f!(c_encapsulate_key);
    t[93] = f!(c_decapsulate_key);
    t
}

/// Index of C_EncapsulateKey in the table (checked against the OASIS header's struct offset in CI).
pub const IDX_ENCAPSULATE: usize = 92;

struct Lists([FnList; 3]);
unsafe impl Sync for Lists {}
struct Ifs([CK_INTERFACE; 3]);
unsafe impl Sync for Ifs {}
unsafe impl Send for Ifs {}

static LISTS: std::sync::LazyLock<Lists> = std::sync::LazyLock::new(|| {
    Lists([
        FnList { version: CK_VERSION { major: 2, minor: 40 }, f: table() },
        FnList { version: CK_VERSION { major: 3, minor: 0 }, f: table() },
        FnList { version: CK_VERSION { major: 3, minor: 2 }, f: table() },
    ])
});

fn interfaces() -> &'static [CK_INTERFACE; 3] {
    static I: std::sync::OnceLock<Ifs> = std::sync::OnceLock::new();
    &I.get_or_init(|| {
        let n = c"PKCS 11".as_ptr() as *const u8;
        let l = &LISTS.0;
        Ifs([
            CK_INTERFACE { interface_name: n, function_list: &l[0] as *const FnList as *const c_void, flags: 0 },
            CK_INTERFACE { interface_name: n, function_list: &l[1] as *const FnList as *const c_void, flags: 0 },
            CK_INTERFACE { interface_name: n, function_list: &l[2] as *const FnList as *const c_void, flags: 0 },
        ])
    })
    .0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetFunctionList(pp: *mut *const FnList) -> CK_RV {
    c_get_function_list(pp)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetInterfaceList(list: *mut CK_INTERFACE, count: *mut Ul) -> CK_RV {
    c_get_interface_list(list, count)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetInterface(name: *const u8, version: *const CK_VERSION, pp: *mut *const CK_INTERFACE, flags: Ul) -> CK_RV {
    c_get_interface(name, version, pp, flags)
}

/// Layout probe for CI (pkcs11/gen_check.py): struct sizes and the C_EncapsulateKey offset, in a fixed order.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_p11_layout(out: *mut usize, n: usize) -> usize {
    let v = [
        size_of::<CK_INFO>(),
        size_of::<CK_SLOT_INFO>(),
        size_of::<CK_TOKEN_INFO>(),
        size_of::<CK_SESSION_INFO>(),
        size_of::<CK_MECHANISM_INFO>(),
        size_of::<CK_MECHANISM>(),
        size_of::<CK_ATTRIBUTE>(),
        size_of::<CK_SIGN_ADDITIONAL_CONTEXT>(),
        size_of::<CK_INTERFACE>(),
        size_of::<CK_C_INITIALIZE_ARGS>(),
        size_of::<FnList>(),
        std::mem::offset_of!(FnList, f) + IDX_ENCAPSULATE * size_of::<Fp>(),
    ];
    if !out.is_null() {
        for (i, x) in v.iter().take(n).enumerate() {
            *out.add(i) = *x;
        }
    }
    v.len()
}

#[cfg(test)]
mod tests;
