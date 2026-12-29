//! UV-PQ OpenSSL 3 provider, version 0 (openssl-provider/DESIGN.md): the RFC 10024 hybrid TLS 1.3 groups
//! X25519MLKEM768, SecP384r1MLKEM1024 and SecP256r1MLKEM768 as KEM groups (KEYMGMT + KEM + the TLS-GROUP capability).
//!
//! No cryptography here: every operation calls `uvpq::tls_hybrid`, which runs the UV-PQ power-on self-tests first.
//! The OpenSSL core types and numbers are declared by hand from OpenSSL 3.0's public headers (`core.h`,
//! `core_dispatch.h`, `core_names.h`); `openssl-provider/check_constants.c` compiles them against the real headers in
//! CI, so a wrong number fails the build there. Hybrid only: the pure ML-KEM groups are not offered.
//! Fail closed: any error returns 0 / NULL to OpenSSL, which ends the handshake.
//! Preview, not externally audited, not a FIPS module.
#![allow(clippy::missing_safety_doc)]

use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::ptr;
use std::sync::OnceLock;

use uvpq::tls_hybrid::{self, Group};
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

// ---- OpenSSL core types (core.h) -------------------------------------------------------------------------------

#[repr(C)]
pub struct OsslDispatch {
    function_id: c_int,
    function: Option<unsafe extern "C" fn()>,
}

#[repr(C)]
pub struct OsslParam {
    key: *const c_char,
    data_type: c_uint,
    data: *mut c_void,
    data_size: usize,
    return_size: usize,
}

#[repr(C)]
pub struct OsslAlgorithm {
    names: *const c_char,
    props: *const c_char,
    implementation: *const OsslDispatch,
    description: *const c_char,
}

/// Static tables hold raw pointers; they are immutable after construction and only read by OpenSSL.
struct Shared<T>(T);
unsafe impl<T> Sync for Shared<T> {}
unsafe impl<T> Send for Shared<T> {}

// ---- numbers (core_dispatch.h / core.h; checked against the headers in CI) -------------------------------------

pub const OSSL_FUNC_PROVIDER_TEARDOWN: c_int = 1024;
pub const OSSL_FUNC_PROVIDER_GETTABLE_PARAMS: c_int = 1025;
pub const OSSL_FUNC_PROVIDER_GET_PARAMS: c_int = 1026;
pub const OSSL_FUNC_PROVIDER_QUERY_OPERATION: c_int = 1027;
pub const OSSL_FUNC_PROVIDER_GET_CAPABILITIES: c_int = 1030;

pub const OSSL_OP_KEYMGMT: c_int = 10;
pub const OSSL_OP_KEM: c_int = 14;

pub const OSSL_FUNC_KEYMGMT_NEW: c_int = 1;
pub const OSSL_FUNC_KEYMGMT_GEN_INIT: c_int = 2;
pub const OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS: c_int = 4;
pub const OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS: c_int = 5;
pub const OSSL_FUNC_KEYMGMT_GEN: c_int = 6;
pub const OSSL_FUNC_KEYMGMT_GEN_CLEANUP: c_int = 7;
pub const OSSL_FUNC_KEYMGMT_FREE: c_int = 10;
pub const OSSL_FUNC_KEYMGMT_GET_PARAMS: c_int = 11;
pub const OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS: c_int = 12;
pub const OSSL_FUNC_KEYMGMT_SET_PARAMS: c_int = 13;
pub const OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS: c_int = 14;
pub const OSSL_FUNC_KEYMGMT_HAS: c_int = 21;

pub const OSSL_FUNC_KEM_NEWCTX: c_int = 1;
pub const OSSL_FUNC_KEM_ENCAPSULATE_INIT: c_int = 2;
pub const OSSL_FUNC_KEM_ENCAPSULATE: c_int = 3;
pub const OSSL_FUNC_KEM_DECAPSULATE_INIT: c_int = 4;
pub const OSSL_FUNC_KEM_DECAPSULATE: c_int = 5;
pub const OSSL_FUNC_KEM_FREECTX: c_int = 6;
pub const OSSL_FUNC_KEM_SET_CTX_PARAMS: c_int = 10;
pub const OSSL_FUNC_KEM_SETTABLE_CTX_PARAMS: c_int = 11;

pub const OSSL_PARAM_INTEGER: c_uint = 1;
pub const OSSL_PARAM_UNSIGNED_INTEGER: c_uint = 2;
pub const OSSL_PARAM_UTF8_STRING: c_uint = 4;
pub const OSSL_PARAM_OCTET_STRING: c_uint = 5;
pub const OSSL_PARAM_UTF8_PTR: c_uint = 6;

pub const OSSL_KEYMGMT_SELECT_PRIVATE_KEY: c_int = 0x01;
pub const OSSL_KEYMGMT_SELECT_PUBLIC_KEY: c_int = 0x02;

const TLS1_3_VERSION: c_int = 0x0304;

// ---- parameter helpers -------------------------------------------------------------------------------------------

/// Find `key` in a NULL-key-terminated OSSL_PARAM array.
unsafe fn locate(params: *mut OsslParam, key: &CStr) -> Option<&'static mut OsslParam> {
    if params.is_null() {
        return None;
    }
    let mut p = params;
    unsafe {
        while !(*p).key.is_null() {
            if CStr::from_ptr((*p).key) == key {
                return Some(&mut *p);
            }
            p = p.add(1);
        }
    }
    None
}

/// Write an integer into a requested INTEGER / UNSIGNED_INTEGER parameter of 4 or 8 bytes.
unsafe fn set_int(p: &mut OsslParam, v: i64) -> bool {
    if p.data.is_null() {
        return false;
    }
    match (p.data_type, p.data_size) {
        (OSSL_PARAM_INTEGER, 4) => unsafe { *(p.data as *mut i32) = v as i32 },
        (OSSL_PARAM_INTEGER, 8) => unsafe { *(p.data as *mut i64) = v },
        (OSSL_PARAM_UNSIGNED_INTEGER, 4) if v >= 0 => unsafe { *(p.data as *mut u32) = v as u32 },
        (OSSL_PARAM_UNSIGNED_INTEGER, 8) if v >= 0 => unsafe { *(p.data as *mut u64) = v as u64 },
        _ => return false,
    }
    p.return_size = p.data_size;
    true
}

/// Answer an OCTET_STRING request: size query when data is NULL, else copy if it fits.
unsafe fn set_octets(p: &mut OsslParam, b: &[u8]) -> bool {
    p.return_size = b.len();
    if p.data.is_null() {
        return true;
    }
    if p.data_type != OSSL_PARAM_OCTET_STRING || p.data_size < b.len() {
        return false;
    }
    unsafe { ptr::copy_nonoverlapping(b.as_ptr(), p.data as *mut u8, b.len()) };
    true
}

/// Answer a UTF8_PTR or UTF8_STRING request with a static NUL-terminated string.
unsafe fn set_str(p: &mut OsslParam, s: &'static CStr) -> bool {
    let n = s.to_bytes().len();
    match p.data_type {
        OSSL_PARAM_UTF8_PTR if !p.data.is_null() => unsafe { *(p.data as *mut *const c_char) = s.as_ptr() },
        OSSL_PARAM_UTF8_STRING if !p.data.is_null() && p.data_size > n => unsafe {
            ptr::copy_nonoverlapping(s.as_ptr(), p.data as *mut c_char, n + 1)
        },
        _ => return false,
    }
    p.return_size = n;
    true
}

unsafe fn get_octets(p: &OsslParam) -> Option<&'static [u8]> {
    if p.data_type != OSSL_PARAM_OCTET_STRING || p.data.is_null() {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(p.data as *const u8, p.data_size) })
}

unsafe fn get_utf8(p: &OsslParam) -> Option<&'static str> {
    if p.data_type != OSSL_PARAM_UTF8_STRING || p.data.is_null() {
        return None;
    }
    let b = unsafe { std::slice::from_raw_parts(p.data as *const u8, p.data_size) };
    let b = b.split(|c| *c == 0).next().unwrap_or(b);
    std::str::from_utf8(b).ok()
}

fn param(key: &'static CStr, data_type: c_uint) -> OsslParam {
    OsslParam { key: key.as_ptr(), data_type, data: ptr::null_mut(), data_size: 0, return_size: usize::MAX }
}

fn param_end() -> OsslParam {
    OsslParam { key: ptr::null(), data_type: 0, data: ptr::null_mut(), data_size: 0, return_size: 0 }
}

fn leak_params(v: Vec<OsslParam>) -> &'static Shared<Box<[OsslParam]>> {
    Box::leak(Box::new(Shared(v.into_boxed_slice())))
}

// ---- key objects ---------------------------------------------------------------------------------------------------

struct Key {
    group: Group,
    secret: Option<Zeroizing<Vec<u8>>>,
    public: Option<Vec<u8>>,
}

struct GenCtx {
    group: Group,
    selection: c_int,
}

// Index = the const generic G of the dispatch functions (0, 1 kept stable from v0; P-256 added as 2).
const GROUPS: [Group; 3] = [Group::X25519MlKem768, Group::SecP384r1MlKem1024, Group::SecP256r1MlKem768];

fn group_of<const G: u8>() -> Group {
    GROUPS[G as usize]
}

unsafe extern "C" fn km_new<const G: u8>(_provctx: *mut c_void) -> *mut c_void {
    guard(ptr::null_mut(), || unsafe { km_new_impl::<G>(_provctx) })
}

unsafe fn km_new_impl<const G: u8>(_provctx: *mut c_void) -> *mut c_void {
    Box::into_raw(Box::new(Key { group: group_of::<G>(), secret: None, public: None })) as *mut c_void
}

unsafe extern "C" fn km_free(key: *mut c_void) {
    guard((), || unsafe { km_free_impl(key) })
}

unsafe fn km_free_impl(key: *mut c_void) {
    if !key.is_null() {
        drop(unsafe { Box::from_raw(key as *mut Key) }); // Zeroizing wipes the secret
    }
}

unsafe extern "C" fn km_gen_init<const G: u8>(_provctx: *mut c_void, selection: c_int, params: *const OsslParam) -> *mut c_void {
    guard(ptr::null_mut(), || unsafe { km_gen_init_impl::<G>(_provctx, selection, params) })
}

unsafe fn km_gen_init_impl<const G: u8>(_provctx: *mut c_void, selection: c_int, params: *const OsslParam) -> *mut c_void {
    let g = Box::into_raw(Box::new(GenCtx { group: group_of::<G>(), selection }));
    if unsafe { km_gen_set_params(g as *mut c_void, params) } == 0 {
        unsafe { km_gen_cleanup(g as *mut c_void) };
        return ptr::null_mut();
    }
    g as *mut c_void
}

unsafe extern "C" fn km_gen_set_params(genctx: *mut c_void, params: *const OsslParam) -> c_int {
    guard(0, || unsafe { km_gen_set_params_impl(genctx, params) })
}

unsafe fn km_gen_set_params_impl(genctx: *mut c_void, params: *const OsslParam) -> c_int {
    if genctx.is_null() {
        return 0;
    }
    let g = unsafe { &*(genctx as *const GenCtx) };
    // The only parameter: the group name, which must be this key type's own group.
    if let Some(p) = unsafe { locate(params as *mut OsslParam, c"group") } {
        match unsafe { get_utf8(p) } {
            Some(n) if Group::from_name(n) == Some(g.group) => {}
            _ => return 0,
        }
    }
    1
}

unsafe extern "C" fn km_gen_settable_params(_genctx: *mut c_void, _provctx: *mut c_void) -> *const OsslParam {
    guard(ptr::null(), || unsafe { km_gen_settable_params_impl(_genctx, _provctx) })
}

unsafe fn km_gen_settable_params_impl(_genctx: *mut c_void, _provctx: *mut c_void) -> *const OsslParam {
    static T: OnceLock<&'static Shared<Box<[OsslParam]>>> = OnceLock::new();
    T.get_or_init(|| leak_params(vec![param(c"group", OSSL_PARAM_UTF8_STRING), param_end()])).0.as_ptr()
}

unsafe extern "C" fn km_gen(genctx: *mut c_void, _cb: *const c_void, _cbarg: *mut c_void) -> *mut c_void {
    guard(ptr::null_mut(), || unsafe { km_gen_impl(genctx, _cb, _cbarg) })
}

unsafe fn km_gen_impl(genctx: *mut c_void, _cb: *const c_void, _cbarg: *mut c_void) -> *mut c_void {
    if genctx.is_null() {
        return ptr::null_mut();
    }
    let g = unsafe { &*(genctx as *const GenCtx) };
    let mut key = Key { group: g.group, secret: None, public: None };
    if g.selection & (OSSL_KEYMGMT_SELECT_PRIVATE_KEY | OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 {
        match tls_hybrid::generate(g.group) {
            Ok((sk, pk)) => {
                key.secret = Some(sk);
                key.public = Some(pk);
            }
            Err(_) => return ptr::null_mut(),
        }
    }
    // Domain parameters only (libssl's paramgen for the server side): an empty key of this group.
    Box::into_raw(Box::new(key)) as *mut c_void
}

unsafe extern "C" fn km_gen_cleanup(genctx: *mut c_void) {
    guard((), || unsafe { km_gen_cleanup_impl(genctx) })
}

unsafe fn km_gen_cleanup_impl(genctx: *mut c_void) {
    if !genctx.is_null() {
        drop(unsafe { Box::from_raw(genctx as *mut GenCtx) });
    }
}

unsafe extern "C" fn km_has(key: *const c_void, selection: c_int) -> c_int {
    guard(0, || unsafe { km_has_impl(key, selection) })
}

unsafe fn km_has_impl(key: *const c_void, selection: c_int) -> c_int {
    if key.is_null() {
        return 0;
    }
    let k = unsafe { &*(key as *const Key) };
    let ok_priv = selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY == 0 || k.secret.is_some();
    let ok_pub = selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY == 0 || k.public.is_some();
    (ok_priv && ok_pub) as c_int
}

unsafe extern "C" fn km_get_params(key: *mut c_void, params: *mut OsslParam) -> c_int {
    guard(0, || unsafe { km_get_params_impl(key, params) })
}

unsafe fn km_get_params_impl(key: *mut c_void, params: *mut OsslParam) -> c_int {
    if key.is_null() {
        return 0;
    }
    let k = unsafe { &*(key as *const Key) };
    let bits = (k.group.client_share_len() * 8) as i64;
    unsafe {
        if let Some(p) = locate(params, c"bits") {
            if !set_int(p, bits) {
                return 0;
            }
        }
        if let Some(p) = locate(params, c"security-bits") {
            if !set_int(p, k.group.security_bits() as i64) {
                return 0;
            }
        }
        if let Some(p) = locate(params, c"max-size") {
            if !set_int(p, k.group.server_share_len() as i64) {
                return 0;
            }
        }
        if let Some(p) = locate(params, c"encoded-pub-key") {
            match &k.public {
                Some(pk) => {
                    if !set_octets(p, pk) {
                        return 0;
                    }
                }
                None => return 0,
            }
        }
    }
    1
}

unsafe extern "C" fn km_gettable_params(_provctx: *mut c_void) -> *const OsslParam {
    guard(ptr::null(), || unsafe { km_gettable_params_impl(_provctx) })
}

unsafe fn km_gettable_params_impl(_provctx: *mut c_void) -> *const OsslParam {
    static T: OnceLock<&'static Shared<Box<[OsslParam]>>> = OnceLock::new();
    T.get_or_init(|| {
        leak_params(vec![
            param(c"bits", OSSL_PARAM_INTEGER),
            param(c"security-bits", OSSL_PARAM_INTEGER),
            param(c"max-size", OSSL_PARAM_INTEGER),
            param(c"encoded-pub-key", OSSL_PARAM_OCTET_STRING),
            param_end(),
        ])
    })
    .0
    .as_ptr()
}

unsafe extern "C" fn km_set_params(key: *mut c_void, params: *const OsslParam) -> c_int {
    guard(0, || unsafe { km_set_params_impl(key, params) })
}

unsafe fn km_set_params_impl(key: *mut c_void, params: *const OsslParam) -> c_int {
    if key.is_null() {
        return 0;
    }
    let k = unsafe { &mut *(key as *mut Key) };
    if let Some(p) = unsafe { locate(params as *mut OsslParam, c"encoded-pub-key") } {
        // The peer's client key share (server side). Exact length only; content is checked at encapsulation.
        match unsafe { get_octets(p) } {
            Some(b) if b.len() == k.group.client_share_len() => {
                k.public = Some(b.to_vec());
                k.secret = None;
            }
            _ => return 0,
        }
    }
    1
}

unsafe extern "C" fn km_settable_params(_provctx: *mut c_void) -> *const OsslParam {
    guard(ptr::null(), || unsafe { km_settable_params_impl(_provctx) })
}

unsafe fn km_settable_params_impl(_provctx: *mut c_void) -> *const OsslParam {
    static T: OnceLock<&'static Shared<Box<[OsslParam]>>> = OnceLock::new();
    T.get_or_init(|| leak_params(vec![param(c"encoded-pub-key", OSSL_PARAM_OCTET_STRING), param_end()])).0.as_ptr()
}

// ---- KEM ---------------------------------------------------------------------------------------------------------

struct KemCtx {
    key: *const Key,
}

unsafe extern "C" fn kem_newctx(_provctx: *mut c_void) -> *mut c_void {
    guard(ptr::null_mut(), || unsafe { kem_newctx_impl(_provctx) })
}

unsafe fn kem_newctx_impl(_provctx: *mut c_void) -> *mut c_void {
    Box::into_raw(Box::new(KemCtx { key: ptr::null() })) as *mut c_void
}

unsafe extern "C" fn kem_freectx(ctx: *mut c_void) {
    guard((), || unsafe { kem_freectx_impl(ctx) })
}

unsafe fn kem_freectx_impl(ctx: *mut c_void) {
    if !ctx.is_null() {
        drop(unsafe { Box::from_raw(ctx as *mut KemCtx) });
    }
}

unsafe extern "C" fn kem_encapsulate_init(ctx: *mut c_void, key: *mut c_void, _params: *const OsslParam) -> c_int {
    guard(0, || unsafe { kem_encapsulate_init_impl(ctx, key, _params) })
}

unsafe fn kem_encapsulate_init_impl(ctx: *mut c_void, key: *mut c_void, _params: *const OsslParam) -> c_int {
    if ctx.is_null() || key.is_null() || unsafe { (*(key as *const Key)).public.is_none() } {
        return 0;
    }
    unsafe { (*(ctx as *mut KemCtx)).key = key as *const Key };
    1
}

unsafe extern "C" fn kem_decapsulate_init(ctx: *mut c_void, key: *mut c_void, _params: *const OsslParam) -> c_int {
    guard(0, || unsafe { kem_decapsulate_init_impl(ctx, key, _params) })
}

unsafe fn kem_decapsulate_init_impl(ctx: *mut c_void, key: *mut c_void, _params: *const OsslParam) -> c_int {
    if ctx.is_null() || key.is_null() || unsafe { (*(key as *const Key)).secret.is_none() } {
        return 0;
    }
    unsafe { (*(ctx as *mut KemCtx)).key = key as *const Key };
    1
}

/// Negative control (feature `negative-control-swap-secret`, CI only): swap the two component secrets.
fn finish(g: Group, ss: &mut [u8]) {
    if cfg!(feature = "negative-control-swap-secret") {
        let first = match g {
            Group::X25519MlKem768 => 32,
            Group::SecP384r1MlKem1024 => 48,
            Group::SecP256r1MlKem768 => 32,
        };
        ss.rotate_left(first);
    }
}

unsafe extern "C" fn kem_encapsulate(ctx: *mut c_void, out: *mut u8, outlen: *mut usize, secret: *mut u8, secretlen: *mut usize) -> c_int {
    guard(0, || unsafe { kem_encapsulate_impl(ctx, out, outlen, secret, secretlen) })
}

unsafe fn kem_encapsulate_impl(ctx: *mut c_void, out: *mut u8, outlen: *mut usize, secret: *mut u8, secretlen: *mut usize) -> c_int {
    if ctx.is_null() || outlen.is_null() {
        return 0;
    }
    let kp = unsafe { (*(ctx as *const KemCtx)).key };
    if kp.is_null() {
        return 0;
    }
    let k = unsafe { &*kp };
    let g = k.group;
    if out.is_null() {
        unsafe {
            *outlen = g.server_share_len();
            if !secretlen.is_null() {
                *secretlen = g.shared_secret_len();
            }
        }
        return 1;
    }
    if secret.is_null() || secretlen.is_null() {
        return 0;
    }
    unsafe {
        if *outlen < g.server_share_len() || *secretlen < g.shared_secret_len() {
            return 0;
        }
    }
    let Some(pk) = &k.public else { return 0 };
    let Ok((share, mut ss)) = tls_hybrid::encapsulate(g, pk) else { return 0 };
    finish(g, &mut ss);
    unsafe {
        ptr::copy_nonoverlapping(share.as_ptr(), out, share.len());
        ptr::copy_nonoverlapping(ss.as_ptr(), secret, ss.len());
        *outlen = share.len();
        *secretlen = ss.len();
    }
    1
}

unsafe extern "C" fn kem_decapsulate(ctx: *mut c_void, out: *mut u8, outlen: *mut usize, input: *const u8, inlen: usize) -> c_int {
    guard(0, || unsafe { kem_decapsulate_impl(ctx, out, outlen, input, inlen) })
}

unsafe fn kem_decapsulate_impl(ctx: *mut c_void, out: *mut u8, outlen: *mut usize, input: *const u8, inlen: usize) -> c_int {
    if ctx.is_null() || outlen.is_null() {
        return 0;
    }
    let kp = unsafe { (*(ctx as *const KemCtx)).key };
    if kp.is_null() {
        return 0;
    }
    let k = unsafe { &*kp };
    let g = k.group;
    if out.is_null() {
        unsafe { *outlen = g.shared_secret_len() };
        return 1;
    }
    if input.is_null() || unsafe { *outlen } < g.shared_secret_len() {
        return 0;
    }
    let Some(sk) = &k.secret else { return 0 };
    let server = unsafe { std::slice::from_raw_parts(input, inlen) };
    let Ok(mut ss) = tls_hybrid::decapsulate(g, sk, server) else { return 0 };
    finish(g, &mut ss);
    unsafe {
        ptr::copy_nonoverlapping(ss.as_ptr(), out, ss.len());
        *outlen = ss.len();
    }
    1
}

unsafe extern "C" fn kem_set_ctx_params(_ctx: *mut c_void, _params: *const OsslParam) -> c_int {
    guard(0, || unsafe { kem_set_ctx_params_impl(_ctx, _params) })
}

unsafe fn kem_set_ctx_params_impl(_ctx: *mut c_void, _params: *const OsslParam) -> c_int {
    1
}

unsafe extern "C" fn kem_settable_ctx_params(_ctx: *mut c_void, _provctx: *mut c_void) -> *const OsslParam {
    guard(ptr::null(), || unsafe { kem_settable_ctx_params_impl(_ctx, _provctx) })
}

unsafe fn kem_settable_ctx_params_impl(_ctx: *mut c_void, _provctx: *mut c_void) -> *const OsslParam {
    static T: OnceLock<&'static Shared<Box<[OsslParam]>>> = OnceLock::new();
    T.get_or_init(|| leak_params(vec![param_end()])).0.as_ptr()
}

// ---- dispatch tables ---------------------------------------------------------------------------------------------

macro_rules! f {
    ($id:expr, $fn:expr) => {
        OsslDispatch {
            function_id: $id,
            // SAFETY: OpenSSL casts the pointer back to the signature registered for `$id`.
            function: Some(unsafe { std::mem::transmute::<*const (), unsafe extern "C" fn()>($fn as *const ()) }),
        }
    };
}

const END: OsslDispatch = OsslDispatch { function_id: 0, function: None };

fn keymgmt_table<const G: u8>() -> Vec<OsslDispatch> {
    vec![
        f!(OSSL_FUNC_KEYMGMT_NEW, km_new::<G>),
        f!(OSSL_FUNC_KEYMGMT_FREE, km_free),
        f!(OSSL_FUNC_KEYMGMT_GEN_INIT, km_gen_init::<G>),
        f!(OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, km_gen_set_params),
        f!(OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, km_gen_settable_params),
        f!(OSSL_FUNC_KEYMGMT_GEN, km_gen),
        f!(OSSL_FUNC_KEYMGMT_GEN_CLEANUP, km_gen_cleanup),
        f!(OSSL_FUNC_KEYMGMT_HAS, km_has),
        f!(OSSL_FUNC_KEYMGMT_GET_PARAMS, km_get_params),
        f!(OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, km_gettable_params),
        f!(OSSL_FUNC_KEYMGMT_SET_PARAMS, km_set_params),
        f!(OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS, km_settable_params),
        END,
    ]
}

fn kem_table() -> Vec<OsslDispatch> {
    vec![
        f!(OSSL_FUNC_KEM_NEWCTX, kem_newctx),
        f!(OSSL_FUNC_KEM_FREECTX, kem_freectx),
        f!(OSSL_FUNC_KEM_ENCAPSULATE_INIT, kem_encapsulate_init),
        f!(OSSL_FUNC_KEM_ENCAPSULATE, kem_encapsulate),
        f!(OSSL_FUNC_KEM_DECAPSULATE_INIT, kem_decapsulate_init),
        f!(OSSL_FUNC_KEM_DECAPSULATE, kem_decapsulate),
        f!(OSSL_FUNC_KEM_SET_CTX_PARAMS, kem_set_ctx_params),
        f!(OSSL_FUNC_KEM_SETTABLE_CTX_PARAMS, kem_settable_ctx_params),
        END,
    ]
}

fn leak_dispatch(v: Vec<OsslDispatch>) -> *const OsslDispatch {
    Box::leak(v.into_boxed_slice()).as_ptr()
}

const PROPS: &CStr = c"provider=uvpq";

fn algorithms(op: c_int) -> *const OsslAlgorithm {
    static KM: OnceLock<Shared<Box<[OsslAlgorithm]>>> = OnceLock::new();
    static KEM: OnceLock<Shared<Box<[OsslAlgorithm]>>> = OnceLock::new();
    let end = || OsslAlgorithm { names: ptr::null(), props: ptr::null(), implementation: ptr::null(), description: ptr::null() };
    match op {
        OSSL_OP_KEYMGMT => KM
            .get_or_init(|| {
                Shared(
                    vec![
                        OsslAlgorithm { names: c"X25519MLKEM768".as_ptr(), props: PROPS.as_ptr(), implementation: leak_dispatch(keymgmt_table::<0>()), description: c"UV-PQ X25519MLKEM768 (RFC 10024)".as_ptr() },
                        OsslAlgorithm { names: c"SecP384r1MLKEM1024".as_ptr(), props: PROPS.as_ptr(), implementation: leak_dispatch(keymgmt_table::<1>()), description: c"UV-PQ SecP384r1MLKEM1024 (RFC 10024)".as_ptr() },
                        OsslAlgorithm { names: c"SecP256r1MLKEM768".as_ptr(), props: PROPS.as_ptr(), implementation: leak_dispatch(keymgmt_table::<2>()), description: c"UV-PQ SecP256r1MLKEM768 (RFC 10024)".as_ptr() },
                        end(),
                    ]
                    .into_boxed_slice(),
                )
            })
            .0
            .as_ptr(),
        OSSL_OP_KEM => KEM
            .get_or_init(|| {
                let t = leak_dispatch(kem_table());
                Shared(
                    vec![
                        OsslAlgorithm { names: c"X25519MLKEM768".as_ptr(), props: PROPS.as_ptr(), implementation: t, description: c"UV-PQ X25519MLKEM768 (RFC 10024)".as_ptr() },
                        OsslAlgorithm { names: c"SecP384r1MLKEM1024".as_ptr(), props: PROPS.as_ptr(), implementation: t, description: c"UV-PQ SecP384r1MLKEM1024 (RFC 10024)".as_ptr() },
                        OsslAlgorithm { names: c"SecP256r1MLKEM768".as_ptr(), props: PROPS.as_ptr(), implementation: t, description: c"UV-PQ SecP256r1MLKEM768 (RFC 10024)".as_ptr() },
                        end(),
                    ]
                    .into_boxed_slice(),
                )
            })
            .0
            .as_ptr(),
        _ => ptr::null(),
    }
}

// ---- provider ----------------------------------------------------------------------------------------------------

unsafe extern "C" fn prov_teardown(_provctx: *mut c_void) {}

unsafe extern "C" fn prov_query(_provctx: *mut c_void, op: c_int, no_store: *mut c_int) -> *const OsslAlgorithm {
    guard(ptr::null(), || unsafe { prov_query_impl(_provctx, op, no_store) })
}

unsafe fn prov_query_impl(_provctx: *mut c_void, op: c_int, no_store: *mut c_int) -> *const OsslAlgorithm {
    if !no_store.is_null() {
        unsafe { *no_store = 0 };
    }
    algorithms(op)
}

unsafe extern "C" fn prov_gettable_params(_provctx: *mut c_void) -> *const OsslParam {
    guard(ptr::null(), || unsafe { prov_gettable_params_impl(_provctx) })
}

unsafe fn prov_gettable_params_impl(_provctx: *mut c_void) -> *const OsslParam {
    static T: OnceLock<&'static Shared<Box<[OsslParam]>>> = OnceLock::new();
    T.get_or_init(|| {
        leak_params(vec![
            param(c"name", OSSL_PARAM_UTF8_PTR),
            param(c"version", OSSL_PARAM_UTF8_PTR),
            param(c"buildinfo", OSSL_PARAM_UTF8_PTR),
            param(c"status", OSSL_PARAM_INTEGER),
            param_end(),
        ])
    })
    .0
    .as_ptr()
}

unsafe extern "C" fn prov_get_params(_provctx: *mut c_void, params: *mut OsslParam) -> c_int {
    guard(0, || unsafe { prov_get_params_impl(_provctx, params) })
}

unsafe fn prov_get_params_impl(_provctx: *mut c_void, params: *mut OsslParam) -> c_int {
    unsafe {
        if let Some(p) = locate(params, c"name") {
            if !set_str(p, c"UV-PQ provider (preview, not externally audited)") {
                return 0;
            }
        }
        if let Some(p) = locate(params, c"version") {
            if !set_str(p, c"0.1.0-preview.10") {
                return 0;
            }
        }
        if let Some(p) = locate(params, c"buildinfo") {
            if !set_str(p, c"uvpq-ossl-provider v0: RFC 10024 X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768") {
                return 0;
            }
        }
        if let Some(p) = locate(params, c"status") {
            let ok = uvpq::selftest::ensure().is_ok();
            if !set_int(p, ok as i64) {
                return 0;
            }
        }
    }
    1
}

/// One TLS-GROUP capability record (core_names.h OSSL_CAPABILITY_TLS_GROUP_*), built once and kept for the process.
struct GroupCap {
    name: &'static CStr,
    id: c_uint,
    sec_bits: c_uint,
    is_kem: c_uint,
    min_tls: c_int,
    max_tls: c_int,
    min_dtls: c_int,
    max_dtls: c_int,
}

fn cap_params(c: &'static mut GroupCap) -> Vec<OsslParam> {
    let s = |key: &'static CStr, v: &'static CStr| OsslParam {
        key: key.as_ptr(),
        data_type: OSSL_PARAM_UTF8_STRING,
        data: v.as_ptr() as *mut c_void,
        data_size: v.to_bytes().len(),
        return_size: usize::MAX,
    };
    let u = |key: &'static CStr, v: *mut c_uint| OsslParam { key: key.as_ptr(), data_type: OSSL_PARAM_UNSIGNED_INTEGER, data: v as *mut c_void, data_size: 4, return_size: usize::MAX };
    let i = |key: &'static CStr, v: *mut c_int| OsslParam { key: key.as_ptr(), data_type: OSSL_PARAM_INTEGER, data: v as *mut c_void, data_size: 4, return_size: usize::MAX };
    vec![
        s(c"tls-group-name", c.name),
        s(c"tls-group-name-internal", c.name),
        u(c"tls-group-id", &mut c.id),
        s(c"tls-group-alg", c.name),
        u(c"tls-group-sec-bits", &mut c.sec_bits),
        u(c"tls-group-is-kem", &mut c.is_kem),
        i(c"tls-min-tls", &mut c.min_tls),
        i(c"tls-max-tls", &mut c.max_tls),
        i(c"tls-min-dtls", &mut c.min_dtls),
        i(c"tls-max-dtls", &mut c.max_dtls),
        param_end(),
    ]
}

type CapCb = unsafe extern "C" fn(params: *const OsslParam, arg: *mut c_void) -> c_int;

unsafe extern "C" fn prov_get_capabilities(_provctx: *mut c_void, capability: *const c_char, cb: Option<CapCb>, arg: *mut c_void) -> c_int {
    guard(0, || unsafe { prov_get_capabilities_impl(_provctx, capability, cb, arg) })
}

unsafe fn prov_get_capabilities_impl(_provctx: *mut c_void, capability: *const c_char, cb: Option<CapCb>, arg: *mut c_void) -> c_int {
    static CAPS: OnceLock<Shared<Vec<Box<[OsslParam]>>>> = OnceLock::new();
    let (Some(cb), false) = (cb, capability.is_null()) else { return 0 };
    if unsafe { CStr::from_ptr(capability) } != c"TLS-GROUP" {
        return 1; // nothing to report for other capabilities
    }
    let caps = CAPS.get_or_init(|| {
        Shared(
            GROUPS
                .iter()
                .map(|g| {
                    let name: &'static CStr = match g {
                        Group::X25519MlKem768 => c"X25519MLKEM768",
                        Group::SecP384r1MlKem1024 => c"SecP384r1MLKEM1024",
                        Group::SecP256r1MlKem768 => c"SecP256r1MLKEM768",
                    };
                    let c = Box::leak(Box::new(GroupCap {
                        name,
                        id: g.iana_id() as c_uint,
                        sec_bits: g.security_bits(),
                        is_kem: 1,
                        min_tls: TLS1_3_VERSION,
                        max_tls: 0,
                        min_dtls: -1,
                        max_dtls: -1,
                    }));
                    cap_params(c).into_boxed_slice()
                })
                .collect(),
        )
    });
    for p in caps.0.iter() {
        if unsafe { cb(p.as_ptr(), arg) } == 0 {
            return 0;
        }
    }
    1
}

fn provider_table() -> *const OsslDispatch {
    static T: OnceLock<Shared<*const OsslDispatch>> = OnceLock::new();
    T.get_or_init(|| {
        Shared(leak_dispatch(vec![
            f!(OSSL_FUNC_PROVIDER_TEARDOWN, prov_teardown),
            f!(OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, prov_gettable_params),
            f!(OSSL_FUNC_PROVIDER_GET_PARAMS, prov_get_params),
            f!(OSSL_FUNC_PROVIDER_QUERY_OPERATION, prov_query),
            f!(OSSL_FUNC_PROVIDER_GET_CAPABILITIES, prov_get_capabilities),
            END,
        ]))
    })
    .0
}

static PROVCTX: u8 = 0;

/// Provider entry point. Refuses to load if the UV-PQ power-on self-tests fail.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_provider_init(
    _handle: *const c_void,
    _in: *const OsslDispatch,
    out: *mut *const OsslDispatch,
    provctx: *mut *mut c_void,
) -> c_int {
    guard(0, || unsafe { OSSL_provider_init_impl(_handle, _in, out, provctx) })
}

#[allow(non_snake_case)] // keeps the OpenSSL entry-point name visible
unsafe fn OSSL_provider_init_impl(
    _handle: *const c_void,
    _in: *const OsslDispatch,
    out: *mut *const OsslDispatch,
    provctx: *mut *mut c_void,
) -> c_int {
    if out.is_null() || provctx.is_null() || uvpq::selftest::ensure().is_err() {
        return 0;
    }
    // A negative-control build (wrong shared secrets on purpose, CI only) must never load by accident in a real
    // OpenSSL: it refuses unless the test explicitly opts in (assurance note, 2026-12-29).
    if cfg!(feature = "negative-control-swap-secret") && std::env::var_os("UVPQ_ALLOW_NEGATIVE_CONTROL").as_deref() != Some(std::ffi::OsStr::new("1")) {
        return 0;
    }
    unsafe {
        *out = provider_table();
        *provctx = &PROVCTX as *const u8 as *mut c_void;
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn collect(params: *const OsslParam, arg: *mut c_void) -> c_int {
        let v = unsafe { &mut *(arg as *mut Vec<(String, u32)>) };
        let name = unsafe { locate(params as *mut OsslParam, c"tls-group-name") }.and_then(|p| unsafe { get_utf8(p) }).unwrap().to_string();
        let id = unsafe { *(locate(params as *mut OsslParam, c"tls-group-id").unwrap().data as *const u32) };
        v.push((name, id));
        1
    }

    #[test]
    fn a_panic_inside_a_dispatch_function_returns_the_failure_value() {
        // assurance FZ-1: guard() is what every dispatch function body runs in
        assert_eq!(guard(0, || -> c_int { panic!("injected") }), 0);
        assert!(guard(ptr::null_mut(), || -> *mut c_void { panic!("injected") }).is_null());
        guard((), || panic!("injected"));
    }

    #[test]
    fn capabilities_list_the_three_hybrid_groups() {
        let mut v: Vec<(String, u32)> = Vec::new();
        let r = unsafe { prov_get_capabilities(ptr::null_mut(), c"TLS-GROUP".as_ptr(), Some(collect), &mut v as *mut _ as *mut c_void) };
        assert_eq!(r, 1);
        assert_eq!(v, vec![("X25519MLKEM768".to_string(), 0x11EC), ("SecP384r1MLKEM1024".to_string(), 0x11ED), ("SecP256r1MLKEM768".to_string(), 0x11EB)]);
    }

    #[test]
    fn keymgmt_and_kem_round_trip_through_the_dispatch_functions() {
        unsafe {
            for (gi, g) in GROUPS.iter().enumerate() {
                // client: generate a key pair, read the encoded public key (size query first)
                let gctx = match gi { 0 => km_gen_init::<0>(ptr::null_mut(), 3, ptr::null()), 1 => km_gen_init::<1>(ptr::null_mut(), 3, ptr::null()), _ => km_gen_init::<2>(ptr::null_mut(), 3, ptr::null()) };
                let ck = km_gen(gctx, ptr::null(), ptr::null_mut());
                km_gen_cleanup(gctx);
                assert!(!ck.is_null());
                let mut q = [param(c"encoded-pub-key", OSSL_PARAM_OCTET_STRING), param_end()];
                assert_eq!(km_get_params(ck, q.as_mut_ptr()), 1);
                assert_eq!(q[0].return_size, g.client_share_len());
                let mut share = vec![0u8; g.client_share_len()];
                q[0].data = share.as_mut_ptr() as *mut c_void;
                q[0].data_size = share.len();
                assert_eq!(km_get_params(ck, q.as_mut_ptr()), 1);
                // server: empty key of the group, set the peer share, encapsulate
                let sk = match gi { 0 => km_new::<0>(ptr::null_mut()), 1 => km_new::<1>(ptr::null_mut()), _ => km_new::<2>(ptr::null_mut()) };
                let set = [OsslParam { key: c"encoded-pub-key".as_ptr(), data_type: OSSL_PARAM_OCTET_STRING, data: share.as_mut_ptr() as *mut c_void, data_size: share.len(), return_size: 0 }, param_end()];
                assert_eq!(km_set_params(sk, set.as_ptr()), 1);
                let ctx = kem_newctx(ptr::null_mut());
                assert_eq!(kem_encapsulate_init(ctx, sk, ptr::null()), 1);
                let (mut ol, mut sl) = (0usize, 0usize);
                assert_eq!(kem_encapsulate(ctx, ptr::null_mut(), &mut ol, ptr::null_mut(), &mut sl), 1);
                let (mut srv, mut ss1) = (vec![0u8; ol], vec![0u8; sl]);
                assert_eq!(kem_encapsulate(ctx, srv.as_mut_ptr(), &mut ol, ss1.as_mut_ptr(), &mut sl), 1);
                kem_freectx(ctx);
                // client: decapsulate
                let ctx = kem_newctx(ptr::null_mut());
                assert_eq!(kem_decapsulate_init(ctx, ck, ptr::null()), 1);
                let mut ss2 = vec![0u8; g.shared_secret_len()];
                let mut l2 = ss2.len();
                assert_eq!(kem_decapsulate(ctx, ss2.as_mut_ptr(), &mut l2, srv.as_ptr(), srv.len()), 1);
                assert_eq!(ss1, ss2);
                // a server key without a secret cannot decapsulate; a short share is refused
                assert_eq!(kem_decapsulate_init(ctx, sk, ptr::null()), 0);
                assert_eq!(kem_decapsulate(ctx, ss2.as_mut_ptr(), &mut l2, srv.as_ptr(), srv.len() - 1), 0);
                kem_freectx(ctx);
                km_free(ck);
                km_free(sk);
            }
        }
    }

    #[test]
    fn wrong_group_name_is_refused_at_gen_init() {
        let mut n = *b"SecP384r1MLKEM1024\0";
        let p = [OsslParam { key: c"group".as_ptr(), data_type: OSSL_PARAM_UTF8_STRING, data: n.as_mut_ptr() as *mut c_void, data_size: 18, return_size: 0 }, param_end()];
        assert!(unsafe { km_gen_init::<0>(ptr::null_mut(), 3, p.as_ptr()) }.is_null());
    }

    /// Zeroization evidence for heap memory at the OpenSSL provider boundary (assurance Z-3 dynamic half, 2026-12-29). Same
    /// method as rust/uvpq/tests/zeroize_heap.rs and the C ABI / PKCS #11 tests. Per TLS group: key generation and the
    /// server's encapsulation run under the quarantine (their freed blocks are scanned once the needles are known); then,
    /// armed, the client decapsulates and both keys are freed through the dispatch functions. Needles: the client key's
    /// secret (32-byte windows at a 16-byte stride, read from the `Key` the provider holds) and the shared secret.
    ///
    /// Scope, stated honestly: HEAP only (no stack copies, registers, paging). Frees from unit tests on other threads are
    /// inspected too; they hold no needle. The test's own copies of secrets are held in `Zeroizing`.
    mod heap {
        use super::*;
        use std::alloc::{GlobalAlloc, Layout, System};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        const MAX_NEEDLES: usize = 12; // P-384 group: 6 secret windows + 2 shared-secret needles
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
                    // SAFETY: NEEDLES is written only before arming, while SERIAL is held.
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

        static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

        /// 32-byte windows at a 16-byte stride (offsets 0, 16, ..., len - 32): every component boundary of the composite
        /// secrets (32/48/64/80/96) is a multiple of 16, so a loose copy of any single component (a P-384 scalar, only the
        /// ML-KEM d or z half, an X25519 key) contains a needle (assurance nits, 2026-12-29).
        fn windows16(v: &[u8]) -> Vec<[u8; 32]> {
            assert!(v.len() >= 32 && v.len() % 16 == 0);
            (0..=v.len() - 32).step_by(16).map(|o| v[o..o + 32].try_into().unwrap()).collect()
        }

        fn first_last(v: &[u8]) -> Vec<[u8; 32]> {
            let first: [u8; 32] = v[..32].try_into().unwrap();
            let last: [u8; 32] = v[v.len() - 32..].try_into().unwrap();
            if first == last { vec![first] } else { vec![first, last] }
        }

        #[test]
        fn tls_groups_leave_no_secret_on_the_heap() {
            let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
            for (gi, g) in GROUPS.iter().enumerate() {
                let label = format!("provider group {gi}");
                quarantine_begin();
                let (ck, sk, srv, ss1) = unsafe {
                    let gctx = match gi { 0 => km_gen_init::<0>(ptr::null_mut(), 3, ptr::null()), 1 => km_gen_init::<1>(ptr::null_mut(), 3, ptr::null()), _ => km_gen_init::<2>(ptr::null_mut(), 3, ptr::null()) };
                    let ck = km_gen(gctx, ptr::null(), ptr::null_mut());
                    km_gen_cleanup(gctx);
                    assert!(!ck.is_null());
                    let mut q = [param(c"encoded-pub-key", OSSL_PARAM_OCTET_STRING), param_end()];
                    assert_eq!(km_get_params(ck, q.as_mut_ptr()), 1);
                    let mut share = vec![0u8; g.client_share_len()];
                    q[0].data = share.as_mut_ptr() as *mut c_void;
                    q[0].data_size = share.len();
                    assert_eq!(km_get_params(ck, q.as_mut_ptr()), 1);
                    let sk = match gi { 0 => km_new::<0>(ptr::null_mut()), 1 => km_new::<1>(ptr::null_mut()), _ => km_new::<2>(ptr::null_mut()) };
                    let set = [OsslParam { key: c"encoded-pub-key".as_ptr(), data_type: OSSL_PARAM_OCTET_STRING, data: share.as_mut_ptr() as *mut c_void, data_size: share.len(), return_size: 0 }, param_end()];
                    assert_eq!(km_set_params(sk, set.as_ptr()), 1);
                    let ctx = kem_newctx(ptr::null_mut());
                    assert_eq!(kem_encapsulate_init(ctx, sk, ptr::null()), 1);
                    let (mut ol, mut sl) = (0usize, 0usize);
                    assert_eq!(kem_encapsulate(ctx, ptr::null_mut(), &mut ol, ptr::null_mut(), &mut sl), 1);
                    let (mut srv, mut ss1) = (vec![0u8; ol], Zeroizing::new(vec![0u8; sl]));
                    assert_eq!(kem_encapsulate(ctx, srv.as_mut_ptr(), &mut ol, ss1.as_mut_ptr(), &mut sl), 1);
                    kem_freectx(ctx);
                    (ck, sk, srv, ss1)
                };
                quarantine_end();
                // SAFETY: ck is a live `Key` returned by km_gen; the test reads its secret only to learn the needles.
                let mut needles = windows16(unsafe { (*(ck as *const Key)).secret.as_ref().expect("client key has a secret") });
                needles.extend(first_last(&ss1));
                assert!(needles.len() <= MAX_NEEDLES);
                quarantine_release(&label, &needles);

                arm(&needles);
                unsafe {
                    let ctx = kem_newctx(ptr::null_mut());
                    assert_eq!(kem_decapsulate_init(ctx, ck, ptr::null()), 1);
                    let mut ss2 = Zeroizing::new(vec![0u8; g.shared_secret_len()]);
                    let mut l2 = ss2.len();
                    assert_eq!(kem_decapsulate(ctx, ss2.as_mut_ptr(), &mut l2, srv.as_ptr(), srv.len()), 1);
                    assert_eq!(&ss1[..], &ss2[..]);
                    kem_freectx(ctx);
                    km_free(ck);
                    km_free(sk);
                }
                let (hits, freed) = disarm();
                eprintln!("{label}: heap blocks >= 32 bytes freed while armed: {freed}; still holding a secret: {hits}");
                assert!(freed > 0, "{label}: the allocator saw no frees: the check did not run");
                assert_eq!(hits, 0, "{label}: {hits} freed heap block(s) still contained the client secret or the shared secret");
            }
        }

        /// Positive controls: an unwiped copy freed while armed, and one freed under quarantine, MUST both be caught.
        #[test]
        fn controls_unwiped_copies_are_caught() {
            let _turn = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
            let secret = [0x3cu8; 32];
            arm(&[secret]);
            drop(std::hint::black_box(secret.to_vec()));
            let (hits, _) = disarm();
            assert!(hits >= 1, "the inspecting allocator failed to see an unwiped secret");
            quarantine_begin();
            drop(std::hint::black_box(secret.to_vec()));
            quarantine_end();
            let (_, parked, hits) = quarantine_scan(&[secret]);
            assert!(parked >= 1 && hits >= 1, "the quarantine failed to see an unwiped secret block (parked {parked}, hits {hits})");
        }
    }
}
