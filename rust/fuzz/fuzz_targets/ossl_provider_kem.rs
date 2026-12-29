//! F-OSSL-1 (assurance 2026-12-29): the UV-PQ OpenSSL provider reached exactly as OpenSSL reaches it:
//! OSSL_provider_init -> query KEYMGMT / KEM -> dispatch functions. Fuzzer bytes go in as the peer's client share
//! (km_set_params "encoded-pub-key", then kem_encapsulate on the server side) and as the server share (kem_decapsulate
//! on the client side, with an honestly generated key). Must never crash. cargo-fuzz builds with panic=abort and
//! libfuzzer-sys aborts on a panic, so a panic in the provider crashes the run before the entry-point guard could catch
//! it: this target finds panics but does not exercise the guard (the crate's unit test does). The closing
//! `caught_panics() == 0` assertion is a backstop for a build that unwinds.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::ptr;
use uvpq_ossl_provider::*;

#[repr(C)]
struct Dispatch {
    id: c_int,
    f: Option<unsafe extern "C" fn()>,
}

#[repr(C)]
struct Algorithm {
    names: *const c_char,
    props: *const c_char,
    implementation: *const Dispatch,
    description: *const c_char,
}

#[repr(C)]
struct Param {
    key: *const c_char,
    data_type: c_uint,
    data: *mut c_void,
    data_size: usize,
    return_size: usize,
}

const END: Param = Param { key: ptr::null(), data_type: 0, data: ptr::null_mut(), data_size: 0, return_size: 0 };

type Init = unsafe extern "C" fn(*const c_void, *const Dispatch, *mut *const Dispatch, *mut *mut c_void) -> c_int;
type Query = unsafe extern "C" fn(*mut c_void, c_int, *mut c_int) -> *const Algorithm;
type New = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type Free = unsafe extern "C" fn(*mut c_void);
type GenInit = unsafe extern "C" fn(*mut c_void, c_int, *const Param) -> *mut c_void;
type Gen = unsafe extern "C" fn(*mut c_void, *const c_void, *mut c_void) -> *mut c_void;
type SetParams = unsafe extern "C" fn(*mut c_void, *const Param) -> c_int;
type OpInit = unsafe extern "C" fn(*mut c_void, *mut c_void, *const Param) -> c_int;
type Encap = unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, *mut u8, *mut usize) -> c_int;
type Decap = unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, *const u8, usize) -> c_int;

unsafe fn find<T: Copy>(table: *const Dispatch, id: c_int) -> T {
    let mut p = table;
    unsafe {
        while (*p).id != 0 {
            if (*p).id == id {
                let g = (*p).f.expect("dispatch function");
                return std::mem::transmute_copy::<unsafe extern "C" fn(), T>(&g);
            }
            p = p.add(1);
        }
    }
    panic!("dispatch id {id} missing");
}

/// The algorithm implementations of one operation, in table order.
unsafe fn algorithms(query: Query, provctx: *mut c_void, op: c_int) -> Vec<(String, *const Dispatch)> {
    let mut v = Vec::new();
    let mut no_store = 0;
    let mut a = unsafe { query(provctx, op, &mut no_store) };
    unsafe {
        while !a.is_null() && !(*a).names.is_null() {
            v.push((CStr::from_ptr((*a).names).to_string_lossy().into_owned(), (*a).implementation));
            a = a.add(1);
        }
    }
    v
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else { return };
    unsafe {
        let mut out: *const Dispatch = ptr::null();
        let mut provctx: *mut c_void = ptr::null_mut();
        let init = std::mem::transmute::<*const (), Init>(OSSL_provider_init as *const ());
        assert_eq!(init(ptr::null(), ptr::null(), &mut out, &mut provctx), 1);
        let query: Query = find(out, OSSL_FUNC_PROVIDER_QUERY_OPERATION);
        let kms = algorithms(query, provctx, OSSL_OP_KEYMGMT);
        let kems = algorithms(query, provctx, OSSL_OP_KEM);
        assert!(!kms.is_empty() && kms.len() == kems.len());
        let gi = (sel as usize) % kms.len();
        let (km, kem) = (kms[gi].1, kems[gi].1);

        let km_new: New = find(km, OSSL_FUNC_KEYMGMT_NEW);
        let km_free: Free = find(km, OSSL_FUNC_KEYMGMT_FREE);
        let km_set: SetParams = find(km, OSSL_FUNC_KEYMGMT_SET_PARAMS);
        let gen_init: GenInit = find(km, OSSL_FUNC_KEYMGMT_GEN_INIT);
        let key_gen: Gen = find(km, OSSL_FUNC_KEYMGMT_GEN);
        let gen_cleanup: Free = find(km, OSSL_FUNC_KEYMGMT_GEN_CLEANUP);
        let newctx: New = find(kem, OSSL_FUNC_KEM_NEWCTX);
        let freectx: Free = find(kem, OSSL_FUNC_KEM_FREECTX);
        let enc_init: OpInit = find(kem, OSSL_FUNC_KEM_ENCAPSULATE_INIT);
        let enc: Encap = find(kem, OSSL_FUNC_KEM_ENCAPSULATE);
        let dec_init: OpInit = find(kem, OSSL_FUNC_KEM_DECAPSULATE_INIT);
        let dec: Decap = find(kem, OSSL_FUNC_KEM_DECAPSULATE);

        // server side: the peer's client share from the fuzzer, then encapsulate (size query first)
        let server_key = km_new(provctx);
        let mut share = rest.to_vec();
        let mut p = [
            Param { key: c"encoded-pub-key".as_ptr(), data_type: OSSL_PARAM_OCTET_STRING, data: share.as_mut_ptr() as *mut c_void, data_size: share.len(), return_size: 0 },
            END,
        ];
        let accepted = km_set(server_key, p.as_mut_ptr()) == 1;
        let ctx = newctx(provctx);
        if enc_init(ctx, server_key, ptr::null()) == 1 {
            assert!(accepted);
            let (mut ol, mut sl) = (0usize, 0usize);
            if enc(ctx, ptr::null_mut(), &mut ol, ptr::null_mut(), &mut sl) == 1 {
                let mut o = vec![0u8; ol];
                let mut s = vec![0u8; sl];
                let _ = enc(ctx, o.as_mut_ptr(), &mut ol, s.as_mut_ptr(), &mut sl);
            }
            // a short output buffer must be refused, not overrun (ASan would see an overrun)
            let (mut ol2, mut sl2) = (1usize, 1usize);
            let (mut o1, mut s1) = ([0u8; 1], [0u8; 1]);
            let _ = enc(ctx, o1.as_mut_ptr(), &mut ol2, s1.as_mut_ptr(), &mut sl2);
        }
        freectx(ctx);
        km_free(server_key);

        // client side: an honest key pair, the server share from the fuzzer
        let g = gen_init(provctx, OSSL_KEYMGMT_SELECT_PRIVATE_KEY | OSSL_KEYMGMT_SELECT_PUBLIC_KEY, ptr::null());
        let client_key = key_gen(g, ptr::null(), ptr::null_mut());
        gen_cleanup(g);
        assert!(!client_key.is_null());
        let ctx = newctx(provctx);
        assert_eq!(dec_init(ctx, client_key, ptr::null()), 1);
        let mut sl = 0usize;
        let _ = dec(ctx, ptr::null_mut(), &mut sl, rest.as_ptr(), rest.len());
        let mut s = vec![0u8; sl.min(256)];
        let mut sl = s.len();
        let sp = if s.is_empty() { ptr::null_mut() } else { s.as_mut_ptr() };
        let _ = dec(ctx, sp, &mut sl, rest.as_ptr(), rest.len());
        freectx(ctx);
        km_free(client_key);
    }
    assert_eq!(caught_panics(), 0, "the provider entry-point guard caught a panic");
});
