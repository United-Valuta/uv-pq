//! C ABI for UV-PQ v1 (header: include/uvpq.h). Consumed by Dart FFI (Flutter app, UVChat),
//! Swift, C/C++, and via the optional `jni` feature by Kotlin/Java on Android.
//!
//! Rules of this boundary:
//! - Inputs are (pointer, length); a zero length may pass a null pointer.
//! - Every output is a `UvpqBuf` allocated here; release it with `uvpq_buf_free`, which zeroizes.
//! - Return value: 0 = ok (for `uvpq_verify`: 1 = valid, 0 = invalid), negative = error code.
//! - Lists (recipients, keys, signers) are framed: repeated `u32 big-endian length || object`.
//! - Panics never cross the boundary (caught, returned as UVPQ_ERR_PANIC).
//! - On error no output is written: functions with several outputs check every output pointer first.
//! - Keys cross the boundary only as UV-PQ objects (SPEC §4); secret objects should be stored
//!   protected (`uvpq_protect_*`), never raw.
#![deny(unsafe_op_in_unsafe_fn)]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use uvpq::keys::{protect_secret_key, unprotect_secret_key_any, Argon2Params, Protector, DEFAULT_ARGON2};
use uvpq::suites::Policy;
use uvpq::{objects, Error, OpenOptions, SealOptions, KIND};
use zeroize::Zeroize;

pub mod ext;

#[cfg(feature = "jni")]
pub mod jni_bridge;

#[cfg(target_arch = "wasm32")]
pub mod wasm;

// `guard` needs unwinding: a downstream `panic = "abort"` profile would silently turn every caught panic back into a
// process abort in the host (assurance R5-1, 2026-12-29; same gate as uvpq-pkcs11/uvpq-ossl-provider). Exceptions:
// cargo-fuzz (panic=abort on purpose) and wasm32, where panic=abort is the target default and a panic traps the module
// instead of unwinding into a C host.
#[cfg(all(panic = "abort", not(fuzzing), not(target_arch = "wasm32")))]
compile_error!("uvpq-ffi requires panic = \"unwind\" (its C ABI guard relies on catch_unwind)");

pub const UVPQ_OK: i32 = 0;
pub const UVPQ_ERR_NULL: i32 = -20;
pub const UVPQ_ERR_PANIC: i32 = -99;

/// Stable mapping of `Error::code()` to integers (same order as include/uvpq.h).
pub fn err_code(e: &Error) -> i32 {
    match e {
        Error::Encode(_) => -1,
        Error::Decode(_) => -2,
        Error::Version => -3,
        Error::Suite(_) => -4,
        Error::Policy(_) => -5,
        Error::Context => -6,
        Error::NoKey => -7,
        Error::Auth => -8,
        Error::Truncated => -9,
        Error::Unsigned => -10,
        Error::SignerUnknown => -11,
        Error::BadSignature => -12,
        Error::Key(_) => -13,
        Error::Kem(_) => -14,
        Error::Backend(_) => -15,
    }
}

#[repr(C)]
pub struct UvpqBuf {
    pub ptr: *mut u8,
    pub len: usize,
}

fn give(out: *mut UvpqBuf, mut v: Vec<u8>) -> Result<(), i32> {
    if out.is_null() {
        v.zeroize();
        return Err(UVPQ_ERR_NULL);
    }
    // Exact-size copy, then wipe the source: `into_boxed_slice` would realloc when capacity > len and free the old
    // block unwiped, leaving a copy of a secret output on the heap (assurance R6-2, 2026-12-29). `Vec::zeroize`
    // clears the full capacity.
    let b: Box<[u8]> = Box::from(&v[..]);
    v.zeroize();
    drop(v);
    let len = b.len();
    let p = Box::into_raw(b) as *mut u8;
    // SAFETY: caller passed a valid, writable UvpqBuf pointer (checked non-null above).
    unsafe { out.write(UvpqBuf { ptr: p, len }) };
    Ok(())
}

/// Two outputs, all or nothing (pre-audit B-L4, 2026-12-29): both pointers are checked before either is written, so an
/// error never leaves the first output allocated and filled while the second is missing.
fn give_pair(out_a: *mut UvpqBuf, mut a: Vec<u8>, out_b: *mut UvpqBuf, mut b: Vec<u8>) -> Result<(), i32> {
    if out_a.is_null() || out_b.is_null() {
        a.zeroize();
        b.zeroize();
        return Err(UVPQ_ERR_NULL);
    }
    if out_a == out_b {
        // the second write would overwrite the first and leak its buffer unwiped (assurance nit, 2026-12-29)
        a.zeroize();
        b.zeroize();
        return Err(err_code(&Error::Decode("the two output buffers must be different")));
    }
    give(out_a, a)?;
    give(out_b, b)
}

/// Free (and zeroize) a buffer returned by this library. Safe on {NULL, 0}.
///
/// # Safety
/// `buf` must be null or point to a `UvpqBuf` filled by this library and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_buf_free(buf: *mut UvpqBuf) {
    if buf.is_null() {
        return;
    }
    // SAFETY: per contract, buf came from `give`, so ptr/len describe a Box<[u8]>.
    unsafe {
        let b = &mut *buf;
        if !b.ptr.is_null() {
            let mut boxed = Box::from_raw(ptr::slice_from_raw_parts_mut(b.ptr, b.len));
            boxed.zeroize();
        }
        b.ptr = ptr::null_mut();
        b.len = 0;
    }
}

/// SAFETY contract for all inputs: `p` points to `n` readable bytes, or `n == 0`.
unsafe fn input<'a>(p: *const u8, n: usize) -> Result<&'a [u8], i32> {
    if n == 0 {
        return Ok(&[]);
    }
    if p.is_null() {
        return Err(UVPQ_ERR_NULL);
    }
    // slice::from_raw_parts requires n <= isize::MAX; no real buffer is larger (assurance note, 2026-12-29)
    if n > isize::MAX as usize {
        return Err(err_code(&Error::Decode("input length exceeds isize::MAX")));
    }
    // SAFETY: caller guarantees p..p+n is readable for the duration of the call.
    Ok(unsafe { std::slice::from_raw_parts(p, n) })
}

fn utf8(b: &[u8]) -> Result<&str, i32> {
    std::str::from_utf8(b).map_err(|_| err_code(&Error::Encode("context/label must be UTF-8")))
}

fn framed(b: &[u8]) -> Result<Vec<&[u8]>, i32> {
    let mut r = uvpq::encoding::Reader::new(b);
    let mut out = Vec::new();
    while r.remaining() > 0 {
        out.push(r.bytes().map_err(|e| err_code(&e))?);
        if out.len() > 1024 {
            return Err(err_code(&Error::Decode("too many list entries")));
        }
    }
    Ok(out)
}

fn secret_obj(b: &[u8]) -> Result<objects::SecretKey, Error> {
    let kind = *b.get(5).ok_or(Error::Truncated)?;
    if kind != KIND::KEM_SECRET_KEY && kind != KIND::SIG_SECRET_KEY {
        return Err(Error::Decode("not a secret key object"));
    }
    // Key objects are the caller's own choice of suite (hybrid or pure); what is ACCEPTED (signatures,
    // envelopes) is still decided by the policy of the verify/open call.
    objects::decode_secret_key(b, kind, &Policy::all_suites())
}

fn public_obj(b: &[u8]) -> Result<objects::PublicKey, Error> {
    let kind = *b.get(5).ok_or(Error::Truncated)?;
    if kind != KIND::KEM_PUBLIC_KEY && kind != KIND::SIG_PUBLIC_KEY {
        return Err(Error::Decode("not a public key object"));
    }
    objects::decode_public_key(b, kind, &Policy::all_suites())
}

/// Every C ABI call runs here: power-on self-tests first (once per process; a failure is permanent and refuses
/// every service, FIPS 140-3 readiness, SELF_TESTS.md), then the call itself with panics turned into an error code.
fn guard(f: impl FnOnce() -> Result<i32, i32>) -> i32 {
    match catch_unwind(AssertUnwindSafe(|| {
        uvpq::selftest::ensure().c()?;
        f()
    })) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => e,
        Err(_) => UVPQ_ERR_PANIC,
    }
}

trait Code<T> {
    fn c(self) -> Result<T, i32>;
}
impl<T> Code<T> for Result<T, Error> {
    fn c(self) -> Result<T, i32> {
        self.map_err(|e| err_code(&e))
    }
}

/// NUL-terminated version/status string (static; do not free).
/// Run the power-on self-tests again, on demand (FIPS 140-3 readiness, SELF_TESTS.md). UVPQ_OK, or
/// UVPQ_ERR_BACKEND when a known-answer test fails. Every other call already runs them once per process.
#[unsafe(no_mangle)]
pub extern "C" fn uvpq_selftest() -> i32 {
    guard(|| {
        uvpq::selftest::run().c()?;
        Ok(UVPQ_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn uvpq_version() -> *const std::ffi::c_char {
    // Version comes from Cargo.toml so the string cannot drift from the crate version.
    concat!("UV-PQ v1 / uvpq-ffi ", env!("CARGO_PKG_VERSION"), " (RustCrypto; NIST FIPS 203/204/205 hybrid; not yet externally audited)\0")
        .as_ptr()
        .cast()
}

/// Generate an X-Wing KEM key pair as UV-PQ objects.
///
/// # Safety
/// Output pointers must be valid `UvpqBuf*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_kem_generate(out_secret: *mut UvpqBuf, out_public: *mut UvpqBuf) -> i32 {
    guard(|| {
        let sk = objects::generate_kem_key();
        give_pair(out_public, objects::encode_public_key(&sk.public_key), out_secret, objects::encode_secret_key(&sk).to_vec())?;
        Ok(UVPQ_OK)
    })
}

/// Generate a KEM key pair of a given suite (0x0001 X-Wing, 0x0002 MLKEM1024-P384) as UV-PQ objects.
///
/// # Safety
/// Output pointers must be valid `UvpqBuf*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_kem_generate_suite(suite: u16, out_secret: *mut UvpqBuf, out_public: *mut UvpqBuf) -> i32 {
    guard(|| {
        let sk = objects::generate_kem_key_suite(suite).c()?;
        give_pair(out_public, objects::encode_public_key(&sk.public_key), out_secret, objects::encode_secret_key(&sk).to_vec())?;
        Ok(UVPQ_OK)
    })
}

// ---- Raw KEM (protocol building block) -------------------------------------------------------
// For protocols that need the KEM itself (e.g. a messaging handshake), not UV-PQ envelopes.
// Exception to "keys cross as objects": keys here are RAW. The secret key is the suite's 32-byte
// seed, the public key the suite's raw encapsulation key (X-Wing 1216 B, MLKEM1024-P384 1665 B).
// Only suites in the default policy. The 32-byte shared secret goes to `out_ss32`; wipe it after use.

fn kem_policy(suite: u16) -> Result<(), i32> {
    Policy::default().require_kem(suite).c()
}

fn write_ss(out_ss32: *mut u8, ss: &[u8; 32]) -> Result<(), i32> {
    if out_ss32.is_null() {
        return Err(UVPQ_ERR_NULL);
    }
    // SAFETY: caller guarantees 32 writable bytes at out_ss32.
    unsafe { ptr::copy_nonoverlapping(ss.as_ptr(), out_ss32, 32) };
    Ok(())
}

/// SAFETY: same contract as `input`.
unsafe fn seed32<'a>(seed: *const u8, seed_len: usize) -> Result<&'a [u8], i32> {
    // SAFETY: forwarded caller contract (readable for the duration of the call).
    let s = unsafe { input(seed, seed_len) }?;
    if s.len() != 32 {
        return Err(err_code(&Error::Key("KEM seed must be 32 bytes")));
    }
    Ok(s)
}

/// Raw KEM key pair: `out_seed` gets the 32-byte secret seed, `out_public` the raw public key.
///
/// # Safety
/// Output pointers must be valid `UvpqBuf*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_kem_generate_raw(suite: u16, out_seed: *mut UvpqBuf, out_public: *mut UvpqBuf) -> i32 {
    guard(|| {
        kem_policy(suite)?;
        let (seed, pk) = uvpq::kem_suite::generate(suite).c()?;
        give_pair(out_public, pk, out_seed, seed.to_vec())?;
        Ok(UVPQ_OK)
    })
}

/// Deterministic raw public key from a 32-byte seed (KeyGen derand): for test vectors and for
/// re-deriving the public key of a stored seed.
///
/// # Safety
/// Input must be readable; `out_public` must be a valid `UvpqBuf*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_kem_generate_derand(suite: u16, seed: *const u8, seed_len: usize, out_public: *mut UvpqBuf) -> i32 {
    guard(|| {
        kem_policy(suite)?;
        let s = unsafe { seed32(seed, seed_len) }?;
        give(out_public, uvpq::kem_suite::public_key(suite, s).c()?)?;
        Ok(UVPQ_OK)
    })
}

/// Encapsulate to a raw public key: ciphertext in `out_ct`, 32-byte shared secret in `out_ss32`.
///
/// # Safety
/// Input must be readable; `out_ct` a valid `UvpqBuf*`; `out_ss32` 32 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_kem_encapsulate(suite: u16, pk: *const u8, pk_len: usize, out_ct: *mut UvpqBuf, out_ss32: *mut u8) -> i32 {
    guard(|| {
        kem_policy(suite)?;
        if out_ss32.is_null() || out_ct.is_null() {
            return Err(UVPQ_ERR_NULL);
        }
        let pk = unsafe { input(pk, pk_len) }?;
        if pk.len() != uvpq::kem_suite::public_key_bytes(suite).c()? {
            return Err(err_code(&Error::Kem("public key length")));
        }
        let (ss, ct) = uvpq::kem_suite::encapsulate(suite, pk).c()?;
        give(out_ct, ct)?;
        write_ss(out_ss32, &ss)?;
        Ok(UVPQ_OK)
    })
}

/// Decapsulate with a raw 32-byte seed. Implicit rejection: a wrong ciphertext of the right length
/// yields a pseudorandom secret (not an error), as FIPS 203 / X-Wing specify; authenticate the
/// derived keys in the protocol.
///
/// # Safety
/// Inputs must be readable; `out_ss32` must point to 32 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_kem_decapsulate(suite: u16, seed: *const u8, seed_len: usize, ct: *const u8, ct_len: usize, out_ss32: *mut u8) -> i32 {
    guard(|| {
        kem_policy(suite)?;
        if out_ss32.is_null() {
            return Err(UVPQ_ERR_NULL);
        }
        let s = unsafe { seed32(seed, seed_len) }?;
        let c = unsafe { input(ct, ct_len) }?;
        if c.len() != uvpq::kem_suite::ciphertext_bytes(suite).c()? {
            return Err(err_code(&Error::Kem("ciphertext length")));
        }
        let ss = uvpq::kem_suite::decapsulate(suite, c, s).c()?;
        write_ss(out_ss32, &ss)?;
        Ok(UVPQ_OK)
    })
}

/// Generate a hybrid signature key pair (suite 0x0101, 0x0102, 0x0103 or 0x0104).
///
/// # Safety
/// Output pointers must be valid `UvpqBuf*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_sig_generate(suite: u16, out_secret: *mut UvpqBuf, out_public: *mut UvpqBuf) -> i32 {
    guard(|| {
        let sk = objects::generate_sig_key(suite).c()?;
        give_pair(out_public, objects::encode_public_key(&sk.public_key), out_secret, objects::encode_secret_key(&sk).to_vec())?;
        Ok(UVPQ_OK)
    })
}

/// Public key object for a secret key object.
///
/// # Safety
/// Input pointer/length pairs must be readable; `out` must be a valid `UvpqBuf*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_public_key(secret: *const u8, secret_len: usize, out: *mut UvpqBuf) -> i32 {
    guard(|| {
        let sk = secret_obj(unsafe { input(secret, secret_len) }?).c()?;
        give(out, objects::encode_public_key(&sk.public_key))?;
        Ok(UVPQ_OK)
    })
}

/// 16-byte key id of a public key object.
///
/// # Safety
/// Input must be readable; `out16` must point to 16 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_key_id(public: *const u8, public_len: usize, out16: *mut u8) -> i32 {
    guard(|| {
        let pk = public_obj(unsafe { input(public, public_len) }?).c()?;
        if out16.is_null() {
            return Err(UVPQ_ERR_NULL);
        }
        // SAFETY: caller guarantees 16 writable bytes.
        unsafe { ptr::copy_nonoverlapping(pk.kid.as_ptr(), out16, 16) };
        Ok(UVPQ_OK)
    })
}

/// Encrypt for 1..1024 recipients (framed public KEM key objects). `signer` may be empty.
///
/// # Safety
/// Input pointer/length pairs must be readable; `out` must be a valid `UvpqBuf*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_seal(
    plaintext: *const u8, plaintext_len: usize,
    context: *const u8, context_len: usize,
    recipients: *const u8, recipients_len: usize,
    signer: *const u8, signer_len: usize,
    out: *mut UvpqBuf,
) -> i32 {
    guard(|| {
        let pt = unsafe { input(plaintext, plaintext_len) }?;
        let ctx = utf8(unsafe { input(context, context_len) }?)?;
        let rec = framed(unsafe { input(recipients, recipients_len) }?)?.into_iter().map(public_obj).collect::<Result<Vec<_>, _>>().c()?;
        let s = unsafe { input(signer, signer_len) }?;
        let signer = if s.is_empty() { None } else { Some(secret_obj(s).c()?) };
        let env = uvpq::seal(pt, &SealOptions { context: ctx, recipients: &rec, signer: signer.as_ref() }).c()?;
        give(out, env)?;
        Ok(UVPQ_OK)
    })
}

/// Decrypt. `keys` = framed KEM secret key objects; `signers` = framed signature public key
/// objects (may be empty). On success `out_signer_kid16` (optional, may be NULL) receives the
/// signer's kid, or 16 zero bytes for an unsigned envelope.
///
/// # Safety
/// Input pointer/length pairs must be readable; `out` must be a valid `UvpqBuf*`;
/// `out_signer_kid16` is NULL or 16 writable bytes.
/// Flag for `uvpq_open`'s `require_signature` argument: accept legacy v1 envelopes (not key-committing).
pub const UVPQ_OPEN_ALLOW_V1: i32 = 4;
/// Flag for `uvpq_open`'s `require_signature` argument: open under the opt-in EU strict policy
/// (`Policy::eu_strict()`, docs/EU_PROFILE.md) instead of the default policy; suites it does not list,
/// such as 0x0103, are refused with UVPQ_ERR_POLICY.
pub const UVPQ_OPEN_EU_STRICT: i32 = 8;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_open(
    envelope: *const u8, envelope_len: usize,
    context: *const u8, context_len: usize,
    keys: *const u8, keys_len: usize,
    signers: *const u8, signers_len: usize,
    require_signature: i32,
    out: *mut UvpqBuf,
    out_signer_kid16: *mut u8,
) -> i32 {
    guard(|| {
        let env = unsafe { input(envelope, envelope_len) }?;
        let ctx = utf8(unsafe { input(context, context_len) }?)?;
        let ks = framed(unsafe { input(keys, keys_len) }?)?.into_iter().map(secret_obj).collect::<Result<Vec<_>, _>>().c()?;
        let kr: Vec<&objects::SecretKey> = ks.iter().collect();
        let ss = framed(unsafe { input(signers, signers_len) }?)?.into_iter().map(public_obj).collect::<Result<Vec<_>, _>>().c()?;
        // Low two bits: 0 = default (a non-empty signer list requires a signature), 1 = always require,
        // 2 = allow unsigned. Bit UVPQ_OPEN_ALLOW_V1 (4): accept legacy v1 envelopes, which are not
        // key-committing; without it v1 is refused with UVPQ_ERR_VERSION (red team U1b, 2026-12-16).
        let mode = require_signature & 3;
        let allow_v1 = require_signature & UVPQ_OPEN_ALLOW_V1 != 0;
        let policy = if require_signature & UVPQ_OPEN_EU_STRICT != 0 { Policy::eu_strict() } else { Policy::default() };
        if require_signature & !(3 | UVPQ_OPEN_ALLOW_V1 | UVPQ_OPEN_EU_STRICT) != 0 || mode == 3 {
            Err::<(), _>(uvpq::Error::Decode("unknown open flags")).c()?;
        }
        let o = OpenOptions { allow_v1, context: ctx, keys: &kr, signers: &ss, require_signature: mode == 1, allow_unsigned: mode == 2, policy };
        let r = uvpq::open(env, &o).c()?;
        if out.is_null() {
            // B-L4: refuse before writing the optional signer kid, so an error leaves no partial output
            return Err(UVPQ_ERR_NULL);
        }
        if !out_signer_kid16.is_null() {
            let kid = r.signer.as_ref().map(|s| s.kid).unwrap_or([0u8; 16]);
            // SAFETY: caller guarantees 16 writable bytes when non-null.
            unsafe { ptr::copy_nonoverlapping(kid.as_ptr(), out_signer_kid16, 16) };
        }
        give(out, r.plaintext.to_vec())?;
        Ok(UVPQ_OK)
    })
}

/// Move an envelope to new recipients without touching the payload.
/// `remove_kids` = n × 16 bytes.
///
/// # Safety
/// Input pointer/length pairs must be readable; `out` must be a valid `UvpqBuf*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_rewrap(
    envelope: *const u8, envelope_len: usize,
    keys: *const u8, keys_len: usize,
    add: *const u8, add_len: usize,
    remove_kids: *const u8, remove_kids_len: usize,
    out: *mut UvpqBuf,
) -> i32 {
    guard(|| {
        let env = unsafe { input(envelope, envelope_len) }?;
        let ks = framed(unsafe { input(keys, keys_len) }?)?.into_iter().map(secret_obj).collect::<Result<Vec<_>, _>>().c()?;
        let kr: Vec<&objects::SecretKey> = ks.iter().collect();
        let addk = framed(unsafe { input(add, add_len) }?)?.into_iter().map(public_obj).collect::<Result<Vec<_>, _>>().c()?;
        let rk = unsafe { input(remove_kids, remove_kids_len) }?;
        if rk.len() % 16 != 0 {
            return Err(err_code(&Error::Decode("remove_kids must be n*16 bytes")));
        }
        let remove: Vec<[u8; 16]> = rk.chunks_exact(16).map(|c| c.try_into().unwrap()).collect();
        give(out, uvpq::rewrap(env, &kr, &addk, &remove, &Policy::default()).c()?)?;
        Ok(UVPQ_OK)
    })
}

/// Detached hybrid signature object.
///
/// # Safety
/// Input pointer/length pairs must be readable; `out` must be a valid `UvpqBuf*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_sign(
    secret: *const u8, secret_len: usize,
    context: *const u8, context_len: usize,
    message: *const u8, message_len: usize,
    out: *mut UvpqBuf,
) -> i32 {
    guard(|| {
        let sk = secret_obj(unsafe { input(secret, secret_len) }?).c()?;
        let ctx = utf8(unsafe { input(context, context_len) }?)?;
        give(out, objects::sign(&sk, ctx, unsafe { input(message, message_len) }?).c()?)?;
        Ok(UVPQ_OK)
    })
}

/// 1 = valid, 0 = invalid (wrong key/context/message/signature), < 0 = malformed or disallowed.
///
/// # Safety
/// Input pointer/length pairs must be readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_verify(
    public: *const u8, public_len: usize,
    context: *const u8, context_len: usize,
    message: *const u8, message_len: usize,
    signature: *const u8, signature_len: usize,
) -> i32 {
    guard(|| {
        let pk = public_obj(unsafe { input(public, public_len) }?).c()?;
        let ctx = utf8(unsafe { input(context, context_len) }?)?;
        let ok = objects::verify(&pk, ctx, unsafe { input(message, message_len) }?, unsafe { input(signature, signature_len) }?, &Policy::default()).c()?;
        Ok(ok as i32)
    })
}

/// Verify an HSS signature (RFC 8554; LM_SHA256_M32_H5/H10, any LM-OTS W) with an HSS public key (u32 L || LMS key).
/// Returns 1 valid, 0 not valid, `-2` (DECODE) for a malformed key or signature, `-4` (SUITE) for an LMS/LM-OTS type
/// that is not supported (H15/H20/H25, SP 800-208 sets). Feature `lms`. Verification only: no LMS signing here.
///
/// # Safety
/// Input pointer/length pairs must be readable.
#[cfg(feature = "lms")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_lms_verify_hss(
    public: *const u8, public_len: usize,
    message: *const u8, message_len: usize,
    signature: *const u8, signature_len: usize,
) -> i32 {
    use uvpq_pki::lms::{verify_hss, LmsError};
    guard(|| {
        let r = verify_hss(unsafe { input(public, public_len) }?, unsafe { input(message, message_len) }?, unsafe { input(signature, signature_len) }?);
        match r {
            Ok(()) => Ok(1),
            Err(LmsError::Invalid) => Ok(0),
            Err(LmsError::UnsupportedType) => Err(-4),
            Err(LmsError::Malformed) | Err(LmsError::BadLevels) => Err(-2),
        }
    })
}

/// Protect a secret key object for storage with a 32-byte KEK (KMS/HSM/OS keystore).
///
/// # Safety
/// Input pointer/length pairs must be readable; `kek32` points to 32 bytes; `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_protect_kek(
    secret: *const u8, secret_len: usize,
    kek32: *const u8,
    label: *const u8, label_len: usize,
    out: *mut UvpqBuf,
) -> i32 {
    guard(|| {
        let sk = secret_obj(unsafe { input(secret, secret_len) }?).c()?;
        let kek: &[u8; 32] = unsafe { input(kek32, 32) }?.try_into().unwrap();
        let label = utf8(unsafe { input(label, label_len) }?)?;
        give(out, protect_secret_key(&sk, &Protector::Kek(kek), label).c()?)?;
        Ok(UVPQ_OK)
    })
}

/// Protect with a passphrase (Argon2id). `memory_kib`/`passes`/`parallelism` = 0 => defaults
/// (64 MiB, 3, 1). Minimum 19 MiB / 2 passes.
///
/// # Safety
/// Input pointer/length pairs must be readable; `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_protect_passphrase(
    secret: *const u8, secret_len: usize,
    passphrase: *const u8, passphrase_len: usize,
    memory_kib: u32, passes: u32, parallelism: u32,
    label: *const u8, label_len: usize,
    out: *mut UvpqBuf,
) -> i32 {
    guard(|| {
        let sk = secret_obj(unsafe { input(secret, secret_len) }?).c()?;
        let pass = utf8(unsafe { input(passphrase, passphrase_len) }?)?;
        let label = utf8(unsafe { input(label, label_len) }?)?;
        let p = if memory_kib == 0 && passes == 0 && parallelism == 0 {
            DEFAULT_ARGON2
        } else {
            Argon2Params { memory_kib, passes, parallelism }
        };
        give(out, protect_secret_key(&sk, &Protector::Passphrase(pass, p), label).c()?)?;
        Ok(UVPQ_OK)
    })
}

fn unprotect(blob: &[u8], prot: &Protector<'_>, out: *mut UvpqBuf) -> Result<i32, i32> {
    let (sk, _label) = unprotect_secret_key_any(blob, prot, &Policy::default()).c()?;
    give(out, objects::encode_secret_key(&sk).to_vec())?;
    Ok(UVPQ_OK)
}

/// Recover a secret key object protected with `uvpq_protect_kek`.
///
/// # Safety
/// Input pointer/length pairs must be readable; `kek32` points to 32 bytes; `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_unprotect_kek(blob: *const u8, blob_len: usize, kek32: *const u8, out: *mut UvpqBuf) -> i32 {
    guard(|| {
        let b = unsafe { input(blob, blob_len) }?;
        let kek: &[u8; 32] = unsafe { input(kek32, 32) }?.try_into().unwrap();
        unprotect(b, &Protector::Kek(kek), out)
    })
}

/// Recover a secret key object protected with `uvpq_protect_passphrase`.
///
/// # Safety
/// Input pointer/length pairs must be readable; `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_unprotect_passphrase(blob: *const u8, blob_len: usize, passphrase: *const u8, passphrase_len: usize, out: *mut UvpqBuf) -> i32 {
    guard(|| {
        let b = unsafe { input(blob, blob_len) }?;
        let pass = utf8(unsafe { input(passphrase, passphrase_len) }?)?;
        unprotect(b, &Protector::Passphrase(pass, DEFAULT_ARGON2), out)
    })
}

/// SAFETY: as `input`.
unsafe fn input_str<'a>(p: *const u8, n: usize) -> Result<&'a str, i32> {
    std::str::from_utf8(unsafe { input(p, n) }?).map_err(|_| err_code(&Error::Encode("path/product/channel must be UTF-8")))
}

/// The verifier's stored suite revocation as a `RevocationState`. NULL with length 0 = none accepted. Lab R8-10: a
/// non-NULL pointer with length 0 is refused (a stored statement truncated to zero bytes must not read as "none").
/// Inner `Err` = message for a USAGE verdict; outer `Err` = UVPQ_ERR_* for a bad call.
unsafe fn accepted_revocation(p: *const u8, n: usize) -> Result<Result<uvpq::release::RevocationState, String>, i32> {
    if n == 0 {
        return Ok(if p.is_null() {
            Ok(uvpq::release::RevocationState::default())
        } else {
            Err("revocation: a non-NULL pointer with length 0 is refused; pass NULL with length 0 when none was accepted".into())
        });
    }
    let b = unsafe { input(p, n) }?;
    Ok(match uvpq::release::parse_revocation(b) {
        Ok(r) => Ok(uvpq::release::RevocationState { sequence: r.sequence, statement: Some(b.to_vec()) }),
        Err(e) => Err(format!("revocation: {}", e.message)),
    })
}

/// Verify a signed suite revocation (Lab R8-8), exactly like `verify_revocation_chain` / TS `verifyRevocationChain`,
/// against the INSTALLED (pinned) root set plus `root_updates` (framed list (u32 BE length || root-set bundle)*,
/// oldest first, may be empty; each signed by k roots of the set before it, Lab R8-14: a newer root set, which a
/// restore needs, is reached only through signed updates, never handed in directly) and the statement this verifier
/// accepted before (`accepted`, NULL/0 = none yet, a fresh install: the first statement may have any reason, Lab
/// R8-13; non-NULL with length 0 is refused, R8-10). `signatures`: framed list (u32 BE length || signature)*. Returns 0 when accepted: the caller
/// then stores `statement` as its new accepted revocation (replacing `accepted`) and passes it to
/// `uvpq_release_verify`. Otherwise a UVPQ_RELEASE_* verdict: 1 (stored `accepted` bytes unreadable), 3 (statement
/// malformed, wrong root-set version, un-revoke, restore rule, root-set update out of order), 6 (rollback),
/// 7 (equivocation), 12 (quorum, of the statement or of a root-set update); or a
/// negative UVPQ_ERR_* for a bad call. `out_message` (may be NULL) receives the verdict text.
///
/// # Safety
/// Input pointer/length pairs must be readable; `out_message` is NULL or a valid `UvpqBuf*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_revocation_verify(
    root_set: *const u8, root_set_len: usize,
    root_updates: *const u8, root_updates_len: usize,
    statement: *const u8, statement_len: usize,
    signatures: *const u8, signatures_len: usize,
    accepted: *const u8, accepted_len: usize,
    out_message: *mut UvpqBuf,
) -> i32 {
    guard(|| {
        let state = match unsafe { accepted_revocation(accepted, accepted_len) }? {
            Ok(st) => st,
            Err(m) => {
                if !out_message.is_null() {
                    give(out_message, m.replacen("revocation:", "accepted:", 1).into_bytes())?;
                }
                return Ok(uvpq::release::Exit::Usage.code());
            }
        };
        let sigs: Vec<Vec<u8>> = framed(unsafe { input(signatures, signatures_len) }?)?.into_iter().map(<[u8]>::to_vec).collect();
        let updates = framed(unsafe { input(root_updates, root_updates_len) }?)?;
        let st = unsafe { input(statement, statement_len) }?;
        let (code, msg) = match uvpq::release::verify_revocation_chain(unsafe { input(root_set, root_set_len) }?, &updates, st, &sigs, &state) {
            Ok(r) => (0, format!("accepted: revocation sequence {} for root set {} (reason {})", r.sequence, r.root_set_version, r.reason)),
            Err(e) => (e.exit.code(), e.message),
        };
        if !out_message.is_null() {
            give(out_message, msg.into_bytes())?;
        }
        Ok(code)
    })
}

/// Verify a UV release (root set -> release-key statement -> manifest -> files -> state), exactly like
/// `release-sign.ts verify`. Returns the verify exit code 0..=12 (0 = OK, state advanced; 12 = root quorum not
/// met; see uvpq.h), or a negative UVPQ_ERR_* for a bad call (NULL pointer, non-UTF-8 path/name, bad framing).
/// `root_updates`: framed list (u32 BE length || bundle)*, oldest first; may be empty.
/// `max_age_days` < 0: no age limit (NaN is refused as exit 1). `now_ms` <= 0: system clock (wasm: pass it).
/// `revocation` (Lab R8-1): the accepted suite-revocation statement as stored (accepted by `uvpq_revocation_verify`),
/// required: NULL/0 (none accepted) refuses every release with exit 3 (Lab R8-13; a fresh install first accepts the
/// current signed statement, a "baseline" before any revocation); non-NULL with length 0 is refused as exit 1 (Lab
/// R8-10); a revocation of 0x0104 refuses every release (exit 3), of 0x0102 leaves the reserve 0x0104; bytes that are
/// not a canonical statement exit 1.
/// `out_message` (may be NULL) receives the human-readable verdict as UTF-8; free with `uvpq_buf_free`.
///
/// # Safety
/// Input pointer/length pairs must be readable; `out_message` is NULL or a valid `UvpqBuf*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_release_verify(
    root_set: *const u8, root_set_len: usize,
    root_updates: *const u8, root_updates_len: usize,
    cert: *const u8, cert_len: usize,
    manifest: *const u8, manifest_len: usize,
    signature: *const u8, signature_len: usize,
    dir: *const u8, dir_len: usize,
    state_path: *const u8, state_path_len: usize,
    product: *const u8, product_len: usize,
    channel: *const u8, channel_len: usize,
    revocation: *const u8, revocation_len: usize,
    max_age_days: f64,
    now_ms: i64,
    out_message: *mut UvpqBuf,
) -> i32 {
    guard(|| {
        let updates = framed(unsafe { input(root_updates, root_updates_len) }?)?;
        let revocation_state = match unsafe { accepted_revocation(revocation, revocation_len) }? {
            Ok(st) => st,
            Err(m) => {
                if !out_message.is_null() {
                    give(out_message, m.into_bytes())?;
                }
                return Ok(uvpq::release::Exit::Usage.code());
            }
        };
        let dir = unsafe { input_str(dir, dir_len) }?;
        let state_path = unsafe { input_str(state_path, state_path_len) }?;
        let v = uvpq::release::verify_release(&uvpq::release::VerifyArgs {
            root_set: unsafe { input(root_set, root_set_len) }?,
            root_updates: &updates,
            cert: unsafe { input(cert, cert_len) }?,
            manifest: unsafe { input(manifest, manifest_len) }?,
            signature: unsafe { input(signature, signature_len) }?,
            dir: std::path::Path::new(dir),
            state_path: std::path::Path::new(state_path),
            product: unsafe { input_str(product, product_len) }?,
            channel: unsafe { input_str(channel, channel_len) }?,
            max_age_days: if max_age_days < 0.0 { None } else { Some(max_age_days) },
            // C ABI unchanged: the pinned root set's own k applies (min_quorum 1). Pin a k >= 2 set in production;
            // the CLI verifiers default to --min-quorum 2.
            min_quorum: None,
            now_ms: if now_ms > 0 { Some(now_ms) } else { None },
            revocation: &revocation_state,
        });
        if !out_message.is_null() {
            give(out_message, v.message.into_bytes())?;
        }
        Ok(v.exit.code())
    })
}

// ---- RFC 10073 composite export and category-5 verification (2026-12-08, R-06/R-07) ----

/// Generate an RFC 10073 id-MLDSA65-Ed25519-SHA512 key pair. Raw bytes, not UV-PQ objects:
/// `out_secret` = ML-DSA seed || Ed25519 seed (64 B), `out_public` = mldsaPK || edPK (1984 B).
///
/// # Safety
/// Output pointers must be valid `UvpqBuf*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_composite_generate(out_secret: *mut UvpqBuf, out_public: *mut UvpqBuf) -> i32 {
    guard(|| {
        let (sk, pk) = uvpq::composite::generate();
        give_pair(out_public, pk, out_secret, sk.to_vec())?;
        Ok(UVPQ_OK)
    })
}

/// RFC 10073 composite signature (3373 B) over `message` with application context `ctx`
/// (0..=255 bytes, may be empty). Hedged ML-DSA, verify-after-sign.
///
/// # Safety
/// Input pointer/length pairs must be readable; `out` must be a valid `UvpqBuf*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_composite_sign(
    secret: *const u8, secret_len: usize,
    ctx: *const u8, ctx_len: usize,
    message: *const u8, message_len: usize,
    out: *mut UvpqBuf,
) -> i32 {
    guard(|| {
        let s = uvpq::composite::sign(unsafe { input(secret, secret_len) }?, unsafe { input(message, message_len) }?, unsafe { input(ctx, ctx_len) }?).c()?;
        give(out, s)?;
        Ok(UVPQ_OK)
    })
}

/// 1 = valid RFC 10073 composite signature, 0 = invalid (any length, key or signature problem).
///
/// # Safety
/// Input pointer/length pairs must be readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_composite_verify(
    public: *const u8, public_len: usize,
    ctx: *const u8, ctx_len: usize,
    message: *const u8, message_len: usize,
    signature: *const u8, signature_len: usize,
) -> i32 {
    guard(|| {
        let ok = uvpq::composite::verify(
            unsafe { input(public, public_len) }?,
            unsafe { input(message, message_len) }?,
            unsafe { input(signature, signature_len) }?,
            unsafe { input(ctx, ctx_len) }?,
        );
        Ok(ok as i32)
    })
}

/// As `uvpq_verify`, under the category-5 policy (SPEC §3): signatures made with suites other than
/// 0x0102 / 0x0104 are refused with UVPQ_ERR_POLICY.
///
/// # Safety
/// Input pointer/length pairs must be readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_verify_cat5(
    public: *const u8, public_len: usize,
    context: *const u8, context_len: usize,
    message: *const u8, message_len: usize,
    signature: *const u8, signature_len: usize,
) -> i32 {
    guard(|| {
        let pk = public_obj(unsafe { input(public, public_len) }?).c()?;
        let ctx = utf8(unsafe { input(context, context_len) }?)?;
        let ok = objects::verify(&pk, ctx, unsafe { input(message, message_len) }?, unsafe { input(signature, signature_len) }?, &Policy::cat5()).c()?;
        Ok(ok as i32)
    })
}

/// As `uvpq_verify`, under the opt-in EU strict policy (`Policy::eu_strict()`, docs/EU_PROFILE.md): only
/// 0x0101, 0x0102 and 0x0104 are accepted; 0x0103 (SLH-DSA-128s) and 0x0105 are refused with UVPQ_ERR_POLICY.
///
/// # Safety
/// Input pointer/length pairs must be readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_verify_eu_strict(
    public: *const u8, public_len: usize,
    context: *const u8, context_len: usize,
    message: *const u8, message_len: usize,
    signature: *const u8, signature_len: usize,
) -> i32 {
    guard(|| {
        let pk = public_obj(unsafe { input(public, public_len) }?).c()?;
        let ctx = utf8(unsafe { input(context, context_len) }?)?;
        let ok = objects::verify(&pk, ctx, unsafe { input(message, message_len) }?, unsafe { input(signature, signature_len) }?, &Policy::eu_strict()).c()?;
        Ok(ok as i32)
    })
}

/// As `uvpq_verify`, under the CNSA 2.0 pure-PQ policy (SPEC §3.2): only suite 0x0105 (pure ML-DSA-87)
/// is accepted; hybrid signatures are refused with UVPQ_ERR_POLICY.
///
/// # Safety
/// Input pointer/length pairs must be readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_verify_cnsa2(
    public: *const u8, public_len: usize,
    context: *const u8, context_len: usize,
    message: *const u8, message_len: usize,
    signature: *const u8, signature_len: usize,
) -> i32 {
    guard(|| {
        let pk = public_obj(unsafe { input(public, public_len) }?).c()?;
        let ctx = utf8(unsafe { input(context, context_len) }?)?;
        let ok = objects::verify(&pk, ctx, unsafe { input(message, message_len) }?, unsafe { input(signature, signature_len) }?, &Policy::cnsa2()).c()?;
        Ok(ok as i32)
    })
}
