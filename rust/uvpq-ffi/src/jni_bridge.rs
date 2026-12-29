//! JNI entry points for `com.unitedvaluta.pq.UvPqNative` (feature `jni`), used from Kotlin/Java
//! on Android and the JVM. Each call forwards to the C ABI in this crate; errors are thrown as
//! `com.unitedvaluta.pq.UvPqException` whose message is the negative status code.

use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jbyteArray, jint};
use jni::JNIEnv;
use zeroize::Zeroize;

use crate::*;

const EXC: &str = "com/unitedvaluta/pq/UvPqException";

fn bytes(env: &mut JNIEnv<'_>, a: &JByteArray<'_>) -> Result<Vec<u8>, i32> {
    if a.is_null() {
        return Ok(Vec::new());
    }
    env.convert_byte_array(a).map_err(|_| UVPQ_ERR_NULL)
}

fn string(env: &mut JNIEnv<'_>, s: &JString<'_>) -> Result<Vec<u8>, i32> {
    if s.is_null() {
        return Ok(Vec::new());
    }
    let js = env.get_string(s).map_err(|_| UVPQ_ERR_NULL)?;
    Ok(String::from(js).into_bytes())
}

fn out_call(f: impl FnOnce(*mut UvpqBuf) -> i32) -> Result<Vec<u8>, i32> {
    let mut b = UvpqBuf { ptr: std::ptr::null_mut(), len: 0 };
    let r = f(&mut b);
    let v = if r == UVPQ_OK && !b.ptr.is_null() {
        // SAFETY: b was filled by this crate's `give`.
        unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec()
    } else {
        Vec::new()
    };
    // SAFETY: b is either empty or owned by this crate.
    unsafe { uvpq_buf_free(&mut b) };
    if r != UVPQ_OK { Err(r) } else { Ok(v) }
}

/// Throw the UV-PQ exception unless one is already pending (pre-audit B-L3, 2026-12-29). A failed array or string
/// conversion can leave a Java exception (e.g. NullPointerException, OutOfMemoryError) pending; calling ThrowNew on
/// top of it is not allowed by the JNI spec. The pending exception then reaches the caller instead, which still fails
/// the call. If the check itself fails, nothing more is thrown.
fn throw(env: &mut JNIEnv<'_>, code: i32) {
    if env.exception_check().unwrap_or(true) {
        return;
    }
    let _ = env.throw_new(EXC, code.to_string());
}

fn finish(env: &mut JNIEnv<'_>, r: Result<Vec<u8>, i32>) -> jbyteArray {
    match r {
        Ok(mut v) => {
            let out = env.byte_array_from_slice(&v).map(|a| a.into_raw()).unwrap_or(std::ptr::null_mut());
            v.zeroize();
            out
        }
        Err(code) => {
            throw(env, code);
            std::ptr::null_mut()
        }
    }
}

fn p(v: &[u8]) -> *const u8 {
    if v.is_empty() { std::ptr::null() } else { v.as_ptr() }
}

macro_rules! wipe {
    ($($v:ident),*) => { $( $v.zeroize(); )* };
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_kemGenerate<'l>(mut env: JNIEnv<'l>, _c: JClass<'l>) -> jbyteArray {
    let mut public = UvpqBuf { ptr: std::ptr::null_mut(), len: 0 };
    let r = out_call(|s| unsafe { uvpq_kem_generate(s, &mut public) });
    unsafe { uvpq_buf_free(&mut public) };
    finish(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_kemGenerateSuite<'l>(mut env: JNIEnv<'l>, _c: JClass<'l>, suite: jint) -> jbyteArray {
    let mut public = UvpqBuf { ptr: std::ptr::null_mut(), len: 0 };
    let r = out_call(|s| unsafe { uvpq_kem_generate_suite(suite as u16, s, &mut public) });
    unsafe { uvpq_buf_free(&mut public) };
    finish(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_sigGenerate<'l>(mut env: JNIEnv<'l>, _c: JClass<'l>, suite: jint) -> jbyteArray {
    let mut public = UvpqBuf { ptr: std::ptr::null_mut(), len: 0 };
    let r = out_call(|s| unsafe { uvpq_sig_generate(suite as u16, s, &mut public) });
    unsafe { uvpq_buf_free(&mut public) };
    finish(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_publicKey<'l>(mut env: JNIEnv<'l>, _c: JClass<'l>, secret: JByteArray<'l>) -> jbyteArray {
    let r = (|| {
        let mut s = bytes(&mut env, &secret)?;
        let r = out_call(|o| unsafe { uvpq_public_key(p(&s), s.len(), o) });
        wipe!(s);
        r
    })();
    finish(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_keyId<'l>(mut env: JNIEnv<'l>, _c: JClass<'l>, public: JByteArray<'l>) -> jbyteArray {
    let r = (|| {
        let k = bytes(&mut env, &public)?;
        let mut out = [0u8; 16];
        let st = unsafe { uvpq_key_id(p(&k), k.len(), out.as_mut_ptr()) };
        if st != UVPQ_OK { Err(st) } else { Ok(out.to_vec()) }
    })();
    finish(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_seal<'l>(
    mut env: JNIEnv<'l>, _c: JClass<'l>, pt: JByteArray<'l>, ctx: JString<'l>, recipients: JByteArray<'l>, signer: JByteArray<'l>,
) -> jbyteArray {
    let r = (|| {
        let mut m = bytes(&mut env, &pt)?;
        let c = string(&mut env, &ctx)?;
        let rc = bytes(&mut env, &recipients)?;
        let mut s = bytes(&mut env, &signer)?;
        let r = out_call(|o| unsafe { uvpq_seal(p(&m), m.len(), p(&c), c.len(), p(&rc), rc.len(), p(&s), s.len(), o) });
        wipe!(m, s);
        r
    })();
    finish(&mut env, r)
}

/// Returns signerKid(16, zeros if unsigned) || plaintext.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_open<'l>(
    mut env: JNIEnv<'l>, _c: JClass<'l>, envelope: JByteArray<'l>, ctx: JString<'l>, keys: JByteArray<'l>, signers: JByteArray<'l>, flags: jint,
) -> jbyteArray {
    let r = (|| {
        let e = bytes(&mut env, &envelope)?;
        let c = string(&mut env, &ctx)?;
        let mut k = bytes(&mut env, &keys)?;
        let s = bytes(&mut env, &signers)?;
        let mut kid = [0u8; 16];
        let r = out_call(|o| unsafe {
            uvpq_open(p(&e), e.len(), p(&c), c.len(), p(&k), k.len(), p(&s), s.len(), flags, o, kid.as_mut_ptr())
        });
        wipe!(k);
        r.map(|mut pt| {
            let mut v = kid.to_vec();
            v.extend_from_slice(&pt);
            pt.zeroize();
            v
        })
    })();
    finish(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_rewrap<'l>(
    mut env: JNIEnv<'l>, _c: JClass<'l>, envelope: JByteArray<'l>, keys: JByteArray<'l>, add: JByteArray<'l>, remove: JByteArray<'l>,
) -> jbyteArray {
    let r = (|| {
        let e = bytes(&mut env, &envelope)?;
        let mut k = bytes(&mut env, &keys)?;
        let a = bytes(&mut env, &add)?;
        let rm = bytes(&mut env, &remove)?;
        let r = out_call(|o| unsafe { uvpq_rewrap(p(&e), e.len(), p(&k), k.len(), p(&a), a.len(), p(&rm), rm.len(), o) });
        wipe!(k);
        r
    })();
    finish(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_sign<'l>(
    mut env: JNIEnv<'l>, _c: JClass<'l>, secret: JByteArray<'l>, ctx: JString<'l>, msg: JByteArray<'l>,
) -> jbyteArray {
    let r = (|| {
        let mut s = bytes(&mut env, &secret)?;
        let c = string(&mut env, &ctx)?;
        let m = bytes(&mut env, &msg)?;
        let r = out_call(|o| unsafe { uvpq_sign(p(&s), s.len(), p(&c), c.len(), p(&m), m.len(), o) });
        wipe!(s);
        r
    })();
    finish(&mut env, r)
}

/// 1 valid, 0 invalid; malformed input throws.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_verify<'l>(
    mut env: JNIEnv<'l>, _c: JClass<'l>, public: JByteArray<'l>, ctx: JString<'l>, msg: JByteArray<'l>, sig: JByteArray<'l>,
) -> jint {
    let r = (|| {
        let k = bytes(&mut env, &public)?;
        let c = string(&mut env, &ctx)?;
        let m = bytes(&mut env, &msg)?;
        let s = bytes(&mut env, &sig)?;
        let r = unsafe { uvpq_verify(p(&k), k.len(), p(&c), c.len(), p(&m), m.len(), p(&s), s.len()) };
        if r < 0 { Err(r) } else { Ok(r) }
    })();
    match r {
        Ok(v) => v,
        Err(code) => {
            throw(&mut env, code);
            0
        }
    }
}

/// Verify under the opt-in EU strict policy (uvpq_verify_eu_strict): 1 valid, 0 invalid; a suite the policy refuses
/// (0x0103, 0x0105) or malformed input throws.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_verifyEuStrict<'l>(
    mut env: JNIEnv<'l>, _c: JClass<'l>, public: JByteArray<'l>, ctx: JString<'l>, msg: JByteArray<'l>, sig: JByteArray<'l>,
) -> jint {
    let r = (|| {
        let k = bytes(&mut env, &public)?;
        let c = string(&mut env, &ctx)?;
        let m = bytes(&mut env, &msg)?;
        let s = bytes(&mut env, &sig)?;
        let r = unsafe { uvpq_verify_eu_strict(p(&k), k.len(), p(&c), c.len(), p(&m), m.len(), p(&s), s.len()) };
        if r < 0 { Err(r) } else { Ok(r) }
    })();
    match r {
        Ok(v) => v,
        Err(code) => {
            throw(&mut env, code);
            0
        }
    }
}

/// HSS verify (feature `lms`): 1 valid, 0 invalid; malformed or unsupported input throws.
#[cfg(feature = "lms")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_lmsVerifyHss<'l>(
    mut env: JNIEnv<'l>, _c: JClass<'l>, public: JByteArray<'l>, msg: JByteArray<'l>, sig: JByteArray<'l>,
) -> jint {
    let r = (|| {
        let k = bytes(&mut env, &public)?;
        let m = bytes(&mut env, &msg)?;
        let s = bytes(&mut env, &sig)?;
        let r = unsafe { uvpq_lms_verify_hss(p(&k), k.len(), p(&m), m.len(), p(&s), s.len()) };
        if r < 0 { Err(r) } else { Ok(r) }
    })();
    match r {
        Ok(v) => v,
        Err(code) => {
            throw(&mut env, code);
            0
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_protectKek<'l>(
    mut env: JNIEnv<'l>, _c: JClass<'l>, secret: JByteArray<'l>, kek: JByteArray<'l>, label: JString<'l>,
) -> jbyteArray {
    let r = (|| {
        let mut s = bytes(&mut env, &secret)?;
        let mut k = bytes(&mut env, &kek)?;
        let l = string(&mut env, &label)?;
        let r = if k.len() != 32 { Err(-13) } else { out_call(|o| unsafe { uvpq_protect_kek(p(&s), s.len(), k.as_ptr(), p(&l), l.len(), o) }) };
        wipe!(s, k);
        r
    })();
    finish(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_unprotectKek<'l>(
    mut env: JNIEnv<'l>, _c: JClass<'l>, blob: JByteArray<'l>, kek: JByteArray<'l>,
) -> jbyteArray {
    let r = (|| {
        let b = bytes(&mut env, &blob)?;
        let mut k = bytes(&mut env, &kek)?;
        let r = if k.len() != 32 { Err(-13) } else { out_call(|o| unsafe { uvpq_unprotect_kek(p(&b), b.len(), k.as_ptr(), o) }) };
        wipe!(k);
        r
    })();
    finish(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_protectPassphrase<'l>(
    mut env: JNIEnv<'l>, _c: JClass<'l>, secret: JByteArray<'l>, pass: JString<'l>, mem: jint, passes: jint, par: jint, label: JString<'l>,
) -> jbyteArray {
    let r = (|| {
        let mut s = bytes(&mut env, &secret)?;
        let mut pw = string(&mut env, &pass)?;
        let l = string(&mut env, &label)?;
        let r = out_call(|o| unsafe {
            uvpq_protect_passphrase(p(&s), s.len(), p(&pw), pw.len(), mem as u32, passes as u32, par as u32, p(&l), l.len(), o)
        });
        wipe!(s, pw);
        r
    })();
    finish(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_unprotectPassphrase<'l>(
    mut env: JNIEnv<'l>, _c: JClass<'l>, blob: JByteArray<'l>, pass: JString<'l>,
) -> jbyteArray {
    let r = (|| {
        let b = bytes(&mut env, &blob)?;
        let mut pw = string(&mut env, &pass)?;
        let r = out_call(|o| unsafe { uvpq_unprotect_passphrase(p(&b), b.len(), p(&pw), pw.len(), o) });
        wipe!(pw);
        r
    })();
    finish(&mut env, r)
}

// ---- Raw KEM (RAW keys: 32-byte seed + raw public key; see include/uvpq.h) ----

/// Returns seed(32) || raw public key.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_kemGenerateRaw<'l>(mut env: JNIEnv<'l>, _c: JClass<'l>, suite: jint) -> jbyteArray {
    let mut sb = UvpqBuf { ptr: std::ptr::null_mut(), len: 0 };
    let mut pb = UvpqBuf { ptr: std::ptr::null_mut(), len: 0 };
    let st = unsafe { uvpq_kem_generate_raw(suite as u16, &mut sb, &mut pb) };
    let r = if st == UVPQ_OK && !sb.ptr.is_null() && !pb.ptr.is_null() {
        // SAFETY: both buffers were filled by this crate's `give`.
        let (seed, pk) = unsafe { (std::slice::from_raw_parts(sb.ptr, sb.len), std::slice::from_raw_parts(pb.ptr, pb.len)) };
        let mut out = Vec::with_capacity(seed.len() + pk.len());
        out.extend_from_slice(seed);
        out.extend_from_slice(pk);
        Ok(out)
    } else if st != UVPQ_OK {
        Err(st)
    } else {
        Err(UVPQ_ERR_NULL)
    };
    // SAFETY: owned by this crate (or empty); uvpq_buf_free zeroizes.
    unsafe {
        uvpq_buf_free(&mut sb);
        uvpq_buf_free(&mut pb);
    }
    finish(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_kemPublicFromSeed<'l>(mut env: JNIEnv<'l>, _c: JClass<'l>, suite: jint, seed: JByteArray<'l>) -> jbyteArray {
    let r = (|| {
        let mut s = bytes(&mut env, &seed)?;
        let r = out_call(|o| unsafe { uvpq_kem_generate_derand(suite as u16, p(&s), s.len(), o) });
        wipe!(s);
        r
    })();
    finish(&mut env, r)
}

/// Returns sharedSecret(32) || ciphertext.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_kemEncapsulate<'l>(mut env: JNIEnv<'l>, _c: JClass<'l>, suite: jint, public: JByteArray<'l>) -> jbyteArray {
    let r = (|| {
        let k = bytes(&mut env, &public)?;
        let mut ss = [0u8; 32];
        let ct = out_call(|o| unsafe { uvpq_kem_encapsulate(suite as u16, p(&k), k.len(), o, ss.as_mut_ptr()) });
        let r = ct.map(|ct| {
            let mut out = Vec::with_capacity(32 + ct.len());
            out.extend_from_slice(&ss);
            out.extend_from_slice(&ct);
            out
        });
        wipe!(ss);
        r
    })();
    finish(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_kemDecapsulate<'l>(
    mut env: JNIEnv<'l>,
    _c: JClass<'l>,
    suite: jint,
    seed: JByteArray<'l>,
    ciphertext: JByteArray<'l>,
) -> jbyteArray {
    let r = (|| {
        let mut s = bytes(&mut env, &seed)?;
        let c = bytes(&mut env, &ciphertext)?;
        let mut ss = [0u8; 32];
        let st = unsafe { uvpq_kem_decapsulate(suite as u16, p(&s), s.len(), p(&c), c.len(), ss.as_mut_ptr()) };
        let r = if st != UVPQ_OK { Err(st) } else { Ok(ss.to_vec()) };
        wipe!(s, ss);
        r
    })();
    finish(&mut env, r)
}

// ---- hardware-wrapped secret keys (SPEC §8 method 3) via a JVM callback ---------------------------------
// The host's `com.unitedvaluta.pq.UvPqHwCallback` (Android Keystore / StrongBox) is called synchronously on the
// calling thread through JNIEnv. Any Java exception, null return or wrong size fails closed (UVPQ_ERR_KEY).

struct JniHw<'a, 'l> {
    env: std::cell::RefCell<&'a mut JNIEnv<'l>>,
    cb: &'a jni::objects::JObject<'l>,
    platform: u8,
    alias: String,
}

impl JniHw<'_, '_> {
    fn call(&self, method: &str, a: &[u8], b: &[u8]) -> Result<Vec<u8>, &'static str> {
        use jni::objects::JValue;
        let mut env = self.env.borrow_mut();
        let ja = env.byte_array_from_slice(a).map_err(|_| "jni")?;
        let jb = env.byte_array_from_slice(b).map_err(|_| "jni")?;
        let r = env.call_method(self.cb, method, "([B[B)[B", &[JValue::Object(&ja), JValue::Object(&jb)]);
        if env.exception_check().unwrap_or(true) {
            let _ = env.exception_clear();
        }
        // Wipe the JVM copy of the first argument (the DEK for wrap); best effort, the GC may have copied it.
        let _ = env.set_byte_array_region(&ja, 0, &vec![0i8; a.len()]);
        let obj = r.and_then(|v| v.l()).map_err(|_| "hardware callback failed")?;
        if obj.is_null() {
            return Err("hardware callback returned null");
        }
        let arr = JByteArray::from(obj);
        let out = env.convert_byte_array(&arr).map_err(|_| "jni")?;
        let _ = env.set_byte_array_region(&arr, 0, &vec![0i8; out.len()]);
        let _ = env.delete_local_ref(arr);
        let _ = env.delete_local_ref(ja);
        let _ = env.delete_local_ref(jb);
        Ok(out)
    }
}

impl uvpq::keys::HardwareWrap for JniHw<'_, '_> {
    fn platform(&self) -> u8 {
        self.platform
    }
    fn alias(&self) -> &str {
        &self.alias
    }
    fn wrap(&self, dek: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, &'static str> {
        let w = self.call("wrap", dek, aad)?;
        if w.is_empty() || w.len() > crate::ext::UVPQ_HW_WRAPPED_MAX {
            return Err("hardware wrap size");
        }
        Ok(w)
    }
    fn unwrap(&self, wrapped: &[u8], aad: &[u8]) -> Result<zeroize::Zeroizing<[u8; 32]>, &'static str> {
        let mut v = self.call("unwrap", wrapped, aad)?;
        let r = if v.len() == 32 {
            let mut k = zeroize::Zeroizing::new([0u8; 32]);
            k.copy_from_slice(&v);
            Ok(k)
        } else {
            Err("hardware unwrap size")
        };
        v.zeroize();
        r
    }
}

fn hw_params(env: &mut JNIEnv<'_>, platform: jint, alias: &JString<'_>) -> Result<(u8, String), i32> {
    let platform = u8::try_from(platform).map_err(|_| err_code(&Error::Key("platform out of range")))?;
    let alias = String::from_utf8(string(env, alias)?).map_err(|_| UVPQ_ERR_NULL)?;
    Ok((platform, alias))
}

fn caught(f: impl FnOnce() -> Result<Vec<u8>, i32>) -> Result<Vec<u8>, i32> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(Err(UVPQ_ERR_PANIC))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_protectHw<'l>(
    mut env: JNIEnv<'l>, _c: JClass<'l>, secret: JByteArray<'l>, label: JString<'l>, platform: jint, alias: JString<'l>,
    cb: jni::objects::JObject<'l>,
) -> jbyteArray {
    let r = caught(|| {
        if cb.is_null() {
            return Err(UVPQ_ERR_NULL);
        }
        let mut s = bytes(&mut env, &secret)?;
        let l = String::from_utf8(string(&mut env, &label)?).map_err(|_| UVPQ_ERR_NULL)?;
        let (platform, alias) = hw_params(&mut env, platform, &alias)?;
        let sk = secret_obj(&s).map_err(|e| err_code(&e));
        s.zeroize();
        let sk = sk?;
        let hw = JniHw { env: std::cell::RefCell::new(&mut env), cb: &cb, platform, alias };
        uvpq::keys::protect_secret_key(&sk, &uvpq::keys::Protector::Hardware(&hw), &l).map_err(|e| err_code(&e))
    });
    finish(&mut env, r)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_unprotectHw<'l>(
    mut env: JNIEnv<'l>, _c: JClass<'l>, blob: JByteArray<'l>, platform: jint, alias: JString<'l>, cb: jni::objects::JObject<'l>,
) -> jbyteArray {
    let r = caught(|| {
        if cb.is_null() {
            return Err(UVPQ_ERR_NULL);
        }
        let b = bytes(&mut env, &blob)?;
        let (platform, alias) = hw_params(&mut env, platform, &alias)?;
        let hw = JniHw { env: std::cell::RefCell::new(&mut env), cb: &cb, platform, alias };
        let (sk, _label) = uvpq::keys::unprotect_secret_key_any(&b, &uvpq::keys::Protector::Hardware(&hw), &uvpq::suites::Policy::default())
            .map_err(|e| err_code(&e))?;
        Ok(uvpq::objects::encode_secret_key(&sk).to_vec())
    });
    finish(&mut env, r)
}

/// `UvPq.verifyMany`: framed lists in, one byte per item out (see `uvpq_verify_many`).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_unitedvaluta_pq_UvPqNative_verifyMany<'l>(
    mut env: JNIEnv<'l>, _c: JClass<'l>, ctx: JString<'l>, msg: JByteArray<'l>, publics: JByteArray<'l>, sigs: JByteArray<'l>,
) -> jbyteArray {
    let r = (|| {
        let c = string(&mut env, &ctx)?;
        let m = bytes(&mut env, &msg)?;
        let pk = bytes(&mut env, &publics)?;
        let sg = bytes(&mut env, &sigs)?;
        out_call(|o| unsafe { crate::ext::uvpq_verify_many(p(&c), c.len(), p(&m), m.len(), p(&pk), pk.len(), p(&sg), sg.len(), o) })
    })();
    finish(&mut env, r)
}
