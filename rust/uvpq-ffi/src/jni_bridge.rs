//! JNI entry points for `com.unitedvaluta.pq.UvPqNative` (feature `jni`), used from Kotlin/Java
//! on Android and the JVM. Each call forwards to the C ABI in this crate; errors are thrown as
//! `com.unitedvaluta.pq.UvPqException` whose message is the negative status code.

use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jbyteArray, jint, JNI_TRUE};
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

fn finish(env: &mut JNIEnv<'_>, r: Result<Vec<u8>, i32>) -> jbyteArray {
    match r {
        Ok(mut v) => {
            let out = env.byte_array_from_slice(&v).map(|a| a.into_raw()).unwrap_or(std::ptr::null_mut());
            v.zeroize();
            out
        }
        Err(code) => {
            let _ = env.throw_new(EXC, code.to_string());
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
    mut env: JNIEnv<'l>, _c: JClass<'l>, envelope: JByteArray<'l>, ctx: JString<'l>, keys: JByteArray<'l>, signers: JByteArray<'l>, require: jboolean,
) -> jbyteArray {
    let r = (|| {
        let e = bytes(&mut env, &envelope)?;
        let c = string(&mut env, &ctx)?;
        let mut k = bytes(&mut env, &keys)?;
        let s = bytes(&mut env, &signers)?;
        let mut kid = [0u8; 16];
        let r = out_call(|o| unsafe {
            uvpq_open(p(&e), e.len(), p(&c), c.len(), p(&k), k.len(), p(&s), s.len(), (require == JNI_TRUE) as i32, o, kid.as_mut_ptr())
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
            let _ = env.throw_new(EXC, code.to_string());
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
