//! C ABI for provenance statements (SPEC §7.4) and hardware-wrapped secret keys (SPEC §8 method 3).
//! Same conventions as the rest of this crate: (pointer, length) inputs, `UvpqBuf` outputs, 0 = ok,
//! negative = error code, panics never cross the boundary.

use std::ffi::c_void;

use uvpq::keys::{protect_secret_key, HardwareWrap, Protector};
use uvpq::provenance::{link, sign_media, sign_tool_call, verify_media, verify_tool_call, MediaManifest, ToolCall};
use uvpq::suites::Policy;
use zeroize::Zeroizing;

use super::{give, guard, input, public_obj, secret_obj, unprotect, utf8, Code, UvpqBuf, UVPQ_ERR_NULL, UVPQ_OK};

/// Sign one AI-agent tool call. `prev64` = 64 bytes: `uvpq_provenance_link` of the previous signed
/// statement of the session, or 64 zero bytes for `seq` 0. Writes the signed statement to `out`.
///
/// # Safety
/// Input pointer/length pairs must be readable; `prev64` points to 64 bytes; `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_provenance_sign_tool_call(
    secret: *const u8, secret_len: usize,
    agent: *const u8, agent_len: usize,
    session: *const u8, session_len: usize,
    seq: u64,
    tool: *const u8, tool_len: usize,
    tool_input: *const u8, tool_input_len: usize,
    tool_output: *const u8, tool_output_len: usize,
    time_ms: u64,
    prev64: *const u8,
    out: *mut UvpqBuf,
) -> i32 {
    guard(|| {
        let sk = secret_obj(unsafe { input(secret, secret_len) }?).c()?;
        let prev: [u8; 64] = unsafe { input(prev64, 64) }?.try_into().unwrap();
        let t = ToolCall::new(
            utf8(unsafe { input(agent, agent_len) }?)?,
            utf8(unsafe { input(session, session_len) }?)?,
            seq,
            utf8(unsafe { input(tool, tool_len) }?)?,
            unsafe { input(tool_input, tool_input_len) }?,
            unsafe { input(tool_output, tool_output_len) }?,
            time_ms,
            prev,
        );
        give(out, sign_tool_call(&sk, &t).c()?)?;
        Ok(UVPQ_OK)
    })
}

/// Verify one signed tool-call statement against the exact tool input and output. 0 = valid.
///
/// # Safety
/// Input pointer/length pairs must be readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_provenance_verify_tool_call(
    public: *const u8, public_len: usize,
    signed: *const u8, signed_len: usize,
    tool_input: *const u8, tool_input_len: usize,
    tool_output: *const u8, tool_output_len: usize,
) -> i32 {
    guard(|| {
        let pk = public_obj(unsafe { input(public, public_len) }?).c()?;
        verify_tool_call(
            &pk,
            unsafe { input(signed, signed_len) }?,
            unsafe { input(tool_input, tool_input_len) }?,
            unsafe { input(tool_output, tool_output_len) }?,
            &Policy::default(),
        )
        .c()?;
        Ok(UVPQ_OK)
    })
}

/// SHA-512 link value of a signed statement (the next statement's `prev`). 64 bytes to `out`.
///
/// # Safety
/// Input pointer/length pairs must be readable; `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_provenance_link(signed: *const u8, signed_len: usize, out: *mut UvpqBuf) -> i32 {
    guard(|| {
        give(out, link(unsafe { input(signed, signed_len) }?).to_vec())?;
        Ok(UVPQ_OK)
    })
}

/// Sign a media / site manifest over `content`. Writes the signed manifest to `out`.
///
/// # Safety
/// Input pointer/length pairs must be readable; `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_provenance_sign_media(
    secret: *const u8, secret_len: usize,
    media_type: *const u8, media_type_len: usize,
    content: *const u8, content_len: usize,
    publisher: *const u8, publisher_len: usize,
    issued_ms: u64,
    assertions: *const u8, assertions_len: usize,
    out: *mut UvpqBuf,
) -> i32 {
    guard(|| {
        let sk = secret_obj(unsafe { input(secret, secret_len) }?).c()?;
        let m = MediaManifest::new(
            utf8(unsafe { input(media_type, media_type_len) }?)?,
            unsafe { input(content, content_len) }?,
            utf8(unsafe { input(publisher, publisher_len) }?)?,
            issued_ms,
            unsafe { input(assertions, assertions_len) }?,
        );
        give(out, sign_media(&sk, &m).c()?)?;
        Ok(UVPQ_OK)
    })
}

/// Verify a signed media / site manifest against the content as received. 0 = valid.
///
/// # Safety
/// Input pointer/length pairs must be readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_provenance_verify_media(
    public: *const u8, public_len: usize,
    signed: *const u8, signed_len: usize,
    content: *const u8, content_len: usize,
) -> i32 {
    guard(|| {
        let pk = public_obj(unsafe { input(public, public_len) }?).c()?;
        verify_media(&pk, unsafe { input(signed, signed_len) }?, unsafe { input(content, content_len) }?, &Policy::default()).c()?;
        Ok(UVPQ_OK)
    })
}

// ---- hardware wrap (method 3) -----------------------------------------------------------------

/// Maximum wrapped-DEK size the host may write.
pub const UVPQ_HW_WRAPPED_MAX: usize = 4096;

/// Host callbacks for a hardware-held wrapping key (Android Keystore/StrongBox via JNI, Secure Enclave via
/// Swift). Both return 0 on success and any non-zero value on failure; the library then fails closed.
/// `wrap` writes at most `out_cap` bytes to `out` and the length to `out_len`; `unwrap` writes 32 bytes.
#[repr(C)]
pub struct UvpqHwCallbacks {
    pub ctx: *mut c_void,
    pub platform: u8,
    pub alias: *const u8,
    pub alias_len: usize,
    pub wrap: Option<unsafe extern "C" fn(ctx: *mut c_void, dek32: *const u8, aad: *const u8, aad_len: usize, out: *mut u8, out_cap: usize, out_len: *mut usize) -> i32>,
    pub unwrap: Option<unsafe extern "C" fn(ctx: *mut c_void, wrapped: *const u8, wrapped_len: usize, aad: *const u8, aad_len: usize, dek_out32: *mut u8) -> i32>,
}

struct HostHw<'a> {
    cb: &'a UvpqHwCallbacks,
    alias: &'a str,
}

impl HardwareWrap for HostHw<'_> {
    fn platform(&self) -> u8 {
        self.cb.platform
    }
    fn alias(&self) -> &str {
        self.alias
    }
    fn wrap(&self, dek: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, &'static str> {
        let f = self.cb.wrap.ok_or("no wrap callback")?;
        let mut buf = vec![0u8; UVPQ_HW_WRAPPED_MAX];
        let mut n: usize = 0;
        // SAFETY: the host promised a valid callback; all pointers are to live buffers of the stated sizes.
        let rc = unsafe { f(self.cb.ctx, dek.as_ptr(), aad.as_ptr(), aad.len(), buf.as_mut_ptr(), buf.len(), &mut n) };
        if rc != 0 || n == 0 || n > UVPQ_HW_WRAPPED_MAX {
            return Err("hardware wrap refused");
        }
        buf.truncate(n);
        Ok(buf)
    }
    fn unwrap(&self, wrapped: &[u8], aad: &[u8]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        let f = self.cb.unwrap.ok_or("no unwrap callback")?;
        let mut dek = Zeroizing::new([0u8; 32]);
        // SAFETY: as above; `dek` is 32 writable bytes.
        let rc = unsafe { f(self.cb.ctx, wrapped.as_ptr(), wrapped.len(), aad.as_ptr(), aad.len(), dek.as_mut_ptr()) };
        if rc != 0 {
            return Err("hardware unwrap refused");
        }
        Ok(dek)
    }
}

unsafe fn host<'a>(cb: *const UvpqHwCallbacks) -> Result<HostHw<'a>, i32> {
    if cb.is_null() {
        return Err(UVPQ_ERR_NULL);
    }
    // SAFETY: non-null, caller keeps it alive for the call.
    let cb: &'a UvpqHwCallbacks = unsafe { &*cb };
    let alias = utf8(unsafe { input(cb.alias, cb.alias_len) }?)?;
    Ok(HostHw { cb, alias })
}

/// Protect a secret key object under a DEK wrapped by host hardware (SPEC §8 method 3).
///
/// # Safety
/// Input pointer/length pairs must be readable; `cb` valid for the call; `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_protect_hw(
    secret: *const u8, secret_len: usize,
    cb: *const UvpqHwCallbacks,
    label: *const u8, label_len: usize,
    out: *mut UvpqBuf,
) -> i32 {
    guard(|| {
        let sk = secret_obj(unsafe { input(secret, secret_len) }?).c()?;
        let hw = unsafe { host(cb) }?;
        let label = utf8(unsafe { input(label, label_len) }?)?;
        give(out, protect_secret_key(&sk, &Protector::Hardware(&hw), label).c()?)?;
        Ok(UVPQ_OK)
    })
}

/// Recover a secret key object protected with `uvpq_protect_hw`. Fails closed on any host error.
///
/// # Safety
/// Input pointer/length pairs must be readable; `cb` valid for the call; `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_unprotect_hw(blob: *const u8, blob_len: usize, cb: *const UvpqHwCallbacks, out: *mut UvpqBuf) -> i32 {
    guard(|| {
        let b = unsafe { input(blob, blob_len) }?;
        let hw = unsafe { host(cb) }?;
        unprotect(b, &Protector::Hardware(&hw), out)
    })
}

// ---- batch verify -----------------------------------------------------------------------------

/// Verify one (context, message) against many signers (`uvpq::objects::verify_many`). `publics` and `signatures`
/// are framed lists (u32 big-endian length || object) of equal length, at most 1024 entries. Writes one byte per
/// item to `out` (1 = valid, 0 = not valid; a malformed signature or public key is 0). Returns UVPQ_OK, or an error
/// for a reserved context, unequal list lengths or bad framing.
///
/// # Safety
/// Input pointer/length pairs must be readable; `out` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_verify_many(
    context: *const u8, context_len: usize,
    message: *const u8, message_len: usize,
    publics: *const u8, publics_len: usize,
    signatures: *const u8, signatures_len: usize,
    out: *mut UvpqBuf,
) -> i32 {
    guard(|| {
        let ctx = utf8(unsafe { input(context, context_len) }?)?;
        let msg = unsafe { input(message, message_len) }?;
        let pks = super::framed(unsafe { input(publics, publics_len) }?)?;
        let sigs = super::framed(unsafe { input(signatures, signatures_len) }?)?;
        if pks.len() != sigs.len() {
            return Err(super::err_code(&uvpq::Error::Decode("publics and signatures differ in length")));
        }
        let decoded: Vec<Option<uvpq::objects::PublicKey>> = pks.iter().map(|b| public_obj(b).ok()).collect();
        let mut result = vec![0u8; pks.len()];
        let mut items = Vec::new();
        let mut index = Vec::new();
        for (i, (pk, sig)) in decoded.iter().zip(&sigs).enumerate() {
            if let Some(pk) = pk {
                items.push((pk, *sig));
                index.push(i);
            }
        }
        let ok = uvpq::objects::verify_many(ctx, msg, &items, &Policy::default()).c()?;
        for (i, v) in index.into_iter().zip(ok) {
            result[i] = v as u8;
        }
        give(out, result)?;
        Ok(UVPQ_OK)
    })
}
