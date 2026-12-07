//! WebAssembly glue (wasm32-unknown-unknown): memory allocation for the JS host and the
//! randomness hook. The host must import `env.uvpq_host_random(ptr, len) -> i32` backed by
//! `crypto.getRandomValues` (browsers, Node >= 19, Deno, Workers); a non-zero return or a
//! missing import makes every operation that needs randomness fail closed.

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn uvpq_host_random(ptr: *mut u8, len: usize) -> i32;
}

/// getrandom "custom" backend hook (getrandom >= 0.3 contract).
///
/// # Safety
/// Called by getrandom with a valid writable buffer.
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(dest: *mut u8, len: usize) -> Result<(), getrandom::Error> {
    // crypto.getRandomValues is limited to 65536 bytes per call
    let mut off = 0;
    while off < len {
        let n = (len - off).min(65536);
        // SAFETY: dest..dest+len is writable per getrandom's contract.
        if unsafe { uvpq_host_random(dest.add(off), n) } != 0 {
            return Err(getrandom::Error::UNSUPPORTED);
        }
        off += n;
    }
    Ok(())
}

/// Allocate `len` bytes for the host to write inputs / UvpqBuf structs into.
#[unsafe(no_mangle)]
pub extern "C" fn uvpq_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// Zeroize and free memory from `uvpq_alloc`.
///
/// # Safety
/// `p`/`len` must come from one `uvpq_alloc(len)` call and not be freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uvpq_dealloc(p: *mut u8, len: usize) {
    if p.is_null() {
        return;
    }
    // SAFETY: per contract, allocated by uvpq_alloc with capacity len.max(1).
    unsafe {
        std::ptr::write_bytes(p, 0, len);
        drop(Vec::from_raw_parts(p, 0, len.max(1)));
    }
}
