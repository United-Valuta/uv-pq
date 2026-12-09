//! UV-PQ v1 wire encoding (SPEC.md §2): big-endian, length-prefixed, strict.

use crate::Error;

/// Hard ceiling for one length-prefixed field (64 MiB).
pub const MAX_FIELD: usize = 64 * 1024 * 1024;

#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn u8(mut self, v: u8) -> Self {
        self.buf.push(v);
        self
    }
    pub fn u16(mut self, v: u16) -> Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u32(mut self, v: u32) -> Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u64(mut self, v: u64) -> Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn raw(mut self, b: &[u8]) -> Self {
        self.buf.extend_from_slice(b);
        self
    }
    /// u32 length || bytes
    pub fn bytes(self, b: &[u8]) -> Result<Self, Error> {
        if b.len() > MAX_FIELD {
            return Err(Error::Encode("field too large"));
        }
        Ok(self.u32(b.len() as u32).raw(b))
    }
    /// u8 length || bytes
    pub fn short(self, b: &[u8]) -> Result<Self, Error> {
        if b.len() > 255 {
            return Err(Error::Encode("short field > 255"));
        }
        Ok(self.u8(b.len() as u8).raw(b))
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
    pub fn done(self) -> Vec<u8> {
        self.buf
    }
}

pub struct Reader<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, off: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.off.checked_add(n).ok_or(Error::Decode("truncated"))?;
        if end > self.buf.len() {
            return Err(Error::Decode("truncated"));
        }
        let s = &self.buf[self.off..end];
        self.off = end;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn raw(&mut self, n: usize) -> Result<&'a [u8], Error> {
        self.take(n)
    }
    pub fn bytes_max(&mut self, max: usize) -> Result<&'a [u8], Error> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(Error::Decode("field too large"));
        }
        self.take(n)
    }
    pub fn bytes(&mut self) -> Result<&'a [u8], Error> {
        self.bytes_max(MAX_FIELD)
    }
    pub fn short(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    pub fn offset(&self) -> usize {
        self.off
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.off
    }
    pub fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.off..];
        self.off = self.buf.len();
        s
    }
    pub fn end(&self) -> Result<(), Error> {
        if self.off != self.buf.len() {
            return Err(Error::Decode("trailing bytes"));
        }
        Ok(())
    }
}

/// Kani proofs (formal/KANI.md). Compiled only under `cargo kani`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// The strict decoder never panics and never reads past its input: on any input of up to 12 bytes, any
    /// sequence of four reads either succeeds within bounds or returns an error, and `end()` is exact.
    #[kani::proof]
    #[kani::unwind(14)]
    fn reader_is_panic_free_and_bounded() {
        let len: usize = kani::any();
        kani::assume(len <= 12);
        let buf: [u8; 12] = kani::any();
        let mut r = Reader::new(&buf[..len]);
        let mut consumed = 0usize;
        for _ in 0..4 {
            let before = r.remaining();
            let op: u8 = kani::any();
            let _ = match op % 6 {
                0 => r.u8().is_ok(),
                1 => r.u16().is_ok(),
                2 => r.u32().is_ok(),
                3 => r.short().is_ok(),
                4 => r.bytes_max(8).is_ok(),
                _ => r.raw(kani::any::<u8>() as usize % 16).is_ok(),
            };
            assert!(r.remaining() <= before);
            consumed += before - r.remaining();
        }
        assert_eq!(consumed + r.remaining(), len);
        assert_eq!(r.end().is_ok(), r.remaining() == 0);
    }
}
