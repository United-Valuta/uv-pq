//! uvpq::open_stream (SPEC §6.2, streaming open of v2 unsigned envelopes) on arbitrary bytes with every v1 test
//! key and the vectors' contexts. Must never panic. The outcome must not depend on how the input arrives
//! (whole slice vs pieces of an input-chosen size: same result, same error code, same plaintext), and anything
//! open_stream accepts must also open with the in-memory `open` to the same plaintext.
#![no_main]
use std::io::Read;

use libfuzzer_sys::fuzz_target;
use uvpq::{open, open_stream, OpenOptions};

struct Pieces<'a> {
    data: &'a [u8],
    max: usize,
}

impl Read for Pieces<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.max.min(buf.len()).min(self.data.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

fuzz_target!(|data: &[u8]| {
    let f = uvpq_fuzz::fixtures();
    let keys: Vec<_> = f.kem_keys.iter().collect();
    let max = 1 + data.len() % 4093;
    for ctx in ["uv-test/envelope", "uv-test/file", "uv-test/backup"] {
        let o = OpenOptions { allow_v1: true, context: ctx, keys: &keys, signers: &[], require_signature: false, allow_unsigned: false, policy: f.policy.clone() };
        let mut whole = Vec::new();
        let a = open_stream(data, &mut whole, &o);
        let mut pieced = Vec::new();
        let b = open_stream(Pieces { data, max }, &mut pieced, &o);
        match (&a, &b) {
            (Ok(n), Ok(m)) => {
                assert_eq!(n, m, "plaintext length depends on read sizes");
                assert!(whole == pieced, "plaintext depends on read sizes");
            }
            (Err(x), Err(y)) => assert_eq!(x.code(), y.code(), "error depends on read sizes"),
            _ => panic!("open_stream outcome depends on read sizes: {a:?} vs {b:?}"),
        }
        if let Ok(n) = a {
            let m = open(data, &o).expect("open_stream accepted an envelope that open refuses");
            assert_eq!(m.plaintext.len() as u64, n, "open and open_stream disagree on the length");
            assert!(m.plaintext[..] == whole[..], "open and open_stream disagree on the plaintext");
        }
    }
});
