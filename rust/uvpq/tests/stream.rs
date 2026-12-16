// Streaming seal/open (SPEC §6.2); same cases as ts/test/stream.test.ts.
use std::io::Read;
use uvpq::*;

const CTX: &str = "uv-test/stream";
const CHUNK: usize = 65536;
const SIZES: [usize; 8] = [0, 1, 1000, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 5];

fn code<T>(r: Result<T, Error>) -> &'static str {
    match r {
        Ok(_) => "NO_ERROR",
        Err(e) => e.code(),
    }
}

/// Reader that hands out pieces of pseudo-random size 1..=max.
struct Pieces<'a> {
    data: &'a [u8],
    max: usize,
    x: u32,
}
impl Read for Pieces<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.x = self.x.wrapping_mul(1103515245).wrapping_add(12345);
        let n = (1 + (self.x as usize % self.max)).min(buf.len()).min(self.data.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

fn pt_of(size: usize) -> Vec<u8> {
    (0..size).map(|i| ((i * 7919) >> 3) as u8).collect()
}

fn oo<'a>(keys: &'a [&'a SecretKey]) -> OpenOptions<'a> {
    OpenOptions { allow_v1: true, context: CTX, keys, signers: &[], require_signature: false, allow_unsigned: false, policy: Policy::default() }
}

#[test]
fn stream_and_in_memory_are_interchangeable() {
    let a = generate_kem_key_for(Profile::LongLived);
    let b = generate_kem_key_for(Profile::LongLived);
    let c = generate_kem_key();
    for size in SIZES {
        let pt = pt_of(size);
        let rec = [a.public_key.clone(), c.public_key.clone()];
        let mut env1 = Vec::new();
        let n = seal_stream(Pieces { data: &pt, max: 5000, x: size as u32 }, &mut env1, &SealOptions { context: CTX, recipients: &rec, signer: None }).unwrap();
        assert_eq!(n, size as u64);
        assert_eq!(envelope_version(&env1, &Policy::default()).unwrap(), ENVELOPE_V2);
        assert_eq!(&open(&env1, &oo(&[&a])).unwrap().plaintext[..], &pt[..]);
        assert_eq!(&open(&env1, &oo(&[&c])).unwrap().plaintext[..], &pt[..]);
        let env2 = seal(&pt, &SealOptions { context: CTX, recipients: &[b.public_key.clone()], signer: None }).unwrap();
        for max in [1, 333, CHUNK + 20, 1 << 20] {
            let mut out = Vec::new();
            let n = open_stream(Pieces { data: &env2, max, x: max as u32 }, &mut out, &oo(&[&b])).unwrap();
            assert_eq!(n, size as u64);
            assert!(out == pt, "size {size}, pieces <= {max}");
        }
    }
}

#[test]
fn chained_stream_of_48_mib() {
    let k = generate_kem_key();
    let total = 48 * 1024 * 1024 + 123;
    let src = std::io::repeat(0x5a).take(total as u64);
    let mut env = Vec::new();
    seal_stream(src, &mut env, &SealOptions { context: CTX, recipients: &[k.public_key.clone()], signer: None }).unwrap();
    let mut sink = std::io::sink();
    assert_eq!(open_stream(&env[..], &mut sink, &oo(&[&k])).unwrap(), total as u64);
}

#[test]
fn truncation_reordering_and_extension_are_refused_like_open() {
    let a = generate_kem_key_for(Profile::LongLived);
    let b = generate_kem_key();
    let pt = pt_of(3 * CHUNK + 5);
    let env = seal(&pt, &SealOptions { context: CTX, recipients: &[a.public_key.clone(), b.public_key.clone()], signer: None }).unwrap();
    let other = seal(b"0123456789", &SealOptions { context: CTX, recipients: &[a.public_key.clone()], signer: None }).unwrap();
    // records: 3 full (4 + 65536 + 16) and one final (4 + 5 + 16)
    let head_len = env.len() - (3 * (4 + CHUNK + 16) + 25);
    let mut recs = Vec::new();
    let mut off = head_len;
    while off < env.len() {
        let end = off + 4 + u32::from_be_bytes(env[off..off + 4].try_into().unwrap()) as usize;
        recs.push((off, end));
        off = end;
    }
    assert_eq!(recs.len(), 4);
    assert_eq!(off, env.len());
    let head = &env[..head_len];
    let r: Vec<&[u8]> = recs.iter().map(|&(s, e)| &env[s..e]).collect();
    let full: &[u8] = &env[..];
    let mut flipped = env.clone();
    flipped[recs[1].0 + 100] ^= 1;
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("header only", head.to_vec()),
        ("first 1 record only", env[..recs[0].1].to_vec()),
        ("first 2 records only", env[..recs[1].1].to_vec()),
        ("first 3 records only (final dropped)", env[..recs[2].1].to_vec()),
        ("cut 1 byte", env[..env.len() - 1].to_vec()),
        ("cut mid-record", env[..recs[2].0 + 1000].to_vec()),
        ("records 1 and 2 swapped", [head, r[0], r[2], r[1], r[3]].concat()),
        ("records 0 and 1 swapped", [head, r[1], r[0], r[2], r[3]].concat()),
        ("final record moved forward", [head, r[0], r[3], r[1], r[2]].concat()),
        ("final record duplicated", [full, r[3]].concat()),
        ("non-final record appended", [full, r[1]].concat()),
        ("one zero byte appended", [full, &[0u8][..]].concat()),
        ("record of another envelope appended", [full, &other[other.len() - 30..]].concat()),
        ("ciphertext bit flipped", flipped),
    ];
    for (name, bad) in &cases {
        let mem = code(open(bad, &oo(&[&a])));
        assert_ne!(mem, "NO_ERROR", "open: {name}");
        for max in [17, CHUNK] {
            let mut out = Vec::new();
            let streamed = code(open_stream(Pieces { data: bad, max, x: 3 }, &mut out, &oo(&[&a])));
            assert_eq!(streamed, mem, "open_stream: {name}");
        }
    }
    let mut out = Vec::new();
    open_stream(&env[..], &mut out, &oo(&[&b])).unwrap();
    assert!(out == pt);
}

#[test]
fn refusals() {
    let a = generate_kem_key();
    let b = generate_kem_key();
    let s = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let pt = b"backup".to_vec();
    let rec = [a.public_key.clone()];
    let mut sink = Vec::new();
    #[allow(deprecated)]
    let v1 = seal_v1(&pt, &SealOptions { context: CTX, recipients: &rec, signer: None }).unwrap();
    assert_eq!(code(open_stream(&v1[..], &mut sink, &oo(&[&a]))), "VERSION");
    let signed = seal(&pt, &SealOptions { context: CTX, recipients: &rec, signer: Some(&s) }).unwrap();
    let signers = [s.public_key.clone()];
    let with_signers = OpenOptions { allow_v1: true, context: CTX, keys: &[&a], signers: &signers, require_signature: false, allow_unsigned: false, policy: Policy::default() };
    assert_eq!(code(open_stream(&signed[..], &mut sink, &with_signers)), "DECODE");
    let mut plain = Vec::new();
    seal_stream(&pt[..], &mut plain, &SealOptions { context: CTX, recipients: &rec, signer: None }).unwrap();
    assert_eq!(code(open_stream(&plain[..], &mut sink, &with_signers)), "UNSIGNED");
    let ka = [&a];
    let other_ctx = OpenOptions { context: "uv-test/other", ..oo(&ka) };
    assert_eq!(code(open_stream(&plain[..], &mut sink, &other_ctx)), "CONTEXT");
    assert_eq!(code(open_stream(&plain[..], &mut sink, &oo(&[&b]))), "NO_KEY");
    assert_eq!(code(open_stream(&b"not an envelope at all"[..], &mut sink, &oo(&[&a]))), "DECODE");
    assert!(sink.is_empty(), "no plaintext released by a refused open");
    let mut out = Vec::new();
    assert_eq!(code(seal_stream(&pt[..], &mut out, &SealOptions { context: CTX, recipients: &rec, signer: Some(&s) })), "ENCODE");
}
