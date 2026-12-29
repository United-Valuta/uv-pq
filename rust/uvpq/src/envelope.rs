//! Envelope (SPEC.md §6, §6.1): multi-recipient hybrid-KEM encryption, STREAM payload, rewrap.
//!
//! Version 2 (default) adds a key commitment in the core (attack-lab F-01):
//! `commitment = HKDF(DEK, SHA3-256(core without commitment), "UVPQ-v2-COMMIT\0", 32)`.
//! A recipient (and `rewrap`) accepts a DEK only if it reproduces the commitment, so one
//! envelope can never open to different plaintexts for different recipients.
//! Version 1 stays readable; writing it (`seal_v1`) is deprecated.
//!
//! `seal_stream` / `open_stream` (SPEC §6.2) write and read the same v2 format through
//! `std::io::Read` / `Write` with memory bounded by one 64 KiB chunk, for multi-GB files.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};

use zeroize::Zeroizing;

use crate::encoding::{Reader, Writer};
use crate::objects::{parse_signature, sign_internal, verify_internal, PublicKey, SecretKey};
use crate::primitives::{aes_gcm_open, aes_gcm_seal, ct_eq, hkdf, random, sha3_256};
use crate::suites::{Policy, AEAD_AES256GCM, KIND, MAGIC};
use crate::{kem_suite, Error};

pub const CHUNK_LOG2: u8 = 16;
const CHUNK: usize = 1 << CHUNK_LOG2;
const RECORD_MAX: usize = CHUNK + 16;
/// Upper bound for one stanza's kemCt while reading a header from a stream (`parse` checks the exact size and the
/// policy). Pre-audit 2026-12-29: was 4096, which refused every suite 0x0004 stanza (23 361 bytes) with DECODE in
/// `open_stream` while `open` reads it; now the largest ciphertext of any implemented suite, so both openers agree.
const STREAM_KEM_CT_MAX: usize = crate::frodo1344_mlkem1024_p384::CIPHERTEXT_BYTES;
const MAX_RECIPIENTS: usize = 1024;
const FLAG_SIGNED: u8 = 0x01;
/// Legacy envelope format: not key-committing (SPEC §6). Readable; writing it is deprecated.
pub const ENVELOPE_V1: u8 = 1;
/// Key-committing envelope format (SPEC §6.1). Written by default.
pub const ENVELOPE_V2: u8 = 2;
const COMMIT_INFO: &[u8] = b"UVPQ-v2-COMMIT\0";

fn wrap_info(version: u8) -> &'static [u8] {
    if version == ENVELOPE_V2 { b"UVPQ-v2-WRAP\0" } else { b"UVPQ-v1-WRAP\0" }
}
fn payload_info(version: u8) -> &'static [u8] {
    if version == ENVELOPE_V2 { b"UVPQ-v2-PAYLOAD\0" } else { b"UVPQ-v1-PAYLOAD\0" }
}

struct Core {
    version: u8,
    flags: u8,
    context: Vec<u8>,
    /// v2 only: SHA3-256 of the core without the commitment, and the commitment.
    pre_hash: [u8; 32],
    commitment: Option<[u8; 32]>,
    bytes: Vec<u8>,
    hash: [u8; 32],
}

#[derive(Clone)]
struct Stanza {
    kem_suite: u16,
    kid: [u8; 16],
    kem_ct: Vec<u8>,
    wrapped: Vec<u8>,
}

/// Envelope contexts are capped so "uvpq-seal/" + context fits in a short field (SPEC §6).
pub const MAX_CONTEXT_BYTES: usize = 245;

fn commitment_for(dek: &[u8; 32], pre_hash: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut c = Zeroizing::new([0u8; 32]);
    hkdf(dek, pre_hash, COMMIT_INFO, &mut c[..]);
    c
}

fn encode_core(version: u8, flags: u8, context: &[u8], salt: &[u8; 32], dek: &[u8; 32]) -> Result<Core, Error> {
    if context.len() > MAX_CONTEXT_BYTES {
        return Err(Error::Encode("context > 245 bytes"));
    }
    let pre = Writer::new().raw(MAGIC).u8(version).u8(KIND::ENVELOPE).u16(AEAD_AES256GCM).u8(flags).u8(CHUNK_LOG2).short(context)?.raw(salt).done();
    let pre_hash = sha3_256(&[&pre]);
    let (bytes, commitment) = if version == ENVELOPE_V2 {
        let c = commitment_for(dek, &pre_hash);
        ([&pre[..], &c[..]].concat(), Some(*c))
    } else {
        (pre, None)
    };
    let hash = sha3_256(&[&bytes]);
    Ok(Core { version, flags, context: context.to_vec(), pre_hash, commitment, bytes, hash })
}

fn stanza_aad(core_hash: &[u8; 32], kem_suite: u16, kid: &[u8; 16]) -> Vec<u8> {
    Writer::new().raw(core_hash).u16(kem_suite).raw(kid).done()
}

fn kek(ss: &[u8], core: &Core, aad: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    let info = [wrap_info(core.version), &aad[32..]].concat();
    hkdf(ss, &core.hash, &info, &mut k[..]);
    k
}

fn wrap_for(core: &Core, r: &PublicKey, dek: &[u8; 32], policy: &Policy) -> Result<Stanza, Error> {
    if r.kind != KIND::KEM_PUBLIC_KEY {
        return Err(Error::Key("recipient is not a KEM public key"));
    }
    policy.require_kem(r.suite)?;
    let (ss, ct) = kem_suite::encapsulate(r.suite, &r.key)?;
    let aad = stanza_aad(&core.hash, r.suite, &r.kid);
    let k = kek(&ss[..], core, &aad);
    let wrapped = aes_gcm_seal(&k, &[0u8; 12], &aad, dek);
    Ok(Stanza { kem_suite: r.suite, kid: r.kid, kem_ct: ct, wrapped })
}

fn unwrap_with(core: &Core, s: &Stanza, key: &SecretKey) -> Result<Option<Zeroizing<[u8; 32]>>, Error> {
    if s.kem_suite != key.suite || s.kid != key.public_key.kid {
        return Ok(None);
    }
    let ss = kem_suite::decapsulate(s.kem_suite, &s.kem_ct, &key.key)?;
    let aad = stanza_aad(&core.hash, s.kem_suite, &s.kid);
    let k = kek(&ss[..], core, &aad);
    match aes_gcm_open(&k, &[0u8; 12], &aad, &s.wrapped) {
        Ok(v) if v.len() == 32 => Ok(Some(Zeroizing::new(v.try_into().unwrap()))),
        _ => Ok(None),
    }
}

/// STREAM record rule shared by the in-memory and the streaming reader: every record except the last carries a
/// full chunk. Proved together with `chunk_nonce` in `proofs` (Kani, formal/KANI.md).
fn record_ok(last: bool, pt_len: usize) -> bool {
    last || pt_len == CHUNK
}

fn chunk_nonce(i: u32, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[7..11].copy_from_slice(&i.to_be_bytes());
    n[11] = last as u8;
    n
}

fn payload_key(dek: &[u8; 32], core: &Core) -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    hkdf(dek, &core.hash, payload_info(core.version), &mut k[..]);
    k
}

fn encode_stanzas(mut w: Writer, st: &[Stanza]) -> Result<Writer, Error> {
    w = w.u16(st.len() as u16);
    for s in st {
        w = w.u16(s.kem_suite).raw(&s.kid).bytes(&s.kem_ct)?.bytes(&s.wrapped)?;
    }
    Ok(w)
}

pub struct SealOptions<'a> {
    pub context: &'a str,
    pub recipients: &'a [PublicKey],
    pub signer: Option<&'a SecretKey>,
}

fn seal_sig_context(ctx: &[u8]) -> String {
    format!("uvpq-seal/{}", String::from_utf8_lossy(ctx))
}

/// Seal a key-committing v2 envelope (SPEC §6.1).
pub fn seal(plaintext: &[u8], o: &SealOptions<'_>) -> Result<Vec<u8>, Error> {
    seal_version(plaintext, o, ENVELOPE_V2)
}

/// Seal a legacy v1 envelope, which is NOT key-committing (SPEC §6, attack-lab F-01).
/// Only for peers that cannot read v2 yet.
#[deprecated(since = "0.1.0-preview.4", note = "v1 envelopes are not key-committing (attack-lab F-01); use seal (v2)")]
pub fn seal_v1(plaintext: &[u8], o: &SealOptions<'_>) -> Result<Vec<u8>, Error> {
    seal_version(plaintext, o, ENVELOPE_V1)
}

/// An envelope whose core and stanzas are fixed (DEK, salt and KEM encapsulations drawn).
/// `seal` and `seal_stream` are `prepare` followed by the same payload writer, so the in-memory and
/// streamed envelopes are byte-identical by construction (tests below check it).
struct Prepared {
    core: Core,
    header: Vec<u8>,
    dek: Zeroizing<[u8; 32]>,
}

fn prepare(o: &SealOptions<'_>, version: u8) -> Result<Prepared, Error> {
    if o.recipients.is_empty() || o.recipients.len() > MAX_RECIPIENTS {
        return Err(Error::Encode("recipient count"));
    }
    // The sender chooses the recipients' suites; the recipient's policy decides on open.
    let policy = Policy::all_suites();
    let flags = if o.signer.is_some() { FLAG_SIGNED } else { 0 };
    let dek = Zeroizing::new(random::<32>());
    let core = encode_core(version, flags, o.context.as_bytes(), &random::<32>(), &dek)?;
    let stanzas = o.recipients.iter().map(|r| wrap_for(&core, r, &dek, &policy)).collect::<Result<Vec<_>, _>>()?;
    let header = encode_stanzas(Writer::new().raw(&core.bytes), &stanzas)?.done();
    Ok(Prepared { core, header, dek })
}

fn seal_version(plaintext: &[u8], o: &SealOptions<'_>, version: u8) -> Result<Vec<u8>, Error> {
    let p = prepare(o, version)?;
    seal_prepared(&p, plaintext, o.signer)
}

fn seal_prepared(p: &Prepared, plaintext: &[u8], signer: Option<&SecretKey>) -> Result<Vec<u8>, Error> {
    if signer.is_some() != (p.core.flags & FLAG_SIGNED != 0) {
        return Err(Error::Encode("signer does not match the prepared envelope"));
    }
    let signed_body: Zeroizing<Vec<u8>>;
    let body: &[u8] = match signer {
        // core.hash covers the v2 commitment, so the signature binds the data key too.
        Some(s) => {
            let sig = sign_internal(s, &seal_sig_context(&p.core.context), &[&p.core.hash[..], plaintext].concat())?;
            signed_body = Zeroizing::new(Writer::new().bytes(&sig)?.raw(plaintext).done());
            &signed_body[..]
        }
        None => plaintext,
    };
    let mut out = Vec::with_capacity(p.header.len() + body.len() + (body.len() / CHUNK + 1) * 20);
    out.extend_from_slice(&p.header);
    write_payload(&payload_key(&p.dek, &p.core), body, &mut out)?;
    Ok(out)
}

/// Fills `buf` from `r` until it is full or the input ends; returns the number of bytes read.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize, Error> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::Decode("read failed")),
        }
    }
    Ok(n)
}

fn put<W: Write>(w: &mut W, b: &[u8]) -> Result<(), Error> {
    w.write_all(b).map_err(|_| Error::Encode("write failed"))
}

/// STREAM payload writer (SPEC §6): holds one chunk plus one chunk of lookahead and writes a record
/// only once it knows whether more data follows. Returns the number of plaintext bytes.
fn write_payload<R: Read, W: Write>(pk: &[u8; 32], mut input: R, out: &mut W) -> Result<u64, Error> {
    let mut a = Zeroizing::new(vec![0u8; CHUNK]);
    let mut b = Zeroizing::new(vec![0u8; CHUNK]);
    let mut n = read_full(&mut input, &mut a)?;
    let mut i: u32 = 0;
    let mut total: u64 = 0;
    loop {
        // A short read means the input ended; a full chunk is final only if nothing follows it.
        let (last, m) = if n < CHUNK {
            (true, 0)
        } else {
            let m = read_full(&mut input, &mut b)?;
            (m == 0, m)
        };
        let ct = aes_gcm_seal(pk, &chunk_nonce(i, last), &[], &a[..n]);
        put(out, &(ct.len() as u32).to_be_bytes())?;
        put(out, &ct)?;
        total += n as u64;
        if last {
            return Ok(total);
        }
        std::mem::swap(&mut a, &mut b);
        n = m;
        i = i.checked_add(1).ok_or(Error::Encode("too many chunks"))?;
    }
}

/// Streaming seal (SPEC §6.2): reads the plaintext from `input` and writes a v2 (key-committing),
/// unsigned envelope to `output`, byte-for-byte what [`seal`] writes for the same plaintext.
/// Memory stays bounded by two 64 KiB chunks. Returns the number of plaintext bytes.
/// Signing is not offered: sign-then-encrypt puts the signature over the whole plaintext before it.
/// I/O errors map to `DECODE` ("read failed") and `ENCODE` ("write failed").
pub fn seal_stream<R: Read, W: Write>(input: R, mut output: W, o: &SealOptions<'_>) -> Result<u64, Error> {
    if o.signer.is_some() {
        return Err(Error::Encode("seal_stream does not sign (the signature precedes the plaintext); use seal"));
    }
    let p = prepare(o, ENVELOPE_V2)?;
    seal_stream_prepared(&p, input, &mut output)
}

fn seal_stream_prepared<R: Read, W: Write>(p: &Prepared, input: R, output: &mut W) -> Result<u64, Error> {
    if p.core.flags & FLAG_SIGNED != 0 {
        return Err(Error::Encode("seal_stream does not sign; use seal"));
    }
    put(output, &p.header)?;
    let n = write_payload(&payload_key(&p.dek, &p.core), input, output)?;
    output.flush().map_err(|_| Error::Encode("write failed"))?;
    Ok(n)
}

struct Parsed<'a> {
    core: Core,
    stanzas: Vec<Stanza>,
    payload: &'a [u8],
}

/// The fixed header fields and the context, up to the context-length check: everything `parse` reads before it
/// validates UTF-8 or hashes anything. Split out so the Kani short-prefix harness reasons about exactly this code
/// (the whole of `parse`, with SHA3 and UTF-8 validation, ran out of memory at 64 GB). Returns (version, flags,
/// context).
fn parse_head<'a>(r: &mut Reader<'a>, policy: &Policy) -> Result<(u8, u8, &'a [u8]), Error> {
    if r.raw(4)? != MAGIC {
        return Err(Error::Decode("not a UV-PQ object"));
    }
    let version = r.u8()?;
    if version != ENVELOPE_V1 && version != ENVELOPE_V2 {
        return Err(Error::Version);
    }
    if r.u8()? != KIND::ENVELOPE {
        return Err(Error::Decode("unexpected object kind"));
    }
    let aead = r.u16()?;
    policy.require_aead(aead)?;
    let flags = r.u8()?;
    if flags & !FLAG_SIGNED != 0 {
        return Err(Error::Decode("unknown envelope flags"));
    }
    if r.u8()? != CHUNK_LOG2 {
        return Err(Error::Decode("unsupported chunk size"));
    }
    let context = r.short()?;
    if context.len() > MAX_CONTEXT_BYTES {
        return Err(Error::Decode("context too long"));
    }
    Ok((version, flags, context))
}

fn parse<'a>(env: &'a [u8], policy: &Policy) -> Result<Parsed<'a>, Error> {
    let mut r = Reader::new(env);
    let (version, flags, context) = parse_head(&mut r, policy)?;
    let context = context.to_vec();
    std::str::from_utf8(&context).map_err(|_| Error::Decode("invalid UTF-8"))?;
    r.raw(32)?;
    let pre_hash = sha3_256(&[&env[..r.offset()]]);
    let commitment = if version == ENVELOPE_V2 { Some(<[u8; 32]>::try_from(r.raw(32)?).unwrap()) } else { None };
    let bytes = env[..r.offset()].to_vec();
    let hash = sha3_256(&[&bytes]);
    let core = Core { version, flags, context, pre_hash, commitment, bytes, hash };
    let n = r.u16()? as usize;
    if n == 0 || n > MAX_RECIPIENTS {
        return Err(Error::Decode("recipient count"));
    }
    let mut stanzas = Vec::with_capacity(n);
    for _ in 0..n {
        let kem_suite = r.u16()?;
        policy.require_kem(kem_suite)?;
        let kid: [u8; 16] = r.raw(16)?.try_into().unwrap();
        let ct_bytes = crate::kem_suite::ciphertext_bytes(kem_suite)?;
        let kem_ct = r.bytes_max(ct_bytes)?.to_vec();
        let wrapped = r.bytes_max(48)?.to_vec();
        if kem_ct.len() != ct_bytes || wrapped.len() != 48 {
            return Err(Error::Decode("stanza size"));
        }
        stanzas.push(Stanza { kem_suite, kid, kem_ct, wrapped });
    }
    let off = r.offset();
    Ok(Parsed { core, stanzas, payload: &env[off..] })
}

// Stanzas are not authenticated as a set (SPEC §6): try every stanza for one of our keys,
// skip any that fails to decapsulate or unwrap, and accept only a DEK that (v2) reproduces
// the key commitment and authenticates the first payload record. The commitment is checked
// before any payload byte is used. Used by open, open_stream and rewrap.
/// Stanzas are not authenticated (SPEC §6): an injected envelope may carry up to the recipient limit of stanzas under
/// our kid, each costing a decapsulation. At most this many decapsulations are tried per open; beyond that the open
/// fails AUTH (pre-audit 2026-12-29, C-F4; same limit as `MAX_DECAP_ATTEMPTS` in ts/src/envelope.ts).
pub const MAX_DECAP_ATTEMPTS: usize = 8;

fn recover_dek(core: &Core, stanzas: &[Stanza], keys: &[&SecretKey], first: Option<(&[u8], bool)>) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut unwrapped_any = false;
    let mut attempts = 0usize;
    for k in keys.iter().filter(|k| k.kind == KIND::KEM_SECRET_KEY) {
        for s in stanzas {
            // Only a stanza for this key's suite and kid costs a decapsulation (`unwrap_with` skips the rest).
            if s.kem_suite != k.suite || s.kid != k.public_key.kid {
                continue;
            }
            attempts += 1;
            if attempts > MAX_DECAP_ATTEMPTS {
                return Err(Error::Auth);
            }
            if let Ok(Some(d)) = unwrap_with(core, s, k) {
                unwrapped_any = true;
                if dek_matches_commitment(core, &d) && dek_opens_first_record(core, &d, first) {
                    return Ok(d);
                }
            }
        }
    }
    Err(if unwrapped_any { Error::Auth } else { Error::NoKey })
}

fn dek_matches_commitment(core: &Core, dek: &[u8; 32]) -> bool {
    match &core.commitment {
        None => true, // v1: no commitment (SPEC §6, not key-committing)
        Some(c) => ct_eq(&commitment_for(dek, &core.pre_hash)[..], c),
    }
}

/// The first payload record and whether it is the last one; `None` if absent or malformed.
fn first_record<'a>(p: &Parsed<'a>) -> Option<(&'a [u8], bool)> {
    let mut r = Reader::new(p.payload);
    if r.remaining() == 0 {
        return None;
    }
    let ct = r.bytes_max(RECORD_MAX).ok()?;
    Some((ct, r.remaining() == 0))
}

fn dek_opens_first_record(core: &Core, dek: &[u8; 32], first: Option<(&[u8], bool)>) -> bool {
    let Some((ct, last)) = first else { return false };
    aes_gcm_open(&payload_key(dek, core), &chunk_nonce(0, last), &[], ct).is_ok()
}

fn decrypt_payload(p: &Parsed<'_>, key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut r = Reader::new(p.payload);
    let mut out = Zeroizing::new(Vec::new());
    let mut i: u32 = 0;
    loop {
        if r.remaining() == 0 {
            return Err(Error::Truncated);
        }
        let ct = r.bytes_max(CHUNK + 16)?;
        let last = r.remaining() == 0;
        let pt = aes_gcm_open(key, &chunk_nonce(i, last), &[], ct)?;
        if !record_ok(last, pt.len()) {
            return Err(Error::Decode("short non-final chunk"));
        }
        out.extend_from_slice(&pt);
        if last {
            return Ok(out);
        }
        i = i.checked_add(1).ok_or(Error::Decode("too many chunks"))?;
    }
}

#[derive(Clone)]
pub struct OpenOptions<'a> {
    pub context: &'a str,
    pub keys: &'a [&'a SecretKey],
    pub signers: &'a [PublicKey],
    /// Refuse unsigned envelopes. A non-empty `signers` list also requires a signature
    /// unless `allow_unsigned` is set (SPEC §6).
    pub require_signature: bool,
    pub allow_unsigned: bool,
    /// Accept legacy v1 envelopes, which are NOT key-committing (attack-lab F-01). The sender picks
    /// the version, so set this only to read archived v1 data and re-seal it as v2 (red team U1,
    /// 2026-12-16). There is deliberately no `Default`: every caller states its choice.
    pub allow_v1: bool,
    pub policy: Policy,
}

pub struct Opened {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub signer: Option<PublicKey>,
    /// Envelope format version that was opened (`ENVELOPE_V1` = legacy, not key-committing).
    pub version: u8,
}

pub fn open(env: &[u8], o: &OpenOptions<'_>) -> Result<Opened, Error> {
    let p = parse(env, &o.policy)?;
    if p.core.context != o.context.as_bytes() {
        return Err(Error::Context);
    }
    let version = p.core.version;
    if version == ENVELOPE_V1 && !o.allow_v1 {
        return Err(Error::Version);
    }
    let signed = p.core.flags & FLAG_SIGNED != 0;
    let require = o.require_signature || (!o.signers.is_empty() && !o.allow_unsigned);
    if require && !signed {
        return Err(Error::Unsigned);
    }
    let dek = recover_dek(&p.core, &p.stanzas, o.keys, first_record(&p))?;
    let body = decrypt_payload(&p, &payload_key(&dek, &p.core))?;
    if !signed {
        return Ok(Opened { plaintext: body, signer: None, version });
    }
    let mut r = Reader::new(&body);
    let sig_obj = r.bytes()?;
    let plaintext = Zeroizing::new(r.rest().to_vec());
    let ps = parse_signature(sig_obj, &o.policy)?;
    let signer = o.signers.iter().find(|s| s.kid == ps.kid && s.suite == ps.suite).ok_or(Error::SignerUnknown)?;
    let msg = [&p.core.hash[..], &plaintext[..]].concat();
    if !verify_internal(signer, &seal_sig_context(&p.core.context), &msg, sig_obj, &o.policy)? {
        return Err(Error::BadSignature);
    }
    Ok(Opened { plaintext, signer: Some(signer.clone()), version })
}

/// Byte source with one-record lookahead (a record is final iff no byte follows it).
struct StreamIn<R: Read> {
    r: BufReader<R>,
}

impl<R: Read> StreamIn<R> {
    fn read_into(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        self.r.read_exact(buf).map_err(|e| if e.kind() == ErrorKind::UnexpectedEof { Error::Decode("truncated") } else { Error::Decode("read failed") })
    }
    fn take(&mut self, h: &mut Vec<u8>, n: usize) -> Result<(), Error> {
        let s = h.len();
        h.resize(s + n, 0);
        self.read_into(&mut h[s..])
    }
    fn at_end(&mut self) -> Result<bool, Error> {
        loop {
            match self.r.fill_buf() {
                Ok(b) => return Ok(b.is_empty()),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Err(Error::Decode("read failed")),
            }
        }
    }
    fn record(&mut self) -> Result<Option<(Vec<u8>, bool)>, Error> {
        if self.at_end()? {
            return Ok(None);
        }
        let mut l = [0u8; 4];
        self.read_into(&mut l)?;
        let n = u32::from_be_bytes(l) as usize;
        if n > RECORD_MAX {
            return Err(Error::Decode("field too large"));
        }
        let mut ct = vec![0u8; n];
        self.read_into(&mut ct)?;
        let last = self.at_end()?;
        Ok(Some((ct, last)))
    }
    /// Reads exactly the core and the stanza section; `parse` then applies every check `open` applies.
    fn header(&mut self) -> Result<Vec<u8>, Error> {
        let mut h = Vec::with_capacity(4096);
        self.take(&mut h, 10)?; // magic, version, kind, aead, flags, chunkLog2
        if h[..4] != MAGIC[..] {
            return Err(Error::Decode("not a UV-PQ object"));
        }
        if h[4] != ENVELOPE_V2 {
            return Err(Error::Version); // v1 (not key-committing) opens with `open` only
        }
        self.take(&mut h, 1)?;
        let ctx_len = h[10] as usize;
        self.take(&mut h, ctx_len + 32 + 32)?; // context, salt, commitment
        self.take(&mut h, 2)?;
        let n = u16::from_be_bytes([h[h.len() - 2], h[h.len() - 1]]) as usize;
        if n == 0 || n > MAX_RECIPIENTS {
            return Err(Error::Decode("recipient count"));
        }
        for _ in 0..n {
            self.take(&mut h, 2 + 16)?; // kemSuite, kid
            for max in [STREAM_KEM_CT_MAX, 48] {
                self.take(&mut h, 4)?;
                let l = u32::from_be_bytes(<[u8; 4]>::try_from(&h[h.len() - 4..]).unwrap()) as usize;
                if l > max {
                    return Err(Error::Decode("field too large"));
                }
                self.take(&mut h, l)?;
            }
        }
        Ok(h)
    }
}

/// Streaming open (SPEC §6.2) of a v2, unsigned envelope: writes the plaintext to `output` chunk by
/// chunk, each only after its record authenticated, with memory bounded by one record. Same checks
/// and error codes as [`open`]: truncation, reordering, dropped or appended records all fail.
/// Because chunks are written before the end is seen, the caller MUST treat `output` as untrusted
/// until this returns `Ok` (write to a temporary file and rename it on success).
/// Signed envelopes are refused (the sender signature covers the whole plaintext; use [`open`]),
/// and so are v1 envelopes (`VERSION`). Returns the number of plaintext bytes.
pub fn open_stream<R: Read, W: Write>(input: R, mut output: W, o: &OpenOptions<'_>) -> Result<u64, Error> {
    let mut s = StreamIn { r: BufReader::with_capacity(RECORD_MAX + 4, input) };
    let header = s.header()?;
    let p = parse(&header, &o.policy)?;
    if p.core.context != o.context.as_bytes() {
        return Err(Error::Context);
    }
    let signed = p.core.flags & FLAG_SIGNED != 0;
    let require = o.require_signature || (!o.signers.is_empty() && !o.allow_unsigned);
    if require && !signed {
        return Err(Error::Unsigned);
    }
    if signed {
        return Err(Error::Decode("open_stream cannot verify a sender signature before releasing plaintext; use open"));
    }
    // Same outcome as `open`: a malformed first record means no candidate DEK authenticates.
    let first = match s.record() {
        Ok(r) => r,
        Err(Error::Decode(m)) if m != "read failed" => None,
        Err(e) => return Err(e),
    };
    let pk = {
        let dek = recover_dek(&p.core, &p.stanzas, o.keys, first.as_ref().map(|(c, l)| (&c[..], *l)))?;
        payload_key(&dek, &p.core)
    };
    let mut rec = first.ok_or(Error::Auth)?;
    let mut i: u32 = 0;
    let mut total: u64 = 0;
    loop {
        let last = rec.1;
        let pt = Zeroizing::new(aes_gcm_open(&pk, &chunk_nonce(i, last), &[], &rec.0)?);
        if !record_ok(last, pt.len()) {
            return Err(Error::Decode("short non-final chunk"));
        }
        put(&mut output, &pt)?;
        total += pt.len() as u64;
        if last {
            output.flush().map_err(|_| Error::Encode("write failed"))?;
            return Ok(total);
        }
        i = i.checked_add(1).ok_or(Error::Decode("too many chunks"))?;
        rec = s.record()?.ok_or(Error::Truncated)?;
    }
}

pub fn recipients(env: &[u8], policy: &Policy) -> Result<Vec<(u16, [u8; 16])>, Error> {
    Ok(parse(env, policy)?.stanzas.iter().map(|s| (s.kem_suite, s.kid)).collect())
}

/// Envelope format version (`ENVELOPE_V1` = legacy, not key-committing; `ENVELOPE_V2` = key-committing).
pub fn envelope_version(env: &[u8], policy: &Policy) -> Result<u8, Error> {
    Ok(parse(env, policy)?.core.version)
}

/// Rotate recipients without touching the payload (SPEC §7.1). The envelope version is kept
/// (a v1 envelope stays v1; moving it to v2 needs open + seal).
pub fn rewrap(env: &[u8], using: &[&SecretKey], add: &[PublicKey], remove: &[[u8; 16]], policy: &Policy) -> Result<Vec<u8>, Error> {
    let p = parse(env, policy)?;
    let dek = recover_dek(&p.core, &p.stanzas, using, first_record(&p))?;
    // Pre-audit 2026-12-29: stanzas are not authenticated (SPEC §6), so an existing stanza under an added key's kid may
    // be an injected one. Drop every stanza whose kid is removed OR added, then wrap fresh for each added key, so a
    // migration always wraps the real DEK for the new key (one stanza per added kid).
    let mut st: Vec<Stanza> = p.stanzas.iter().filter(|s| !remove.contains(&s.kid) && !add.iter().any(|a| a.kid == s.kid)).cloned().collect();
    let mut added: Vec<[u8; 16]> = Vec::new();
    for a in add {
        if !added.contains(&a.kid) {
            st.push(wrap_for(&p.core, a, &dek, policy)?);
            added.push(a.kid);
        }
    }
    if st.is_empty() || st.len() > MAX_RECIPIENTS {
        return Err(Error::Encode("recipient count after rewrap"));
    }
    Ok(encode_stanzas(Writer::new().raw(&p.core.bytes), &st)?.raw(p.payload).done())
}

#[cfg(test)]
mod stream_tests {
    use super::*;
    use crate::objects::{generate_kem_key, generate_kem_key_for};
    use crate::suites::Profile;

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

    #[test]
    fn streamed_envelope_is_byte_identical_to_in_memory_seal() {
        let a = generate_kem_key_for(Profile::LongLived);
        let b = generate_kem_key();
        let rec = [a.public_key.clone(), b.public_key.clone()];
        let o = SealOptions { context: "uv-test/stream", recipients: &rec, signer: None };
        for size in [0, 1, 1000, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 5] {
            let pt: Vec<u8> = (0..size).map(|i| (i * 31 + 7) as u8).collect();
            let p = prepare(&o, ENVELOPE_V2).unwrap();
            let mem = seal_prepared(&p, &pt, None).unwrap();
            for max in [1, 7, 4096, CHUNK, 3 * CHUNK] {
                let mut out = Vec::new();
                let n = seal_stream_prepared(&p, Pieces { data: &pt, max, x: size as u32 }, &mut out).unwrap();
                assert_eq!(n, size as u64);
                assert!(out == mem, "size {size}, pieces <= {max}");
            }
        }
    }
}

/// Kani proofs (formal/KANI.md). Compiled only under `cargo kani`; normal builds never see this module.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// The STREAM nonce is injective in (index, last) and its first 7 bytes are zero: no two records of one
    /// envelope ever share a nonce, and "final" is part of the nonce.
    #[kani::proof]
    fn chunk_nonce_injective() {
        let (i, j): (u32, u32) = (kani::any(), kani::any());
        let (a, b): (bool, bool) = (kani::any(), kani::any());
        let (n, m) = (chunk_nonce(i, a), chunk_nonce(j, b));
        assert_eq!(n == m, i == j && a == b);
        assert!(n[..7].iter().all(|&x| x == 0));
        assert_eq!(u32::from_be_bytes([n[7], n[8], n[9], n[10]]), i);
        assert_eq!(n[11], a as u8);
    }

    #[derive(Clone, Copy, PartialEq)]
    struct Rec {
        nonce: [u8; 12],
        size: usize,
    }

    /// Mirror of `write_payload`'s control flow over sizes (same CHUNK, same lookahead rule, same nonces).
    fn writer_plan(len: usize) -> Vec<Rec> {
        // Capacity for the longest plan (5 records at len = 4 CHUNK + 1) plus one appended record: no reallocation
        // path for the solver. stream_extension_detected was killed on CI (2026-12-09, 25M variables) on the
        // symbolic grow path of Vec::push.
        let mut out = Vec::with_capacity(6);
        let mut remaining = len;
        let mut n = remaining.min(CHUNK);
        remaining -= n;
        let mut i: u32 = 0;
        loop {
            let (last, m) = if n < CHUNK {
                (true, 0)
            } else {
                let m = remaining.min(CHUNK);
                remaining -= m;
                (m == 0, m)
            };
            out.push(Rec { nonce: chunk_nonce(i, last), size: n });
            if last {
                return out;
            }
            n = m;
            i += 1;
        }
    }

    /// Reader over an ideal AEAD (a record authenticates iff it was sealed under the expected nonce), with the
    /// real `chunk_nonce` and `record_ok`, as in `decrypt_payload`. Returns the plaintext length if accepted.
    fn reader(recs: &[Rec]) -> Option<usize> {
        if recs.is_empty() {
            return None;
        }
        let mut total = 0;
        for (p, r) in recs.iter().enumerate() {
            let last = p == recs.len() - 1;
            if r.nonce != chunk_nonce(p as u32, last) || r.size > CHUNK || !record_ok(last, r.size) {
                return None;
            }
            total += r.size;
        }
        Some(total)
    }

    // STREAM framing for every plaintext length up to 4 chunks + 1, as four harnesses: one combined harness ran
    // out of memory on a standard CI runner (first run, 2026-12-09). Each harness uses no kani::assume after the
    // length bound, so no path is pruned. Unwind 14: the 12-byte nonce comparison is a loop (13 needed).

    /// What the writer writes, the reader accepts with the same length.
    #[kani::proof]
    #[kani::unwind(14)]
    #[kani::solver(cadical)]
    fn stream_framing() {
        let len: usize = kani::any();
        kani::assume(len <= 4 * CHUNK + 1);
        assert_eq!(reader(&writer_plan(len)), Some(len));
    }

    /// Dropping trailing records is detected.
    #[kani::proof]
    #[kani::unwind(14)]
    #[kani::solver(cadical)]
    fn stream_truncation_detected() {
        let len: usize = kani::any();
        kani::assume(len <= 4 * CHUNK + 1);
        let plan = writer_plan(len);
        let cut: usize = kani::any();
        if cut >= 1 && cut < plan.len() {
            assert_eq!(reader(&plan[..cut]), None);
        }
    }

    /// Appending a record is detected, proved compositionally (2026-12-11). The direct harness (writer output plus
    /// a symbolic appended record) got the CI runner killed within a minute on every attempt, even for concrete
    /// lengths. The property follows from two small harnesses without a symbolic Vec:
    ///   (a) `writer_last_is_final`: the writer's last record, and only that one, carries the final nonce;
    ///   (b) `final_nonce_not_last_rejected`: the reader rejects any sequence whose record at a non-last position
    ///       carries the final nonce for that position.
    /// Appending any record to a writer output moves the final record to a non-last position, so by (a) and (b)
    /// the reader rejects it.
    #[kani::proof]
    #[kani::unwind(14)]
    #[kani::solver(cadical)]
    fn writer_last_is_final() {
        let len: usize = kani::any();
        kani::assume(len <= 4 * CHUNK + 1);
        let plan = writer_plan(len);
        let n = plan.len();
        assert!(n >= 1 && n <= 5);
        for (k, r) in plan.iter().enumerate() {
            assert!(r.nonce == chunk_nonce(k as u32, k == n - 1));
        }
    }

    #[kani::proof]
    #[kani::unwind(14)]
    #[kani::solver(cadical)]
    fn final_nonce_not_last_rejected() {
        let recs: [Rec; 6] = [
            Rec { nonce: kani::any(), size: kani::any() },
            Rec { nonce: kani::any(), size: kani::any() },
            Rec { nonce: kani::any(), size: kani::any() },
            Rec { nonce: kani::any(), size: kani::any() },
            Rec { nonce: kani::any(), size: kani::any() },
            Rec { nonce: kani::any(), size: kani::any() },
        ];
        let n: usize = kani::any();
        kani::assume(n >= 2 && n <= 6);
        let k: usize = kani::any();
        kani::assume(k < n - 1);
        kani::assume(recs[k].nonce == chunk_nonce(k as u32, true));
        assert!(reader(&recs[..n]).is_none());
    }

    /// Swapping two records is detected.
    #[kani::proof]
    #[kani::unwind(14)]
    #[kani::solver(cadical)]
    fn stream_reorder_detected() {
        let len: usize = kani::any();
        kani::assume(len <= 4 * CHUNK + 1);
        let mut plan = writer_plan(len);
        let (x, y): (usize, usize) = (kani::any(), kani::any());
        if x < y && y < plan.len() {
            plan.swap(x, y);
            assert_eq!(reader(&plan), None);
        }
    }

    /// KDF domain separation: the v1/v2 wrap, payload and commitment labels are pairwise distinct and none is a
    /// prefix of another, so HKDF outputs for different purposes or versions never share an info string prefix.
    #[kani::proof]
    fn kdf_labels_separated() {
        let labels: [&[u8]; 5] = [wrap_info(ENVELOPE_V1), wrap_info(ENVELOPE_V2), payload_info(ENVELOPE_V1), payload_info(ENVELOPE_V2), COMMIT_INFO];
        for a in 0..labels.len() {
            for b in 0..labels.len() {
                if a != b {
                    assert!(!labels[b].starts_with(labels[a]));
                }
            }
        }
    }

    /// The stanza AAD and the key-wrap HKDF info are injective in (core hash, suite, kid): a KEK derived for one
    /// recipient stanza is never the KEK of another stanza (given the same shared secret).
    // Every buffer compared here is at most 50 bytes (AAD) or 31 bytes (wrap info); without a bound CBMC unwinds
    // memcmp without limit (CI run 48840086848 passed 5000 iterations). 52 covers both with unwinding checks on.
    #[kani::proof]
    #[kani::unwind(52)]
    #[kani::solver(cadical)]
    fn stanza_binding_injective() {
        let (h1, h2): ([u8; 32], [u8; 32]) = (kani::any(), kani::any());
        let (s1, s2): (u16, u16) = (kani::any(), kani::any());
        let (k1, k2): ([u8; 16], [u8; 16]) = (kani::any(), kani::any());
        let (a1, a2) = (stanza_aad(&h1, s1, &k1), stanza_aad(&h2, s2, &k2));
        assert_eq!(a1.len(), 50);
        assert_eq!(a1 == a2, h1 == h2 && s1 == s2 && k1 == k2);
        let v: u8 = kani::any();
        kani::assume(v == ENVELOPE_V1 || v == ENVELOPE_V2);
        let i1 = [wrap_info(v), &a1[32..]].concat();
        let i2 = [wrap_info(v), &a2[32..]].concat();
        assert_eq!(i1 == i2, s1 == s2 && k1 == k2);
    }

    // Header and record decoders, real code (J2 prep, 2026-12-24, written, not yet run). Replaces the deleted
    // `stream_extension_detected` route for the DECODER side: the harnesses below call the real `StreamIn::header`,
    // `StreamIn::record`, `parse` and `first_record` on every prefix of one symbolic input. Each prefix length is
    // CONCRETE (a loop over 0..=bound), so every read size the decoder computes from the length is concrete and
    // CBMC prunes the unreachable tails (the stanza loop, SHA3 in `parse`, symbolic-count `Vec::resize`); only the
    // byte contents are symbolic. No KEM, AEAD or hash is reached. Bounds are small on purpose (CI memory history
    // above). The BufReader capacity (16) differs from `open_stream`'s (RECORD_MAX + 4); `fill_buf` is empty iff
    // the input is exhausted for any capacity, so the decision `last` does not depend on it.

    /// Input bound for the header harnesses: one byte short of the context-length byte, the last header field whose
    /// offset does not depend on input content.
    const HB: usize = 10;
    /// Input bound for the record harnesses: a 4-byte length prefix plus up to 6 ciphertext bytes.
    const RB: usize = 10;

    /// `open_stream`'s header reader rejects every input of up to 10 bytes (every truncation of a header before
    /// its context-length byte), never panics, and reports a short input as DECODE "truncated".
    #[kani::proof]
    #[kani::unwind(13)]
    #[kani::solver(cadical)]
    fn stream_header_short_prefix_rejected() {
        let buf: [u8; HB] = kani::any();
        for l in 0..=HB {
            let mut s = StreamIn { r: BufReader::with_capacity(16, &buf[..l]) };
            let r = s.header();
            assert!(matches!(r, Err(Error::Decode(_)) | Err(Error::Version)));
            if l < 10 {
                assert!(matches!(r, Err(Error::Decode("truncated"))));
            }
        }
    }

    /// `parse_head`, the first step of `parse` (used by `open`, `rewrap` and, after `StreamIn::header`,
    /// `open_stream`), rejects every input of up
    /// to 10 bytes and never panics; a short input is DECODE "truncated" unless an earlier field is already wrong.
    #[kani::proof]
    #[kani::unwind(13)]
    #[kani::solver(cadical)]
    fn envelope_header_short_prefix_rejected() {
        // One symbolic prefix length instead of a loop over all 11: same coverage (every l in 0..=HB). The loop
        // form ran out of memory at 32 GB (J2, 2026-12-24) and again at 64 GB (P1, 2026-12-27). The harness now
        // also targets `parse_head` instead of all of `parse`, so no SHA3 or UTF-8 code is in the CBMC problem.
        let buf: [u8; HB] = kani::any();
        let l: usize = kani::any();
        kani::assume(l <= HB);
        let policy = Policy::default();
        // `parse` starts with `parse_head(..)?` and does nothing else before it returns, so an error here is
        // `parse`'s result on the same input (structural step, by reading the code; not checked by Kani).
        let mut rd = Reader::new(&buf[..l]);
        let r = parse_head(&mut rd, &policy);
        assert!(matches!(r, Err(Error::Decode(_)) | Err(Error::Version) | Err(Error::Suite(_))));
        if l < 4 {
            assert!(matches!(r, Err(Error::Decode("truncated"))));
        }
        kani::cover!(l == HB);
    }

    #[derive(Clone, Copy, PartialEq)]
    enum RecOut {
        /// No byte at all (end of stream before a record).
        Eof,
        /// Rejected (truncated or oversized record).
        Bad,
        /// A record of this many ciphertext bytes; `true` = final (no byte follows it).
        Rec(usize, bool),
    }

    /// The record decoder's outcome on every prefix of `buf`:
    ///   - a record is accepted exactly when its declared length fits in the prefix, with that length;
    ///   - it is final exactly when no byte follows it;
    ///   - extension: if a prefix ends in a final record, every longer prefix (the same stream with bytes
    ///     appended) yields the same record as NON-final. The reader then opens it under chunk_nonce(i, false) !=
    ///     chunk_nonce(i, true) (`chunk_nonce_injective`), so with an authenticating AEAD the appended stream is
    ///     rejected (`final_nonce_not_last_rejected` for the record-sequence level).
    fn check_prefix_outcomes(buf: &[u8; RB], out: &[RecOut; RB + 1]) {
        let declared = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        for l in 1..=RB {
            let complete = l >= 4 && declared <= l - 4;
            match out[l] {
                RecOut::Rec(c, last) => assert!(complete && c == declared && last == (l == 4 + c)),
                RecOut::Bad => assert!(!complete),
                RecOut::Eof => assert!(false),
            }
        }
        for k in 0..=RB {
            if let RecOut::Rec(c, true) = out[k] {
                for l in k + 1..=RB {
                    assert!(out[l] == RecOut::Rec(c, false));
                }
            }
        }
    }

    /// `open_stream`'s record reader (`StreamIn::record`, one-record lookahead): truncation is a DECODE error,
    /// the final flag is "no byte follows", and appending bytes turns a final record non-final. Inputs <= 10 bytes.
    #[kani::proof]
    #[kani::unwind(13)]
    #[kani::solver(cadical)]
    fn stream_record_lookahead_detects_extension() {
        // Two symbolic prefix lengths k <= l instead of decoding all 11 prefixes: every (k, l) pair is still
        // covered, with two `record` instances for CBMC. The all-prefix form (as in
        // `payload_first_record_detects_extension`) ran out of memory at 32 GB (J2 run, 2026-12-24).
        let buf: [u8; RB] = kani::any();
        let l: usize = kani::any();
        let k: usize = kani::any();
        kani::assume(l <= RB && k <= l);
        let decode = |n: usize| -> RecOut {
            let mut s = StreamIn { r: BufReader::with_capacity(16, &buf[..n]) };
            match s.record() {
                Ok(None) => RecOut::Eof,
                Ok(Some((ct, last))) => {
                    assert!(4 + ct.len() <= n);
                    assert!(ct[..] == buf[4..4 + ct.len()]);
                    RecOut::Rec(ct.len(), last)
                }
                Err(e) => {
                    assert!(matches!(e, Error::Decode(_)));
                    RecOut::Bad
                }
            }
        };
        let (ol, ok) = (decode(l), decode(k));
        // Per-prefix outcome (the first loop of `check_prefix_outcomes`, for prefix l).
        let declared = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if l == 0 {
            assert!(ol == RecOut::Eof);
        } else {
            let complete = l >= 4 && declared <= l - 4;
            match ol {
                RecOut::Rec(c, last) => assert!(complete && c == declared && last == (l == 4 + c)),
                RecOut::Bad => assert!(!complete),
                RecOut::Eof => assert!(false),
            }
        }
        // Extension (the second loop, for the pair k < l).
        if k < l {
            if let RecOut::Rec(c, true) = ok {
                assert!(ol == RecOut::Rec(c, false));
            }
        }
        // Non-vacuity: the extension branch is reachable.
        kani::cover!(k < l && matches!(ok, RecOut::Rec(_, true)));
    }

    /// The in-memory reader's first record (`first_record`, used by `open` and `rewrap` to pick the DEK): same
    /// framing and extension property as the streaming reader. Inputs <= 10 bytes. `first_record` returns `None`
    /// both for an empty and for a malformed payload; the empty case is mapped to `Eof` by prefix length.
    #[kani::proof]
    #[kani::unwind(13)]
    #[kani::solver(cadical)]
    fn payload_first_record_detects_extension() {
        let buf: [u8; RB] = kani::any();
        let mut out = [RecOut::Bad; RB + 1];
        for l in 0..=RB {
            let p = Parsed {
                core: Core { version: ENVELOPE_V2, flags: 0, context: Vec::new(), pre_hash: [0; 32], commitment: None, bytes: Vec::new(), hash: [0; 32] },
                stanzas: Vec::new(),
                payload: &buf[..l],
            };
            out[l] = match first_record(&p) {
                None if l == 0 => RecOut::Eof,
                None => RecOut::Bad,
                Some((ct, last)) => {
                    assert!(4 + ct.len() <= l);
                    assert!(ct[..] == buf[4..4 + ct.len()]);
                    RecOut::Rec(ct.len(), last)
                }
            };
        }
        assert!(out[0] == RecOut::Eof);
        check_prefix_outcomes(&buf, &out);
    }
}
