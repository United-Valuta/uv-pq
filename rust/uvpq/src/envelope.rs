//! Envelope (SPEC.md §6, §6.1): multi-recipient hybrid-KEM encryption, STREAM payload, rewrap.
//!
//! Version 2 (default) adds a key commitment in the core (attack-lab F-01):
//! `commitment = HKDF(DEK, SHA3-256(core without commitment), "UVPQ-v2-COMMIT\0", 32)`.
//! A recipient (and `rewrap`) accepts a DEK only if it reproduces the commitment, so one
//! envelope can never open to different plaintexts for different recipients.
//! Version 1 stays readable; writing it (`seal_v1`) is deprecated.

use zeroize::Zeroizing;

use crate::encoding::{Reader, Writer};
use crate::objects::{parse_signature, sign_internal, verify_internal, PublicKey, SecretKey};
use crate::primitives::{aes_gcm_open, aes_gcm_seal, ct_eq, hkdf, random, sha3_256};
use crate::suites::{Policy, AEAD_AES256GCM, KIND, MAGIC};
use crate::{kem_suite, Error};

pub const CHUNK_LOG2: u8 = 16;
const CHUNK: usize = 1 << CHUNK_LOG2;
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

fn seal_version(plaintext: &[u8], o: &SealOptions<'_>, version: u8) -> Result<Vec<u8>, Error> {
    if o.recipients.is_empty() || o.recipients.len() > MAX_RECIPIENTS {
        return Err(Error::Encode("recipient count"));
    }
    let policy = Policy::default();
    let flags = if o.signer.is_some() { FLAG_SIGNED } else { 0 };
    let dek = Zeroizing::new(random::<32>());
    let core = encode_core(version, flags, o.context.as_bytes(), &random::<32>(), &dek)?;
    let stanzas = o.recipients.iter().map(|r| wrap_for(&core, r, &dek, &policy)).collect::<Result<Vec<_>, _>>()?;
    let body: Zeroizing<Vec<u8>> = match o.signer {
        // core.hash covers the v2 commitment, so the signature binds the data key too.
        Some(s) => {
            let sig = sign_internal(s, &seal_sig_context(&core.context), &[&core.hash[..], plaintext].concat())?;
            Zeroizing::new(Writer::new().bytes(&sig)?.raw(plaintext).done())
        }
        None => Zeroizing::new(plaintext.to_vec()),
    };
    let mut w = encode_stanzas(Writer::new().raw(&core.bytes), &stanzas)?;
    let pk = payload_key(&dek, &core);
    let mut i: u32 = 0;
    let mut off = 0usize;
    loop {
        let end = (off + CHUNK).min(body.len());
        let last = end == body.len();
        w = w.bytes(&aes_gcm_seal(&pk, &chunk_nonce(i, last), &[], &body[off..end]))?;
        off = end;
        i = i.checked_add(1).ok_or(Error::Encode("too many chunks"))?;
        if last {
            break;
        }
    }
    Ok(w.done())
}

struct Parsed<'a> {
    core: Core,
    stanzas: Vec<Stanza>,
    payload: &'a [u8],
}

fn parse<'a>(env: &'a [u8], policy: &Policy) -> Result<Parsed<'a>, Error> {
    let mut r = Reader::new(env);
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
    let context = r.short()?.to_vec();
    if context.len() > MAX_CONTEXT_BYTES {
        return Err(Error::Decode("context too long"));
    }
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
// before any payload byte is used. Used by open and rewrap.
fn recover_dek(p: &Parsed<'_>, keys: &[&SecretKey]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut unwrapped_any = false;
    for k in keys.iter().filter(|k| k.kind == KIND::KEM_SECRET_KEY) {
        for s in &p.stanzas {
            if let Ok(Some(d)) = unwrap_with(&p.core, s, k) {
                unwrapped_any = true;
                if dek_matches_commitment(&p.core, &d) && dek_opens_first_record(p, &d) {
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

fn dek_opens_first_record(p: &Parsed<'_>, dek: &[u8; 32]) -> bool {
    let mut r = Reader::new(p.payload);
    if r.remaining() == 0 {
        return false;
    }
    let Ok(ct) = r.bytes_max(CHUNK + 16) else { return false };
    let last = r.remaining() == 0;
    aes_gcm_open(&payload_key(dek, &p.core), &chunk_nonce(0, last), &[], ct).is_ok()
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
        if !last && pt.len() != CHUNK {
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
    let signed = p.core.flags & FLAG_SIGNED != 0;
    let require = o.require_signature || (!o.signers.is_empty() && !o.allow_unsigned);
    if require && !signed {
        return Err(Error::Unsigned);
    }
    let dek = recover_dek(&p, o.keys)?;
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
    let dek = recover_dek(&p, using)?;
    let mut st: Vec<Stanza> = p.stanzas.iter().filter(|s| !remove.contains(&s.kid)).cloned().collect();
    for a in add {
        if !st.iter().any(|s| s.kid == a.kid) {
            st.push(wrap_for(&p.core, a, &dek, policy)?);
        }
    }
    if st.is_empty() || st.len() > MAX_RECIPIENTS {
        return Err(Error::Encode("recipient count after rewrap"));
    }
    Ok(encode_stanzas(Writer::new().raw(&p.core.bytes), &st)?.raw(p.payload).done())
}
