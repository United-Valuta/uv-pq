//! Object header, key objects, key ids, detached signatures (SPEC.md §4, §5.2).

use zeroize::Zeroizing;

use crate::encoding::{Reader, Writer};
use crate::primitives::sha3_256;
use crate::suites::{Policy, Profile, KEM_XWING, KIND, MAGIC, VERSION};
use crate::{kem_suite, sig, Error};

pub fn write_header(kind: u8, suite: u16) -> Writer {
    Writer::new().raw(MAGIC).u8(VERSION).u8(kind).u16(suite)
}

pub fn read_header(r: &mut Reader<'_>, expect_kind: u8) -> Result<u16, Error> {
    if r.raw(4)? != MAGIC {
        return Err(Error::Decode("not a UV-PQ object"));
    }
    if r.u8()? != VERSION {
        return Err(Error::Version);
    }
    if r.u8()? != expect_kind {
        return Err(Error::Decode("unexpected object kind"));
    }
    r.u16()
}

/// kid = SHA3-256("UVPQ-v1-KID\0" || u8 kind || u16 suite || pk)[0..16]
pub fn key_id(kind: u8, suite: u16, pk: &[u8]) -> [u8; 16] {
    let pre = Writer::new().raw(b"UVPQ-v1-KID\0").u8(kind).u16(suite).done();
    sha3_256(&[&pre, pk])[..16].try_into().unwrap()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub kind: u8,
    pub suite: u16,
    pub key: Vec<u8>,
    pub kid: [u8; 16],
}

pub struct SecretKey {
    pub kind: u8,
    pub suite: u16,
    pub key: Zeroizing<Vec<u8>>,
    pub public_key: PublicKey,
}

fn mk_public(kind: u8, suite: u16, key: Vec<u8>) -> PublicKey {
    PublicKey { kind, suite, kid: key_id(kind, suite, &key), key }
}

/// X-Wing (0x0001) KEM key. Kept as the default so existing callers do not change suite
/// silently; use [`generate_kem_key_suite`] or [`generate_kem_key_for`] for long-lived data.
pub fn generate_kem_key() -> SecretKey {
    generate_kem_key_suite(KEM_XWING).expect("X-Wing is always implemented")
}

/// KEM key for any implemented suite allowed by the default policy.
pub fn generate_kem_key_suite(suite: u16) -> Result<SecretKey, Error> {
    Policy::all_suites().require_kem(suite)?;
    let (sk, pk) = kem_suite::generate(suite)?;
    crate::selftest::pct_kem(suite, &sk[..], &pk)?;
    Ok(SecretKey {
        kind: KIND::KEM_SECRET_KEY,
        suite,
        key: Zeroizing::new(sk.to_vec()),
        public_key: mk_public(KIND::KEM_PUBLIC_KEY, suite, pk),
    })
}

/// KEM key for a profile: `LongLived` -> 0x0002 MLKEM1024-P384, `Interactive` -> 0x0001 X-Wing.
pub fn generate_kem_key_for(profile: Profile) -> SecretKey {
    generate_kem_key_suite(profile.kem_suite()).expect("profile suites are in the default policy")
}

/// Signature key for a profile (`root` selects the profile's root-of-trust suite).
pub fn generate_sig_key_for(profile: Profile, root: bool) -> SecretKey {
    let suite = if root { profile.root_sig_suite() } else { profile.sig_suite() };
    generate_sig_key(suite).expect("profile suites are in the default policy")
}

pub fn generate_sig_key(suite: u16) -> Result<SecretKey, Error> {
    Policy::all_suites().require_sig(suite)?;
    let (sk, pk) = sig::generate(suite)?;
    crate::selftest::pct_sig(suite, &sk, &pk)?;
    Ok(SecretKey { kind: KIND::SIG_SECRET_KEY, suite, key: sk, public_key: mk_public(KIND::SIG_PUBLIC_KEY, suite, pk) })
}

/// Rebuild a secret key (and its public key) from raw secret bytes.
pub fn secret_from_raw(kind: u8, suite: u16, key: &[u8]) -> Result<SecretKey, Error> {
    let public = match kind {
        KIND::KEM_SECRET_KEY => {
            mk_public(KIND::KEM_PUBLIC_KEY, suite, kem_suite::public_key(suite, key)?)
        }
        KIND::SIG_SECRET_KEY => mk_public(KIND::SIG_PUBLIC_KEY, suite, sig::public_from_secret(suite, key)?),
        _ => return Err(Error::Key("not a secret key kind")),
    };
    Ok(SecretKey { kind, suite, key: Zeroizing::new(key.to_vec()), public_key: public })
}

fn public_size(kind: u8, suite: u16) -> Result<usize, Error> {
    if kind == KIND::KEM_PUBLIC_KEY {
        return kem_suite::public_key_bytes(suite);
    } else if let Some(p) = crate::suites::sig_params(suite) {
        return Ok(p.pq_public_key_bytes + p.ed_key_bytes());
    }
    Err(Error::Suite(suite))
}

pub fn encode_public_key(pk: &PublicKey) -> Vec<u8> {
    write_header(pk.kind, pk.suite).bytes(&pk.key).expect("key size").done()
}

pub fn decode_public_key(buf: &[u8], kind: u8, policy: &Policy) -> Result<PublicKey, Error> {
    let mut r = Reader::new(buf);
    let suite = read_header(&mut r, kind)?;
    if kind == KIND::KEM_PUBLIC_KEY {
        policy.require_kem(suite)?;
    } else {
        policy.require_sig(suite)?;
    }
    let key = r.bytes()?;
    r.end()?;
    if key.len() != public_size(kind, suite)? {
        return Err(Error::Key("public key length"));
    }
    Ok(mk_public(kind, suite, key.to_vec()))
}

pub fn encode_secret_key(sk: &SecretKey) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(write_header(sk.kind, sk.suite).bytes(&sk.key).expect("key size").done())
}

pub fn decode_secret_key(buf: &[u8], kind: u8, policy: &Policy) -> Result<SecretKey, Error> {
    let mut r = Reader::new(buf);
    let suite = read_header(&mut r, kind)?;
    let key = r.bytes()?;
    r.end()?;
    if kind == KIND::KEM_SECRET_KEY {
        policy.require_kem(suite)?;
    } else {
        policy.require_sig(suite)?;
    }
    secret_from_raw(kind, suite, key)
}

pub struct ParsedSignature<'a> {
    pub suite: u16,
    pub kid: [u8; 16],
    pub context: &'a [u8],
    pub signature: &'a [u8],
}

// Contexts the library signs under itself (SPEC §5.2): public sign/verify refuse them.
fn is_reserved(ctx: &str) -> bool {
    // "uv-wallet/intent" (A-F2): reserved like in the TS package, where wallet intents are signed internally only.
    ctx == "uvpq-rotation" || ctx == "uvpq-rotation/seq" || ctx == "uv-wallet/intent" || ctx.starts_with("uvpq-seal/") || ctx.starts_with("uvpq-provenance/")
}

pub fn sign(signer: &SecretKey, context: &str, message: &[u8]) -> Result<Vec<u8>, Error> {
    if is_reserved(context) {
        return Err(Error::Context);
    }
    sign_internal(signer, context, message)
}

pub(crate) fn sign_internal(signer: &SecretKey, context: &str, message: &[u8]) -> Result<Vec<u8>, Error> {
    if signer.kind != KIND::SIG_SECRET_KEY {
        return Err(Error::Key("not a signature key"));
    }
    let s = sig::sign(signer.suite, &signer.key, context.as_bytes(), message)?;
    // Fault countermeasure (SPEC §5.2.1): release only a signature that verifies against the
    // stored public key, so a glitched computation or corrupted secret key is an error.
    if !sig::verify(signer.suite, &signer.public_key.key, context.as_bytes(), message, &s) {
        return Err(Error::Backend("signature failed its verify-after-sign self-check; not released"));
    }
    Ok(write_header(KIND::SIGNATURE, signer.suite).raw(&signer.public_key.kid).short(context.as_bytes())?.bytes(&s)?.done())
}

pub fn parse_signature<'a>(buf: &'a [u8], policy: &Policy) -> Result<ParsedSignature<'a>, Error> {
    let mut r = Reader::new(buf);
    let suite = read_header(&mut r, KIND::SIGNATURE)?;
    let p = policy.require_sig(suite)?;
    let kid: [u8; 16] = r.raw(16)?.try_into().unwrap();
    let context = r.short()?;
    std::str::from_utf8(context).map_err(|_| Error::Decode("invalid UTF-8"))?;
    let signature = r.bytes()?;
    r.end()?;
    if signature.len() != p.pq_signature_bytes + p.ed_sig_bytes() {
        return Err(Error::Decode("signature length"));
    }
    Ok(ParsedSignature { suite, kid, context, signature })
}

/// Ok(false) for any invalid signature; Err only for malformed/disallowed objects.
pub fn verify(signer: &PublicKey, expected_context: &str, message: &[u8], sig_object: &[u8], policy: &Policy) -> Result<bool, Error> {
    if is_reserved(expected_context) {
        return Err(Error::Context);
    }
    verify_internal(signer, expected_context, message, sig_object, policy)
}

/// At most this many signatures are looked at in one quorum check (same bound as release bundles).
pub const MAX_QUORUM_SIGNATURES: usize = 64;

/// k-of-n quorum over one `(context, message)` (Lab R1-2/R2-2, the same rule as `release::count_quorum`): counts the
/// DISTINCT signers of `signers` (by kid and suite) with a valid signature. A signature that does not parse, names
/// a key outside `signers`, repeats an already counted signer, or was made under another context does not count.
/// Returns the kids that counted when there are at least `k`, else `AUTH`. `k` must be 1..=signers.len() (`POLICY`),
/// `signers` must not list one key twice, and more than `MAX_QUORUM_SIGNATURES` signatures are refused (`DECODE`).
pub fn verify_quorum(signers: &[PublicKey], k: usize, context: &str, message: &[u8], signatures: &[&[u8]], policy: &Policy) -> Result<Vec<[u8; 16]>, Error> {
    if is_reserved(context) {
        return Err(Error::Context);
    }
    if k == 0 || k > signers.len() {
        return Err(Error::Policy(0));
    }
    for (i, a) in signers.iter().enumerate() {
        if signers[..i].iter().any(|b| b.kid == a.kid) {
            return Err(Error::Policy(0));
        }
    }
    if signatures.len() > MAX_QUORUM_SIGNATURES {
        return Err(Error::Decode("too many signatures for a quorum check"));
    }
    let mut counted: Vec<[u8; 16]> = Vec::new();
    for s in signatures {
        let Ok(p) = parse_signature(s, policy) else { continue };
        if counted.contains(&p.kid) {
            continue;
        }
        let Some(pk) = signers.iter().find(|pk| pk.kid == p.kid && pk.suite == p.suite) else { continue };
        if matches!(verify_internal(pk, context, message, s, policy), Ok(true)) {
            counted.push(p.kid);
        }
    }
    if counted.len() >= k {
        Ok(counted)
    } else {
        Err(Error::Auth)
    }
}

/// Verify many signatures over the SAME `(context, message)` by different signers, e.g. the votes of a
/// consensus round. Returns one bool per item, in order; a malformed signature object or a wrong signer is
/// `false` (never an error). Errors only for a reserved context. Uses all CPU cores for larger batches
/// (ML-DSA has no algebraic batch speed-up; the gain is parallelism and one call per certificate).
/// For a k-of-n decision use `verify_quorum`, which counts distinct signers.
pub fn verify_many(context: &str, message: &[u8], items: &[(&PublicKey, &[u8])], policy: &Policy) -> Result<Vec<bool>, Error> {
    if is_reserved(context) {
        return Err(Error::Context);
    }
    let one = |(pk, sig): &(&PublicKey, &[u8])| matches!(verify_internal(pk, context, message, sig, policy), Ok(true));
    #[cfg(not(target_arch = "wasm32"))]
    {
        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(items.len());
        if threads > 1 && items.len() >= 4 {
            let chunk = items.len().div_ceil(threads);
            let mut out = vec![false; items.len()];
            let one = &one;
            std::thread::scope(|sc| {
                for (o, it) in out.chunks_mut(chunk).zip(items.chunks(chunk)) {
                    sc.spawn(move || {
                        for (d, x) in o.iter_mut().zip(it) {
                            *d = one(x);
                        }
                    });
                }
            });
            return Ok(out);
        }
    }
    Ok(items.iter().map(one).collect())
}

pub(crate) fn verify_internal(signer: &PublicKey, expected_context: &str, message: &[u8], sig_object: &[u8], policy: &Policy) -> Result<bool, Error> {
    let s = parse_signature(sig_object, policy)?;
    if signer.kind != KIND::SIG_PUBLIC_KEY {
        return Err(Error::Key("not a signature public key"));
    }
    if s.suite != signer.suite || s.kid != signer.kid || s.context != expected_context.as_bytes() {
        return Ok(false);
    }
    Ok(sig::verify(s.suite, &signer.key, s.context, message, s.signature))
}
