//! Key management (SPEC.md §7, §8): protected secret keys at rest, rotation statements, keyring.

use zeroize::Zeroizing;

use crate::encoding::{Reader, Writer};
use crate::objects::{decode_public_key, decode_secret_key, encode_public_key, encode_secret_key, parse_signature, read_header, sign_internal, verify_internal, write_header, PublicKey, SecretKey};
use crate::primitives::{aes_gcm_open, aes_gcm_seal, hkdf, random};
use crate::suites::{Policy, AEAD_AES256GCM, KIND};
use crate::Error;

const PROTECT_INFO: &[u8] = b"UVPQ-v1-PROTECT\0";
const METHOD_KEK: u8 = 1;
const METHOD_ARGON2ID: u8 = 2;
const METHOD_HARDWARE: u8 = 3;
const HW_INFO: &[u8] = b"UVPQ-v1-PROTECT-HW\0";
const HW_WRAP_PREFIX: &[u8] = b"UVPQ-v1-HWWRAP\0";
const MAX_HW_WRAPPED: usize = 4096;

/// Platform byte of a hardware-protected blob (SPEC §8 method 3). The core does not and cannot check that the
/// key really lives in that hardware; that is the platform's attestation (Android key attestation, Apple
/// Secure Enclave key attributes). The byte makes the claim explicit and authenticated.
pub mod hw_platform {
    pub const ANDROID_STRONGBOX: u8 = 1;
    pub const ANDROID_TEE: u8 = 2;
    pub const APPLE_SECURE_ENCLAVE: u8 = 3;
    /// Test double only (software); never use outside tests.
    pub const SOFTWARE_TEST: u8 = 0xF0;
}

/// A non-exportable key held in hardware (StrongBox / TEE Keystore / Secure Enclave) that wraps a 32-byte
/// data-encryption key. Implemented by the platform binding; the UV-PQ secret key never enters the hardware.
/// `aad` must be bound by the wrap (AES-GCM AAD on Android, ECIES + AES-GCM AAD on Apple).
/// Every error must be returned, never swallowed: the core fails closed and has no fallback method.
pub trait HardwareWrap {
    fn platform(&self) -> u8;
    fn alias(&self) -> &str;
    fn wrap(&self, dek: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, &'static str>;
    fn unwrap(&self, wrapped: &[u8], aad: &[u8]) -> Result<Zeroizing<[u8; 32]>, &'static str>;
}

fn hw_aad(prefix: &[u8]) -> Vec<u8> {
    let mut a = HW_WRAP_PREFIX.to_vec();
    a.extend_from_slice(prefix);
    a
}

#[derive(Clone, Copy, Debug)]
pub struct Argon2Params {
    pub memory_kib: u32,
    pub passes: u32,
    pub parallelism: u32,
}

/// Interactive default; servers should raise memory_kib.
pub const DEFAULT_ARGON2: Argon2Params = Argon2Params { memory_kib: 64 * 1024, passes: 3, parallelism: 1 };

pub enum Protector<'a> {
    Kek(&'a [u8; 32]),
    Passphrase(&'a str, Argon2Params),
    /// Method 3: random DEK wrapped by a hardware-held key; fails closed on any hardware error.
    Hardware(&'a dyn HardwareWrap),
}

fn argon2id(pass: &[u8], salt: &[u8], p: Argon2Params) -> Result<Zeroizing<[u8; 32]>, Error> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(p.memory_kib, p.passes, p.parallelism, Some(32)).map_err(|_| Error::Policy(AEAD_AES256GCM))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass, salt, &mut out[..])
        .map_err(|_| Error::Backend("argon2id"))?;
    Ok(out)
}

fn argon2_in_range(p: &Argon2Params) -> bool {
    // Upper bounds cap the work a crafted blob can force before its tag is checked (SPEC §8).
    (19 * 1024..=1024 * 1024).contains(&p.memory_kib) && (2..=10).contains(&p.passes) && (1..=8).contains(&p.parallelism)
}

pub fn protect_secret_key(sk: &SecretKey, protector: &Protector<'_>, label: &str) -> Result<Vec<u8>, Error> {
    let mut w = write_header(KIND::PROTECTED_SECRET_KEY, AEAD_AES256GCM);
    let key: Zeroizing<[u8; 32]> = match protector {
        Protector::Kek(kek) => {
            let salt = random::<32>();
            w = w.u8(METHOD_KEK).raw(&salt);
            let mut k = Zeroizing::new([0u8; 32]);
            hkdf(&kek[..], &salt, PROTECT_INFO, &mut k[..]);
            k
        }
        Protector::Passphrase(pass, p) => {
            if !argon2_in_range(p) {
                return Err(Error::Policy(AEAD_AES256GCM));
            }
            let salt = random::<16>();
            w = w.u8(METHOD_ARGON2ID).u32(p.memory_kib).u32(p.passes).u32(p.parallelism).raw(&salt);
            argon2id(pass.as_bytes(), &salt, *p)?
        }
        Protector::Hardware(hw) => {
            let alias = hw.alias().as_bytes();
            if alias.is_empty() {
                return Err(Error::Key("hardware key alias empty"));
            }
            w = w.u8(METHOD_HARDWARE).u8(hw.platform()).short(alias)?;
            let aad = hw_aad(w.as_slice());
            let dek = Zeroizing::new(random::<32>());
            let wrapped = hw.wrap(&dek, &aad).map_err(Error::Key)?;
            if wrapped.is_empty() || wrapped.len() > MAX_HW_WRAPPED {
                return Err(Error::Key("hardware wrap output size"));
            }
            // Self-check before anything is written: a wrap the same hardware cannot undo is refused now,
            // not discovered at the next unlock.
            let back = hw.unwrap(&wrapped, &aad).map_err(Error::Key)?;
            if back[..] != dek[..] {
                return Err(Error::Key("hardware wrap self-check failed"));
            }
            w = w.bytes(&wrapped)?;
            let mut k = Zeroizing::new([0u8; 32]);
            hkdf(&dek[..], &[], HW_INFO, &mut k[..]);
            k
        }
    };
    let nonce = random::<12>();
    let aad = w.short(label.as_bytes())?.raw(&nonce).done();
    let pt = encode_secret_key(sk);
    let ct = aes_gcm_seal(&key, &nonce, &aad, &pt);
    Ok(Writer::new().raw(&aad).bytes(&ct)?.done())
}

pub fn unprotect_secret_key(blob: &[u8], protector: &Protector<'_>, kind: u8, policy: &Policy) -> Result<(SecretKey, String), Error> {
    let (pt, label) = unprotect_raw(blob, protector, policy)?;
    Ok((decode_secret_key(&pt, kind, policy)?, label))
}

/// Like `unprotect_secret_key`, for callers that do not know the key kind in advance
/// (KEM or signature); the kind is read from the authenticated plaintext. One KDF run.
pub fn unprotect_secret_key_any(blob: &[u8], protector: &Protector<'_>, policy: &Policy) -> Result<(SecretKey, String), Error> {
    let (pt, label) = unprotect_raw(blob, protector, policy)?;
    let kind = *pt.get(5).ok_or(Error::Truncated)?;
    if kind != KIND::KEM_SECRET_KEY && kind != KIND::SIG_SECRET_KEY {
        return Err(Error::Decode("protected object is not a secret key"));
    }
    Ok((decode_secret_key(&pt, kind, policy)?, label))
}

fn unprotect_raw(blob: &[u8], protector: &Protector<'_>, policy: &Policy) -> Result<(Zeroizing<Vec<u8>>, String), Error> {
    let mut r = Reader::new(blob);
    let suite = read_header(&mut r, KIND::PROTECTED_SECRET_KEY)?;
    policy.require_aead(suite)?;
    let key = match (r.u8()?, protector) {
        (METHOD_KEK, Protector::Kek(kek)) => {
            let mut k = Zeroizing::new([0u8; 32]);
            hkdf(&kek[..], r.raw(32)?, PROTECT_INFO, &mut k[..]);
            k
        }
        (METHOD_ARGON2ID, Protector::Passphrase(pass, _)) => {
            let p = Argon2Params { memory_kib: r.u32()?, passes: r.u32()?, parallelism: r.u32()? };
            if !argon2_in_range(&p) {
                return Err(Error::Policy(suite));
            }
            argon2id(pass.as_bytes(), r.raw(16)?, p)?
        }
        (METHOD_HARDWARE, Protector::Hardware(hw)) => {
            let platform = r.u8()?;
            let alias = r.short()?;
            if platform != hw.platform() || alias != hw.alias().as_bytes() {
                return Err(Error::Key("blob is bound to another hardware key"));
            }
            let aad = hw_aad(&blob[..r.offset()]);
            let wrapped = r.bytes_max(MAX_HW_WRAPPED)?;
            let dek = hw.unwrap(wrapped, &aad).map_err(Error::Key)?;
            let mut k = Zeroizing::new([0u8; 32]);
            hkdf(&dek[..], &[], HW_INFO, &mut k[..]);
            k
        }
        (METHOD_HARDWARE, _) => return Err(Error::Key("blob needs its hardware key")),
        (METHOD_KEK, _) => return Err(Error::Key("blob needs a KEK")),
        (METHOD_ARGON2ID, _) => return Err(Error::Key("blob needs a passphrase")),
        _ => return Err(Error::Decode("unknown protection method")),
    };
    let label = String::from_utf8(r.short()?.to_vec()).map_err(|_| Error::Decode("label utf8"))?;
    let nonce: [u8; 12] = r.raw(12)?.try_into().unwrap();
    let aad = &blob[..r.offset()];
    let ct = r.bytes()?;
    r.end()?;
    Ok((Zeroizing::new(aes_gcm_open(&key, &nonce, aad, ct)?), label))
}

// ---- rotation statements ----

pub const REASON_SCHEDULED: u8 = 1;
pub const REASON_COMPROMISE: u8 = 2;
pub const REASON_SUITE_MIGRATION: u8 = 3;
const ROTATION_CTX: &str = "uvpq-rotation";

#[derive(Debug)]
pub struct Rotation {
    pub old_key: PublicKey,
    pub new_key: PublicKey,
    pub issued_at_ms: u64,
    pub old_key_not_after_ms: u64,
    pub reason: u8,
    pub authority_kid: [u8; 16],
    /// True only for a result of `verify_rotation_ordered`. `verify_rotation` (kind 0x30) and
    /// `verify_rotation_sequenced` check one statement in isolation: no anti-rollback guarantee, never a state update.
    pub anti_rollback: bool,
}

pub struct RotationArgs<'a> {
    pub authority: &'a SecretKey,
    pub old_key: &'a PublicKey,
    pub new_key: &'a PublicKey,
    pub new_secret: Option<&'a SecretKey>,
    pub issued_at_ms: u64,
    pub old_key_not_after_ms: u64,
    pub reason: u8,
}

pub fn issue_rotation(a: &RotationArgs<'_>) -> Result<Vec<u8>, Error> {
    rotation_checks(a)?;
    let tbs = Writer::new()
        .bytes(&encode_public_key(a.old_key))?
        .bytes(&encode_public_key(a.new_key))?
        .u64(a.issued_at_ms)
        .u64(a.old_key_not_after_ms)
        .u8(a.reason)
        .done();
    let auth_sig = sign_internal(a.authority, ROTATION_CTX, &tbs)?;
    let pop = if a.new_key.kind == KIND::SIG_PUBLIC_KEY {
        match a.new_secret {
            Some(s) if s.public_key.kid == a.new_key.kid => sign_internal(s, ROTATION_CTX, &tbs)?,
            _ => return Err(Error::Key("new signing key must sign the rotation")),
        }
    } else {
        Vec::new()
    };
    Ok(write_header(KIND::ROTATION_STATEMENT, a.authority.suite).raw(&tbs).bytes(&auth_sig)?.bytes(&pop)?.done())
}

pub fn verify_rotation(stmt: &[u8], authority: &PublicKey, policy: &Policy) -> Result<Rotation, Error> {
    let mut r = Reader::new(stmt);
    let suite = read_header(&mut r, KIND::ROTATION_STATEMENT)?;
    policy.require_sig(suite)?;
    let start = r.offset();
    let old_enc = r.bytes()?;
    let new_enc = r.bytes()?;
    let issued_at_ms = r.u64()?;
    let old_key_not_after_ms = r.u64()?;
    let reason = r.u8()?;
    let tbs = &stmt[start..r.offset()];
    let auth_sig = r.bytes()?;
    let pop = r.bytes()?;
    r.end()?;
    // SPEC §7.2: reason range, time order, and the unsigned header suite must match the authority signature.
    if !(1..=3).contains(&reason) {
        return Err(Error::Decode("rotation reason"));
    }
    if old_key_not_after_ms < issued_at_ms {
        return Err(Error::Decode("old_key_not_after_ms before issued_at_ms"));
    }
    if parse_signature(auth_sig, policy)?.suite != suite {
        return Err(Error::Decode("header suite does not match authority signature"));
    }
    let kind_of = |e: &[u8]| if e.get(5) == Some(&KIND::SIG_PUBLIC_KEY) { KIND::SIG_PUBLIC_KEY } else { KIND::KEM_PUBLIC_KEY };
    let old_key = decode_public_key(old_enc, kind_of(old_enc), policy)?;
    let new_key = decode_public_key(new_enc, kind_of(new_enc), policy)?;
    if old_key.kind != new_key.kind {
        return Err(Error::Decode("old/new key kind differ"));
    }
    if !verify_internal(authority, ROTATION_CTX, tbs, auth_sig, policy)? {
        return Err(Error::BadSignature);
    }
    if new_key.kind == KIND::SIG_PUBLIC_KEY {
        if !verify_internal(&new_key, ROTATION_CTX, tbs, pop, policy)? {
            return Err(Error::BadSignature);
        }
    } else if !pop.is_empty() {
        return Err(Error::Decode("unexpected proof"));
    }
    Ok(Rotation { old_key, new_key, issued_at_ms, old_key_not_after_ms, reason, authority_kid: authority.kid, anti_rollback: false })
}

/// Sequenced rotation statement (kind `0x31`, SPEC §7.2a, Lab R4-1): the same statement as §7.2 plus an
/// authority-signed `u64 sequence` (1, 2, ...) per key line, so ordering never rests on the wall-clock `issued_at`.
/// Signed under its own reserved context. Verify it with `verify_rotation_ordered` and a stored `RotationState`.
const ROTATION_SEQ_CTX: &str = "uvpq-rotation/seq";

pub struct SequencedRotationArgs<'a> {
    pub rotation: RotationArgs<'a>,
    pub sequence: u64,
}

fn rotation_checks(a: &RotationArgs<'_>) -> Result<(), Error> {
    if a.old_key.kind != a.new_key.kind {
        return Err(Error::Key("old/new key kind differ"));
    }
    if !(1..=3).contains(&a.reason) {
        return Err(Error::Encode("reason"));
    }
    if a.old_key_not_after_ms < a.issued_at_ms {
        return Err(Error::Encode("old_key_not_after_ms before issued_at_ms"));
    }
    Ok(())
}

pub fn issue_rotation_sequenced(s: &SequencedRotationArgs<'_>) -> Result<Vec<u8>, Error> {
    let a = &s.rotation;
    rotation_checks(a)?;
    if s.sequence == 0 {
        return Err(Error::Encode("sequence starts at 1"));
    }
    let tbs = Writer::new()
        .bytes(&encode_public_key(a.old_key))?
        .bytes(&encode_public_key(a.new_key))?
        .u64(s.sequence)
        .u64(a.issued_at_ms)
        .u64(a.old_key_not_after_ms)
        .u8(a.reason)
        .done();
    let auth_sig = sign_internal(a.authority, ROTATION_SEQ_CTX, &tbs)?;
    let pop = if a.new_key.kind == KIND::SIG_PUBLIC_KEY {
        match a.new_secret {
            Some(k) if k.public_key.kid == a.new_key.kid => sign_internal(k, ROTATION_SEQ_CTX, &tbs)?,
            _ => return Err(Error::Key("new signing key must sign the rotation")),
        }
    } else {
        Vec::new()
    };
    Ok(write_header(KIND::ROTATION_STATEMENT_SEQ, a.authority.suite).raw(&tbs).bytes(&auth_sig)?.bytes(&pop)?.done())
}

#[derive(Debug)]
pub struct SequencedRotation {
    pub rotation: Rotation,
    pub sequence: u64,
}

/// Checks one sequenced statement in isolation (signature, proof of possession, fields). Ordering needs the state:
/// use `verify_rotation_ordered`.
pub fn verify_rotation_sequenced(stmt: &[u8], authority: &PublicKey, policy: &Policy) -> Result<SequencedRotation, Error> {
    let mut r = Reader::new(stmt);
    let suite = read_header(&mut r, KIND::ROTATION_STATEMENT_SEQ)?;
    policy.require_sig(suite)?;
    let start = r.offset();
    let old_enc = r.bytes()?;
    let new_enc = r.bytes()?;
    let sequence = r.u64()?;
    let issued_at_ms = r.u64()?;
    let old_key_not_after_ms = r.u64()?;
    let reason = r.u8()?;
    let tbs = &stmt[start..r.offset()];
    let auth_sig = r.bytes()?;
    let pop = r.bytes()?;
    r.end()?;
    if sequence == 0 {
        return Err(Error::Decode("rotation sequence 0"));
    }
    if !(1..=3).contains(&reason) {
        return Err(Error::Decode("rotation reason"));
    }
    if old_key_not_after_ms < issued_at_ms {
        return Err(Error::Decode("old_key_not_after_ms before issued_at_ms"));
    }
    if parse_signature(auth_sig, policy)?.suite != suite {
        return Err(Error::Decode("header suite does not match authority signature"));
    }
    let kind_of = |e: &[u8]| if e.get(5) == Some(&KIND::SIG_PUBLIC_KEY) { KIND::SIG_PUBLIC_KEY } else { KIND::KEM_PUBLIC_KEY };
    let old_key = decode_public_key(old_enc, kind_of(old_enc), policy)?;
    let new_key = decode_public_key(new_enc, kind_of(new_enc), policy)?;
    if old_key.kind != new_key.kind {
        return Err(Error::Decode("old/new key kind differ"));
    }
    if !verify_internal(authority, ROTATION_SEQ_CTX, tbs, auth_sig, policy)? {
        return Err(Error::BadSignature);
    }
    if new_key.kind == KIND::SIG_PUBLIC_KEY {
        if !verify_internal(&new_key, ROTATION_SEQ_CTX, tbs, pop, policy)? {
            return Err(Error::BadSignature);
        }
    } else if !pop.is_empty() {
        return Err(Error::Decode("unexpected proof"));
    }
    Ok(SequencedRotation { rotation: Rotation { old_key, new_key, issued_at_ms, old_key_not_after_ms, reason, authority_kid: authority.kid, anti_rollback: false }, sequence })
}

fn sequence_of(stmt: &[u8]) -> Result<u64, Error> {
    let mut r = Reader::new(stmt);
    read_header(&mut r, KIND::ROTATION_STATEMENT_SEQ)?;
    r.bytes()?;
    r.bytes()?;
    r.u64()
}

/// What a relying party stores per key line (authority + the line's first key) and passes back after every accepted
/// rotation (Lab R4-1, same pattern as suite revocation). `sequence` 0 and no statement before the first rotation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationState {
    pub authority_kid: [u8; 16],
    /// The key that is current for this line; the next rotation must start from it.
    pub current_kid: [u8; 16],
    /// Sequence of the last accepted statement.
    pub sequence: u64,
    /// The last accepted statement itself: evidence if a different statement with the same sequence turns up.
    pub statement: Option<Vec<u8>>,
    /// Every key this line has rotated away from. None of them may become current again.
    pub retired: Vec<[u8; 16]>,
}

impl RotationState {
    pub fn new(authority_kid: [u8; 16], initial_kid: [u8; 16]) -> Self {
        RotationState { authority_kid, current_kid: initial_kid, sequence: 0, statement: None, retired: Vec::new() }
    }
}

/// Verify a sequenced rotation against the stored state. Errors (the text before ':' is the class the
/// cross-implementation vectors use):
/// - `SIGNER_UNKNOWN`: not this line's authority;
/// - `KEY` "state: ...": the stored state is inconsistent (sequence without statement, or a statement whose sequence
///   differs from the stored one);
/// - `DECODE` / `BAD_SIGNATURE` / `POLICY`: the statement itself is invalid (checked before any ordering decision, so
///   unsigned bytes are never reported as equivocation);
/// - `KEY` "equivocation: ...": a validly signed statement with the stored sequence that differs from the stored
///   statement. This is evidence that the authority key signed two histories: keep both statements and alert;
/// - `KEY` "rollback: ...": an older sequence;
/// - `KEY` "chain: ...": a newer sequence that does not start from the current key;
/// - `KEY` "re-activation: ...": the new key is the current key or a retired one;
/// - `KEY` "downgrade: ...": a legacy kind-0x30 statement (refused on this path for every state).
///
/// The same statement as the stored one is accepted again (idempotent) and returns the state unchanged. On any error
/// the caller keeps the state it has.
pub fn verify_rotation_ordered(stmt: &[u8], authority: &PublicKey, policy: &Policy, state: &RotationState) -> Result<(SequencedRotation, RotationState), Error> {
    if authority.kid != state.authority_kid {
        return Err(Error::SignerUnknown);
    }
    // Downgrade replay: an unsequenced kind-0x30 statement never enters the state-carrying path, whatever the state.
    if stmt.get(5) == Some(&KIND::ROTATION_STATEMENT) {
        return Err(Error::Key("downgrade: unsequenced rotation statement (kind 0x30) has no anti-rollback guarantee"));
    }
    match (&state.statement, state.sequence) {
        (None, 0) => {}
        (Some(s), n) if n > 0 && sequence_of(s).ok() == Some(n) => {}
        _ => return Err(Error::Key("state: sequence and stored statement do not match")),
    }
    let mut sr = verify_rotation_sequenced(stmt, authority, policy)?;
    sr.rotation.anti_rollback = true;
    if sr.sequence == state.sequence {
        return match &state.statement {
            Some(s) if s.as_slice() == stmt => Ok((sr, state.clone())),
            _ => Err(Error::Key("equivocation: a different statement with the same sequence")),
        };
    }
    if sr.sequence < state.sequence {
        return Err(Error::Key("rollback: sequence older than the last accepted one"));
    }
    if sr.rotation.old_key.kid != state.current_kid {
        return Err(Error::Key("chain: rotation does not start from the current key"));
    }
    let nk = sr.rotation.new_key.kid;
    if nk == state.current_kid || state.retired.contains(&nk) {
        return Err(Error::Key("re-activation: rotation brings back a retired key"));
    }
    let mut next = state.clone();
    next.retired.push(state.current_kid);
    next.current_kid = nk;
    next.sequence = sr.sequence;
    next.statement = Some(stmt.to_vec());
    Ok((sr, next))
}

// ---- keyring ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyState {
    Active,
    DecryptOnly,
    Retired,
}

/// Exactly one active key per kind; older keys stay decrypt-only until rewrapped, then retired.
#[derive(Default)]
pub struct Keyring {
    entries: Vec<(SecretKey, KeyState)>,
}

impl Keyring {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn add(&mut self, key: SecretKey, state: KeyState) -> Result<(), Error> {
        if self.entries.iter().any(|(k, _)| k.public_key.kid == key.public_key.kid) {
            return Err(Error::Key("duplicate key"));
        }
        if state == KeyState::Active {
            for (k, s) in self.entries.iter_mut() {
                if k.kind == key.kind && *s == KeyState::Active {
                    *s = KeyState::DecryptOnly;
                }
            }
        }
        self.entries.push((key, state));
        Ok(())
    }
    pub fn active(&self, kind: u8) -> Result<&SecretKey, Error> {
        self.entries.iter().find(|(k, s)| k.kind == kind && *s == KeyState::Active).map(|(k, _)| k).ok_or(Error::NoKey)
    }
    pub fn usable(&self, kind: u8) -> Vec<&SecretKey> {
        self.entries.iter().filter(|(k, s)| k.kind == kind && *s != KeyState::Retired).map(|(k, _)| k).collect()
    }
    pub fn retire(&mut self, kid: &[u8; 16]) -> Result<(), Error> {
        let e = self.entries.iter_mut().find(|(k, _)| &k.public_key.kid == kid).ok_or(Error::NoKey)?;
        if e.1 == KeyState::Active {
            return Err(Error::Key("rotate before retiring the active key"));
        }
        e.1 = KeyState::Retired;
        Ok(())
    }
    pub fn states(&self) -> Vec<([u8; 16], u8, u16, KeyState)> {
        self.entries.iter().map(|(k, s)| (k.public_key.kid, k.kind, k.suite, *s)).collect()
    }
}
