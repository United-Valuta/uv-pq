//! LMS / HSS signature verification (RFC 8554), for firmware and boot images. Verification only: signing with a
//! stateful scheme needs state management that UV-PQ does not offer yet (NEXT_ROUND_PLAN A10).
//!
//! The LMS and LM-OTS mathematics is RustCrypto `lms-signature` (pinned, a release candidate). This module adds no
//! cryptography: it reads the type codes from the bytes, picks the matching typed verifier, and walks the HSS chain
//! of RFC 8554 §6.3 (each level's LMS signature signs the next level's LMS public key bytes; the last one signs the
//! message). Supported: LM_SHA256_M32_H5 and LM_SHA256_M32_H10 with LMOTS_SHA256_N32_W1..W8. Refused with
//! `UnsupportedType`: H15, H20 and H25 (lms-signature 0.1.0-rc.2 does not compile them: their array sizes are not
//! supported by hybrid-array, RustCrypto/hybrid-array#66), and the SP 800-208 sets (SHA-256/192, SHAKE256), which
//! the crate does not have. Firmware that uses taller trees cannot be checked with this version yet.

use lms_signature::lms::{self, LmsSha256M32H10, LmsSha256M32H5};
use lms_signature::ots::{LmsOtsSha256N32W1, LmsOtsSha256N32W2, LmsOtsSha256N32W4, LmsOtsSha256N32W8};
use signature::Verifier;

/// Why a signature was refused. Callers should treat every variant as "not valid".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LmsError {
    /// Truncated input, trailing bytes, or a length field that does not fit.
    Malformed,
    /// A type code outside the supported RFC 8554 SHA-256/M32 sets.
    UnsupportedType,
    /// HSS levels outside 1..=8, or Nspk + 1 != levels.
    BadLevels,
    /// The cryptographic check failed.
    Invalid,
}

const N: usize = 32; // LMOTS_SHA256_N32_* and LM_SHA256_M32_*
const ID: usize = 16;
const LMS_PUB: usize = 4 + 4 + ID + N;

fn u32_at(b: &[u8], o: usize) -> Result<u32, LmsError> {
    let s = b.get(o..o + 4).ok_or(LmsError::Malformed)?;
    Ok(u32::from_be_bytes(s.try_into().map_err(|_| LmsError::Malformed)?))
}

/// p for each LM-OTS type code (RFC 8554 Table 1).
fn ots_p(t: u32) -> Result<usize, LmsError> {
    Ok(match t {
        1 => 265,
        2 => 133,
        3 => 67,
        4 => 34,
        _ => return Err(LmsError::UnsupportedType),
    })
}

/// h for each LMS type code (RFC 8554 Table 2).
fn lms_h(t: u32) -> Result<usize, LmsError> {
    Ok(match t {
        5 => 5,
        6 => 10,
        7 => 15,
        8 => 20,
        9 => 25,
        _ => return Err(LmsError::UnsupportedType),
    })
}

/// Length of the LMS signature that starts at `sig[0]`, read from its type codes.
fn lms_sig_len(sig: &[u8]) -> Result<usize, LmsError> {
    let ots_len = 4 + N + ots_p(u32_at(sig, 4)?)? * N;
    let lms_type = u32_at(sig, 4 + ots_len)?;
    Ok(4 + ots_len + 4 + lms_h(lms_type)? * N)
}

fn verify_typed<M: lms::LmsMode>(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), LmsError> {
    let vk = lms::VerifyingKey::<M>::try_from(pk).map_err(|_| LmsError::Malformed)?;
    let s = lms::Signature::<M>::try_from(sig).map_err(|_| LmsError::Malformed)?;
    vk.verify(msg, &s).map_err(|_| LmsError::Invalid)
}

macro_rules! by_ots {
    ($h:ident, $ots:expr, $pk:expr, $m:expr, $s:expr) => {
        match $ots {
            1 => verify_typed::<$h<LmsOtsSha256N32W1>>($pk, $m, $s),
            2 => verify_typed::<$h<LmsOtsSha256N32W2>>($pk, $m, $s),
            3 => verify_typed::<$h<LmsOtsSha256N32W4>>($pk, $m, $s),
            4 => verify_typed::<$h<LmsOtsSha256N32W8>>($pk, $m, $s),
            _ => Err(LmsError::UnsupportedType),
        }
    };
}

/// Verify one LMS signature (RFC 8554 §5.4.2) under one LMS public key (`lms type || ots type || I || K`).
pub fn verify_lms(public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), LmsError> {
    if public_key.len() != LMS_PUB {
        return Err(LmsError::Malformed);
    }
    if sig.len() != lms_sig_len(sig)? {
        return Err(LmsError::Malformed);
    }
    let (lms_type, ots_type) = (u32_at(public_key, 0)?, u32_at(public_key, 4)?);
    // The signature must use the key's own types (RFC 8554 §5.4.2 steps 2b and 2f); the typed parser checks the
    // LMS type, the LM-OTS type is compared here so a mismatch is refused before any hashing.
    let sig_ots = u32_at(sig, 4)?;
    if sig_ots != ots_type {
        return Err(LmsError::Invalid);
    }
    match lms_type {
        5 => by_ots!(LmsSha256M32H5, ots_type, public_key, msg, sig),
        6 => by_ots!(LmsSha256M32H10, ots_type, public_key, msg, sig),
        _ => Err(LmsError::UnsupportedType),
    }
}

/// Verify an HSS signature (RFC 8554 §6.3) under an HSS public key (`u32 L || LMS public key`).
pub fn verify_hss(public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), LmsError> {
    if public_key.len() != 4 + LMS_PUB {
        return Err(LmsError::Malformed);
    }
    let levels = u32_at(public_key, 0)?;
    if !(1..=8).contains(&levels) {
        return Err(LmsError::BadLevels);
    }
    let nspk = u32_at(sig, 0)?;
    if nspk.checked_add(1) != Some(levels) {
        return Err(LmsError::BadLevels);
    }
    let mut key: &[u8] = &public_key[4..];
    let mut rest = &sig[4..];
    for _ in 0..nspk {
        let l = lms_sig_len(rest)?;
        let (s, after) = rest.split_at_checked(l).ok_or(LmsError::Malformed)?;
        let (next_pub, after) = after.split_at_checked(LMS_PUB).ok_or(LmsError::Malformed)?;
        verify_lms(key, next_pub, s)?;
        key = next_pub;
        rest = after;
    }
    if rest.len() != lms_sig_len(rest)? {
        return Err(LmsError::Malformed); // also refuses trailing bytes after the final signature
    }
    verify_lms(key, msg, rest)
}
