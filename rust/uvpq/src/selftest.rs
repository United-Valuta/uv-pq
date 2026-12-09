//! Power-on self-tests and pairwise consistency tests (FIPS 140-3 readiness; see SELF_TESTS.md).
//!
//! `ensure()` runs the known-answer tests (CASTs) once per process and caches the outcome. If any test fails,
//! every later call returns the same error: the module stays in an error state and offers no cryptographic
//! service (the C ABI checks `ensure()` before every call). `run()` repeats the tests on demand.
//!
//! The known answers in `selftest_kat.bin` were computed by OpenSSL 3.5 (`ts/tools/gen-selftest-kats.ts`), an
//! implementation independent of the RustCrypto backend tested here. This is readiness work for a future
//! FIPS 140-3 validation; UV-PQ is NOT a validated module.

use std::sync::OnceLock;

use ed25519_dalek::{Signer as _, SigningKey as EdSk, VerifyingKey as EdVk};
use ml_dsa::{MlDsa65, MlDsa87};
use ml_kem::{Decapsulate, DecapsulationKey1024, DecapsulationKey768, KeyExport, Seed};
use slh_dsa::{Sha2_128s, Sha2_256s};
use x25519_dalek::{PublicKey as XPub, StaticSecret};

use crate::encoding::Reader;
use crate::primitives::{aes_gcm_open, aes_gcm_seal, ct_eq, hkdf, sha3_256, sha512, shake256};
use crate::{mlkem1024_p384, sig, Error};

const KAT: &[u8] = include_bytes!("selftest_kat.bin");
const RECORDS: usize = 51;

static STATE: OnceLock<Result<(), Error>> = OnceLock::new();

/// Run the self-tests once per process; afterwards return the cached outcome (error state is permanent).
pub fn ensure() -> Result<(), Error> {
    STATE.get_or_init(run).clone()
}

fn fail(what: &'static str) -> Error {
    Error::Backend(what)
}

fn check(ok: bool, what: &'static str) -> Result<(), Error> {
    if ok { Ok(()) } else { Err(fail(what)) }
}

fn records(kat: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut r = Reader::new(kat);
    let mut v = Vec::with_capacity(RECORDS);
    while r.remaining() > 0 {
        v.push(r.bytes().map_err(|_| fail("self-test data malformed"))?);
    }
    check(v.len() == RECORDS, "self-test data has the wrong number of records")?;
    Ok(v)
}

fn arr<const N: usize>(b: &[u8], what: &'static str) -> Result<[u8; N], Error> {
    b.try_into().map_err(|_| fail(what))
}

/// Run every known-answer test now. Returns `Error::Backend("self-test ...")` naming the first failure.
pub fn run() -> Result<(), Error> {
    run_on(KAT)
}

/// Run the known-answer tests against the given data (tests use it to prove that every record is checked).
#[doc(hidden)]
pub fn run_on(kat: &[u8]) -> Result<(), Error> {
    let k = records(kat)?;

    // Hashes, XOF, KDF
    check(sha3_256(&[k[0]])[..] == *k[1], "self-test SHA3-256")?;
    check(sha512(&[k[2]])[..] == *k[3], "self-test SHA-512")?;
    let mut x = [0u8; 64];
    shake256(k[4], &mut x);
    check(x[..] == *k[5], "self-test SHAKE256")?;
    let mut okm = [0u8; 64];
    hkdf(k[6], k[7], k[8], &mut okm);
    check(okm[..] == *k[9], "self-test HKDF-SHA-512")?;

    // AES-256-GCM: encrypt KAT, decrypt KAT, and a corrupted tag must be refused
    let key = arr::<32>(k[10], "self-test AES key length")?;
    let nonce = arr::<12>(k[11], "self-test AES nonce length")?;
    check(aes_gcm_seal(&key, &nonce, k[12], k[13]) == k[14], "self-test AES-256-GCM encrypt")?;
    check(aes_gcm_open(&key, &nonce, k[12], k[14]).map(|p| p == k[13]).unwrap_or(false), "self-test AES-256-GCM decrypt")?;
    let mut bad = k[14].to_vec();
    *bad.last_mut().ok_or(fail("self-test AES data"))? ^= 1;
    check(aes_gcm_open(&key, &nonce, k[12], &bad).is_err(), "self-test AES-256-GCM tag check")?;

    // ML-KEM-768 / ML-KEM-1024: key generation from (d || z) and decapsulation
    let mut seed = Seed::default();
    seed.copy_from_slice(k[15]);
    let dk = DecapsulationKey768::from_seed(seed);
    check(dk.encapsulation_key().to_bytes()[..] == *k[16], "self-test ML-KEM-768 keygen")?;
    let ss = dk.decapsulate_slice(k[17]).map_err(|_| fail("self-test ML-KEM-768 ciphertext"))?;
    check(ct_eq(&ss, k[18]), "self-test ML-KEM-768 decaps")?;
    check(implicit_rejection_ok(k[15], k[17], |c| dk.decapsulate_slice(c).ok().map(|s| s.to_vec())), "self-test ML-KEM-768 implicit rejection")?;
    let mut seed = Seed::default();
    seed.copy_from_slice(k[19]);
    let dk = DecapsulationKey1024::from_seed(seed);
    check(dk.encapsulation_key().to_bytes()[..] == *k[20], "self-test ML-KEM-1024 keygen")?;
    let ss = dk.decapsulate_slice(k[21]).map_err(|_| fail("self-test ML-KEM-1024 ciphertext"))?;
    check(ct_eq(&ss, k[22]), "self-test ML-KEM-1024 decaps")?;
    check(implicit_rejection_ok(k[19], k[21], |c| dk.decapsulate_slice(c).ok().map(|s| s.to_vec())), "self-test ML-KEM-1024 implicit rejection")?;

    // ML-DSA-65 / ML-DSA-87: key generation from xi, verification KAT, and a changed message must fail
    check(sig::mldsa_pub::<MlDsa65>(k[23]) == k[24], "self-test ML-DSA-65 keygen")?;
    check(sig::mldsa_verify::<MlDsa65>(k[24], k[25], k[26], k[27]), "self-test ML-DSA-65 verify")?;
    check(!sig::mldsa_verify::<MlDsa65>(k[24], b"other", k[26], k[27]), "self-test ML-DSA-65 negative")?;
    check(sig::mldsa_pub::<MlDsa87>(k[28]) == k[29], "self-test ML-DSA-87 keygen")?;
    check(sig::mldsa_verify::<MlDsa87>(k[29], k[30], k[31], k[32]), "self-test ML-DSA-87 verify")?;
    check(!sig::mldsa_verify::<MlDsa87>(k[29], b"other", k[31], k[32]), "self-test ML-DSA-87 negative")?;

    // SLH-DSA-SHA2-128s / -256s: verification KAT
    check(sig::slh_verify::<Sha2_128s>(k[33], k[34], k[35], k[36]), "self-test SLH-DSA-SHA2-128s verify")?;
    check(sig::slh_verify::<Sha2_256s>(k[37], k[38], k[39], k[40]), "self-test SLH-DSA-SHA2-256s verify")?;

    // Ed25519 (deterministic: signing KAT), X25519, P-384 ECDH
    let ed = EdSk::from_bytes(&arr::<32>(k[41], "self-test Ed25519 seed length")?);
    check(ed.verifying_key().to_bytes()[..] == *k[42], "self-test Ed25519 keygen")?;
    check(ed.sign(k[43]).to_bytes()[..] == *k[44], "self-test Ed25519 sign")?;
    let vk = EdVk::from_bytes(&arr::<32>(k[42], "self-test Ed25519 pk length")?).map_err(|_| fail("self-test Ed25519 pk"))?;
    let es = ed25519_dalek::Signature::from_bytes(&arr::<64>(k[44], "self-test Ed25519 sig length")?);
    check(vk.verify_strict(k[43], &es).is_ok(), "self-test Ed25519 verify")?;
    let xs = StaticSecret::from(arr::<32>(k[45], "self-test X25519 sk length")?);
    let xp = XPub::from(arr::<32>(k[46], "self-test X25519 pk length")?);
    check(xs.diffie_hellman(&xp).as_bytes()[..] == *k[47], "self-test X25519")?;
    let ps = mlkem1024_p384::random_scalar(k[48]).map_err(|_| fail("self-test P-384 scalar"))?;
    let pp = mlkem1024_p384::decode_element(k[49]).ok_or(fail("self-test P-384 point"))?;
    check(ct_eq(&mlkem1024_p384::dh(&ps, &pp)[..], k[50]), "self-test P-384 ECDH")?;
    Ok(())
}

/// FIPS 203 Alg. 18: decapsulating a ciphertext that does not re-encrypt gives K = J(z || c) = SHAKE256(z || c, 32).
/// Corrupting one ciphertext byte must give exactly that value. Without this check the z half of the seed
/// (bytes 32..64) is never exercised: key generation and valid decapsulation do not read it (found by the
/// corrupted-record test on CI, 2026-12-09).
fn implicit_rejection_ok(seed: &[u8], ct: &[u8], decaps: impl Fn(&[u8]) -> Option<Vec<u8>>) -> bool {
    if seed.len() != 64 || ct.is_empty() {
        return false;
    }
    let mut bad = ct.to_vec();
    bad[0] ^= 1;
    let mut input = seed[32..].to_vec();
    input.extend_from_slice(&bad);
    let mut want = [0u8; 32];
    shake256(&input, &mut want);
    decaps(&bad).map(|got| ct_eq(&got, &want)).unwrap_or(false)
}

/// Pairwise consistency test for a freshly generated KEM key (FIPS 140-3 IG 10.3.A): encapsulate to the
/// public key, decapsulate with the secret key, compare. A failing key is never returned to the caller.
pub(crate) fn pct_kem(suite: u16, sk: &[u8], pk: &[u8]) -> Result<(), Error> {
    let (ss, ct) = crate::kem_suite::encapsulate(suite, pk)?;
    let back = crate::kem_suite::decapsulate(suite, &ct, sk)?;
    check(ct_eq(&ss[..], &back[..]), "pairwise consistency test failed (KEM)")
}

/// Pairwise consistency test for a freshly generated signature key: sign a fixed message and verify it.
/// Skipped for SLH-DSA (one signature costs seconds); SLH-DSA keys are instead re-derived on import
/// (PK.root check) and every SLH-DSA signature is computed twice and compared (SPEC §5.2.1).
pub(crate) fn pct_sig(suite: u16, sk: &[u8], pk: &[u8]) -> Result<(), Error> {
    let p = crate::suites::sig_params(suite).ok_or(Error::Suite(suite))?;
    if matches!(p.pq, crate::suites::PqSig::SlhDsaSha2_128s | crate::suites::PqSig::SlhDsaSha2_256s) {
        return Ok(());
    }
    let m = b"UV-PQ pairwise consistency test";
    let s = sig::sign(suite, sk, b"uvpq-selftest/pct", m)?;
    check(sig::verify(suite, pk, b"uvpq-selftest/pct", m, &s), "pairwise consistency test failed (signature)")
}
