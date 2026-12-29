//! Constant-time taint check (R-07b) for the secret-key operations UV-PQ runs on its pinned primitives.
//!
//! Method (Langley's ctgrind, as used by mlkem-native, BoringSSL, libsodium): secret bytes are marked
//! "undefined" with a Valgrind memcheck client request. memcheck then reports any conditional branch or
//! memory address that depends on them. Results are declassified (marked defined) before they are compared.
//! Run under `valgrind --error-exitcode=1`; `leak` runs a deliberately leaky function that MUST be reported
//! (negative control, proves the harness detects leaks).
//!
//! What is covered: ML-KEM-768 and ML-KEM-1024 decapsulation (expanded key tainted, the public seed rho
//! declassified), X25519, P-384 ECDH, Ed25519 signing, AES-256-GCM encryption AND decryption (valid and
//! forged tag: the tag comparison must not branch on the key or plaintext), HKDF-SHA-512, SHA3-256 (the
//! X-Wing and ML-KEM-1024+P-384 combiners hash both shared secrets) and the `subtle` equality UV-PQ uses
//! for key-commitment checks. `uvpq-ct-valgrind mldsa` runs ML-DSA-65 signing (informational, see below);
//! `uvpq-ct-valgrind frodo` runs FrodoKEM-1344-SHAKE decapsulation (KEM 0x0004, informational, see `frodo`).
//! `uvpq-ct-valgrind libcrux` runs the SHIPPING ML-KEM-768/1024 decapsulation (libcrux, since 2026-12-11), both the
//! dispatching entry point and the formally verified portable code, valid and implicit-rejection ciphertexts.
//! The full map of secret paths and how each is covered: SIDE_CHANNELS.md.
//! What is NOT covered here and why:
//! - ML-DSA signing: the FIPS 204 rejection loop branches on secret-dependent values by design (how many
//!   attempts were needed). Checking it needs declassification hooks inside the ml-dsa crate.
//! - SLH-DSA signing: tree indices come from a digest over R = PRF(sk.prf, ...), which is public in the
//!   signature but derived from secret data, so memory addresses depend on it by design.
//! - Key generation from seeds: it derives public values (rho, A, public keys) from the secret seed.
//! - The decisions UV-PQ itself takes on results (X25519 low-order refusal, AEAD tag accept/reject) are
//!   public outcomes and are not part of this check.

use slh_dsa::{Sha2_128s, SigningKey as SlhSk};
use std::hint::black_box;
use std::mem::size_of_val;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use ed25519_dalek::{Signer as _, SigningKey};
use frodo_kem::{Algorithm, Ciphertext};
use hkdf::Hkdf;
use rand_core::{TryCryptoRng, TryRng};
use ml_kem::{Decapsulate, DecapsulationKey1024, DecapsulationKey768, KeyExport, Seed, B32};
use sha2::Sha512;
use sha3::{Digest as _, Sha3_256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as XPub, StaticSecret};

unsafe extern "C" {
    fn uvct_secret(p: *const u8, n: usize);
    fn uvct_public(p: *const u8, n: usize);
}

fn secret<T: ?Sized>(x: &T) {
    unsafe { uvct_secret(x as *const T as *const u8, size_of_val(x)) }
}
fn public<T: ?Sized>(x: &T) {
    unsafe { uvct_public(x as *const T as *const u8, size_of_val(x)) }
}

unsafe extern "C" {
    fn malloc_usable_size(p: *const u8) -> usize; // glibc; Valgrind replaces it with its own allocator's answer
}

/// Taint a whole key object (and the heap blocks it owns), then declassify:
/// - every copy of a known public byte string (e.g. ML-KEM rho),
/// - every aligned 8-byte word that is a pointer into the heap. Pointers are not key material; tainting
///   them would make every load through them, and the final `free`, look like a leak (harness artifact).
///   The heap blocks they point to ARE tainted, one level deep, with the same rules.
fn secret_except<T>(obj: &T, public_parts: &[&[u8]]) {
    let probe = Box::new([0u8; 64]);
    let heap = (&*probe as *const [u8; 64] as usize).saturating_sub(1 << 28)..(&*probe as *const [u8; 64] as usize) + (1 << 28);
    let mut pointers = 0usize;
    taint_region(obj as *const T as *const u8, size_of_val(obj), public_parts, &heap, 1, &mut pointers);
    eprintln!("  (key object {} bytes, {} owned heap pointer(s) declassified)", size_of_val(obj), pointers);
}

fn taint_region(p: *const u8, n: usize, public_parts: &[&[u8]], heap: &std::ops::Range<usize>, depth: u8, pointers: &mut usize) {
    unsafe { uvct_public(p, n) }; // padding is "undefined" to memcheck; the scans below must not branch on it
    let bytes = unsafe { std::slice::from_raw_parts(p, n) };
    let mut spans = Vec::new();
    for needle in public_parts {
        for i in 0..n.saturating_sub(needle.len()) + 1 {
            if &bytes[i..i + needle.len()] == *needle {
                spans.push((i, needle.len()));
            }
        }
    }
    let mut owned = Vec::new();
    let first = (8 - (p as usize % 8)) % 8;
    let mut i = first;
    while i + 8 <= n {
        let w = usize::from_ne_bytes(bytes[i..i + 8].try_into().unwrap());
        if heap.contains(&w) && w % 8 == 0 {
            spans.push((i, 8));
            owned.push(w as *const u8);
        }
        i += 8;
    }
    unsafe { uvct_secret(p, n) };
    for (i, l) in spans {
        unsafe { uvct_public(p.add(i), l) }
    }
    *pointers += owned.len();
    if depth > 0 {
        for q in owned {
            let size = unsafe { malloc_usable_size(q) };
            if size > 0 {
                taint_region(q, size, public_parts, heap, depth - 1, pointers);
            }
        }
    }
}

fn det_bytes<const N: usize>(tag: u8) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(tag);
    }
    out
}

fn check(name: &str, ok: bool) {
    eprintln!("{name}: {}", if ok { "ok" } else { "MISMATCH" });
    assert!(ok, "{name}: functional mismatch");
}

macro_rules! mlkem_case {
    ($name:expr, $dk:ty, $tag:expr) => {{
        let mut seed = Seed::default();
        seed.copy_from_slice(&det_bytes::<64>($tag));
        let dk = <$dk>::from_seed(seed);
        let ek_bytes = dk.encapsulation_key().to_bytes();
        let rho = ek_bytes[ek_bytes.len() - 32..].to_vec();
        let mut m = B32::default();
        m.copy_from_slice(&det_bytes::<32>($tag + 1));
        let (ct, ss_enc) = dk.encapsulation_key().encapsulate_deterministic(&m);
        secret_except(&dk, &[&rho]);
        let ss = dk.decapsulate_slice(&ct[..]).expect("ciphertext length");
        public(&ss);
        check($name, ss[..] == ss_enc[..]);
        // implicit rejection path: a modified ciphertext must also run without secret-dependent branches
        let mut bad = ct.to_vec();
        bad[0] ^= 1;
        let ss_bad = dk.decapsulate_slice(&bad).expect("ciphertext length");
        public(&ss_bad);
        check(concat!($name, " (implicit rejection)"), ss_bad[..] != ss_enc[..]);
    }};
}

fn run_all() {
    mlkem_case!("ML-KEM-768 decapsulate", DecapsulationKey768, 1);
    mlkem_case!("ML-KEM-1024 decapsulate", DecapsulationKey1024, 3);

    // X25519
    let a = StaticSecret::from(det_bytes::<32>(5));
    let b = StaticSecret::from(det_bytes::<32>(6));
    let pb = XPub::from(&b);
    let expect = b.diffie_hellman(&XPub::from(&a)).to_bytes();
    secret(&a);
    let got = a.diffie_hellman(&pb).to_bytes();
    public(&got);
    check("X25519", got == expect);

    // P-384 ECDH (the classical half of MLKEM1024-P384)
    let ka = p384::SecretKey::from_slice(&det_bytes::<48>(7)).expect("scalar in range");
    let kb = p384::SecretKey::from_slice(&det_bytes::<48>(8)).expect("scalar in range");
    let pb = kb.public_key();
    let expect = kb.diffie_hellman(&ka.public_key()).raw_secret_bytes().to_vec();
    secret(&ka);
    let ss = ka.diffie_hellman(&pb);
    let got = ss.raw_secret_bytes().to_vec();
    public(&got[..]);
    check("P-384 ECDH", got == expect);

    // P-256 ECDH (the classical half of SecP256r1MLKEM768, rust/uvpq/src/tls_hybrid.rs and the OpenSSL provider;
    // assurance CT-1, 2026-12-29)
    let ka = p256::SecretKey::from_slice(&det_bytes::<32>(40)).expect("scalar in range");
    let kb = p256::SecretKey::from_slice(&det_bytes::<32>(41)).expect("scalar in range");
    let pb = kb.public_key();
    let expect = kb.diffie_hellman(&ka.public_key()).raw_secret_bytes().to_vec();
    secret(&ka);
    let ss = ka.diffie_hellman(&pb);
    let got = ss.raw_secret_bytes().to_vec();
    public(&got[..]);
    check("P-256 ECDH", got == expect);

    // Ed25519 signing (the classical half of every UV-PQ signature suite)
    let sk = SigningKey::from_bytes(&det_bytes::<32>(9));
    let vk_bytes = sk.verifying_key().to_bytes();
    let reference = sk.sign(b"uv-pq ct check").to_bytes();
    secret_except(&sk, &[&vk_bytes]);
    let sig = sk.sign(b"uv-pq ct check").to_bytes();
    public(&sig);
    check("Ed25519 sign", sig == reference);

    // AES-256-GCM encryption (payload and stanza wrap)
    let key = det_bytes::<32>(10);
    let nonce = [0u8; 12];
    let pt = det_bytes::<100>(11);
    let reference = Aes256Gcm::new((&key).into()).encrypt((&nonce).into(), Payload { msg: &pt, aad: b"" }).unwrap();
    secret(&key);
    secret(&pt);
    let c = Aes256Gcm::new((&key).into());
    let ctx = c.encrypt((&nonce).into(), Payload { msg: &pt, aad: b"" }).unwrap();
    public(&ctx[..]);
    check("AES-256-GCM encrypt", ctx == reference);

    // HKDF-SHA-512 (KEK, payload key, commitment)
    let ikm = det_bytes::<32>(12);
    let mut reference = [0u8; 32];
    Hkdf::<Sha512>::new(Some(b"salt"), &ikm).expand(b"UVPQ-v2-PAYLOAD\0", &mut reference).unwrap();
    secret(&ikm);
    let mut okm = [0u8; 32];
    Hkdf::<Sha512>::new(Some(b"salt"), &ikm).expand(b"UVPQ-v2-PAYLOAD\0", &mut okm).unwrap();
    public(&okm);
    check("HKDF-SHA-512", okm == reference);

    // SHA3-256 over secret input (X-Wing combiner: ss_M || ss_X || ct_X || pk_X || label)
    let ss = det_bytes::<64>(19);
    let reference: [u8; 32] = Sha3_256::digest(&ss).into();
    secret(&ss);
    let got: [u8; 32] = Sha3_256::digest(&ss).into();
    public(&got);
    check("SHA3-256 (combiner)", got == reference);

    // Constant-time equality (subtle), as uvpq::primitives::ct_eq
    let a = det_bytes::<32>(20);
    let mut b = a;
    b[31] ^= 0x80;
    secret(&a);
    secret(&b);
    let eq = bool::from(a[..].ct_eq(&b[..]));
    public(&eq);
    // Re-read from memory: without it the compiler reuses the register copy taken before `public`, and the
    // harness reports its own print of the (public) result (first CI run, 2026-12-09).
    let eq = unsafe { std::ptr::read_volatile(&eq) };
    check("subtle ct_eq", !eq);

}

/// SLH-DSA-SHA2-128s signing, sk_seed tainted (NOT in the default run; `uvpq-ct-valgrind slh`).
/// Known result (CI 2026-12-09): memcheck reports the WOTS+ chain loop (slh-dsa wots.rs:75). On the upper
/// hypertree layers WOTS+ signs the ROOT of the XMSS tree below, and that root is computed from sk_seed, so the
/// taint reaches the chain lengths. Those roots are public (every verifier recomputes them from the signature),
/// so this is a limit of the outside-in taint method, not a leak. Checking SLH-DSA properly needs
/// declassification inside the library (annotate the roots), which this harness cannot do from outside.
fn slh() {
    // SLH-DSA-SHA2-128s signing (PQ half of suite 0x0103, release/root signing). Only sk_seed is tainted:
    // sk_prf feeds R = PRF_msg(sk_prf, opt_rand, M), which is PUBLISHED in the signature and selects the
    // FORS/hypertree indices, so tainting it would report the (public) tree walk. What this checks is that the
    // WOTS+/FORS secret values derived from sk_seed never steer a branch or a memory address.
    let (sk_seed, sk_prf, pk_seed) = (det_bytes::<16>(14), det_bytes::<16>(15), det_bytes::<16>(16));
    let slh = SlhSk::<Sha2_128s>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    let vkr: &slh_dsa::VerifyingKey<Sha2_128s> = slh.as_ref();
    let vk = Vec::from(&vkr.to_bytes()[..]);
    let reference = Vec::from(&slh.try_sign_with_context(b"uv-pq ct check", b"UVPQ-SIG-SLHDSA128S-ED25519", None).unwrap());
    secret_except(&slh, &[&sk_prf[..], &vk[..16], &vk[16..]]);
    let sig = Vec::from(&slh.try_sign_with_context(b"uv-pq ct check", b"UVPQ-SIG-SLHDSA128S-ED25519", None).unwrap());
    public(&sig[..]);
    check("SLH-DSA-SHA2-128s sign (sk_seed tainted)", sig == reference);
}

/// ML-DSA-65 signing, expanded signing key tainted (NOT in the default run; `uvpq-ct-valgrind mldsa`).
/// Expected: memcheck reports the FIPS 204 rejection test (norm checks on z, r0, ct0 and the hint count),
/// which branches on secret-derived values BY DESIGN; FIPS 204 treats the number of attempts as allowed to
/// leak. What the run is for: any report OUTSIDE the rejection checks (NTT, decomposition, hint making,
/// sampling, packing) is a real finding. The workflow keeps the log as an artifact; it does not gate.
/// AES-256-GCM decryption, valid and forged tag (stanza unwrap, payload open, KEK unprotect). Informational:
/// the library branches on the tag-check result, which depends on the key and is reported by this method even
/// though success/failure is public by design (THREAT_MODEL A8). Expected report: that one branch, nothing in
/// CTR or GHASH. Anything else is a finding.
fn aesgcm_open() {
    let nonce = [0u8; 12];
    let key = det_bytes::<32>(17);
    let pt = det_bytes::<64>(18);
    let good = Aes256Gcm::new((&key).into()).encrypt((&nonce).into(), Payload { msg: &pt, aad: b"aad" }).unwrap();
    let mut forged = good.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    secret(&key);
    let c = Aes256Gcm::new((&key).into());
    let opened = c.decrypt((&nonce).into(), Payload { msg: &good, aad: b"aad" });
    let refused = c.decrypt((&nonce).into(), Payload { msg: &forged, aad: b"aad" });
    let (ok_open, ok_refuse) = (opened.is_ok(), refused.is_err());
    public(&ok_open);
    public(&ok_refuse);
    let opened = opened.unwrap_or_default();
    public(&opened[..]);
    check("AES-256-GCM decrypt (valid + forged tag)", ok_open && ok_refuse && opened == pt);

}

fn mldsa() {
    use ml_dsa::{ExpandedSigningKey, MlDsa65};
    let xi = ml_dsa::B32::from(det_bytes::<32>(21));
    let sk = ExpandedSigningKey::<MlDsa65>::from_seed(&xi);
    let vk = sk.verifying_key().encode();
    let rnd = ml_dsa::B32::from(det_bytes::<32>(22));
    let msg: [&[u8]; 3] = [&[0u8, 0u8], b"", b"uv-pq ct check"];
    let reference = sk.sign_internal(&msg, &rnd).encode().to_vec();
    secret_except(&sk, &[&vk[..32]]);
    let sig = sk.sign_internal(&msg, &rnd).encode().to_vec();
    public(&sig[..]);
    check("ML-DSA-65 sign (expanded key tainted, informational)", sig == reference);
}

/// Hands a fixed byte string to FrodoKEM KeyGen as its randomness (as rust/uvpq/src/frodo1344_mlkem1024_p384.rs).
struct SeedRng<'a> {
    buf: &'a [u8],
    at: usize,
}

impl SeedRng<'_> {
    fn take(&mut self, dst: &mut [u8]) {
        let end = self.at + dst.len();
        assert!(end <= self.buf.len(), "FrodoKEM KeyGen read more randomness than expected");
        dst.copy_from_slice(&self.buf[self.at..end]);
        self.at = end;
    }
}

impl TryRng for SeedRng<'_> {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.take(&mut b);
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.take(&mut b);
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.take(dst);
        Ok(())
    }
}

impl TryCryptoRng for SeedRng<'_> {}

/// FrodoKEM-1344-SHAKE decapsulation (the FrodoKEM half of KEM suite 0x0004), valid and modified ciphertext
/// (NOT in the default run; `uvpq-ct-valgrind frodo`, informational until a first clean CI run).
/// Secret key layout (frodo-kem hazmat::DecryptionKeyRef, FrodoKEM spec): s (32, the implicit-rejection value)
/// || pk = seedA || b (21 520, public) || S^T (21 504, secret) || pkh (32, = SHAKE256(pk), public). s and S^T are
/// tainted, pk and pkh declassified. Expected: no report. Decapsulation re-encrypts and compares c' with c, then
/// selects k' or s: both must be branch-free on the comparison result (it depends on S). A report in the
/// comparison/selection is a finding for frodo-kem; reports in the matrix multiplication or sampling likewise.
/// Not covered: KeyGen (derives the public b from S by design).
fn frodo() {
    const FRODO: Algorithm = Algorithm::FrodoKem1344Shake;
    let randomness = det_bytes::<112>(23); // s || seedSE || z
    let mut rng = SeedRng { buf: &randomness, at: 0 };
    let (ek, dk) = FRODO.generate_keypair(&mut rng);
    assert_eq!(rng.at, 112, "FrodoKEM KeyGen randomness");
    let (ct, ss_enc) = FRODO.encapsulate(&ek, det_bytes::<32>(24), det_bytes::<64>(25)).expect("encapsulate");
    let mut bad = ct.value().to_vec();
    bad[5] ^= 1; // inside c1: implicit rejection path
    let bad = Ciphertext::from_bytes(FRODO, &bad).expect("ciphertext length");
    let (sk, pk) = (dk.value(), ek.value());
    assert_eq!(sk.len(), 32 + pk.len() + 21_504 + 32, "FrodoKEM-1344 secret key length");
    assert!(&sk[32..32 + pk.len()] == pk, "FrodoKEM secret key layout s || pk || S^T || pkh");
    secret(sk);
    public(&sk[32..32 + pk.len()]);
    public(&sk[sk.len() - 32..]);
    let (ss, mu) = FRODO.decapsulate(&dk, &ct).expect("decapsulate");
    public(ss.value());
    public(&mu[..]);
    check("FrodoKEM-1344-SHAKE decapsulate (s, S^T tainted, informational)", ss.value() == ss_enc.value());
    let (ss_bad, mu_bad) = FRODO.decapsulate(&dk, &bad).expect("decapsulate");
    public(ss_bad.value());
    public(&mu_bad[..]);
    check("FrodoKEM-1344-SHAKE decapsulate (implicit rejection)", ss_bad.value() != ss_enc.value());
}

/// The SHIPPING ML-KEM path (libcrux-ml-kem 0.0.12, since 2026-12-11). The private key is
/// dk_PKE || ek || H(ek) || z; everything is tainted except ek and H(ek), which are public. Run twice: the
/// dispatching entry point UV-PQ calls (AVX2 on x86_64 when the CPU has it, NEON on aarch64) and the
/// formally verified portable code. Valid ciphertext and implicit rejection, as `mlkem_case!`.
macro_rules! libcrux_case {
    ($name:expr, $m:ident, $k:expr, $tag:expr) => {{
        use libcrux_ml_kem::$m as m;
        let kp = m::generate_key_pair(det_bytes::<64>($tag));
        let (sk, pk) = kp.into_parts();
        let (ct, ss_enc) = m::encapsulate(&pk, det_bytes::<32>($tag + 1));
        let mut badv = ct.as_slice().to_vec();
        badv[0] ^= 1;
        let bad = libcrux_ml_kem::MlKemCiphertext::try_from(&badv[..]).expect("ciphertext length");
        let skb = sk.as_slice();
        let ek_at = 384 * $k;
        let ek_len = 384 * $k + 32;
        secret(&skb[..]);
        public(&skb[ek_at..ek_at + ek_len + 32]);
        let ss = m::decapsulate(&sk, &ct);
        public(&ss);
        check(concat!($name, " (dispatching entry point)"), ss == ss_enc);
        let ss_bad = m::decapsulate(&sk, &bad);
        public(&ss_bad);
        check(concat!($name, " (dispatching, implicit rejection)"), ss_bad != ss_enc);
        secret(&skb[..]);
        public(&skb[ek_at..ek_at + ek_len + 32]);
        let ss = m::portable::decapsulate(&sk, &ct);
        public(&ss);
        check(concat!($name, " (verified portable code)"), ss == ss_enc);
        let ss_bad = m::portable::decapsulate(&sk, &bad);
        public(&ss_bad);
        check(concat!($name, " (portable, implicit rejection)"), ss_bad != ss_enc);
    }};
}

fn libcrux() {
    libcrux_case!("libcrux ML-KEM-768 decapsulate", mlkem768, 3, 31);
    libcrux_case!("libcrux ML-KEM-1024 decapsulate", mlkem1024, 4, 33);
}

/// Shipping ML-DSA signing (libcrux). Signing-key layout rho(32) || K(32) || tr(64) || s1 || s2 || t0: rho and tr
/// are public (rho is in the verification key, tr = H(vk)); K, s1, s2, t0 are tainted. Informational: FIPS 204's
/// rejection loop branches on values derived from the secret by design (the iteration count is not considered a
/// leak of the key), so memcheck reports are expected there; the run documents where, and checks the signature.
macro_rules! libcrux_mldsa_case {
    ($name:expr, $m:ident, $tag:expr) => {{
        use libcrux_ml_dsa::$m as m;
        let kp = m::generate_key_pair(det_bytes::<32>($tag));
        let msg = b"uv-pq ct check";
        let reference = m::sign(&kp.signing_key, msg, b"", det_bytes::<32>($tag + 1)).expect("sign");
        let skb = kp.signing_key.as_ref();
        secret(&skb[..]);
        public(&skb[..32]);
        public(&skb[64..128]);
        let sig = m::sign(&kp.signing_key, msg, b"", det_bytes::<32>($tag + 1)).expect("sign");
        public(sig.as_ref());
        check($name, sig.as_ref() == reference.as_ref());
        check(concat!($name, " verifies"), m::verify(&kp.verification_key, msg, b"", &sig).is_ok());
    }};
}

fn libcrux_mldsa() {
    libcrux_mldsa_case!("libcrux ML-DSA-65 sign (informational)", ml_dsa_65, 41);
    libcrux_mldsa_case!("libcrux ML-DSA-87 sign (informational)", ml_dsa_87, 43);
}

/// Negative control: branches on a secret byte. memcheck MUST report this.
fn leak() {
    let s = det_bytes::<32>(13);
    secret(&s);
    // a secret-dependent table index (cache-timing leak) and a secret-dependent branch
    let table = black_box([7u8; 256]);
    let v = black_box(table[s[0] as usize]);
    let mut n = 0u32;
    for b in s {
        if b & 1 == 1 {
            n = black_box(n + 1);
        }
    }
    eprintln!("leak control ran ({})", black_box(v as u32 + n) > 0);
}

/// Negative control for kyberslash-scan.sh (T-NODIV, block C): a variable-time hardware divide that the scan's
/// --control mode must find. Never called on secret data; its name keeps it out of the gating scan.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn uvpq_nodiv_control(a: u32, b: u32) -> u32 {
    std::hint::black_box(a) / std::hint::black_box(b).max(1)
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("nodiv-control") => println!("{}", uvpq_nodiv_control(std::hint::black_box(1000), std::hint::black_box(7))),
        Some("leak") => leak(),
        Some("slh") => slh(),
        Some("mldsa") => mldsa(),
        Some("frodo") => frodo(),
        Some("libcrux") => libcrux(),
        Some("libcrux-mldsa") => libcrux_mldsa(),
        Some("aesgcm-open") => aesgcm_open(),
        _ => run_all(),
    }
}
