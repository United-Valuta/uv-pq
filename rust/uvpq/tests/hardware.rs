// SPEC §8 method 3: secret key protected under a DEK that a hardware-held key wraps (Android StrongBox/TEE
// Keystore, Apple Secure Enclave). Here the hardware is a software double; device proof is a separate step.
// What is tested is the core's contract: binding to platform + alias + header, and failing closed.
use std::cell::Cell;
use uvpq::keys::unprotect_secret_key_any;
use uvpq::primitives::{aes_gcm_open, aes_gcm_seal, random};
use uvpq::*;
use zeroize::Zeroizing;

struct SoftHw {
    key: [u8; 32],
    alias: &'static str,
    platform: u8,
    refuse: Cell<bool>, // e.g. user not authenticated, key invalidated, StrongBox busy
    corrupt_wrap: bool,
}

impl SoftHw {
    fn new(alias: &'static str) -> Self {
        SoftHw { key: random::<32>(), alias, platform: hw_platform::SOFTWARE_TEST, refuse: Cell::new(false), corrupt_wrap: false }
    }
}

impl HardwareWrap for SoftHw {
    fn platform(&self) -> u8 {
        self.platform
    }
    fn alias(&self) -> &str {
        self.alias
    }
    fn wrap(&self, dek: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, &'static str> {
        if self.refuse.get() {
            return Err("hardware refused");
        }
        let n = random::<12>();
        let mut out = n.to_vec();
        out.extend(aes_gcm_seal(&self.key, &n, aad, dek));
        if self.corrupt_wrap {
            out[20] ^= 1;
        }
        Ok(out)
    }
    fn unwrap(&self, wrapped: &[u8], aad: &[u8]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        if self.refuse.get() {
            return Err("hardware refused");
        }
        if wrapped.len() < 12 {
            return Err("short");
        }
        let n: [u8; 12] = wrapped[..12].try_into().unwrap();
        let pt = aes_gcm_open(&self.key, &n, aad, &wrapped[12..]).map_err(|_| "hardware unwrap failed")?;
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(pt.get(..32).ok_or("len")?);
        Ok(k)
    }
}

fn code<T>(r: Result<T, Error>) -> &'static str {
    match r {
        Ok(_) => "NO_ERROR",
        Err(e) => e.code(),
    }
}

#[test]
fn roundtrip_kem_and_sig() {
    let hw = SoftHw::new("uvpq.wallet.v1");
    for sk in [generate_kem_key(), generate_sig_key(SIG_MLDSA65_ED25519).unwrap()] {
        let blob = protect_secret_key(&sk, &Protector::Hardware(&hw), "device").unwrap();
        assert_eq!(blob[8], 3, "method byte"); // header = "UVPQ" | version | kind | u16 suite (8 bytes), SPEC §4
        let (back, label) = unprotect_secret_key_any(&blob, &Protector::Hardware(&hw), &Policy::default()).unwrap();
        assert_eq!(label, "device");
        assert_eq!(encode_secret_key(&back), encode_secret_key(&sk));
    }
}

#[test]
fn fails_closed_when_hardware_refuses() {
    let hw = SoftHw::new("uvpq.wallet.v1");
    let sk = generate_kem_key();
    let blob = protect_secret_key(&sk, &Protector::Hardware(&hw), "").unwrap();
    hw.refuse.set(true);
    assert_eq!(code(unprotect_secret_key_any(&blob, &Protector::Hardware(&hw), &Policy::default())), "KEY");
    assert_eq!(code(protect_secret_key(&sk, &Protector::Hardware(&hw), "")), "KEY");
}

#[test]
fn bound_to_its_hardware_key_and_alias() {
    let hw = SoftHw::new("uvpq.wallet.v1");
    let sk = generate_kem_key();
    let blob = protect_secret_key(&sk, &Protector::Hardware(&hw), "").unwrap();
    // Other alias -> refused before any hardware call.
    let other_alias = SoftHw { key: hw.key, alias: "uvpq.wallet.v2", platform: hw.platform, refuse: Cell::new(false), corrupt_wrap: false };
    assert_eq!(code(unprotect_secret_key_any(&blob, &Protector::Hardware(&other_alias), &Policy::default())), "KEY");
    // Same alias, other platform claim -> refused.
    let other_platform = SoftHw { key: hw.key, alias: hw.alias, platform: hw_platform::ANDROID_STRONGBOX, refuse: Cell::new(false), corrupt_wrap: false };
    assert_eq!(code(unprotect_secret_key_any(&blob, &Protector::Hardware(&other_platform), &Policy::default())), "KEY");
    // Same alias on a reinstalled device (new hardware key) -> the wrap does not open.
    let reinstalled = SoftHw::new("uvpq.wallet.v1");
    assert_eq!(code(unprotect_secret_key_any(&blob, &Protector::Hardware(&reinstalled), &Policy::default())), "KEY");
}

#[test]
fn no_cross_method_fallback() {
    let hw = SoftHw::new("a");
    let kek = random::<32>();
    let sk = generate_kem_key();
    let hblob = protect_secret_key(&sk, &Protector::Hardware(&hw), "").unwrap();
    let kblob = protect_secret_key(&sk, &Protector::Kek(&kek), "").unwrap();
    assert_eq!(code(unprotect_secret_key_any(&hblob, &Protector::Kek(&kek), &Policy::default())), "KEY");
    assert_eq!(code(unprotect_secret_key_any(&hblob, &Protector::Passphrase("pw", keys::DEFAULT_ARGON2), &Policy::default())), "KEY");
    assert_eq!(code(unprotect_secret_key_any(&kblob, &Protector::Hardware(&hw), &Policy::default())), "KEY");
}

#[test]
fn broken_wrap_refused_at_protect_time() {
    let mut hw = SoftHw::new("a");
    hw.corrupt_wrap = true;
    assert_eq!(code(protect_secret_key(&generate_kem_key(), &Protector::Hardware(&hw), "")), "KEY");
}

#[test]
fn empty_alias_refused() {
    let hw = SoftHw::new("");
    assert_eq!(code(protect_secret_key(&generate_kem_key(), &Protector::Hardware(&hw), "")), "KEY");
}

#[test]
fn every_single_bit_flip_is_refused() {
    let hw = SoftHw::new("uvpq.wallet.v1");
    let blob = protect_secret_key(&generate_kem_key(), &Protector::Hardware(&hw), "label").unwrap();
    for i in 0..blob.len() {
        let mut m = blob.clone();
        m[i] ^= 1 << (i % 8);
        assert!(unprotect_secret_key_any(&m, &Protector::Hardware(&hw), &Policy::default()).is_err(), "byte {i} flip accepted");
    }
    for cut in 0..blob.len() {
        assert!(unprotect_secret_key_any(&blob[..cut], &Protector::Hardware(&hw), &Policy::default()).is_err(), "truncation {cut} accepted");
    }
}

// Cross-language: a method-3 blob written by the TypeScript implementation opens in Rust with the same
// software double (wrapped = nonce || AES-256-GCM(hw_key, nonce, aad, DEK)).
#[test]
fn typescript_vector_opens() {
    let path = format!("{}/../../vectors/uvpq-hwwrap-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let h = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
    let alias: &'static str = Box::leak(v["alias"].as_str().unwrap().to_string().into_boxed_str());
    let hw = SoftHw { key: h("hw_key").try_into().unwrap(), alias, platform: v["platform"].as_u64().unwrap() as u8, refuse: Cell::new(false), corrupt_wrap: false };
    let (sk, label) = unprotect_secret_key_any(&h("blob"), &Protector::Hardware(&hw), &Policy::default()).unwrap();
    assert_eq!(label, v["label"].as_str().unwrap());
    assert_eq!(hex::encode(encode_secret_key(&sk)), v["secret_object"].as_str().unwrap());
}
