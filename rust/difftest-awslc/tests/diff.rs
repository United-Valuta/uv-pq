//! UV-PQ Rust backends (RustCrypto ml-kem 0.3.4 / ml-dsa 0.1.2, as pinned in uvpq) against
//! AWS-LC (mlkem-native / mldsa-native). Every check must agree byte for byte or in verdict.
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024, ML_KEM_768};
use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, MlDsa87, MlDsaParams, Signature as DsaSig, VerifyingKey as DsaVk};
use ml_kem::{Decapsulate, KeyExport};

const ROUNDS: usize = 64;

fn rnd<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

macro_rules! kem_both_ways {
    ($name:ident, $aws:expr, $ek:ty, $dk:ty) => {
        #[test]
        fn $name() {
            for _ in 0..ROUNDS {
                // AWS-LC key, RustCrypto encapsulates, AWS-LC decapsulates.
                let adk = DecapsulationKey::generate($aws).unwrap();
                let aek = adk.encapsulation_key().unwrap();
                let ek_bytes = aek.key_bytes().unwrap();
                let rek = <$ek>::new(ek_bytes.as_ref().try_into().unwrap()).expect("RustCrypto accepts AWS-LC key");
                let m = ml_kem::B32::from(rnd::<32>());
                let (ct, ss) = rek.encapsulate_deterministic(&m);
                let ss2 = adk.decapsulate(Ciphertext::from(ct.as_slice())).unwrap();
                assert_eq!(ss.as_slice(), ss2.as_ref());

                // RustCrypto key (from seed, as UV-PQ stores it), AWS-LC encapsulates, RustCrypto decapsulates.
                let mut seed = ml_kem::Seed::default();
                seed.copy_from_slice(&rnd::<64>());
                let rdk = <$dk>::from_seed(seed);
                let rek_bytes = rdk.encapsulation_key().to_bytes();
                let aek2 = EncapsulationKey::new($aws, rek_bytes.as_slice()).expect("AWS-LC accepts RustCrypto key");
                let (act, ass) = aek2.encapsulate().unwrap();
                let rss = rdk.decapsulate_slice(act.as_ref()).unwrap();
                assert_eq!(rss.as_slice(), ass.as_ref());
            }
        }
    };
}
kem_both_ways!(mlkem768_both_ways, &ML_KEM_768, ml_kem::EncapsulationKey768, ml_kem::DecapsulationKey768);
kem_both_ways!(mlkem1024_both_ways, &ML_KEM_1024, ml_kem::EncapsulationKey1024, ml_kem::DecapsulationKey1024);

fn rc_verify<P: MlDsaParams>(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let epk = EncodedVerifyingKey::<P>::try_from(pk).unwrap();
    let esig = EncodedSignature::<P>::try_from(sig).unwrap();
    let Some(s) = DsaSig::<P>::decode(&esig) else { return false };
    DsaVk::<P>::decode(&epk).verify_with_context(msg, &[], &s)
}

fn mldsa_both_ways<P: MlDsaParams>(signing: &'static aws_lc_rs::signature::PqdsaSigningAlgorithm, verify: &'static aws_lc_rs::signature::PqdsaVerificationAlgorithm, sig_len: usize) {
    for i in 0..ROUNDS {
        let seed = rnd::<32>();
        let msg = format!("uv-pq difftest {i}").into_bytes();
        // Same 32-byte seed -> byte-identical public key (FIPS 204 KeyGen_internal is deterministic).
        let akp = PqdsaKeyPair::from_seed(signing, &seed).unwrap();
        let rsk = ExpandedSigningKey::<P>::from_seed(&ml_dsa::B32::from(seed));
        let rpk = rsk.verifying_key().encode();
        assert_eq!(akp.public_key().as_ref(), rpk.as_slice(), "public key from the same seed differs");
        // AWS-LC signs (pure, empty context) -> RustCrypto verifies.
        let mut sig = vec![0u8; sig_len];
        let n = akp.sign(&msg, &mut sig).unwrap();
        assert_eq!(n, sig_len);
        assert!(rc_verify::<P>(rpk.as_slice(), &msg, &sig));
        let mut bad = sig.clone();
        bad[i % sig_len] ^= 1;
        assert!(!rc_verify::<P>(rpk.as_slice(), &msg, &bad));
        // RustCrypto signs (hedged, empty context) -> AWS-LC verifies.
        let rs = rsk.sign_randomized(&msg, &[], &mut getrandom::SysRng).unwrap().encode();
        UnparsedPublicKey::new(verify, rpk.as_slice()).verify(&msg, rs.as_slice()).expect("AWS-LC verifies RustCrypto signature");
        let mut bad2 = rs.to_vec();
        bad2[(i * 7) % sig_len] ^= 1;
        assert!(UnparsedPublicKey::new(verify, rpk.as_slice()).verify(&msg, &bad2).is_err());
    }
}

#[test]
fn mldsa65_both_ways() {
    mldsa_both_ways::<MlDsa65>(&ML_DSA_65_SIGNING, &ML_DSA_65, 3309);
}

#[test]
fn mldsa87_both_ways() {
    mldsa_both_ways::<MlDsa87>(&ML_DSA_87_SIGNING, &ML_DSA_87, 4627);
}
