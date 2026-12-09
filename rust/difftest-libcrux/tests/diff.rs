//! UV-PQ Rust backends (RustCrypto ml-kem 0.3.4 / ml-dsa 0.1.2, as pinned in uvpq) against libcrux.
//! Stronger than the AWS-LC test: libcrux takes seeds and explicit randomness, so keys, ciphertexts,
//! shared secrets AND signatures are compared byte for byte, not only by verdict.
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, MlDsa87, MlDsaParams, Signature as DsaSig, VerifyingKey as DsaVk};
use ml_kem::{Decapsulate, KeyExport};

const ROUNDS: usize = 64;

fn rnd<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

macro_rules! kem_same {
    ($name:ident, $lc:ident, $dk:ty, $ek:ty) => {
        #[test]
        fn $name() {
            use libcrux_ml_kem::$lc as lc;
            for _ in 0..ROUNDS {
                // Same 64-byte FIPS 203 seed d||z -> byte-identical public key.
                let seed = rnd::<64>();
                let kp = lc::generate_key_pair(seed);
                let mut s = ml_kem::Seed::default();
                s.copy_from_slice(&seed);
                let rdk = <$dk>::from_seed(s);
                let rpk = rdk.encapsulation_key().to_bytes();
                assert_eq!(kp.public_key().as_slice().as_slice(), rpk.as_slice(), "public key from the same seed differs");
                assert!(lc::validate_public_key(kp.public_key()));
                // Same message m -> byte-identical ciphertext and shared secret.
                let m = rnd::<32>();
                let (lct, lss) = lc::encapsulate(kp.public_key(), m);
                let rek = <$ek>::new(rpk.as_slice().try_into().unwrap()).unwrap();
                let (rct, rss) = rek.encapsulate_deterministic(&ml_kem::B32::from(m));
                assert_eq!(lct.as_slice().as_slice(), rct.as_slice(), "ciphertext differs");
                assert_eq!(&lss[..], rss.as_slice(), "shared secret differs");
                // Cross-decapsulation, honest and tampered (implicit rejection must agree too).
                let l_of_r = lc::decapsulate(kp.private_key(), &lct);
                let r_of_l = rdk.decapsulate_slice(lct.as_slice()).unwrap();
                assert_eq!(&l_of_r[..], r_of_l.as_slice());
                let mut bad = *lct.as_slice();
                bad[(m[0] as usize) % bad.len()] ^= 1 << (m[1] % 8);
                let lbad = lc::decapsulate(kp.private_key(), &bad.into());
                let rbad = rdk.decapsulate_slice(&bad).unwrap();
                assert_eq!(&lbad[..], rbad.as_slice(), "implicit-rejection secret differs");
                assert_ne!(&lbad[..], &lss[..]);
            }
        }
    };
}

kem_same!(mlkem768_byte_identical, mlkem768, ml_kem::DecapsulationKey768, ml_kem::EncapsulationKey768);
kem_same!(mlkem1024_byte_identical, mlkem1024, ml_kem::DecapsulationKey1024, ml_kem::EncapsulationKey1024);

macro_rules! dsa_same {
    ($name:ident, $lc:ident, $p:ty) => {
        #[test]
        fn $name() {
            use libcrux_ml_dsa::$lc as lc;
            for i in 0..ROUNDS {
                let xi = rnd::<32>();
                let kp = lc::generate_key_pair(xi);
                let rsk = ExpandedSigningKey::<$p>::from_seed(&ml_dsa::B32::from(xi));
                let rvk = rsk.verifying_key().encode();
                assert_eq!(kp.verification_key.as_ref(), rvk.as_slice(), "verification key from the same seed differs");
                // UV-PQ signs its message representative with context = ASCII suite name.
                let msg = rnd::<64>();
                let ctx: &[u8] = if i % 2 == 0 { b"UVPQ-SIG-MLDSA65-ED25519" } else { b"" };
                let r = rnd::<32>();
                let lsig = lc::sign(&kp.signing_key, &msg, ctx, r).expect("libcrux sign");
                // Same rnd -> byte-identical hedged signature (FIPS 204 Algorithm 2 with M' = 0 || |ctx| || ctx || M).
                let mp: [&[u8]; 4] = [&[0u8], &[ctx.len() as u8], ctx, &msg];
                let rsig = rsk.sign_internal(&mp, &ml_dsa::B32::from(r)).encode();
                assert_eq!(lsig.as_ref(), rsig.as_slice(), "signature with the same randomness differs");
                // Cross-verify, and both must refuse a flipped bit and a wrong context.
                let rvkd = DsaVk::<$p>::decode(&EncodedVerifyingKey::<$p>::try_from(rvk.as_slice()).unwrap());
                let rs = DsaSig::<$p>::decode(&EncodedSignature::<$p>::try_from(lsig.as_ref()).unwrap()).unwrap();
                assert!(rvkd.verify_with_context(&msg, ctx, &rs));
                assert!(lc::verify(&kp.verification_key, &msg, ctx, &lsig).is_ok());
                assert!(!rvkd.verify_with_context(&msg, b"other", &rs));
                assert!(lc::verify(&kp.verification_key, &msg, b"other", &lsig).is_err());
                let mut m2 = msg;
                m2[0] ^= 1;
                assert!(!rvkd.verify_with_context(&m2, ctx, &rs));
                assert!(lc::verify(&kp.verification_key, &m2, ctx, &lsig).is_err());
            }
        }
    };
}

dsa_same!(mldsa65_byte_identical, ml_dsa_65, MlDsa65);
dsa_same!(mldsa87_byte_identical, ml_dsa_87, MlDsa87);

#[allow(dead_code)]
fn _unused<P: MlDsaParams>() {}
