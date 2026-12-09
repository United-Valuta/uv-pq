//! Differential: RustCrypto ml-kem 0.3.4 (UV-PQ's backend) vs libcrux-ml-kem 0.0.12 (formally
//! verified arithmetic). Input = 64-byte seed d||z, 32-byte m, then bytes XORed into the ciphertext.
//! Public key, ciphertext, shared secret and the implicit-rejection secret must agree byte for byte.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ml_kem::{Decapsulate, KeyExport};

macro_rules! same {
    ($lc:ident, $dk:ty, $ek:ty, $data:expr) => {{
        use libcrux_ml_kem::$lc as lc;
        let seed: [u8; 64] = $data[..64].try_into().unwrap();
        let m: [u8; 32] = $data[64..96].try_into().unwrap();
        let kp = lc::generate_key_pair(seed);
        let mut s = ml_kem::Seed::default();
        s.copy_from_slice(&seed);
        let rdk = <$dk>::from_seed(s);
        let rpk = rdk.encapsulation_key().to_bytes();
        assert_eq!(kp.public_key().as_slice().as_slice(), rpk.as_slice());
        let (lct, lss) = lc::encapsulate(kp.public_key(), m);
        let rek = <$ek>::new(rpk.as_slice().try_into().unwrap()).unwrap();
        let (rct, rss) = rek.encapsulate_deterministic(&ml_kem::B32::from(m));
        assert_eq!(lct.as_slice().as_slice(), rct.as_slice());
        assert_eq!(&lss[..], rss.as_slice());
        let mut ct = *lct.as_slice();
        for (i, b) in $data[96..].iter().enumerate() {
            ct[i % ct.len()] ^= b;
        }
        let l = lc::decapsulate(kp.private_key(), &ct.into());
        let r = rdk.decapsulate_slice(&ct).unwrap();
        assert_eq!(&l[..], r.as_slice(), "decapsulation differs");
    }};
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 96 {
        return;
    }
    same!(mlkem768, ml_kem::DecapsulationKey768, ml_kem::EncapsulationKey768, data);
    same!(mlkem1024, ml_kem::DecapsulationKey1024, ml_kem::EncapsulationKey1024, data);
});
