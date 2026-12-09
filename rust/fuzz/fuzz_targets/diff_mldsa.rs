//! Differential: RustCrypto ml-dsa 0.1.2 vs libcrux-ml-dsa 0.0.12. Input = 32-byte xi, 32-byte rnd,
//! 1 byte context length, then message; the tail also flips signature bytes. Keys and signatures must
//! be byte-identical; both verifiers must give the same verdict on the (possibly mutated) signature.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ml_dsa::{EncodedSignature, ExpandedSigningKey, Signature as DsaSig, VerifyingKey as DsaVk};

macro_rules! same {
    ($lc:ident, $p:ty, $data:expr) => {{
        use libcrux_ml_dsa::$lc as lc;
        let xi: [u8; 32] = $data[..32].try_into().unwrap();
        let r: [u8; 32] = $data[32..64].try_into().unwrap();
        let rest = &$data[64..];
        let cl = (rest[0] as usize).min(rest.len() - 1);
        let (ctx, msg) = rest[1..].split_at(cl);
        let kp = lc::generate_key_pair(xi);
        let rsk = ExpandedSigningKey::<$p>::from_seed(&ml_dsa::B32::from(xi));
        let rvk = rsk.verifying_key().encode();
        assert_eq!(kp.verification_key.as_ref(), rvk.as_slice());
        let lsig = lc::sign(&kp.signing_key, msg, ctx, r).expect("libcrux sign");
        let mp: [&[u8]; 4] = [&[0u8], &[ctx.len() as u8], ctx, msg];
        let rsig = rsk.sign_internal(&mp, &ml_dsa::B32::from(r)).encode();
        assert_eq!(lsig.as_ref(), rsig.as_slice(), "signature differs");
        let mut sig: Vec<u8> = rsig.as_slice().to_vec();
        if let Some(&k) = msg.first() {
            let n = sig.len();
            sig[(k as usize * 131) % n] ^= msg.get(1).copied().unwrap_or(1) | 1;
        }
        let rv = DsaVk::<$p>::decode(&rvk);
        let r_ok = EncodedSignature::<$p>::try_from(&sig[..]).ok().and_then(|e| DsaSig::<$p>::decode(&e)).is_some_and(|s| rv.verify_with_context(msg, ctx, &s));
        let lsig2 = libcrux_ml_dsa::MLDSASignature::new(sig[..].try_into().unwrap());
        let l_ok = lc::verify(&kp.verification_key, msg, ctx, &lsig2).is_ok();
        assert_eq!(r_ok, l_ok, "verifiers disagree");
    }};
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 65 {
        return;
    }
    same!(ml_dsa_65, ml_dsa::MlDsa65, data);
    same!(ml_dsa_87, ml_dsa::MlDsa87, data);
});
