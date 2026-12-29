//! RFC 8554 Appendix F test cases 1 and 2 (HSS, L = 2), plus refusals: every single-bit flip in a sample of
//! positions, a truncated or extended signature, a wrong message, and a wrong level count.
use serde_json::Value;
use uvpq_pki::lms::{verify_hss, LmsError};

fn cases() -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let j: Value = serde_json::from_str(include_str!("../../../vectors/rfc8554-appendix-f.json")).unwrap();
    j["cases"].as_array().unwrap().iter().map(|c| {
        let h = |k: &str| hex::decode(c[k].as_str().unwrap()).unwrap();
        (h("public_key"), h("message"), h("signature"))
    }).collect()
}

#[test]
fn rfc8554_appendix_f_verifies() {
    let cs = cases();
    assert_eq!(cs.len(), 2);
    for (pk, msg, sig) in &cs {
        assert_eq!(verify_hss(pk, msg, sig), Ok(()));
    }
}

#[test]
fn tampering_is_refused() {
    for (pk, msg, sig) in cases() {
        // A bit flip anywhere must never verify: sample every 7th byte (all regions: Nspk, q, types, C, y, path, pub).
        for i in (0..sig.len()).step_by(7) {
            let mut s = sig.clone();
            s[i] ^= 0x01;
            assert!(verify_hss(&pk, &msg, &s).is_err(), "flip at {i} verified");
        }
        let mut m = msg.clone();
        m[0] ^= 1;
        assert_eq!(verify_hss(&pk, &m, &sig), Err(LmsError::Invalid));
        assert!(verify_hss(&pk, &msg, &sig[..sig.len() - 1]).is_err());
        let mut long = sig.clone();
        long.push(0);
        assert_eq!(verify_hss(&pk, &msg, &long), Err(LmsError::Malformed));
        let mut p = pk.clone();
        p[3] = 3; // levels 3 while the signature has Nspk = 1
        assert_eq!(verify_hss(&p, &msg, &sig), Err(LmsError::BadLevels));
        let mut p = pk.clone();
        p[20] ^= 1; // the identifier I
        assert!(verify_hss(&p, &msg, &sig).is_err());
        assert!(verify_hss(&pk[..pk.len() - 1], &msg, &sig).is_err());
        assert!(verify_hss(&pk, &msg, &[]).is_err());
    }
}

#[test]
fn taller_trees_are_refused_not_misread() {
    // Test case 1's top key with its LMS type changed to H15 (7): refused as unsupported, never as valid.
    let (pk, msg, sig) = cases().remove(0);
    let mut p = pk.clone();
    p[7] = 7;
    assert_eq!(verify_hss(&p, &msg, &sig), Err(LmsError::UnsupportedType));
}
