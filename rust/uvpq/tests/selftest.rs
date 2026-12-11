// Power-on self-tests (SELF_TESTS.md): they pass on the real data, and corrupting ANY of the 53 known-answer
// records makes them fail, so no record is silently unchecked.
use uvpq::selftest;

const KAT: &[u8] = include_bytes!("../src/selftest_kat.bin");

fn record_ends(kat: &[u8]) -> Vec<usize> {
    let (mut at, mut ends) = (0usize, Vec::new());
    while at < kat.len() {
        let n = u32::from_be_bytes(kat[at..at + 4].try_into().unwrap()) as usize;
        at += 4 + n;
        ends.push(at - 1);
    }
    ends
}

#[test]
fn self_tests_pass_and_are_cached() {
    selftest::run().unwrap();
    selftest::ensure().unwrap();
    selftest::ensure().unwrap();
}

#[test]
fn every_known_answer_is_checked() {
    let ends = record_ends(KAT);
    assert_eq!(ends.len(), 53);
    for (i, &last) in ends.iter().enumerate() {
        let mut k = KAT.to_vec();
        k[last] ^= 0x01;
        let r = selftest::run_on(&k);
        assert!(r.is_err(), "record {i}: a corrupted known answer must fail the self-test");
        assert_eq!(r.unwrap_err().code(), "BACKEND");
    }
    // Truncated or extended data is refused too.
    assert!(selftest::run_on(&KAT[..KAT.len() - 1]).is_err());
    let mut longer = KAT.to_vec();
    longer.extend_from_slice(&[0, 0, 0, 0]);
    assert!(selftest::run_on(&longer).is_err());
}

#[test]
fn generated_keys_pass_their_pairwise_consistency_test() {
    // generate_* run the PCT internally and never return a key that fails it.
    for s in [uvpq::KEM_XWING, uvpq::KEM_MLKEM1024_P384, uvpq::KEM_MLKEM1024] {
        uvpq::generate_kem_key_suite(s).unwrap();
    }
    for s in [uvpq::SIG_MLDSA65_ED25519, uvpq::SIG_MLDSA87_ED25519, uvpq::SIG_MLDSA87] {
        uvpq::generate_sig_key(s).unwrap();
    }
}
