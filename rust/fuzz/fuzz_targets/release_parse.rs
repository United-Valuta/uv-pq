//! Release verification (src/release.rs) parsers on arbitrary bytes: manifest, root set, release-key statement,
//! both bundle types, the anti-rollback state file, and the chain / root-update checks against a pinned 1-of-1
//! root set (the v1 vectors' SLH-DSA-256s+Ed25519 signer). Must never panic. The canonical parsers accept only
//! canonical bytes, so anything that parses must re-encode to exactly the input; a parsed state file must
//! survive encode -> parse unchanged (the tool writes it and must read back the same anti-rollback state).
#![no_main]
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use uvpq::release::*;

fn pinned() -> &'static RootSet {
    static S: OnceLock<RootSet> = OnceLock::new();
    S.get_or_init(|| {
        let f = uvpq_fuzz::fixtures();
        parse_root_set(&encode_root_set(1, 1, &[f.sig_publics[2].clone()]).unwrap()).unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = parse_manifest(data) {
        assert_eq!(canonical_manifest(&m).expect("a parsed manifest re-encodes"), data, "manifest does not round-trip");
    }
    if let Ok(s) = parse_root_set(data) {
        assert_eq!(encode_root_set(s.version, s.k, &s.roots).expect("a parsed root set re-encodes"), data, "root set does not round-trip");
    }
    if let Ok(st) = parse_key_statement(data) {
        let again = encode_key_statement(&st.release_key, st.previous.as_ref(), st.issued_at_ms, &st.reason).expect("a parsed statement re-encodes");
        assert_eq!(again, data, "release-key statement does not round-trip");
    }
    for kind in [BUNDLE_RELEASE_KEY, BUNDLE_ROOT_SET] {
        if let Ok(b) = parse_bundle(data, kind) {
            assert_eq!(encode_bundle(&b), data, "bundle does not round-trip");
            let _ = parse_key_statement(&b.statement);
            let _ = parse_root_set(&b.statement);
        }
    }
    let _ = verify_chain(pinned(), data);
    let _ = apply_root_updates(pinned().clone(), &[data]);
    let text = String::from_utf8_lossy(data); // as read_state does
    let _ = iso_ms(&text);
    if let Some(s) = parse_state(&text) {
        let written = encode_state(&s);
        assert_eq!(parse_state(&written), Some(s), "state file does not survive encode -> parse");
    }
});
