// SPEC §7.4 provenance statements: AI-agent tool calls (hash-chained per session) and media manifests.
use uvpq::objects::{sign, verify};
use uvpq::provenance::*;
use uvpq::*;

fn code<T>(r: Result<T, Error>) -> &'static str {
    match r {
        Ok(_) => "NO_ERROR",
        Err(e) => e.code(),
    }
}

fn session_log(sk: &SecretKey, n: usize) -> (Vec<Vec<u8>>, Vec<(Vec<u8>, Vec<u8>)>) {
    let mut log = Vec::new();
    let mut io = Vec::new();
    let mut prev = GENESIS;
    for i in 0..n {
        let input = format!("{{\"query\":\"balance {i}\"}}").into_bytes();
        let output = format!("{{\"result\":{i}}}").into_bytes();
        let t = ToolCall::new("uv-agent/support", "s-2026-12-09-01", i as u64, "wallet.read", &input, &output, 1_796_774_400_000 + i as u64, prev);
        let s = sign_tool_call(sk, &t).unwrap();
        prev = link(&s);
        log.push(s);
        io.push((input, output));
    }
    (log, io)
}

#[test]
fn tool_call_roundtrip_and_io_binding() {
    let sk = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let (log, io) = session_log(&sk, 3);
    let p = Policy::default();
    for (s, (i, o)) in log.iter().zip(&io) {
        assert!(verify_tool_call(&sk.public_key, s, i, o, &p).is_ok());
        assert_eq!(code(verify_tool_call(&sk.public_key, s, b"other input", o, &p)), "AUTH");
        assert_eq!(code(verify_tool_call(&sk.public_key, s, i, b"forged output", &p)), "AUTH");
    }
    let recs = verify_tool_call_chain(&sk.public_key, &log, &p).unwrap();
    assert_eq!(recs.len(), 3);
    assert_eq!(recs[2].tool, "wallet.read");
}

#[test]
fn chain_detects_drop_insert_reorder_and_mixing() {
    let sk = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let p = Policy::default();
    let (log, _) = session_log(&sk, 4);
    let dropped = vec![log[0].clone(), log[2].clone(), log[3].clone()];
    assert_eq!(code(verify_tool_call_chain(&sk.public_key, &dropped, &p)), "DECODE");
    let reordered = vec![log[0].clone(), log[2].clone(), log[1].clone(), log[3].clone()];
    assert_eq!(code(verify_tool_call_chain(&sk.public_key, &reordered, &p)), "DECODE");
    let truncated_front = log[1..].to_vec();
    assert_eq!(code(verify_tool_call_chain(&sk.public_key, &truncated_front, &p)), "DECODE");
    // An entry with the right seq and prev but from another session is refused.
    let other = ToolCall::new("uv-agent/support", "another-session", 1, "wallet.read", b"x", b"y", 0, link(&log[0]));
    let mixed = vec![log[0].clone(), sign_tool_call(&sk, &other).unwrap()];
    assert_eq!(code(verify_tool_call_chain(&sk.public_key, &mixed, &p)), "DECODE");
}

#[test]
fn other_signer_and_context_confusion_refused() {
    let sk = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let mallory = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let p = Policy::default();
    let (log, io) = session_log(&sk, 1);
    assert_eq!(code(verify_tool_call(&mallory.public_key, &log[0], &io[0].0, &io[0].1, &p)), "BAD_SIGNATURE");
    // The public API cannot mint or check provenance contexts (no signing oracle).
    assert_eq!(code(sign(&sk, TOOL_CALL_CONTEXT, b"x")), "CONTEXT");
    assert_eq!(code(sign(&sk, MEDIA_CONTEXT, b"x")), "CONTEXT");
    assert_eq!(code(verify(&sk.public_key, MEDIA_CONTEXT, b"x", b"", &p)), "CONTEXT");
    // A media manifest is not accepted as a tool call, nor the reverse.
    let m = sign_media(&sk, &MediaManifest::new("image/png", b"png bytes", "United Valuta", 1, b"{}")).unwrap();
    assert!(verify_tool_call(&sk.public_key, &m, b"", b"", &p).is_err());
    assert!(verify_media(&sk.public_key, &log[0], b"", &p).is_err());
}

#[test]
fn media_manifest_binds_content_and_size() {
    let sk = generate_sig_key(SIG_MLDSA87_ED25519).unwrap();
    let p = Policy::default();
    let content = vec![7u8; 100_000];
    let signed = sign_media(&sk, &MediaManifest::new("video/mp4", &content, "United Valuta", 1_796_774_400_000, br#"{"ai_generated":false}"#)).unwrap();
    let m = verify_media(&sk.public_key, &signed, &content, &p).unwrap();
    assert_eq!(m.publisher, "United Valuta");
    let mut edited = content.clone();
    edited[50_000] ^= 1;
    assert_eq!(code(verify_media(&sk.public_key, &signed, &edited, &p)), "AUTH");
    assert_eq!(code(verify_media(&sk.public_key, &signed, &content[..99_999], &p)), "AUTH");
}

#[test]
fn empty_fields_and_oversized_assertions_refused() {
    let sk = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    assert_eq!(code(sign_tool_call(&sk, &ToolCall::new("", "s", 0, "t", b"", b"", 0, GENESIS))), "ENCODE");
    assert_eq!(code(sign_media(&sk, &MediaManifest::new("image/png", b"x", "UV", 0, &vec![0u8; 64 * 1024 + 1]))), "ENCODE");
}

#[test]
fn every_bit_flip_and_truncation_refused() {
    let sk = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let p = Policy::default();
    let (log, io) = session_log(&sk, 1);
    let s = &log[0];
    for i in 0..s.len() {
        let mut m = s.clone();
        m[i] ^= 1 << (i % 8);
        assert!(verify_tool_call(&sk.public_key, &m, &io[0].0, &io[0].1, &p).is_err(), "byte {i} flip accepted");
    }
    for cut in 0..s.len() {
        assert!(verify_tool_call(&sk.public_key, &s[..cut], &io[0].0, &io[0].1, &p).is_err(), "cut {cut} accepted");
    }
}
