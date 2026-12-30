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

// Cross-language: the TypeScript-generated vectors verify in Rust, and Rust produces byte-identical statements.
#[test]
fn typescript_vectors_verify_and_statements_match() {
    let dir = format!("{}/../../vectors", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/uvpq-provenance-vectors.json")).unwrap()).unwrap();
    let base: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/uvpq-v1-vectors.json")).unwrap()).unwrap();
    let p = Policy::default();
    let h = |x: &serde_json::Value| hex::decode(x.as_str().unwrap()).unwrap();
    let signer = decode_secret_key(&h(&base["keys"]["signer_mldsa65_ed25519"]["secret_object"]), KIND::SIG_SECRET_KEY, &p).unwrap();
    let stmt_of = |s: &[u8]| {
        let n = u32::from_be_bytes(s[..4].try_into().unwrap()) as usize;
        s[4..4 + n].to_vec()
    };
    let log: Vec<Vec<u8>> = v["tool_call_session"].as_array().unwrap().iter().map(|e| h(&e["signed"])).collect();
    assert_eq!(verify_tool_call_chain(&signer.public_key, &log, &p).unwrap().len(), 3);
    let mut prev = GENESIS;
    for e in v["tool_call_session"].as_array().unwrap() {
        let (input, output) = (h(&e["input"]), h(&e["output"]));
        verify_tool_call(&signer.public_key, &h(&e["signed"]), &input, &output, &p).unwrap();
        let t = ToolCall::new(
            e["agent"].as_str().unwrap(), e["session"].as_str().unwrap(), e["seq"].as_u64().unwrap(), e["tool"].as_str().unwrap(),
            &input, &output, e["time_ms"].as_str().unwrap().parse().unwrap(), prev,
        );
        assert_eq!(hex::encode(stmt_of(&sign_tool_call(&signer, &t).unwrap())), e["statement"].as_str().unwrap());
        prev = link(&h(&e["signed"]));
    }
    let m = &v["media"];
    let content = h(&m["content"]);
    verify_media(&signer.public_key, &h(&m["signed"]), &content, &p).unwrap();
    let mm = MediaManifest::new(m["media_type"].as_str().unwrap(), &content, m["publisher"].as_str().unwrap(), m["issued_ms"].as_str().unwrap().parse().unwrap(), &h(&m["assertions"]));
    assert_eq!(hex::encode(stmt_of(&sign_media(&signer, &mm).unwrap())), m["statement"].as_str().unwrap());
}

// ---- Lab R2-1: signed session head refuses a log cut off at the end ----

#[test]
fn r2_1_session_head_refuses_tail_truncation_and_extension() {
    let sk = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let p = Policy::default();
    let (log, _) = session_log(&sk, 4);
    let (agent, session) = ("uv-agent/support", "s-2026-12-09-01");
    let head = sign_session_head(&sk, &session_head_for(&log, agent, session, 9, true)).unwrap();
    let (calls, h) = verify_tool_call_chain_with_head(&sk.public_key, &log, &head, &p).unwrap();
    assert_eq!((calls.len(), h.count, h.closed), (4, 4, true));
    // The prefix still verifies as a chain (the gap R2-1 names) but not against the head.
    assert!(verify_tool_call_chain(&sk.public_key, &log[..3], &p).is_ok());
    assert_eq!(code(verify_tool_call_chain_with_head(&sk.public_key, &log[..3], &head, &p)), "DECODE");
    assert_eq!(code(verify_tool_call_chain_with_head(&sk.public_key, &[], &head, &p)), "DECODE");
    // A log extended past an older head is refused too (a relying party keeps the newest head).
    let head3 = sign_session_head(&sk, &session_head_for(&log[..3], agent, session, 8, false)).unwrap();
    assert_eq!(code(verify_tool_call_chain_with_head(&sk.public_key, &log, &head3, &p)), "DECODE");
    assert!(verify_tool_call_chain_with_head(&sk.public_key, &log[..3], &head3, &p).is_ok());
    // Head for another session, head by another signer, and an empty log with a GENESIS head.
    let other = sign_session_head(&sk, &session_head_for(&log, agent, "s-other", 9, true)).unwrap();
    assert_eq!(code(verify_tool_call_chain_with_head(&sk.public_key, &log, &other, &p)), "DECODE");
    let sk2 = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let foreign = sign_session_head(&sk2, &session_head_for(&log, agent, session, 9, true)).unwrap();
    assert_eq!(code(verify_tool_call_chain_with_head(&sk.public_key, &log, &foreign, &p)), "BAD_SIGNATURE");
    let empty = sign_session_head(&sk, &session_head_for(&[], agent, session, 1, false)).unwrap();
    assert!(verify_tool_call_chain_with_head(&sk.public_key, &[], &empty, &p).is_ok());
    // The head context is reserved, and a tool-call signature does not pass as a head.
    assert_eq!(code(sign(&sk, SESSION_HEAD_CONTEXT, b"m")), "CONTEXT");
    assert!(verify_session_head(&sk.public_key, &log[3], &p).is_err());
}

#[test]
fn r2_1_typescript_session_head_vectors() {
    let dir = format!("{}/../../vectors", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/uvpq-provenance-vectors.json")).unwrap()).unwrap();
    let base: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/uvpq-v1-vectors.json")).unwrap()).unwrap();
    let p = Policy::default();
    let h = |x: &serde_json::Value| hex::decode(x.as_str().unwrap()).unwrap();
    let signer = decode_secret_key(&h(&base["keys"]["signer_mldsa65_ed25519"]["secret_object"]), KIND::SIG_SECRET_KEY, &p).unwrap();
    let log: Vec<Vec<u8>> = v["tool_call_session"].as_array().unwrap().iter().map(|e| h(&e["signed"])).collect();
    let full = h(&v["session_heads"]["full"]["signed"]);
    let two = h(&v["session_heads"]["first_two"]["signed"]);
    assert!(verify_tool_call_chain_with_head(&signer.public_key, &log, &full, &p).unwrap().1.closed);
    assert_eq!(code(verify_tool_call_chain_with_head(&signer.public_key, &log[..2], &full, &p)), "DECODE");
    assert_eq!(verify_tool_call_chain_with_head(&signer.public_key, &log[..2], &two, &p).unwrap().1.count, 2);
    assert_eq!(code(verify_tool_call_chain_with_head(&signer.public_key, &log, &two, &p)), "DECODE");
}

// ---- Lab R2-1a: head freshness against a stored SessionHeadState ----

#[test]
fn r2_1a_ordered_heads_refuse_older_head_equivocation_and_after_close() {
    let sk = generate_sig_key(SIG_MLDSA65_ED25519).unwrap();
    let p = Policy::default();
    let (log, _) = session_log(&sk, 4);
    let (agent, session) = ("uv-agent/support", "s-2026-12-09-01");
    let head = |n: usize, t: u64, closed: bool| sign_session_head(&sk, &session_head_for(&log[..n], agent, session, t, closed)).unwrap();
    let class = |r: Result<(Vec<ToolCall>, SessionHead, SessionHeadState), Error>| match r {
        Ok(_) => "accept",
        Err(Error::Decode(m)) => ["session", "rollback", "equivocation", "closed"].into_iter().find(|c| m.starts_with(&format!("{c}:"))).unwrap_or("other"),
        Err(_) => "other",
    };
    let (h2, h3) = (head(2, 2, false), head(3, 3, false));
    let (_, _, s2) = verify_tool_call_log_ordered(&sk.public_key, &log[..2], &h2, &SessionHeadState::default(), &p).unwrap();
    let (_, _, s3) = verify_tool_call_log_ordered(&sk.public_key, &log[..3], &h3, &s2, &p).unwrap();
    // The R2-1a case: an older, validly signed head with a log cut off to match it.
    assert_eq!(class(verify_tool_call_log_ordered(&sk.public_key, &log[..2], &h2, &s3, &p)), "rollback");
    assert_eq!(class(verify_tool_call_log_ordered(&sk.public_key, &log[..3], &head(3, 99, false), &s3, &p)), "equivocation");
    assert_eq!(class(verify_tool_call_log_ordered(&sk.public_key, &log[..3], &h3, &s3, &p)), "accept");
    let other = sign_session_head(&sk, &session_head_for(&log, agent, "s-other", 5, false)).unwrap();
    assert_eq!(class(verify_tool_call_log_ordered(&sk.public_key, &log, &other, &s3, &p)), "session");
    let closed = head(4, 4, true);
    let (_, _, s4) = verify_tool_call_log_ordered(&sk.public_key, &log, &closed, &s3, &p).unwrap();
    assert_eq!(class(verify_tool_call_log_ordered(&sk.public_key, &log, &head(4, 5, false), &s4, &p)), "closed");
    assert_eq!(class(verify_tool_call_log_ordered(&sk.public_key, &log, &closed, &s4, &p)), "accept");
    // A fresh head with a log that does not match it is still refused by the chain-with-head check.
    assert_eq!(class(verify_tool_call_log_ordered(&sk.public_key, &log[..3], &head(4, 6, false), &s3, &p)), "other");
}

#[test]
fn r2_1a_typescript_session_head_vectors() {
    let dir = format!("{}/../../vectors", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/uvpq-session-head-vectors.json")).unwrap()).unwrap();
    let base: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/uvpq-v1-vectors.json")).unwrap()).unwrap();
    let p = Policy::default();
    let h = |x: &serde_json::Value| hex::decode(x.as_str().unwrap()).unwrap();
    let signer = decode_secret_key(&h(&base["keys"]["signer_mldsa65_ed25519"]["secret_object"]), KIND::SIG_SECRET_KEY, &p).unwrap();
    let pk = &signer.public_key;
    let log: Vec<Vec<u8>> = v["log"].as_array().unwrap().iter().map(h).collect();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 16);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let state = match c.get("stored") {
            Some(s) => SessionHeadState { head: Some((verify_session_head(pk, &h(s), &p).unwrap(), h(s))) },
            None => SessionHeadState::default(),
        };
        let n = c["entries"].as_u64().unwrap() as usize;
        let got = match verify_tool_call_log_ordered(pk, &log[..n], &h(&c["head"]), &state, &p) {
            Ok((_, _, next)) => {
                assert_eq!(hex::encode(&next.head.unwrap().1), c["next"].as_str().unwrap(), "{name}: next");
                "accept"
            }
            Err(Error::BadSignature) => "signature",
            Err(Error::Decode(m)) => ["session", "rollback", "equivocation", "closed"]
                .into_iter()
                .find(|k| m.starts_with(&format!("{k}:")))
                .unwrap_or(if m.starts_with("provenance log") || m.starts_with("provenance head") { "chain" } else { "parse" }),
            Err(_) => "parse",
        };
        assert_eq!(got, c["expect"].as_str().unwrap(), "{name}");
    }
}
