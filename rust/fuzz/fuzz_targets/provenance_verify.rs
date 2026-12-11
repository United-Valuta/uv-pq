//! Provenance statements (src/provenance.rs, SPEC §7.4). Must never panic.
//! 1. Arbitrary bytes as a signed tool-call statement, a signed media manifest, and (u32-length-prefixed
//!    entries) a tool-call session log, verified under the vectors' signer (signer_mldsa65_ed25519).
//! 2. Records built from the input (field lengths, strings, seq, times, prev link, input/output, content,
//!    assertions) are signed with the fixture key: the statement must verify to exactly that record, must be
//!    refused for any other input/output/content (AUTH), and a one-entry log verifies iff seq = 0 and
//!    prev = GENESIS.
#![no_main]
use libfuzzer_sys::fuzz_target;
use uvpq::provenance::{sign_media, sign_tool_call, verify_media, verify_tool_call, verify_tool_call_chain, MediaManifest, ToolCall, GENESIS};
use uvpq::Error;

fn take<'a>(d: &mut &'a [u8], n: usize) -> &'a [u8] {
    let k = n.min(d.len());
    let (a, b) = d.split_at(k);
    *d = b;
    a
}

fn u64_of(d: &mut &[u8]) -> u64 {
    let mut b = [0u8; 8];
    let s = take(d, 8);
    b[..s.len()].copy_from_slice(s);
    u64::from_be_bytes(b)
}

fn log_of(mut d: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while d.len() >= 4 && out.len() < 16 {
        let n = u32::from_be_bytes(d[..4].try_into().unwrap()) as usize;
        d = &d[4..];
        out.push(take(&mut d, n).to_vec());
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let f = uvpq_fuzz::fixtures();
    let signer = &f.sig_publics[0];
    let _ = verify_tool_call(signer, data, b"", b"", &f.policy);
    let _ = verify_media(signer, data, b"", &f.policy);
    let _ = verify_tool_call_chain(signer, &log_of(data), &f.policy);

    let mut d = data;
    let lens = take(&mut d, 6).to_vec();
    let l = |i: usize| lens.get(i).copied().unwrap_or(0) as usize;
    let agent = String::from_utf8_lossy(take(&mut d, l(0) % 48)).into_owned();
    let session = String::from_utf8_lossy(take(&mut d, l(1) % 48)).into_owned();
    let tool = String::from_utf8_lossy(take(&mut d, l(2) % 48)).into_owned();
    let seq = u64_of(&mut d) % 4;
    let time_ms = u64_of(&mut d);
    let prev = if l(3) & 1 == 0 {
        GENESIS
    } else {
        let mut p = [0u8; 64];
        let s = take(&mut d, 64);
        p[..s.len()].copy_from_slice(s);
        p
    };
    let input = take(&mut d, l(4) * 4);
    let output = take(&mut d, l(5) * 4);
    let rest = d;

    let t = ToolCall::new(&agent, &session, seq, &tool, input, output, time_ms, prev);
    if let Ok(signed) = sign_tool_call(&f.sig_secret, &t) {
        assert_eq!(verify_tool_call(signer, &signed, input, output, &f.policy), Ok(t.clone()), "fresh tool call does not verify to its record");
        let other = [output, &b"!"[..]].concat();
        assert_eq!(verify_tool_call(signer, &signed, input, &other, &f.policy), Err(Error::Auth), "tool call verified for another output");
        let chain = verify_tool_call_chain(signer, &[signed.clone()], &f.policy);
        assert_eq!(chain.is_ok(), t.seq == 0 && t.prev == GENESIS, "one-entry log verdict");
    } else {
        assert!(agent.is_empty() || session.is_empty() || tool.is_empty(), "signing a well-formed tool call failed");
    }

    let m = MediaManifest::new(&agent, rest, &session, time_ms, input);
    if let Ok(signed) = sign_media(&f.sig_secret, &m) {
        assert_eq!(verify_media(signer, &signed, rest, &f.policy), Ok(m.clone()), "fresh media manifest does not verify to its record");
        let other = [rest, &b"!"[..]].concat();
        assert_eq!(verify_media(signer, &signed, &other, &f.policy), Err(Error::Auth), "media manifest verified for other content");
    } else {
        assert!(agent.is_empty() || session.is_empty(), "signing a well-formed media manifest failed");
    }
});
