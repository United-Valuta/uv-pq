//! Signed provenance statements (SPEC §7.4, draft 2026-12-09): hybrid-signed, context-bound records that
//!
//! * an AI agent made a specific tool call with a specific input and got a specific output
//!   (`uvpq-provenance/tool-call`), chained per agent session so that a dropped, inserted or reordered entry
//!   in the log is detected; and
//! * a piece of media was published by the holder of a UV key (`uvpq-provenance/media`), a C2PA-style
//!   manifest: content hash, type, size, publisher and free-form assertions.
//!
//! Both contexts are reserved: the public `sign`/`verify` API refuses them, so an application that signs
//! caller-chosen messages cannot be used to mint provenance statements (same rule as `uvpq-seal/*`).
//! A statement proves who signed what; it does not prove that the content is true or that the agent was
//! not misled (prompt injection is an input problem, not a signature problem).

use crate::encoding::{Reader, Writer};
use crate::objects::{sign_internal, verify_internal, PublicKey, SecretKey};
use crate::primitives::sha512;
use crate::suites::Policy;
use crate::Error;

pub const TOOL_CALL_CONTEXT: &str = "uvpq-provenance/tool-call";
pub const MEDIA_CONTEXT: &str = "uvpq-provenance/media";
const MAGIC: &[u8; 8] = b"UVPQPROV";
const VERSION: u8 = 1;
const TYPE_TOOL_CALL: u8 = 1;
const TYPE_MEDIA: u8 = 2;
const MAX_ASSERTIONS: usize = 64 * 1024;
/// `prev` of the first statement in a session.
pub const GENESIS: [u8; 64] = [0u8; 64];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolCall {
    pub agent: String,
    pub session: String,
    pub seq: u64,
    pub tool: String,
    pub input_hash: [u8; 64],
    pub output_hash: [u8; 64],
    pub time_ms: u64,
    /// SHA-512 of the previous signed statement of this session, or `GENESIS`.
    pub prev: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaManifest {
    pub media_type: String,
    pub size: u64,
    pub content_hash: [u8; 64],
    pub publisher: String,
    pub issued_ms: u64,
    /// Free-form, e.g. canonical JSON of C2PA-like assertions ("created", "edited with", "AI-generated").
    pub assertions: Vec<u8>,
}

impl ToolCall {
    /// Builds the record from the raw tool input and output; only their SHA-512 hashes are stored.
    pub fn new(agent: &str, session: &str, seq: u64, tool: &str, input: &[u8], output: &[u8], time_ms: u64, prev: [u8; 64]) -> Self {
        ToolCall {
            agent: agent.into(),
            session: session.into(),
            seq,
            tool: tool.into(),
            input_hash: sha512(&[input]),
            output_hash: sha512(&[output]),
            time_ms,
            prev,
        }
    }
}

impl MediaManifest {
    pub fn new(media_type: &str, content: &[u8], publisher: &str, issued_ms: u64, assertions: &[u8]) -> Self {
        MediaManifest {
            media_type: media_type.into(),
            size: content.len() as u64,
            content_hash: sha512(&[content]),
            publisher: publisher.into(),
            issued_ms,
            assertions: assertions.to_vec(),
        }
    }
}

fn nonempty(s: &str) -> Result<&[u8], Error> {
    if s.is_empty() {
        return Err(Error::Encode("empty provenance field"));
    }
    Ok(s.as_bytes())
}

fn encode_tool_call(t: &ToolCall) -> Result<Vec<u8>, Error> {
    Ok(Writer::new()
        .raw(MAGIC)
        .u8(VERSION)
        .u8(TYPE_TOOL_CALL)
        .short(nonempty(&t.agent)?)?
        .short(nonempty(&t.session)?)?
        .u64(t.seq)
        .short(nonempty(&t.tool)?)?
        .raw(&t.input_hash)
        .raw(&t.output_hash)
        .u64(t.time_ms)
        .raw(&t.prev)
        .done())
}

fn encode_media(m: &MediaManifest) -> Result<Vec<u8>, Error> {
    if m.assertions.len() > MAX_ASSERTIONS {
        return Err(Error::Encode("assertions too large"));
    }
    Ok(Writer::new()
        .raw(MAGIC)
        .u8(VERSION)
        .u8(TYPE_MEDIA)
        .short(nonempty(&m.media_type)?)?
        .u64(m.size)
        .raw(&m.content_hash)
        .short(nonempty(&m.publisher)?)?
        .u64(m.issued_ms)
        .bytes(&m.assertions)?
        .done())
}

fn utf8(b: &[u8]) -> Result<String, Error> {
    let s = String::from_utf8(b.to_vec()).map_err(|_| Error::Decode("invalid UTF-8"))?;
    if s.is_empty() {
        return Err(Error::Decode("empty provenance field"));
    }
    Ok(s)
}

fn arr64(r: &mut Reader<'_>) -> Result<[u8; 64], Error> {
    Ok(r.raw(64)?.try_into().unwrap())
}

fn read_head(r: &mut Reader<'_>, ty: u8) -> Result<(), Error> {
    if r.raw(8)? != MAGIC {
        return Err(Error::Decode("not a provenance statement"));
    }
    if r.u8()? != VERSION {
        return Err(Error::Version);
    }
    if r.u8()? != ty {
        return Err(Error::Decode("wrong provenance statement type"));
    }
    Ok(())
}

fn decode_tool_call(b: &[u8]) -> Result<ToolCall, Error> {
    let mut r = Reader::new(b);
    read_head(&mut r, TYPE_TOOL_CALL)?;
    let t = ToolCall {
        agent: utf8(r.short()?)?,
        session: utf8(r.short()?)?,
        seq: r.u64()?,
        tool: utf8(r.short()?)?,
        input_hash: arr64(&mut r)?,
        output_hash: arr64(&mut r)?,
        time_ms: r.u64()?,
        prev: arr64(&mut r)?,
    };
    r.end()?;
    Ok(t)
}

fn decode_media(b: &[u8]) -> Result<MediaManifest, Error> {
    let mut r = Reader::new(b);
    read_head(&mut r, TYPE_MEDIA)?;
    let m = MediaManifest {
        media_type: utf8(r.short()?)?,
        size: r.u64()?,
        content_hash: arr64(&mut r)?,
        publisher: utf8(r.short()?)?,
        issued_ms: r.u64()?,
        assertions: r.bytes_max(MAX_ASSERTIONS)?.to_vec(),
    };
    r.end()?;
    Ok(m)
}

/// Signed statement = bytes(statement) | bytes(signature object).
fn pack(stmt: &[u8], sig: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(Writer::new().bytes(stmt)?.bytes(sig)?.done())
}

fn unpack<'a>(signed: &'a [u8], signer: &PublicKey, context: &str, policy: &Policy) -> Result<&'a [u8], Error> {
    let mut r = Reader::new(signed);
    let stmt = r.bytes()?;
    let sig = r.bytes()?;
    r.end()?;
    if !verify_internal(signer, context, stmt, sig, policy)? {
        return Err(Error::BadSignature);
    }
    Ok(stmt)
}

pub fn sign_tool_call(signer: &SecretKey, t: &ToolCall) -> Result<Vec<u8>, Error> {
    let stmt = encode_tool_call(t)?;
    pack(&stmt, &sign_internal(signer, TOOL_CALL_CONTEXT, &stmt)?)
}

/// Verifies one statement: signature by `signer`, and that it covers exactly this `input` and `output`.
pub fn verify_tool_call(signer: &PublicKey, signed: &[u8], input: &[u8], output: &[u8], policy: &Policy) -> Result<ToolCall, Error> {
    let t = decode_tool_call(unpack(signed, signer, TOOL_CALL_CONTEXT, policy)?)?;
    if t.input_hash != sha512(&[input]) || t.output_hash != sha512(&[output]) {
        return Err(Error::Auth);
    }
    Ok(t)
}

/// Link value for the next statement of the session.
pub fn link(signed: &[u8]) -> [u8; 64] {
    sha512(&[signed])
}

/// Verifies a whole session log: every signature, one agent and session, `seq` = 0, 1, 2, ... and each
/// `prev` equal to the hash of the previous signed statement. Returns the records in order.
/// Hashes only: the caller checks inputs/outputs it still holds with `verify_tool_call`.
pub fn verify_tool_call_chain(signer: &PublicKey, log: &[Vec<u8>], policy: &Policy) -> Result<Vec<ToolCall>, Error> {
    let mut out: Vec<ToolCall> = Vec::with_capacity(log.len());
    let mut prev = GENESIS;
    for (i, signed) in log.iter().enumerate() {
        let t = decode_tool_call(unpack(signed, signer, TOOL_CALL_CONTEXT, policy)?)?;
        if t.seq != i as u64 || t.prev != prev {
            return Err(Error::Decode("provenance chain broken (missing, inserted or reordered entry)"));
        }
        if let Some(first) = out.first() {
            if t.agent != first.agent || t.session != first.session {
                return Err(Error::Decode("provenance chain mixes agents or sessions"));
            }
        }
        prev = link(signed);
        out.push(t);
    }
    Ok(out)
}

pub fn sign_media(signer: &SecretKey, m: &MediaManifest) -> Result<Vec<u8>, Error> {
    let stmt = encode_media(m)?;
    pack(&stmt, &sign_internal(signer, MEDIA_CONTEXT, &stmt)?)
}

/// Verifies a media manifest against the content as received (hash and size).
pub fn verify_media(signer: &PublicKey, signed: &[u8], content: &[u8], policy: &Policy) -> Result<MediaManifest, Error> {
    let m = decode_media(unpack(signed, signer, MEDIA_CONTEXT, policy)?)?;
    if m.size != content.len() as u64 || m.content_hash != sha512(&[content]) {
        return Err(Error::Auth);
    }
    Ok(m)
}
