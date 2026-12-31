//! Release and update verification: the native counterpart of `ts/tools/release-sign.ts verify`, so that
//! updaters without Node (desktop, browser, CLI) can check a UV release. Same objects, same order of checks,
//! same exit codes (see DEVELOPER_GUIDE "Release and update signing"):
//!
//! ```text
//! root set (pinned)  {"format":"uv-release-rootset/1","version":V,"k":K,"roots":["<hex 0x0104 public key>",...]}
//!   └ root-set updates (optional, oldest first): new set signed by k distinct roots of the current set,
//!     context "uv-release/root-set", version exactly + 1
//! release-key statement  {"format":"uv-release-key/1","releaseKey":"<hex 0x0102>","previous":"<hex>|","issuedAtMs":N,"reason":"..."}
//!   signed by >= k distinct roots of the effective set (context "uv-release/release-key"),
//!   proof of possession by the release key (context "uv-release/release-key-pop")
//! manifest           canonical JSON, detached 0x0102 signature, context "uv-release/manifest"
//! ```
//!
//! Every JSON object above is accepted only in its exact canonical byte form (fixed key order, no whitespace,
//! no escapes, integers without sign, fraction, exponent or leading zero, at most 2^53 - 1). That accepts
//! exactly the byte strings the TypeScript tool produces and refuses everything else.
//! Signing stays offline in the TypeScript tool; the encoders here exist for tests and tooling.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use sha3::Sha3_512;

use crate::objects::{decode_public_key, encode_public_key, parse_signature, verify, PublicKey, SecretKey};
use crate::suites::{Policy, KIND, SIG_MLDSA87_ED25519, SIG_SLHDSA256S_ED25519};

pub const MANIFEST_CONTEXT: &str = "uv-release/manifest";
pub const KEY_CONTEXT: &str = "uv-release/release-key";
pub const POP_CONTEXT: &str = "uv-release/release-key-pop";
pub const ROOTSET_CONTEXT: &str = "uv-release/root-set";
pub const ROOTSET_FORMAT: &str = "uv-release-rootset/1";
/// Root set with a reserve root suite (Lab R8, 2026-12-31): adds reserveK and reserveRoots (0x0102 keys).
pub const ROOTSET_FORMAT_RESERVE: &str = "uv-release-rootset/2";
pub const KEY_FORMAT: &str = "uv-release-key/1";
pub const STATE_FORMAT: &str = "uv-release-state/1";
pub const BUNDLE_RELEASE_KEY: u8 = 1;
pub const BUNDLE_ROOT_SET: u8 = 2;

const MAX_MANIFEST: usize = 16 * 1024 * 1024;
const MAX_FILES: usize = 100_000;
const MAX_ROOTS: usize = 16;
const MAX_BUNDLE_SIGS: usize = 64;
const MAX_FIELD: usize = 64 * 1024;
const MAX_UPDATES: usize = 64;
const MAX_SAFE: u64 = 9_007_199_254_740_991; // Number.MAX_SAFE_INTEGER
const FUTURE_SLACK_MS: i64 = 24 * 3600 * 1000;
const REASONS: [&str; 3] = ["scheduled", "compromise", "suite-migration"];

/// Stable exit codes, identical to the TypeScript tool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Exit {
    Ok = 0,
    Usage = 1,
    Malformed = 2,
    Chain = 3,
    Signature = 4,
    File = 5,
    Rollback = 6,
    Replay = 7,
    NotNewer = 8,
    Mismatch = 9,
    Stale = 10,
    KeyRollback = 11,
    Quorum = 12,
}

impl Exit {
    pub fn code(self) -> i32 {
        self as i32
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseError {
    pub exit: Exit,
    pub message: String,
}

impl core::fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "exit {}: {}", self.exit.code(), self.message)
    }
}

impl std::error::Error for ReleaseError {}

type R<T> = Result<T, ReleaseError>;

fn fail<T>(exit: Exit, message: impl Into<String>) -> R<T> {
    Err(ReleaseError { exit, message: message.into() })
}

fn root_policy() -> Policy {
    Policy { kem: vec![], sig: vec![SIG_SLHDSA256S_ED25519], aead: vec![] }
}

/// Reserve release suite (Lab R8 retest, 2026-12-30), same as TS `RESERVE_RELEASE_SUITE`: pre-installed so that after
/// a revocation of the release suite 0x0102 an installed verifier still accepts the recovery update, signed by a release
/// key in this hash-based suite that the (unrevoked) roots certify. Revoking 0x0104 also removes the root suite: no
/// in-band recovery then (runbook section F).
pub const RESERVE_RELEASE_SUITE: u16 = SIG_SLHDSA256S_ED25519;

/// Reserve ROOT suite (Lab R8 item 3, maintainers' decision relayed 2026-12-31): ML-DSA-87 + Ed25519, a lattice
/// family next to the hash-based root suite 0x0104, pre-installed in root sets of format /2 (keys offline, held apart
/// from the 0x0104 roots). Its roots count only (a) together with the 0x0104 quorum, in the statement that revokes
/// 0x0104 (the activation), and (b) alone once a revocation of 0x0104 has been accepted. Same as TS
/// `RESERVE_ROOT_SUITE`.
pub const RESERVE_ROOT_SUITE: u16 = SIG_MLDSA87_ED25519;

fn reserve_root_policy() -> Policy {
    Policy { kem: vec![], sig: vec![RESERVE_ROOT_SUITE], aead: vec![] }
}

/// Which roots decide (Lab R8 item 3): the 0x0104 roots, or, after an accepted revocation of 0x0104, the reserve roots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootMode {
    Primary,
    Reserve,
}

/// The mode an accepted revocation puts a verifier in. Both root suites revoked: refused (recovery outside the updater).
pub fn root_mode(accepted: Option<&SuiteRevocation>) -> R<RootMode> {
    let Some(r) = accepted else { return Ok(RootMode::Primary) };
    if !r.sig.contains(&SIG_SLHDSA256S_ED25519) {
        return Ok(RootMode::Primary);
    }
    if r.sig.contains(&RESERVE_ROOT_SUITE) {
        return fail(Exit::Chain, format!(
            "root suite 0x0104 and reserve root suite 0x0102 are both revoked (revocation sequence {}): no release verifies; recovery is a re-install or re-pin outside the updater (runbook section F)", r.sequence));
    }
    Ok(RootMode::Reserve)
}

fn release_policy() -> Policy {
    Policy { kem: vec![], sig: vec![SIG_MLDSA87_ED25519, RESERVE_RELEASE_SUITE], aead: vec![] }
}

// ---- hex -------------------------------------------------------------------------------------

pub fn to_hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// Lowercase, even length, non-empty (the TS `/^(?:[0-9a-f]{2})+$/`).
fn from_hex_lower(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() % 2 != 0 {
        return None;
    }
    let v = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = Vec::with_capacity(b.len() / 2);
    for i in (0..b.len()).step_by(2) {
        out.push((v(b[i])? << 4) | v(b[i + 1])?);
    }
    Some(out)
}

fn is_hex_lower(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

// ---- strict canonical JSON reader --------------------------------------------------------------

/// Reads one canonical encoding token by token. Any deviation (whitespace, other key, other key order,
/// duplicate or extra key, escape, non-ASCII, sign, fraction, exponent, leading zero, trailing bytes) is refused.
struct Canon<'a> {
    b: &'a [u8],
    i: usize,
    exit: Exit,
    what: &'static str,
}

impl<'a> Canon<'a> {
    fn new(b: &'a [u8], exit: Exit, what: &'static str) -> Self {
        Self { b, i: 0, exit, what }
    }
    fn err<T>(&self) -> R<T> {
        fail(self.exit, format!("{} is not canonical (at byte {})", self.what, self.i))
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    fn lit(&mut self, s: &str) -> R<()> {
        if self.b[self.i..].starts_with(s.as_bytes()) {
            self.i += s.len();
            Ok(())
        } else {
            self.err()
        }
    }
    /// A string whose canonical JSON form needs no escape: printable ASCII without '"' and '\'.
    fn string(&mut self) -> R<&'a str> {
        self.lit("\"")?;
        let start = self.i;
        loop {
            match self.peek() {
                Some(b'"') => break,
                Some(c) if (0x20..=0x7e).contains(&c) && c != b'\\' => self.i += 1,
                _ => return self.err(),
            }
        }
        let s = &self.b[start..self.i];
        self.i += 1;
        Ok(std::str::from_utf8(s).expect("ASCII"))
    }
    /// A safe integer as JSON.stringify writes it: 0 or [1-9][0-9]*, at most 2^53 - 1.
    fn uint(&mut self) -> R<u64> {
        let start = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        let d = &self.b[start..self.i];
        if d.is_empty() || (d.len() > 1 && d[0] == b'0') || d.len() > 16 {
            return self.err();
        }
        let v: u64 = std::str::from_utf8(d).expect("digits").parse().expect("16 digits fit");
        if v > MAX_SAFE {
            return self.err();
        }
        Ok(v)
    }
    /// `[` item (`,` item)* `]` or `[]`.
    fn list<T>(&mut self, max: usize, mut item: impl FnMut(&mut Self) -> R<T>) -> R<Vec<T>> {
        self.lit("[")?;
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(out);
        }
        loop {
            if out.len() == max {
                return fail(self.exit, format!("{}: too many entries", self.what));
            }
            out.push(item(self)?);
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(out);
                }
                _ => return self.err(),
            }
        }
    }
    fn end(&self) -> R<()> {
        if self.i == self.b.len() { Ok(()) } else { self.err() }
    }
}

// ---- manifest ----------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub sha3_512: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub product: String,
    pub version: String,
    pub channel: String,
    pub files: Vec<ManifestFile>,
    pub created_at: String,
    pub sequence: u64,
}

/// `^[a-z0-9][a-z0-9._-]{0,63}$`
fn name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

/// `^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`
fn version_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 64 && b[0].is_ascii_alphanumeric() && b.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'_' | b'-'))
}

/// Relative POSIX path, ASCII, no '.'/'..' segments, nothing Windows would rewrite (trailing dot/space).
fn path_ok(p: &str) -> bool {
    if p.is_empty() || p.len() > 1024 {
        return false;
    }
    p.split('/').all(|s| {
        let b = s.as_bytes();
        !b.is_empty()
            && b.len() <= 255
            && b.iter().all(|&c| c.is_ascii_alphanumeric() || b" ._+@=,~()-".contains(&c))
            && !s.ends_with('.')
            && !s.ends_with(' ')
            && !s.starts_with(' ')
    })
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Milliseconds since the epoch for a timestamp in exactly the `toISOString` form
/// `YYYY-MM-DDTHH:MM:SS.sssZ` naming a real instant (no 30 February, no hour 24); otherwise None.
pub fn iso_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 24 {
        return None;
    }
    for (i, &c) in b.iter().enumerate() {
        let ok = match i {
            4 | 7 => c == b'-',
            10 => c == b'T',
            13 | 16 => c == b':',
            19 => c == b'.',
            23 => c == b'Z',
            _ => c.is_ascii_digit(),
        };
        if !ok {
            return None;
        }
    }
    let n = |a: usize, z: usize| s[a..z].parse::<i64>().ok();
    let (y, mo, d, h, mi, se, ms) = (n(0, 4)?, n(5, 7)?, n(8, 10)?, n(11, 13)?, n(14, 16)?, n(17, 19)?, n(20, 23)?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if d < 1 || d > dim || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400_000 + ((h * 60 + mi) * 60 + se) * 1000 + ms)
}

fn check_manifest(m: &Manifest) -> R<()> {
    let bad = |what: &str| fail(Exit::Malformed, what.to_string());
    if !name_ok(&m.product) {
        return bad("product");
    }
    if !version_ok(&m.version) {
        return bad("version");
    }
    if !name_ok(&m.channel) {
        return bad("channel");
    }
    if iso_ms(&m.created_at).is_none() {
        return bad("createdAt");
    }
    if m.sequence < 1 || m.sequence > MAX_SAFE {
        return bad("sequence");
    }
    if m.files.is_empty() || m.files.len() > MAX_FILES {
        return bad("files");
    }
    let mut seen = std::collections::HashSet::new();
    let mut prev: &str = "";
    for f in &m.files {
        if !path_ok(&f.path) {
            return fail(Exit::Malformed, format!("file path {:?}", f.path));
        }
        if !prev.is_empty() && f.path.as_str() <= prev {
            return bad("files not strictly sorted by path");
        }
        prev = &f.path;
        // Case-insensitive file systems (Windows, macOS) would map two such entries onto one file.
        if !seen.insert(f.path.to_ascii_lowercase()) {
            return fail(Exit::Malformed, format!("duplicate path (case-insensitive) {}", f.path));
        }
        if f.size > MAX_SAFE {
            return bad("file size");
        }
        if !is_hex_lower(&f.sha256, 64) {
            return bad("sha256");
        }
        if !is_hex_lower(&f.sha3_512, 128) {
            return bad("sha3_512");
        }
    }
    Ok(())
}

/// The signed bytes: UTF-8 JSON, fixed key order, no whitespace, no trailing newline (as the TS tool writes them).
pub fn canonical_manifest(m: &Manifest) -> R<Vec<u8>> {
    check_manifest(m)?;
    let files: Vec<String> = m
        .files
        .iter()
        .map(|f| format!("{{\"path\":\"{}\",\"size\":{},\"sha256\":\"{}\",\"sha3_512\":\"{}\"}}", f.path, f.size, f.sha256, f.sha3_512))
        .collect();
    Ok(format!(
        "{{\"product\":\"{}\",\"version\":\"{}\",\"channel\":\"{}\",\"files\":[{}],\"createdAt\":\"{}\",\"sequence\":{}}}",
        m.product,
        m.version,
        m.channel,
        files.join(","),
        m.created_at,
        m.sequence
    )
    .into_bytes())
}

/// Strict parse: only the exact canonical bytes of a valid manifest are accepted (exit 2 otherwise).
pub fn parse_manifest(bytes: &[u8]) -> R<Manifest> {
    if bytes.len() > MAX_MANIFEST {
        return fail(Exit::Malformed, "manifest too large");
    }
    let mut c = Canon::new(bytes, Exit::Malformed, "manifest");
    c.lit("{\"product\":")?;
    let product = c.string()?.to_string();
    c.lit(",\"version\":")?;
    let version = c.string()?.to_string();
    c.lit(",\"channel\":")?;
    let channel = c.string()?.to_string();
    c.lit(",\"files\":")?;
    let files = c.list(MAX_FILES, |c| {
        c.lit("{\"path\":")?;
        let path = c.string()?.to_string();
        c.lit(",\"size\":")?;
        let size = c.uint()?;
        c.lit(",\"sha256\":")?;
        let sha256 = c.string()?.to_string();
        c.lit(",\"sha3_512\":")?;
        let sha3_512 = c.string()?.to_string();
        c.lit("}")?;
        Ok(ManifestFile { path, size, sha256, sha3_512 })
    })?;
    c.lit(",\"createdAt\":")?;
    let created_at = c.string()?.to_string();
    c.lit(",\"sequence\":")?;
    let sequence = c.uint()?;
    c.lit("}")?;
    c.end()?;
    let m = Manifest { product, version, channel, files, created_at, sequence };
    check_manifest(&m)?;
    Ok(m)
}

// ---- root set ----------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct RootSet {
    pub version: u64,
    pub k: u64,
    pub roots: Vec<PublicKey>,
    /// Reserve root suite (format /2): k and the 0x0102 roots; 0 and empty in a format /1 set.
    pub reserve_k: u64,
    pub reserve_roots: Vec<PublicKey>,
}

/// Canonical root set (roots sorted by the hex of their encoding). For tests and tooling.
pub fn encode_root_set(version: u64, k: u64, roots: &[PublicKey]) -> R<Vec<u8>> {
    encode_root_set_reserve(version, k, roots, 0, &[])
}

/// As `encode_root_set`, with a reserve root suite (format /2) when `reserve` is not empty.
pub fn encode_root_set_reserve(version: u64, k: u64, roots: &[PublicKey], reserve_k: u64, reserve: &[PublicKey]) -> R<Vec<u8>> {
    let list = |v: &[PublicKey]| {
        let mut hexes: Vec<String> = v.iter().map(|r| to_hex(&encode_public_key(r))).collect();
        hexes.sort();
        hexes.iter().map(|h| format!("\"{h}\"")).collect::<Vec<_>>().join(",")
    };
    let out = if reserve.is_empty() {
        format!("{{\"format\":\"{ROOTSET_FORMAT}\",\"version\":{version},\"k\":{k},\"roots\":[{}]}}", list(roots))
    } else {
        format!(
            "{{\"format\":\"{ROOTSET_FORMAT_RESERVE}\",\"version\":{version},\"k\":{k},\"roots\":[{}],\"reserveK\":{reserve_k},\"reserveRoots\":[{}]}}",
            list(roots), list(reserve)
        )
    }
    .into_bytes();
    parse_root_set(&out)?;
    Ok(out)
}

/// Canonical bytes of a parsed set (for the state file's root-set digest).
pub fn encode_set(set: &RootSet) -> R<Vec<u8>> {
    encode_root_set_reserve(set.version, set.k, &set.roots, set.reserve_k, &set.reserve_roots)
}

/// Strict parse of a pinned root set or of the new set inside an update. Any defect: exit 3.
pub fn parse_root_set(bytes: &[u8]) -> R<RootSet> {
    if bytes.len() > MAX_FIELD {
        return fail(Exit::Chain, "root set too large");
    }
    let reserve_format = bytes.starts_with(format!("{{\"format\":\"{ROOTSET_FORMAT_RESERVE}\"").as_bytes());
    let mut c = Canon::new(bytes, Exit::Chain, "root set");
    c.lit(&format!("{{\"format\":\"{}\",\"version\":", if reserve_format { ROOTSET_FORMAT_RESERVE } else { ROOTSET_FORMAT }))?;
    let version = c.uint()?;
    c.lit(",\"k\":")?;
    let k = c.uint()?;
    c.lit(",\"roots\":")?;
    let hexes = c.list(MAX_ROOTS, |c| c.string())?;
    let (reserve_k, reserve_hexes) = if reserve_format {
        c.lit(",\"reserveK\":")?;
        let rk = c.uint()?;
        c.lit(",\"reserveRoots\":")?;
        (rk, c.list(MAX_ROOTS, |c| c.string())?)
    } else {
        (0, Vec::new())
    };
    c.lit("}")?;
    c.end()?;
    if version < 1 {
        return fail(Exit::Chain, "root set version");
    }
    if hexes.is_empty() {
        return fail(Exit::Chain, format!("root set needs 1..{MAX_ROOTS} roots"));
    }
    if k < 1 || k > hexes.len() as u64 {
        return fail(Exit::Chain, "root set k must be 1..n");
    }
    let policy = root_policy();
    let mut roots = Vec::with_capacity(hexes.len());
    for (i, h) in hexes.iter().enumerate() {
        if i > 0 && *h <= hexes[i - 1] {
            return fail(Exit::Chain, "root set roots not strictly sorted (or duplicate)");
        }
        let raw = from_hex_lower(h).ok_or_else(|| ReleaseError { exit: Exit::Chain, message: "root is not lowercase hex".into() })?;
        let pk = decode_public_key(&raw, KIND::SIG_PUBLIC_KEY, &policy)
            .map_err(|e| ReleaseError { exit: Exit::Chain, message: format!("root cannot be decoded as a 0x0104 key: {e}") })?;
        roots.push(pk);
    }
    let mut reserve_roots = Vec::with_capacity(reserve_hexes.len());
    if reserve_format {
        if reserve_hexes.is_empty() {
            return fail(Exit::Chain, format!("reserve root suite needs 1..{MAX_ROOTS} roots"));
        }
        if reserve_k < 1 || reserve_k > reserve_hexes.len() as u64 {
            return fail(Exit::Chain, "root set reserveK must be 1..n");
        }
        let rpolicy = reserve_root_policy();
        for (i, h) in reserve_hexes.iter().enumerate() {
            if i > 0 && *h <= reserve_hexes[i - 1] {
                return fail(Exit::Chain, "reserve roots not strictly sorted (or duplicate)");
            }
            let raw = from_hex_lower(h).ok_or_else(|| ReleaseError { exit: Exit::Chain, message: "reserve root is not lowercase hex".into() })?;
            let pk = decode_public_key(&raw, KIND::SIG_PUBLIC_KEY, &rpolicy)
                .map_err(|e| ReleaseError { exit: Exit::Chain, message: format!("reserve root cannot be decoded as a 0x0102 key: {e}") })?;
            if roots.iter().any(|r| r.kid == pk.kid) {
                return fail(Exit::Chain, "a reserve root is also a 0x0104 root");
            }
            reserve_roots.push(pk);
        }
    }
    Ok(RootSet { version, k, roots, reserve_k, reserve_roots })
}

// ---- release-key statement ---------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct KeyStatement {
    pub release_key: PublicKey,
    pub previous: Option<PublicKey>,
    pub issued_at_ms: u64,
    pub reason: String,
}

/// For tests and tooling; real statements are made offline by the TS tool.
pub fn encode_key_statement(release_key: &PublicKey, previous: Option<&PublicKey>, issued_at_ms: u64, reason: &str) -> R<Vec<u8>> {
    let out = format!(
        "{{\"format\":\"{KEY_FORMAT}\",\"releaseKey\":\"{}\",\"previous\":\"{}\",\"issuedAtMs\":{issued_at_ms},\"reason\":\"{reason}\"}}",
        to_hex(&encode_public_key(release_key)),
        previous.map(|p| to_hex(&encode_public_key(p))).unwrap_or_default()
    )
    .into_bytes();
    parse_key_statement(&out)?;
    Ok(out)
}

pub fn parse_key_statement(bytes: &[u8]) -> R<KeyStatement> {
    if bytes.len() > MAX_FIELD {
        return fail(Exit::Chain, "release-key statement too large");
    }
    let mut c = Canon::new(bytes, Exit::Chain, "release-key statement");
    c.lit(&format!("{{\"format\":\"{KEY_FORMAT}\",\"releaseKey\":"))?;
    let rk = c.string()?;
    c.lit(",\"previous\":")?;
    let prev = c.string()?;
    c.lit(",\"issuedAtMs\":")?;
    let issued_at_ms = c.uint()?;
    c.lit(",\"reason\":")?;
    let reason = c.string()?;
    c.lit("}")?;
    c.end()?;
    let policy = release_policy();
    let key = |h: &str, what: &str| -> R<PublicKey> {
        let raw = from_hex_lower(h).ok_or_else(|| ReleaseError { exit: Exit::Chain, message: format!("{what} is not lowercase hex") })?;
        decode_public_key(&raw, KIND::SIG_PUBLIC_KEY, &policy)
            .map_err(|e| ReleaseError { exit: Exit::Chain, message: format!("{what} is not a 0x0102 or reserve 0x0104 key: {e}") })
    };
    let release_key = key(rk, "releaseKey")?;
    let previous = if prev.is_empty() { None } else { Some(key(prev, "previous")?) };
    if !REASONS.contains(&reason) {
        return fail(Exit::Chain, "reason");
    }
    Ok(KeyStatement { release_key, previous, issued_at_ms, reason: reason.to_string() })
}

// ---- bundles -----------------------------------------------------------------------------------
//   "UVRB" | u8 1 | u8 type (1 release-key statement, 2 root-set update) | u32 len | statement
//   | (type 1 only) u32 len | proof of possession | u16 count | count x (u32 len | UV-PQ signature object)

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub kind: u8,
    pub statement: Vec<u8>,
    pub pop: Vec<u8>,
    pub signatures: Vec<Vec<u8>>,
}

pub fn encode_bundle(b: &Bundle) -> Vec<u8> {
    let mut out = b"UVRB".to_vec();
    out.extend_from_slice(&[1, b.kind]);
    let field = |out: &mut Vec<u8>, f: &[u8]| {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    };
    field(&mut out, &b.statement);
    if b.kind == BUNDLE_RELEASE_KEY {
        field(&mut out, &b.pop);
    }
    out.extend_from_slice(&(b.signatures.len() as u16).to_be_bytes());
    for s in &b.signatures {
        field(&mut out, s);
    }
    out
}

struct BundleReader<'a> {
    b: &'a [u8],
    off: usize,
}

impl<'a> BundleReader<'a> {
    fn take(&mut self, n: usize) -> R<&'a [u8]> {
        let Some(end) = self.off.checked_add(n).filter(|&e| e <= self.b.len()) else {
            return fail(Exit::Chain, "bundle truncated");
        };
        let v = &self.b[self.off..end];
        self.off = end;
        Ok(v)
    }
    fn field(&mut self) -> R<Vec<u8>> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")) as usize;
        if n > MAX_FIELD {
            return fail(Exit::Chain, "bundle field too large");
        }
        Ok(self.take(n)?.to_vec())
    }
}

pub fn parse_bundle(buf: &[u8], kind: u8) -> R<Bundle> {
    let mut r = BundleReader { b: buf, off: 0 };
    let head = r.take(6)?;
    if &head[..4] != b"UVRB" || head[4] != 1 {
        return fail(Exit::Chain, "not a UV release bundle");
    }
    if head[5] != kind {
        return fail(Exit::Chain, if kind == BUNDLE_RELEASE_KEY { "not a release-key statement" } else { "not a root-set update" });
    }
    let statement = r.field()?;
    let pop = if kind == BUNDLE_RELEASE_KEY { r.field()? } else { Vec::new() };
    let count = u16::from_be_bytes(r.take(2)?.try_into().expect("2 bytes")) as usize;
    if count > MAX_BUNDLE_SIGS {
        return fail(Exit::Chain, "too many signatures in bundle");
    }
    let mut signatures = Vec::with_capacity(count);
    for _ in 0..count {
        signatures.push(r.field()?);
    }
    if r.off != buf.len() {
        return fail(Exit::Chain, "trailing bytes after bundle");
    }
    Ok(Bundle { kind, statement, pop, signatures })
}

/// Number of DISTINCT roots of `set` that validly signed `statement` under `context`. A signature that does not
/// parse, names an unknown root, repeats an already counted root, or has another context does not count. A root is
/// matched by kid AND suite (Lab R5-2, same rule as `objects::verify_quorum`), so a future mixed-suite root set
/// cannot count a signature under a root of another suite.
pub fn count_quorum(set: &RootSet, context: &str, statement: &[u8], signatures: &[Vec<u8>]) -> usize {
    count_in(&set.roots, &root_policy(), context, statement, signatures)
}

/// As `count_quorum`, over the reserve roots (0x0102).
pub fn count_reserve_quorum(set: &RootSet, context: &str, statement: &[u8], signatures: &[Vec<u8>]) -> usize {
    count_in(&set.reserve_roots, &reserve_root_policy(), context, statement, signatures)
}

/// (valid distinct signers, required) for the roots that decide in `mode`. Reserve mode on a set without a reserve
/// root suite is refused (CHAIN): the root suite is revoked and nothing can sign.
fn mode_quorum(set: &RootSet, mode: RootMode, context: &str, statement: &[u8], signatures: &[Vec<u8>]) -> R<(usize, u64, &'static str)> {
    match mode {
        RootMode::Primary => Ok((count_quorum(set, context, statement, signatures), set.k, "roots")),
        RootMode::Reserve if set.reserve_roots.is_empty() => fail(Exit::Chain, format!(
            "root suite 0x0104 is revoked and root set {} has no reserve root suite: nothing can sign; recovery is a re-install or re-pin outside the updater (runbook section F)", set.version)),
        RootMode::Reserve => Ok((count_reserve_quorum(set, context, statement, signatures), set.reserve_k, "reserve roots (0x0102)")),
    }
}

fn count_in(roots: &[PublicKey], policy: &Policy, context: &str, statement: &[u8], signatures: &[Vec<u8>]) -> usize {
    let policy = policy.clone();
    let mut counted: Vec<[u8; 16]> = Vec::new();
    for s in signatures {
        let Ok(p) = parse_signature(s, &policy) else { continue };
        let kid = p.kid;
        if counted.contains(&kid) {
            continue;
        }
        let Some(root) = roots.iter().find(|r| r.kid == kid && r.suite == p.suite) else { continue };
        if matches!(verify(root, context, statement, s, &policy), Ok(true)) {
            counted.push(kid);
        }
    }
    counted.len()
}

/// Applies root-set updates in order; each needs k distinct roots of the current set and version + 1.
pub fn apply_root_updates(pinned: RootSet, updates: &[&[u8]]) -> R<RootSet> {
    apply_root_updates_in(pinned, updates, RootMode::Primary)
}

/// As `apply_root_updates`; in reserve mode each update needs reserveK reserve roots of the set before it.
pub fn apply_root_updates_in(pinned: RootSet, updates: &[&[u8]], mode: RootMode) -> R<RootSet> {
    if updates.len() > MAX_UPDATES {
        return fail(Exit::Chain, "too many root-set updates");
    }
    let mut cur = pinned;
    for u in updates {
        let b = parse_bundle(u, BUNDLE_ROOT_SET)?;
        let next = parse_root_set(&b.statement)?;
        if next.version != cur.version + 1 {
            return fail(Exit::Chain, format!("root-set update to version {} does not follow version {}", next.version, cur.version));
        }
        let (n, need, who) = mode_quorum(&cur, mode, ROOTSET_CONTEXT, &b.statement, &b.signatures)?;
        if (n as u64) < need {
            return fail(
                Exit::Quorum,
                format!("root quorum not met for root set {}: {n} of {need} required {who} of set {}", next.version, cur.version),
            );
        }
        cur = next;
    }
    Ok(cur)
}

/// Verifies a release-key statement against the effective root set; returns the certified key and issuedAtMs.
pub fn verify_chain(set: &RootSet, cert: &[u8]) -> R<(PublicKey, u64)> {
    verify_chain_with(set, cert, &release_policy())
}

/// As `verify_chain`, with the release policy left after an accepted revocation (Lab R8: the reserve suite).
pub fn verify_chain_with(set: &RootSet, cert: &[u8], release: &Policy) -> R<(PublicKey, u64)> {
    verify_chain_in(set, cert, release, RootMode::Primary)
}

/// As `verify_chain_with`; in reserve mode the release-key statement needs reserveK reserve roots.
pub fn verify_chain_in(set: &RootSet, cert: &[u8], release: &Policy, mode: RootMode) -> R<(PublicKey, u64)> {
    let b = parse_bundle(cert, BUNDLE_RELEASE_KEY)?;
    let st = parse_key_statement(&b.statement)?;
    if !release.sig.contains(&st.release_key.suite) {
        return fail(Exit::Chain, format!(
            "release key suite 0x{:04x} is revoked; certify a release key in a suite that is not revoked (reserve 0x0104)", st.release_key.suite));
    }
    if set.roots.iter().chain(set.reserve_roots.iter()).any(|r| r.kid == st.release_key.kid) {
        return fail(Exit::Chain, "a root key cannot be the release key");
    }
    if !matches!(verify(&st.release_key, POP_CONTEXT, &b.statement, &b.pop, release), Ok(true)) {
        return fail(Exit::Chain, "release key has no valid proof of possession");
    }
    let (n, need, who) = mode_quorum(set, mode, KEY_CONTEXT, &b.statement, &b.signatures)?;
    if (n as u64) < need {
        return fail(Exit::Quorum, format!("root quorum not met: {n} of {need} required {who} of set {} signed the release key", set.version));
    }
    Ok((st.release_key, st.issued_at_ms))
}

// ---- state file (anti-rollback) ----------------------------------------------------------------

/// Minimal RFC 8259 reader with JavaScript `JSON.parse` semantics where they matter here: a repeated key keeps
/// its first position and takes the last value. Lone UTF-16 surrogates (JS accepts them) are refused.
#[derive(Clone, Debug, PartialEq)]
enum J {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    fn get(&self, k: &str) -> Option<&J> {
        match self {
            J::Obj(v) => v.iter().find(|(kk, _)| kk == k).map(|(_, x)| x),
            _ => None,
        }
    }
}

struct JsonReader<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl JsonReader<'_> {
    fn ws(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }
    fn eat(&mut self, c: u8) -> Option<()> {
        (self.b.get(self.i) == Some(&c)).then(|| self.i += 1)
    }
    fn hex4(&mut self) -> Option<u32> {
        let s = std::str::from_utf8(self.b.get(self.i..self.i + 4)?).ok()?;
        if !s.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        self.i += 4;
        u32::from_str_radix(s, 16).ok()
    }
    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            let start = self.i;
            while let Some(&c) = self.b.get(self.i) {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.i += 1;
            }
            out.push_str(std::str::from_utf8(&self.b[start..self.i]).ok()?);
            match *self.b.get(self.i)? {
                b'"' => {
                    self.i += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.i += 1;
                    let e = *self.b.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                self.eat(b'\\')?;
                                self.eat(b'u')?;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return None;
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            out.push(char::from_u32(cp)?);
                        }
                        _ => return None,
                    }
                }
                _ => return None, // control character
            }
        }
    }
    fn number(&mut self) -> Option<f64> {
        let start = self.i;
        let digits = |r: &mut Self| {
            let s = r.i;
            while matches!(r.b.get(r.i), Some(b'0'..=b'9')) {
                r.i += 1;
            }
            r.i - s
        };
        self.eat(b'-');
        if self.eat(b'0').is_none() && digits(self) == 0 {
            return None;
        }
        if self.eat(b'.').is_some() && digits(self) == 0 {
            return None;
        }
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if digits(self) == 0 {
                return None;
            }
        }
        std::str::from_utf8(&self.b[start..self.i]).ok()?.parse().ok()
    }
    fn value(&mut self) -> Option<J> {
        self.ws();
        let v = match *self.b.get(self.i)? {
            b'{' => {
                self.depth += 1;
                if self.depth > 64 {
                    return None;
                }
                self.i += 1;
                let mut out: Vec<(String, J)> = Vec::new();
                self.ws();
                if self.eat(b'}').is_none() {
                    loop {
                        self.ws();
                        let k = self.string()?;
                        self.ws();
                        self.eat(b':')?;
                        let v = self.value()?;
                        match out.iter_mut().find(|(kk, _)| *kk == k) {
                            Some(slot) => slot.1 = v,
                            None => out.push((k, v)),
                        }
                        self.ws();
                        if self.eat(b',').is_none() {
                            self.eat(b'}')?;
                            break;
                        }
                    }
                }
                self.depth -= 1;
                J::Obj(out)
            }
            b'[' => {
                self.depth += 1;
                if self.depth > 64 {
                    return None;
                }
                self.i += 1;
                let mut out = Vec::new();
                self.ws();
                if self.eat(b']').is_none() {
                    loop {
                        out.push(self.value()?);
                        self.ws();
                        if self.eat(b',').is_none() {
                            self.eat(b']')?;
                            break;
                        }
                    }
                }
                self.depth -= 1;
                J::Arr(out)
            }
            b'"' => J::Str(self.string()?),
            b't' if self.b[self.i..].starts_with(b"true") => {
                self.i += 4;
                J::Bool(true)
            }
            b'f' if self.b[self.i..].starts_with(b"false") => {
                self.i += 5;
                J::Bool(false)
            }
            b'n' if self.b[self.i..].starts_with(b"null") => {
                self.i += 4;
                J::Null
            }
            _ => J::Num(self.number()?),
        };
        Some(v)
    }
}

fn parse_json(text: &str) -> Option<J> {
    let mut r = JsonReader { b: text.as_bytes(), i: 0, depth: 0 };
    let v = r.value()?;
    r.ws();
    (r.i == r.b.len()).then_some(v)
}

fn safe_int(j: Option<&J>) -> Option<f64> {
    match j {
        Some(J::Num(f)) if f.fract() == 0.0 && f.abs() <= MAX_SAFE as f64 => Some(*f),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelState {
    pub sequence: u64,
    pub manifest_sha256: String,
}

/// `uv-release-state/1`, shared with the TS tool (both read and write the same bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseState {
    pub cert_issued_at_ms: String,
    pub root_set_version: u64,
    /// SHA-256 (lowercase hex) of the canonical encoding of the root set seen at `root_set_version`.
    /// Absent in older state files; once present, a different set under the same version is a fork
    /// and is refused (pre-audit 2026-12-29, release F1).
    pub root_set_sha256: Option<String>,
    pub channels: Vec<(String, ChannelState)>,
}

impl Default for ReleaseState {
    fn default() -> Self {
        Self { cert_issued_at_ms: "0".into(), root_set_version: 0, root_set_sha256: None, channels: Vec::new() }
    }
}

/// Parses a state file's text; None if it is corrupt (callers fail closed).
pub fn parse_state(text: &str) -> Option<ReleaseState> {
    let s = parse_json(text)?;
    if !matches!(s, J::Obj(_)) || s.get("format") != Some(&J::Str(STATE_FORMAT.into())) {
        return None;
    }
    let cert = match s.get("certIssuedAtMs") {
        Some(J::Str(c)) if (1..=20).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_digit()) => c.clone(),
        _ => return None,
    };
    let root_set_version = match s.get("rootSetVersion") {
        None => 0,
        v => {
            let f = safe_int(v)?;
            if f < 0.0 {
                return None;
            }
            f as u64
        }
    };
    let root_set_sha256 = match s.get("rootSetSha256") {
        None => None,
        Some(J::Str(h)) if is_hex_lower(h, 64) => Some(h.clone()),
        Some(_) => return None,
    };
    let J::Obj(entries) = s.get("channels")? else { return None };
    let mut channels = Vec::with_capacity(entries.len());
    for (k, e) in entries {
        if !matches!(e, J::Obj(_)) {
            return None;
        }
        let seq = safe_int(e.get("sequence"))?;
        if seq < 1.0 {
            return None;
        }
        let Some(J::Str(h)) = e.get("manifestSha256") else { return None };
        if !is_hex_lower(h, 64) {
            return None;
        }
        channels.push((k.clone(), ChannelState { sequence: seq as u64, manifest_sha256: h.clone() }));
    }
    Some(ReleaseState { cert_issued_at_ms: cert, root_set_version, root_set_sha256, channels })
}

/// A string as `JSON.stringify` writes it.
fn js_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for ch in s.chars() {
        match ch {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\u{8}' => o.push_str("\\b"),
            '\u{c}' => o.push_str("\\f"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Exactly `JSON.stringify(state, null, 2) + "\n"` of the TS tool.
pub fn encode_state(s: &ReleaseState) -> String {
    let channels = if s.channels.is_empty() {
        "{}".to_string()
    } else {
        let e: Vec<String> = s
            .channels
            .iter()
            .map(|(k, c)| format!("    {}: {{\n      \"sequence\": {},\n      \"manifestSha256\": {}\n    }}", js_str(k), c.sequence, js_str(&c.manifest_sha256)))
            .collect();
        format!("{{\n{}\n  }}", e.join(",\n"))
    };
    format!(
        "{{\n  \"format\": \"{STATE_FORMAT}\",\n  \"certIssuedAtMs\": {},\n  \"rootSetVersion\": {},{}\n  \"channels\": {}\n}}\n",
        js_str(&s.cert_issued_at_ms),
        s.root_set_version,
        s.root_set_sha256.as_ref().map(|h| format!("\n  \"rootSetSha256\": {},", js_str(h))).unwrap_or_default(),
        channels
    )
}

fn read_state(path: &Path) -> R<ReleaseState> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ReleaseState::default()),
        Err(e) => return fail(Exit::Usage, format!("cannot read state file: {e}")),
    };
    // Node reads the file as UTF-8 with replacement characters; so do we.
    parse_state(&String::from_utf8_lossy(&bytes)).ok_or_else(|| ReleaseError { exit: Exit::Usage, message: "state file is corrupt (refusing to treat it as empty)".into() })
}

fn write_state(path: &Path, s: &ReleaseState) -> R<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let res = (|| -> std::io::Result<()> {
        let mut o = fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(encode_state(s).as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    res.or_else(|e| {
        let _ = fs::remove_file(&tmp);
        fail(Exit::Usage, format!("cannot write state file: {e}"))
    })
}

// ---- verify ------------------------------------------------------------------------------------

pub struct VerifyArgs<'a> {
    /// Pinned root set (canonical JSON).
    pub root_set: &'a [u8],
    /// Root-set updates, oldest first.
    pub root_updates: &'a [&'a [u8]],
    pub cert: &'a [u8],
    pub manifest: &'a [u8],
    pub signature: &'a [u8],
    pub dir: &'a Path,
    pub state_path: &'a Path,
    pub product: &'a str,
    pub channel: &'a str,
    pub max_age_days: Option<f64>,
    /// Smallest root quorum k this verifier accepts; `None` = 1. The CLI (`examples/release_verify.rs`) defaults to 2,
    /// so a production updater refuses a root set in which one root key alone can certify release keys.
    pub min_quorum: Option<u64>,
    /// Defaults to the system clock.
    pub now_ms: Option<i64>,
    /// The verifier's accepted suite revocation (Lab R8-1): the state stored after `verify_revocation` succeeded;
    /// required, so a caller cannot forget it. An empty state (`RevocationState::default()`, no statement) is refused
    /// (Lab R8-13): a fresh install first accepts the current signed statement (a "baseline" before any revocation).
    /// Revoked suites are removed from the root and release policies before anything is checked; a revocation of the
    /// release suite 0x0102 leaves the reserve 0x0104, a revocation of 0x0104 refuses every release. The stored statement is the
    /// verifier's own state (like `state_path`), so it is parsed and checked for consistency here, not re-verified.
    pub revocation: &'a RevocationState,
}

#[derive(Debug)]
pub struct Verdict {
    pub exit: Exit,
    pub message: String,
    pub manifest: Option<Manifest>,
}

pub fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    Digest::update(&mut h, b);
    to_hex(&h.finalize())
}

/// Streams a file once: (size, SHA-256 hex, SHA3-512 hex).
pub fn hash_file(path: &Path) -> std::io::Result<(u64, String, String)> {
    let mut f = fs::File::open(path)?;
    let mut a = Sha256::new();
    let mut b = Sha3_512::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        Digest::update(&mut a, &buf[..n]);
        Digest::update(&mut b, &buf[..n]);
        size += n as u64;
    }
    Ok((size, to_hex(&a.finalize()), to_hex(&b.finalize())))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Order (as in TS): root set -> root-set updates -> release-key statement (quorum) -> manifest signature over the
/// raw bytes -> parse -> product/channel -> freshness -> state (root-set/key rollback, rollback/replay/not-newer)
/// -> file hashes -> state update. The state advances only when every check passed.
pub fn verify_release(a: &VerifyArgs<'_>) -> Verdict {
    match verify_inner(a) {
        Ok(m) => Verdict {
            exit: Exit::Ok,
            message: format!("OK {}/{} {} sequence {}, {} file(s)", m.product, m.channel, m.version, m.sequence, m.files.len()),
            manifest: Some(m),
        },
        Err(e) => Verdict { exit: e.exit, message: e.message, manifest: None },
    }
}

fn verify_inner(a: &VerifyArgs<'_>) -> R<Manifest> {
    if let Some(d) = a.max_age_days {
        if !(d.is_finite() && d >= 0.0) {
            return fail(Exit::Usage, "max-age-days must be a number >= 0");
        }
    }
    let min_quorum = a.min_quorum.unwrap_or(1);
    if min_quorum < 1 {
        return fail(Exit::Usage, "min-quorum must be an integer >= 1");
    }
    let (release, mode, rev_seq) = check_not_revoked(a.revocation)?;
    let pinned = parse_root_set(a.root_set)?;
    if mode == RootMode::Reserve && pinned.reserve_roots.is_empty() {
        return fail(Exit::Chain, format!(
            "root suite 0x{:04x} is revoked (revocation sequence {rev_seq}): no release verifies; recovery is a re-install or re-pin outside the updater (runbook section F)",
            SIG_SLHDSA256S_ED25519));
    }
    let set = apply_root_updates_in(pinned, a.root_updates, mode)?;
    let (k, n_roots) = if mode == RootMode::Reserve { (set.reserve_k, set.reserve_roots.len()) } else { (set.k, set.roots.len()) };
    if k < min_quorum {
        return fail(
            Exit::Quorum,
            format!("root set {} needs only {k} of {n_roots} roots; this verifier requires at least {min_quorum}", set.version),
        );
    }
    let (release_key, issued_at_ms) = verify_chain_in(&set, a.cert, &release, mode)?;
    if !matches!(verify(&release_key, MANIFEST_CONTEXT, a.manifest, a.signature, &release), Ok(true)) {
        return fail(Exit::Signature, "manifest signature invalid");
    }
    let m = parse_manifest(a.manifest)?;
    if m.product != a.product || m.channel != a.channel {
        return fail(Exit::Mismatch, format!("manifest is for {}/{}, expected {}/{}", m.product, m.channel, a.product, a.channel));
    }
    let now = a.now_ms.unwrap_or_else(now_ms);
    let created = iso_ms(&m.created_at).expect("checked by parse_manifest");
    if created > now + FUTURE_SLACK_MS {
        return fail(Exit::Stale, "createdAt is in the future");
    }
    if let Some(d) = a.max_age_days {
        if (now - created) as f64 > d * 86_400_000.0 {
            return fail(Exit::Stale, format!("release older than {d} days"));
        }
    }

    let mut state = read_state(a.state_path)?;
    if set.version < state.root_set_version {
        return fail(Exit::KeyRollback, format!("root set {} older than set {} already seen", set.version, state.root_set_version));
    }
    let set_digest = sha256_hex(&encode_set(&set)?);
    if set.version == state.root_set_version {
        if let Some(seen) = &state.root_set_sha256 {
            if *seen != set_digest {
                return fail(Exit::KeyRollback, format!("root set {} differs from the set {} already seen (fork)", set.version, set.version));
            }
        }
    }
    let seen_cert: u128 = state.cert_issued_at_ms.parse().expect("1..20 digits");
    if (issued_at_ms as u128) < seen_cert {
        return fail(Exit::KeyRollback, "release-key statement older than one already seen");
    }
    let key = format!("{}/{}", m.product, m.channel);
    let digest = sha256_hex(a.manifest);
    if let Some((_, last)) = state.channels.iter().find(|(k, _)| *k == key) {
        if m.sequence < last.sequence {
            return fail(Exit::Rollback, format!("sequence {} < last seen {}", m.sequence, last.sequence));
        }
        if m.sequence == last.sequence {
            if digest != last.manifest_sha256 {
                return fail(Exit::Replay, format!("sequence {} already used by a different manifest", m.sequence));
            }
            return fail(Exit::NotNewer, format!("sequence {} already installed", m.sequence));
        }
    }

    for f in &m.files {
        let mut p = a.dir.to_path_buf();
        for seg in f.path.split('/') {
            p.push(seg);
        }
        let Ok(md) = fs::symlink_metadata(&p) else {
            return fail(Exit::File, format!("missing: {}", f.path));
        };
        if !md.is_file() {
            return fail(Exit::File, format!("not a regular file: {}", f.path));
        }
        if md.len() != f.size {
            return fail(Exit::File, format!("size differs: {}", f.path));
        }
        let (size, sha256, sha3) = hash_file(&p).map_err(|e| ReleaseError { exit: Exit::Usage, message: format!("{}: {e}", f.path) })?;
        if size != f.size || sha256 != f.sha256 || sha3 != f.sha3_512 {
            return fail(Exit::File, format!("hash differs: {}", f.path));
        }
    }

    let entry = ChannelState { sequence: m.sequence, manifest_sha256: digest };
    match state.channels.iter().position(|(k, _)| *k == key) {
        Some(i) => state.channels[i].1 = entry,
        None => state.channels.push((key, entry)),
    }
    if (issued_at_ms as u128) > seen_cert {
        state.cert_issued_at_ms = issued_at_ms.to_string();
    }
    if set.version > state.root_set_version || state.root_set_sha256.is_none() {
        state.root_set_version = set.version;
        state.root_set_sha256 = Some(set_digest);
    }
    write_state(a.state_path, &state)?;
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::key_id;

    fn fake_key(suite: u16, len: usize, fill: u8) -> PublicKey {
        let key = vec![fill; len];
        PublicKey { kind: KIND::SIG_PUBLIC_KEY, suite, kid: key_id(KIND::SIG_PUBLIC_KEY, suite, &key), key }
    }
    fn root(fill: u8) -> PublicKey {
        fake_key(SIG_SLHDSA256S_ED25519, 64 + 32, fill)
    }
    fn rel(fill: u8) -> PublicKey {
        fake_key(SIG_MLDSA87_ED25519, 2592 + 32, fill)
    }

    const H64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn manifest() -> Manifest {
        let f = |p: &str, size: u64| ManifestFile { path: p.into(), size, sha256: H64.into(), sha3_512: format!("{H64}{H64}") };
        Manifest {
            product: "uv-browser".into(),
            version: "1.4.0".into(),
            channel: "stable".into(),
            files: vec![f("docs/README.txt", 5), f("uv-browser-setup.exe", 70_000)],
            created_at: "2027-01-01T00:00:00.000Z".into(),
            sequence: 1,
        }
    }

    fn malformed(b: &[u8]) -> bool {
        matches!(parse_manifest(b), Err(ReleaseError { exit: Exit::Malformed, .. }))
    }

    #[test]
    fn canonical_manifest_round_trips() {
        let m = manifest();
        let b = canonical_manifest(&m).unwrap();
        assert!(String::from_utf8(b.clone()).unwrap().starts_with(
            "{\"product\":\"uv-browser\",\"version\":\"1.4.0\",\"channel\":\"stable\",\"files\":[{\"path\":\"docs/README.txt\",\"size\":5,"
        ));
        assert_eq!(parse_manifest(&b).unwrap(), m);
    }

    #[test]
    fn duplicate_keys_wrong_order_and_extra_fields_are_refused() {
        let s = String::from_utf8(canonical_manifest(&manifest()).unwrap()).unwrap();
        let cases = [
            s.replacen("{\"product\":\"uv-browser\",", "{\"product\":\"x\",\"product\":\"uv-browser\",", 1),
            s.replacen("\"product\":\"uv-browser\",\"version\":\"1.4.0\"", "\"version\":\"1.4.0\",\"product\":\"uv-browser\"", 1),
            s.replacen("\"size\":5,\"sha256\"", "\"sha256\"", 1).replacen("\"sha3_512\"", "\"size\":5,\"sha3_512\"", 1),
            s.replacen(",\"sequence\":1}", ",\"sequence\":1,\"extra\":1}", 1),
            s.replacen("{\"path\":\"docs/README.txt\",", "{\"path\":\"docs/README.txt\",\"mode\":\"755\",", 1),
            s.replacen("\"size\":5,", "\"size\":5,\"size\":5,", 1),
            s.replacen("{\"product\"", "{\"x\":1,\"product\"", 1),
        ];
        for c in &cases {
            assert_ne!(c, &s);
            assert!(malformed(c.as_bytes()), "{c}");
        }
    }

    #[test]
    fn non_canonical_numbers_are_refused() {
        let s = String::from_utf8(canonical_manifest(&manifest()).unwrap()).unwrap();
        for n in ["01", "1.0", "1e0", "1E0", "+1", "-1", "-0", "0x1", " 1", "1 ", "9007199254740992", "99999999999999999999", "1.", "\"1\""] {
            let c = s.replacen("\"sequence\":1}", &format!("\"sequence\":{n}}}"), 1);
            assert!(malformed(c.as_bytes()), "sequence {n}");
        }
        for n in ["05", "5.0", "5e0", "-0", "-5", "9007199254740992"] {
            let c = s.replacen("\"size\":5,", &format!("\"size\":{n},"), 1);
            assert!(malformed(c.as_bytes()), "size {n}");
        }
        // 0 is canonical for a size, not for a sequence; 2^53 - 1 is the largest accepted integer
        assert!(parse_manifest(s.replacen("\"size\":5,", "\"size\":0,", 1).as_bytes()).is_ok());
        assert!(malformed(s.replacen("\"sequence\":1}", "\"sequence\":0}", 1).as_bytes()));
        assert_eq!(parse_manifest(s.replacen("\"sequence\":1}", "\"sequence\":9007199254740991}", 1).as_bytes()).unwrap().sequence, MAX_SAFE);
    }

    #[test]
    fn whitespace_escapes_encoding_and_trailing_bytes_are_refused() {
        let s = String::from_utf8(canonical_manifest(&manifest()).unwrap()).unwrap();
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(s.as_bytes());
        assert!(malformed(&bom));
        assert!(malformed(format!("{s}\n").as_bytes()));
        assert!(malformed(format!(" {s}").as_bytes()));
        assert!(malformed(s.replacen("\":", "\": ", 1).as_bytes()));
        assert!(malformed(s.replacen("uv-browser", "uv\\u002dbrowser", 1).as_bytes()));
        assert!(malformed(s.replacen("docs/README", "docs\\/README", 1).as_bytes()));
        assert!(malformed(s.replacen("1.4.0", "1.4.\u{e9}", 1).as_bytes()));
        assert!(malformed(&s.as_bytes()[..s.len() - 1]));
        assert!(malformed(b""));
        assert!(malformed(b"null"));
    }

    #[test]
    fn manifest_field_rules() {
        let ok = |m: &Manifest| canonical_manifest(m).is_ok();
        let with = |f: &dyn Fn(&mut Manifest)| {
            let mut m = manifest();
            f(&mut m);
            m
        };
        for p in ["../x", "./x", "a//b", "/abs", "a/", "x.", "x ", " x", "a\\b", "\u{e9}", "a:b"] {
            assert!(!ok(&with(&|m| m.files[0].path = p.into())), "path {p}");
        }
        assert!(!ok(&with(&|m| m.files.reverse())));
        assert!(!ok(&with(&|m| {
            m.files[0].path = "A.txt".into();
            m.files[1].path = "a.txt".into();
        })));
        assert!(!ok(&with(&|m| m.files.clear())));
        assert!(!ok(&with(&|m| m.product = "UV".into())));
        assert!(!ok(&with(&|m| m.channel = "-beta".into())));
        assert!(!ok(&with(&|m| m.version = ".1".into())));
        assert!(!ok(&with(&|m| m.files[0].sha256 = H64.to_uppercase())));
        assert!(!ok(&with(&|m| m.files[0].sha3_512 = H64.into())));
        assert!(ok(&with(&|m| m.version = "2.0.0-rc.1+build_7".into())));
    }

    #[test]
    fn timestamps_must_be_real_instants_in_iso_form() {
        assert_eq!(iso_ms("1970-01-01T00:00:00.000Z"), Some(0));
        assert_eq!(iso_ms("2027-01-01T00:00:00.000Z"), Some(1_798_761_600_000));
        assert_eq!(iso_ms("2000-02-29T23:59:59.999Z"), Some(951_868_799_999));
        assert_eq!(iso_ms("0000-01-01T00:00:00.000Z"), Some(-62_167_219_200_000));
        for bad in [
            "2027-02-29T00:00:00.000Z", "1900-02-29T00:00:00.000Z", "2027-02-30T00:00:00.000Z", "2027-04-31T00:00:00.000Z",
            "2027-13-01T00:00:00.000Z", "2027-00-01T00:00:00.000Z", "2027-01-00T00:00:00.000Z", "2027-01-01T24:00:00.000Z",
            "2027-01-01T00:60:00.000Z", "2027-01-01T00:00:60.000Z", "2027-01-01T00:00:00Z", "2027-01-01T00:00:00.000+00:00",
            "2027-01-01 00:00:00.000Z", "+02027-01-01T00:00:00.000Z",
        ] {
            assert_eq!(iso_ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn root_set_canonical_form() {
        let roots = [root(1), root(2), root(3)];
        let b = encode_root_set(1, 2, &roots).unwrap();
        let s = String::from_utf8(b.clone()).unwrap();
        assert!(s.starts_with("{\"format\":\"uv-release-rootset/1\",\"version\":1,\"k\":2,\"roots\":[\""));
        let set = parse_root_set(&b).unwrap();
        assert_eq!((set.version, set.k, set.roots.len()), (1, 2, 3));
        let chain = |b: &[u8]| matches!(parse_root_set(b), Err(ReleaseError { exit: Exit::Chain, .. }));
        let hexes: Vec<String> = {
            let mut h: Vec<String> = roots.iter().map(|r| to_hex(&encode_public_key(r))).collect();
            h.sort();
            h
        };
        let mk = |v: &str, k: &str, rs: &[&str]| {
            format!("{{\"format\":\"uv-release-rootset/1\",\"version\":{v},\"k\":{k},\"roots\":[{}]}}", rs.iter().map(|h| format!("\"{h}\"")).collect::<Vec<_>>().join(","))
        };
        let [a, bb, c] = [hexes[0].as_str(), hexes[1].as_str(), hexes[2].as_str()];
        assert_eq!(mk("1", "2", &[a, bb, c]).as_bytes(), &b[..]);
        assert!(chain(mk("1", "2", &[bb, a, c]).as_bytes()), "unsorted");
        assert!(chain(mk("1", "2", &[a, a, c]).as_bytes()), "duplicate root");
        assert!(chain(mk("1", "4", &[a, bb, c]).as_bytes()), "k > n");
        assert!(chain(mk("1", "0", &[a, bb, c]).as_bytes()), "k = 0");
        assert!(chain(mk("0", "1", &[a]).as_bytes()), "version 0");
        assert!(chain(mk("1", "1", &[]).as_bytes()), "no roots");
        assert!(chain(mk("1.0", "1", &[a]).as_bytes()), "non-canonical number");
        // root(1..3) hex can be all digits (fill 0x01..0x03), so use a fill with hex letters
        let lower = to_hex(&encode_public_key(&root(0xab)));
        assert!(!chain(mk("1", "1", &[lower.as_str()]).as_bytes()), "lowercase 0xab root parses");
        let upper = lower.to_uppercase();
        assert_ne!(upper, lower);
        assert!(chain(mk("1", "1", &[upper.as_str()]).as_bytes()), "uppercase hex");
        let release_hex = to_hex(&encode_public_key(&rel(9)));
        assert!(chain(mk("1", "1", &[release_hex.as_str()]).as_bytes()), "0x0102 key as a root");
        assert!(chain(s.replacen("{\"format\"", "{\"format\":\"x\",\"format\"", 1).as_bytes()), "duplicate key");
        assert!(chain(s.replacen("\"version\":1,\"k\":2", "\"k\":2,\"version\":1", 1).as_bytes()), "key order");
        assert!(chain(s.replacen("]}", "],\"note\":\"x\"}", 1).as_bytes()), "extra field");
        assert!(chain(format!("{s}\n").as_bytes()));
        // single root (LAB)
        assert_eq!(parse_root_set(&encode_root_set(1, 1, &[root(7)]).unwrap()).unwrap().k, 1);
    }

    #[test]
    fn key_statement_canonical_form() {
        let b = encode_key_statement(&rel(1), None, 1_800_000_000_000, "scheduled").unwrap();
        let s = String::from_utf8(b.clone()).unwrap();
        assert!(s.starts_with("{\"format\":\"uv-release-key/1\",\"releaseKey\":\""));
        assert!(s.ends_with("\",\"previous\":\"\",\"issuedAtMs\":1800000000000,\"reason\":\"scheduled\"}"));
        assert_eq!(parse_key_statement(&b).unwrap().issued_at_ms, 1_800_000_000_000);
        let with_prev = encode_key_statement(&rel(1), Some(&rel(2)), 5, "compromise").unwrap();
        assert!(parse_key_statement(&with_prev).unwrap().previous.is_some());
        let chain = |b: &str| matches!(parse_key_statement(b.as_bytes()), Err(ReleaseError { exit: Exit::Chain, .. }));
        assert!(chain(&s.replacen("scheduled", "whenever", 1)));
        assert!(chain(&s.replacen("1800000000000", "1800000000000.0", 1)));
        assert!(chain(&s.replacen("1800000000000", "01800000000000", 1)));
        assert!(chain(&s.replacen("\"previous\":\"\",", "", 1)));
        assert!(chain(&s.replacen("\"reason\"", "\"issuedAtMs\":1,\"reason\"", 1)));
        // 0x0104 is the reserve release suite (Lab R8 retest); a root key itself is refused later, in verify_chain.
        assert!(encode_key_statement(&root(1), None, 1, "scheduled").is_ok(), "0x0104 is the reserve release suite");
        let k65 = crate::generate_sig_key(crate::suites::SIG_MLDSA65_ED25519).unwrap();
        assert!(encode_key_statement(&k65.public_key, None, 1, "scheduled").is_err(), "0x0101 is not a release suite");
    }

    #[test]
    fn bundles_are_strict() {
        let b = Bundle { kind: BUNDLE_RELEASE_KEY, statement: b"st".to_vec(), pop: b"pop".to_vec(), signatures: vec![b"a".to_vec(), b"bb".to_vec()] };
        let enc = encode_bundle(&b);
        assert_eq!(parse_bundle(&enc, BUNDLE_RELEASE_KEY).unwrap(), b);
        let chain = |x: &[u8], k: u8| matches!(parse_bundle(x, k), Err(ReleaseError { exit: Exit::Chain, .. }));
        assert!(chain(&enc, BUNDLE_ROOT_SET));
        assert!(chain(&enc[..enc.len() - 1], BUNDLE_RELEASE_KEY));
        assert!(chain(&[enc.clone(), vec![0]].concat(), BUNDLE_RELEASE_KEY));
        assert!(chain(b"", BUNDLE_RELEASE_KEY));
        let rs = Bundle { kind: BUNDLE_ROOT_SET, statement: b"s".to_vec(), pop: vec![], signatures: vec![] };
        assert_eq!(parse_bundle(&encode_bundle(&rs), BUNDLE_ROOT_SET).unwrap(), rs);
    }

    #[test]
    fn state_file_parse_and_exact_encoding() {
        let empty = ReleaseState::default();
        assert_eq!(encode_state(&empty), "{\n  \"format\": \"uv-release-state/1\",\n  \"certIssuedAtMs\": \"0\",\n  \"rootSetVersion\": 0,\n  \"channels\": {}\n}\n");
        let s = ReleaseState {
            cert_issued_at_ms: "1800000000000".into(),
            root_set_version: 2,
            root_set_sha256: Some(H64.into()),
            channels: vec![
                ("uv-browser/stable".into(), ChannelState { sequence: 5, manifest_sha256: H64.into() }),
                ("uv-cli/beta".into(), ChannelState { sequence: 1, manifest_sha256: H64.into() }),
            ],
        };
        let text = encode_state(&s);
        assert!(text.contains("\n  \"channels\": {\n    \"uv-browser/stable\": {\n      \"sequence\": 5,\n      \"manifestSha256\": \""));
        assert_eq!(parse_state(&text).unwrap(), s);
        assert!(text.contains("\n  \"rootSetVersion\": 2,\n  \"rootSetSha256\": \""));
        assert!(parse_state(&text.replace(H64, "zz")).is_none());
        // preview.8 files have no rootSetVersion; JSON.parse semantics for repeated keys (first position, last value)
        let old = format!("{{\"format\":\"uv-release-state/1\",\"certIssuedAtMs\":\"0\",\"channels\":{{\"a/b\":{{\"sequence\":1,\"manifestSha256\":\"{H64}\"}},\"c/d\":{{\"sequence\":2,\"manifestSha256\":\"{H64}\"}},\"a/b\":{{\"sequence\":3,\"manifestSha256\":\"{H64}\"}}}}}}");
        let p = parse_state(&old).unwrap();
        assert_eq!(p.root_set_version, 0);
        assert_eq!(p.channels.iter().map(|(k, c)| (k.as_str(), c.sequence)).collect::<Vec<_>>(), [("a/b", 3), ("c/d", 2)]);
        assert_eq!(parse_state("{\"format\":\"uv-release-state/1\",\"certIssuedAtMs\":\"0\",\"rootSetVersion\":3e0,\"channels\":{}}").unwrap().root_set_version, 3);
        for bad in [
            "", "[]", "null", "{\"format\":\"uv-release-state/1\"", "{\"format\":\"uv-release-state/2\",\"certIssuedAtMs\":\"0\",\"channels\":{}}",
            "{\"format\":\"uv-release-state/1\",\"certIssuedAtMs\":0,\"channels\":{}}",
            "{\"format\":\"uv-release-state/1\",\"certIssuedAtMs\":\"123456789012345678901\",\"channels\":{}}",
            "{\"format\":\"uv-release-state/1\",\"certIssuedAtMs\":\"0\",\"channels\":[]}",
            "{\"format\":\"uv-release-state/1\",\"certIssuedAtMs\":\"0\",\"rootSetVersion\":-1,\"channels\":{}}",
            "{\"format\":\"uv-release-state/1\",\"certIssuedAtMs\":\"0\",\"rootSetVersion\":1.5,\"channels\":{}}",
            "{\"format\":\"uv-release-state/1\",\"certIssuedAtMs\":\"0\",\"rootSetVersion\":null,\"channels\":{}}",
            "{\"format\":\"uv-release-state/1\",\"certIssuedAtMs\":\"0\",\"channels\":{\"a/b\":{\"sequence\":0,\"manifestSha256\":\"00\"}}}",
            "{\"format\":\"uv-release-state/1\",\"certIssuedAtMs\":\"0\",\"channels\":{},}",
            "\u{feff}{\"format\":\"uv-release-state/1\",\"certIssuedAtMs\":\"0\",\"channels\":{}}",
        ] {
            assert!(parse_state(bad).is_none(), "{bad}");
        }
        assert_eq!(js_str("a\"b\\c\n\u{1}\u{e9}"), "\"a\\\"b\\\\c\\n\\u0001\u{e9}\"");
    }
}

// ---- signed suite revocation (Rust port of ts/tools/suite-revocation.ts, frontrunner U2, 2026-12-24) ----------------
//
// Same statement, same rules, same canonical bytes as the TypeScript tool, so one signed statement switches a suite
// off in every verifier. Cross-implementation vectors: vectors/uvpq-suite-revocation-vectors.json (made by the TS
// tool, checked by tests/revocation.rs). Rules (fail closed): k distinct roots of the pinned set; sequence monotonic
// (lower = rollback, same sequence with other bytes = equivocation, same bytes = idempotent replay); cumulative (no
// silent un-revoke); known suite ids only, strictly ascending; at least one suite (except "restore" and "baseline");
// statement <= 16 KiB, <= 64 sigs.
// Restore rule (Lab R8-9, 2026-12-30): a suite comes back only through a statement with reason "restore", signed by
// the quorum of a NEWER root set than the one the accepted statement was made under. It lists the suites that stay
// revoked (it may list none). Within one root set, statements are cumulative and "restore" is refused; a root-set
// rotation by itself restores nothing (R8-3), the accepted state keeps applying until a newer statement is accepted;
// a statement for an older root set than the accepted one is a rollback.
// Lab R8-13 (2026-12-31): every statement lists the FULL set of suites revoked at its sequence (cumulative rule; a
// restore lists those still revoked), so a fresh install learns the current state from the latest statement alone,
// whatever its reason. Reason "baseline" is a signed state that may list no suites (cumulative like the others), so
// a product can ship one before any suite is revoked. Release verification refuses an empty state (no statement).
// Lab R8-14: `verify_revocation_chain` reaches a newer root set only through signed root-set updates.

pub const REVOCATION_CONTEXT: &str = "uv-release/suite-revocation";
pub const REVOCATION_FORMAT: &str = "uv-suite-revocation/1";
const REVOCATION_REASONS: [&str; 5] = ["break", "weakness", "drill", "restore", "baseline"];
const MAX_REVOCATION: usize = 16 * 1024;
const MAX_REVOCATION_SIGS: usize = 64;
/// Revocable ids: every id the suite registry knows, including reserved ones (revoking is always safe).
const REVOCABLE_KEM: [u16; 4] = [0x0001, 0x0002, 0x0003, 0x0004];
const REVOCABLE_SIG: [u16; 5] = [0x0101, 0x0102, 0x0103, 0x0104, 0x0105];
const REVOCABLE_AEAD: [u16; 2] = [0x0201, 0x0202];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteRevocation {
    pub root_set_version: u64,
    pub sequence: u64,
    pub issued_at_ms: u64,
    pub reason: String,
    pub kem: Vec<u16>,
    pub sig: Vec<u16>,
    pub aead: Vec<u16>,
}

/// What a verifier stores: the highest accepted sequence (0 = none) and the exact bytes accepted at it.
#[derive(Clone, Debug, Default)]
pub struct RevocationState {
    pub sequence: u64,
    pub statement: Option<Vec<u8>>,
}

fn suite_list(v: &[u64], known: &[u16], kind: &str) -> R<Vec<u16>> {
    let mut out = Vec::with_capacity(v.len());
    for &x in v {
        let id = u16::try_from(x).ok().filter(|i| known.contains(i));
        let Some(id) = id else { return fail(Exit::Chain, format!("unknown {kind} suite {x}")) };
        if let Some(&last) = out.last() {
            if id <= last {
                return fail(Exit::Chain, format!("{kind} suites must be strictly ascending"));
            }
        }
        out.push(id);
    }
    Ok(out)
}

/// Canonical encoding; identical bytes to `encodeRevocation` in TypeScript.
pub fn encode_revocation(r: &SuiteRevocation) -> R<Vec<u8>> {
    for (name, v) in [("rootSetVersion", r.root_set_version), ("sequence", r.sequence), ("issuedAtMs", r.issued_at_ms)] {
        if v < 1 || v > MAX_SAFE {
            return fail(Exit::Chain, format!("{name} must be a positive integer"));
        }
    }
    if !REVOCATION_REASONS.contains(&r.reason.as_str()) {
        return fail(Exit::Chain, "reason");
    }
    let w = |v: &[u16], known: &[u16], kind: &str| -> R<String> {
        let l = suite_list(&v.iter().map(|&x| x as u64).collect::<Vec<_>>(), known, kind)?;
        if l.len() > 64 {
            return fail(Exit::Chain, format!("{kind} must be an array of at most 64 suite ids"));
        }
        Ok(l.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","))
    };
    let (kem, sig, aead) = (w(&r.kem, &REVOCABLE_KEM, "kem")?, w(&r.sig, &REVOCABLE_SIG, "sig")?, w(&r.aead, &REVOCABLE_AEAD, "aead")?);
    if r.kem.len() + r.sig.len() + r.aead.len() == 0 && r.reason != "restore" && r.reason != "baseline" {
        return fail(Exit::Chain, "a revocation must list at least one suite");
    }
    Ok(format!(
        "{{\"format\":\"{REVOCATION_FORMAT}\",\"rootSetVersion\":{},\"sequence\":{},\"issuedAtMs\":{},\"reason\":\"{}\",\"kem\":[{kem}],\"sig\":[{sig}],\"aead\":[{aead}]}}",
        r.root_set_version, r.sequence, r.issued_at_ms, r.reason
    )
    .into_bytes())
}

/// Strict parse: only the canonical bytes of a valid statement are accepted.
pub fn parse_revocation(bytes: &[u8]) -> R<SuiteRevocation> {
    if bytes.len() > MAX_REVOCATION {
        return fail(Exit::Chain, "statement too large");
    }
    let mut c = Canon::new(bytes, Exit::Chain, "revocation");
    c.lit(&format!("{{\"format\":\"{REVOCATION_FORMAT}\",\"rootSetVersion\":"))?;
    let root_set_version = c.uint()?;
    c.lit(",\"sequence\":")?;
    let sequence = c.uint()?;
    c.lit(",\"issuedAtMs\":")?;
    let issued_at_ms = c.uint()?;
    c.lit(",\"reason\":")?;
    let reason = c.string()?.to_string();
    c.lit(",\"kem\":")?;
    let kem = c.list(64, |c| c.uint())?;
    c.lit(",\"sig\":")?;
    let sig = c.list(64, |c| c.uint())?;
    c.lit(",\"aead\":")?;
    let aead = c.list(64, |c| c.uint())?;
    c.lit("}")?;
    c.end()?;
    let r = SuiteRevocation {
        root_set_version, sequence, issued_at_ms, reason,
        kem: suite_list(&kem, &REVOCABLE_KEM, "kem")?,
        sig: suite_list(&sig, &REVOCABLE_SIG, "sig")?,
        aead: suite_list(&aead, &REVOCABLE_AEAD, "aead")?,
    };
    if encode_revocation(&r)? != bytes {
        return fail(Exit::Chain, "statement is not canonical");
    }
    Ok(r)
}

/// One root's signature over a statement (offline ceremony; k are needed). For tests and tooling.
pub fn sign_revocation(root: &SecretKey, statement: &[u8]) -> R<Vec<u8>> {
    parse_revocation(statement)?;
    crate::objects::sign(root, REVOCATION_CONTEXT, statement)
        .map_err(|e| ReleaseError { exit: Exit::Chain, message: format!("sign: {e}") })
}

/// Verifies a revocation against the pinned root set and the stored state. The caller stores
/// { sequence, statement } before applying the result. The no-un-revoke check uses `state.statement` (Lab R28-2: no
/// optional parameter a caller can forget); a state with a sequence but no statement is refused.
pub fn verify_revocation(root_set: &[u8], statement: &[u8], signatures: &[Vec<u8>], state: &RevocationState) -> R<SuiteRevocation> {
    if signatures.len() > MAX_REVOCATION_SIGS {
        return fail(Exit::Chain, "too many signatures");
    }
    verify_revocation_under(&parse_root_set(root_set)?, statement, signatures, state)
}

/// Lab R8-14: as `verify_revocation`, but the root set is the INSTALLED (pinned) set plus the root-set update bundles
/// (oldest first), each signed by k roots of the set before it (`apply_root_updates`). A caller cannot hand in a
/// newer root set it made itself: a restore needs a newer set than the accepted statement's, and that set must be
/// reached through signed updates from the pinned one. This is what the C ABI `uvpq_revocation_verify` calls.
pub fn verify_revocation_chain(pinned: &[u8], updates: &[&[u8]], statement: &[u8], signatures: &[Vec<u8>], state: &RevocationState) -> R<SuiteRevocation> {
    if signatures.len() > MAX_REVOCATION_SIGS {
        return fail(Exit::Chain, "too many signatures");
    }
    // In reserve mode (0x0104 revoked by the accepted statement) the updates are signed by the reserve roots.
    let previous = state.statement.as_deref().map(parse_revocation).transpose()?;
    // A pinned set without a reserve root suite keeps counting its 0x0104 roots, as before (no reserve mode).
    let pinned = parse_root_set(pinned)?;
    let mode = if pinned.reserve_roots.is_empty() { RootMode::Primary } else { root_mode(previous.as_ref())? };
    let set = apply_root_updates_in(pinned, updates, mode)?;
    verify_revocation_under(&set, statement, signatures, state)
}

fn verify_revocation_under(set: &RootSet, statement: &[u8], signatures: &[Vec<u8>], state: &RevocationState) -> R<SuiteRevocation> {
    let r = parse_revocation(statement)?;
    if r.root_set_version != set.version {
        return fail(Exit::Chain, format!("statement is for root set {}, pinned is {}", r.root_set_version, set.version));
    }
    if r.sequence < state.sequence {
        return fail(Exit::Rollback, format!("rollback: sequence {} < accepted {}", r.sequence, state.sequence));
    }
    if r.sequence == state.sequence && state.statement.as_deref() != Some(statement) {
        return fail(Exit::Replay, format!("equivocation: a different statement with accepted sequence {}", r.sequence));
    }
    if state.sequence > 0 && state.statement.is_none() {
        return fail(Exit::Chain, "state has an accepted sequence but no statement");
    }
    let previous = state.statement.as_deref().map(parse_revocation).transpose()?;
    if previous.as_ref().is_some_and(|p| p.sequence != state.sequence) {
        return fail(Exit::Chain, "state has a statement whose sequence differs from the accepted sequence");
    }
    // Same sequence here means the same bytes (equivocation is refused above): an idempotent replay of the accepted
    // statement, so the cross-statement rules below do not apply to it.
    let replay = r.sequence == state.sequence;
    if let (false, Some(p)) = (replay, previous.as_ref()) {
        if r.root_set_version < p.root_set_version {
            return fail(Exit::Rollback, format!(
                "rollback: root set {} of this statement is older than root set {} of the accepted revocation", r.root_set_version, p.root_set_version));
        }
        if r.reason != "restore" {
            for (kind, old, new) in [("kem", &p.kem, &r.kem), ("sig", &p.sig, &r.sig), ("aead", &p.aead, &r.aead)] {
                if let Some(s) = old.iter().find(|s| !new.contains(s)) {
                    return fail(Exit::Chain, format!(
                        "un-revoke of {kind} suite {s} needs a restore statement signed under a newer root set than {}", p.root_set_version));
                }
            }
        } else if r.root_set_version == p.root_set_version {
            return fail(Exit::Chain, format!(
                "restore needs a newer root set than {} (the set the accepted revocation was made under)", p.root_set_version));
        }
    }
    // Lab R8-13: with nothing accepted (a fresh install) the first statement may have any reason, a restore included:
    // every statement lists the full set of suites revoked at its sequence, so the first one accepted is the
    // complete current state. The floor against an old statement is the one the installer ships (runbook F).
    // Lab R8 item 3: before a revocation of 0x0104 is accepted, the 0x0104 roots decide; afterwards the reserve roots
    // alone (a set without a reserve keeps counting its 0x0104 roots, as before, so later statements stay cumulative).
    // In a set with a reserve root suite, the statement that revokes 0x0104 (the activation) needs BOTH quorums.
    let mode = if set.reserve_roots.is_empty() { RootMode::Primary } else { root_mode(previous.as_ref())? };
    let (got, need, who) = mode_quorum(set, mode, REVOCATION_CONTEXT, statement, signatures)?;
    if (got as u64) < need {
        return fail(Exit::Quorum, format!("quorum: {got} of required {need} {who} signatures"));
    }
    let activates = mode == RootMode::Primary && !set.reserve_roots.is_empty() && r.sig.contains(&SIG_SLHDSA256S_ED25519)
        && !previous.as_ref().is_some_and(|p| p.sig.contains(&SIG_SLHDSA256S_ED25519));
    if activates {
        let rv = count_reserve_quorum(set, REVOCATION_CONTEXT, statement, signatures);
        if (rv as u64) < set.reserve_k {
            return fail(Exit::Quorum, format!(
                "quorum: revoking root suite 0x0104 activates the reserve root suite and needs both quorums: {rv} of required {} reserve root (0x0102) signatures", set.reserve_k));
        }
    }
    Ok(r)
}

/// Lab R8-1: refuses when the accepted revocation removes the root suite or every release suite, and returns the
/// release policy that is left (after a revocation of 0x0102: the reserve 0x0104 only). Also refuses an
/// inconsistent state (a sequence without a statement, or a statement whose sequence differs), as `verify_revocation`.
fn check_not_revoked(state: &RevocationState) -> R<(Policy, RootMode, u64)> {
    if state.sequence > 0 && state.statement.is_none() {
        return fail(Exit::Chain, "revocation state has an accepted sequence but no statement");
    }
    // Lab R8-13: no "none accepted" any more. A fresh install first accepts the current signed statement (the
    // installer ships one; a "baseline" statement may list no suites), so it cannot start on a stale empty state.
    let Some(st) = state.statement.as_deref() else {
        return fail(Exit::Chain, "no revocation state: accept the current signed revocation statement (verify_revocation) before verifying a release (R8-13)");
    };
    let r = parse_revocation(st)?;
    if r.sequence != state.sequence {
        return fail(Exit::Chain, "revocation state has a statement whose sequence differs from the accepted sequence");
    }
    // 0x0104 revoked: reserve mode (the caller refuses it when the root set has no reserve root suite); 0x0104 and
    // 0x0102 both revoked: refused here.
    let mode = root_mode(Some(&r))?;
    let release = apply_revocation(&release_policy(), &r);
    if release.sig.is_empty() {
        return fail(Exit::Chain, format!("release suites 0x0102 and reserve 0x0104 are revoked (revocation sequence {}): no release verifies", r.sequence));
    }
    Ok((release, mode, r.sequence))
}

/// Removes revoked suites from a policy. A kind left empty refuses every object of that kind (fail closed).
pub fn apply_revocation(policy: &Policy, r: &SuiteRevocation) -> Policy {
    Policy {
        kem: policy.kem.iter().copied().filter(|s| !r.kem.contains(s)).collect(),
        sig: policy.sig.iter().copied().filter(|s| !r.sig.contains(s)).collect(),
        aead: policy.aead.iter().copied().filter(|s| !r.aead.contains(s)).collect(),
    }
}
