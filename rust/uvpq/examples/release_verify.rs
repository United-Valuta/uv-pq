//! Native release verifier with the same arguments and exit codes as `node ts/tools/release-sign.ts verify`,
//! so updaters without Node can check a UV release and CI can compare both verdicts case by case.
//!   cargo run --release --example release_verify -- verify --roots roots.json [--root-update u.uvpqrs ...]
//!     --cert release-key.uvpqrk --manifest release.json [--sig release.json.uvpqsig] --dir <artifacts>
//!     --state <state.json> --product P --channel C --revocation <accepted-statement>|none [--max-age-days D]
//!     [--min-quorum Q (default 2)]
//! Exit codes 0-12: see uvpq::release::Exit and DEVELOPER_GUIDE "Release and update signing".

use std::collections::HashMap;
use std::path::Path;

use uvpq::release::{parse_revocation, verify_release, Exit, RevocationState, VerifyArgs};

fn main() {
    let (code, msg) = run(std::env::args().skip(1).collect());
    if code == Exit::Ok {
        println!("{msg}");
    } else {
        eprintln!("{msg}");
    }
    std::process::exit(code.code());
}

type Args = HashMap<String, Vec<String>>;

fn opt<'a>(m: &'a Args, k: &str) -> Result<Option<&'a str>, String> {
    match m.get(k).map(|v| v.as_slice()) {
        None => Ok(None),
        Some([one]) => Ok(Some(one.as_str())),
        Some(_) => Err(format!("--{k} given more than once")),
    }
}

fn req<'a>(m: &'a Args, k: &str) -> Result<&'a str, String> {
    opt(m, k)?.ok_or_else(|| format!("--{k} is required"))
}

fn read(p: &str) -> Result<Vec<u8>, String> {
    std::fs::read(p).map_err(|e| format!("{p}: {e}"))
}

/// Plain decimal only ("90", "0.5"), as in the TS tool; anything else becomes NaN and is refused as usage.
fn max_age(s: &str) -> f64 {
    let (int, frac) = s.split_once('.').map_or((s, None), |(a, b)| (a, Some(b)));
    let digits = |x: &str| !x.is_empty() && x.len() <= 9 && x.bytes().all(|c| c.is_ascii_digit());
    if digits(int) && frac.is_none_or(digits) { s.parse().unwrap_or(f64::NAN) } else { f64::NAN }
}

fn run(argv: Vec<String>) -> (Exit, String) {
    let usage = |m: String| (Exit::Usage, m);
    let Some((cmd, rest)) = argv.split_first() else {
        return usage("usage: release_verify verify --roots ... (see the header of examples/release_verify.rs)".into());
    };
    if cmd != "verify" {
        return usage(format!("unknown command {cmd:?}; only `verify` is implemented natively (signing stays in ts/tools/release-sign.ts)"));
    }
    let mut m: Args = HashMap::new();
    let mut i = 0;
    while i < rest.len() {
        let k = &rest[i];
        if !k.starts_with("--") || i + 1 >= rest.len() {
            return usage(format!("bad argument: {k}"));
        }
        m.entry(k[2..].to_string()).or_default().push(rest[i + 1].clone());
        i += 2;
    }
    let inputs = (|| -> Result<_, String> {
        let roots = read(req(&m, "roots")?)?;
        let updates = m.get("root-update").map(|v| v.iter().map(|p| read(p)).collect::<Result<Vec<_>, _>>()).transpose()?.unwrap_or_default();
        let cert = read(req(&m, "cert")?)?;
        let manifest_path = req(&m, "manifest")?;
        let manifest = read(manifest_path)?;
        let sig = match opt(&m, "sig")? {
            Some(p) => read(p)?,
            None => read(&format!("{manifest_path}.uvpqsig"))?,
        };
        let dir = req(&m, "dir")?.to_string();
        let state = req(&m, "state")?.to_string();
        let product = req(&m, "product")?.to_string();
        let channel = req(&m, "channel")?.to_string();
        let max = opt(&m, "max-age-days")?.map(max_age);
        // CLI default 2, as in the TS tool: one root key alone must not certify release keys outside a LAB
        let min_quorum = match opt(&m, "min-quorum")? {
            None => 2,
            Some(q) if (1..=3).contains(&q.len()) && q.bytes().all(|c| c.is_ascii_digit()) && !q.starts_with('0') => {
                q.parse::<u64>().map_err(|e| format!("--min-quorum: {e}"))?
            }
            Some(q) => return Err(format!("min-quorum must be an integer >= 1, got {q:?}")),
        };
        // Lab R8-1: required, so a verifier cannot forget an accepted revocation: the statement this verifier accepted
        // earlier (after verify_revocation), as stored. "none" = no state, which verify_release refuses (exit 3, R8-13).
        let revocation = match req(&m, "revocation")? {
            "none" => RevocationState::default(),
            p => {
                let statement = read(p)?;
                let r = parse_revocation(&statement).map_err(|e| format!("--revocation: {}", e.message))?;
                RevocationState { sequence: r.sequence, statement: Some(statement) }
            }
        };
        Ok((roots, updates, cert, manifest, sig, dir, state, product, channel, max, min_quorum, revocation))
    })();
    let (roots, updates, cert, manifest, sig, dir, state, product, channel, max, min_quorum, revocation) = match inputs {
        Ok(v) => v,
        Err(e) => return usage(e),
    };
    let update_refs: Vec<&[u8]> = updates.iter().map(|u| u.as_slice()).collect();
    let v = verify_release(&VerifyArgs {
        root_set: &roots,
        root_updates: &update_refs,
        cert: &cert,
        manifest: &manifest,
        signature: &sig,
        dir: Path::new(&dir),
        state_path: Path::new(&state),
        product: &product,
        channel: &channel,
        max_age_days: max,
        min_quorum: Some(min_quorum),
        now_ms: None,
        revocation: &revocation,
    });
    (v.exit, v.message)
}
