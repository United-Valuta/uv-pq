//! Streaming seal/open of files of any size (SPEC §6.2). Same flags as ts/tools/uvpq-file.ts,
//! so CI can seal with one implementation and open with the other.
//!   cargo run --release --example stream -- keygen --profile long-lived|interactive --out <prefix>
//!   cargo run --release --example stream -- seal --context <ctx> --to <a.pk> [--to <b.pk>] --in <file|-> --out <file>
//!   cargo run --release --example stream -- open --context <ctx> --key <a.sk> [--key <b.sk>] --in <file> --out <file>
//! Envelopes are v2 and unsigned. The output appears under <out> only after the whole operation
//! succeeded (for `open`: every record authenticated and the final record was seen).
//! The .sk file is an UNPROTECTED secret key: throwaway test keys only.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};

use uvpq::{
    decode_public_key, decode_secret_key, encode_public_key, encode_secret_key, generate_kem_key_for, open_stream, seal_stream, OpenOptions,
    Policy, Profile, SealOptions, KIND,
};

fn main() {
    if let Err(e) = run() {
        eprintln!("uvpq-stream: {e}");
        std::process::exit(1);
    }
}

#[cfg(unix)]
fn restrict(o: &mut fs::OpenOptions, secret: bool) {
    use std::os::unix::fs::OpenOptionsExt;
    if secret {
        o.mode(0o600);
    }
}
#[cfg(not(unix))]
fn restrict(_: &mut fs::OpenOptions, _: bool) {}

fn create_new(path: &str, secret: bool) -> Result<File, String> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    restrict(&mut o, secret);
    o.open(path).map_err(|e| format!("{path}: {e}"))
}

/// Runs `f` into `<out>.partial-<pid>` and renames it to `<out>` only on success.
fn to_file(out: &str, f: impl FnOnce(&mut BufWriter<File>) -> Result<u64, uvpq::Error>) -> Result<u64, String> {
    let tmp = format!("{out}.partial-{}", std::process::id());
    let result = (|| {
        let mut w = BufWriter::with_capacity(1 << 16, create_new(&tmp, true)?);
        let n = f(&mut w).map_err(|e| e.to_string())?;
        let file = w.into_inner().map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        fs::rename(&tmp, out).map_err(|e| e.to_string())?;
        Ok(n)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn run() -> Result<(), String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let cmd = argv.first().ok_or("usage: stream keygen|seal|open ...")?.clone();
    let mut m: HashMap<String, Vec<String>> = HashMap::new();
    for pair in argv[1..].chunks(2) {
        match pair {
            [k, v] if k.starts_with("--") => m.entry(k[2..].to_string()).or_default().push(v.clone()),
            _ => return Err(format!("bad argument: {}", pair[0])),
        }
    }
    let one = |k: &str| -> Result<String, String> {
        match m.get(k).map(|v| v.as_slice()) {
            Some([v]) => Ok(v.clone()),
            _ => Err(format!("--{k} is required once")),
        }
    };
    let many = |k: &str| -> Result<Vec<String>, String> { m.get(k).filter(|v| !v.is_empty()).cloned().ok_or(format!("--{k} is required")) };
    let policy = Policy::default();
    match cmd.as_str() {
        "keygen" => {
            let profile = match one("profile")?.as_str() {
                "long-lived" => Profile::LongLived,
                "interactive" => Profile::Interactive,
                _ => return Err("--profile long-lived|interactive".into()),
            };
            let sk = generate_kem_key_for(profile);
            let out = one("out")?;
            create_new(&format!("{out}.pk"), false)?.write_all(&encode_public_key(&sk.public_key)).map_err(|e| e.to_string())?;
            create_new(&format!("{out}.sk"), true)?.write_all(&encode_secret_key(&sk)).map_err(|e| e.to_string())?;
            println!("suite 0x{:04x} kid {}", sk.suite, hex::encode(sk.public_key.kid));
        }
        "seal" => {
            let recipients = many("to")?
                .iter()
                .map(|f| decode_public_key(&fs::read(f).map_err(|e| format!("{f}: {e}"))?, KIND::KEM_PUBLIC_KEY, &policy).map_err(|e| e.to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            let context = one("context")?;
            let input = one("in")?;
            let reader: Box<dyn Read> = if input == "-" { Box::new(std::io::stdin().lock()) } else { Box::new(File::open(&input).map_err(|e| format!("{input}: {e}"))?) };
            let o = SealOptions { context: &context, recipients: &recipients, signer: None };
            let n = to_file(&one("out")?, |w| seal_stream(reader, w, &o))?;
            eprintln!("sealed {n} bytes");
        }
        "open" => {
            let keys = many("key")?
                .iter()
                .map(|f| decode_secret_key(&fs::read(f).map_err(|e| format!("{f}: {e}"))?, KIND::KEM_SECRET_KEY, &policy).map_err(|e| e.to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            let key_refs: Vec<&uvpq::SecretKey> = keys.iter().collect();
            let context = one("context")?;
            let input = one("in")?;
            let reader = File::open(&input).map_err(|e| format!("{input}: {e}"))?;
            // Secure default: no legacy v1 (not key-committing) and no unsigned fallback. Streams are v2 only anyway;
            // copy this, not a broad allow_v1: true (red team R1-1, 2026-12-29).
            let o = OpenOptions { allow_v1: false, context: &context, keys: &key_refs, signers: &[], require_signature: false, allow_unsigned: false, policy: Policy::default() };
            let n = to_file(&one("out")?, |w| open_stream(reader, w, &o))?;
            eprintln!("opened {n} bytes");
        }
        _ => return Err("usage: stream keygen|seal|open ...".into()),
    }
    Ok(())
}
