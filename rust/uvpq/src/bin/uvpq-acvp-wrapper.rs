//! UV-PQ ACVP module wrapper (assurance-lab/README.md): a subprocess for BoringSSL's `acvptool`, which fetches
//! vector sets from the NIST ACVTS **demo** server and asks this program for the answers. It runs the exact
//! algorithm implementations (pinned RustCrypto crates) and UV-PQ primitives the module uses.
//!
//! Protocol (BoringSSL util/fipstools/acvp/ACVP.md): request = u32le count, count × u32le length, the byte
//! strings; the first string is the command. Response = the same framing. Validity is one byte (0 / 1).
//! Errors end the process with a message on stderr: acvptool then fails the run (never a silent PASS).
//!
//! Demo results are a sandbox check, not a CAVP certificate. Build: `cargo build --release --features
//! acvp-wrapper --bin uvpq-acvp-wrapper`.
#![allow(deprecated)] // the expanded key encodings are what ACVP exchanges

use std::io::{self, Read, Write};

use ed25519_dalek::{Signer as _, Verifier as _};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, MlDsa87, MlDsaParams};
use ml_kem::{Decapsulate, DecapsulationKey1024, DecapsulationKey768, EncapsulationKey1024, EncapsulationKey768, ExpandedKeyEncoding, KeyExport, Seed};
use p384::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use slh_dsa::{ParameterSet, Sha2_128s, Sha2_256s};
use uvpq::primitives::{aes_gcm_open, aes_gcm_seal, hkdf, random, sha3_256, sha512, shake256};

type Out = Vec<Vec<u8>>;
type R = Result<Out, String>;

/// Capabilities registered with the demo server. To be confirmed against the server's registration checks on the
/// first real run (credentials pending); everything listed is answered below, nothing else is claimed.
const CONFIG: &str = r#"[
 {"algorithm":"SHA2-512","revision":"1.0","messageLength":[{"min":0,"max":65536,"increment":8}]},
 {"algorithm":"SHA3-256","revision":"2.0","messageLength":[{"min":0,"max":65536,"increment":8}]},
 {"algorithm":"SHAKE-256","revision":"1.0","inBit":false,"inEmpty":true,"outBit":false,"outputLen":[{"min":128,"max":4096,"increment":8}],"messageLength":[{"min":0,"max":65536,"increment":8}]},
 {"algorithm":"ACVP-AES-GCM","revision":"1.0","direction":["encrypt","decrypt"],"keyLen":[256],"payloadLen":[{"min":0,"max":65536,"increment":8}],"aadLen":[{"min":0,"max":65536,"increment":8}],"tagLen":[128],"ivLen":[96],"ivGen":"external"},
 {"algorithm":"KDA","mode":"HKDF","revision":"Sp800-56Cr2","fixedInfoPattern":"uPartyInfo||vPartyInfo","encoding":["concatenation"],"hmacAlg":["SHA2-512"],"macSaltMethods":["default","random"],"l":512,"z":[{"min":224,"max":2048,"increment":8}],"performMultiExpansionTests":false},
 {"algorithm":"ML-KEM","mode":"keyGen","revision":"FIPS203","parameterSets":["ML-KEM-768","ML-KEM-1024"]},
 {"algorithm":"ML-KEM","mode":"encapDecap","revision":"FIPS203","parameterSets":["ML-KEM-768","ML-KEM-1024"],"functions":["encapsulation","decapsulation","encapsulationKeyCheck","decapsulationKeyCheck"]},
 {"algorithm":"ML-DSA","mode":"keyGen","revision":"FIPS204","parameterSets":["ML-DSA-65","ML-DSA-87"]},
 {"algorithm":"ML-DSA","mode":"sigGen","revision":"FIPS204","capabilities":[{"parameterSets":["ML-DSA-65","ML-DSA-87"],"messageLength":[{"min":8,"max":65536,"increment":8}],"contextLength":[{"min":0,"max":2040,"increment":8}],"preHash":["pure"]}],"deterministic":[true,false],"signatureInterfaces":["external"],"externalMu":[false]},
 {"algorithm":"ML-DSA","mode":"sigVer","revision":"FIPS204","capabilities":[{"parameterSets":["ML-DSA-65","ML-DSA-87"],"messageLength":[{"min":8,"max":65536,"increment":8}],"contextLength":[{"min":0,"max":2040,"increment":8}],"preHash":["pure"]}],"signatureInterfaces":["external"],"externalMu":[false]},
 {"algorithm":"SLH-DSA","mode":"sigVer","revision":"FIPS205","capabilities":[{"parameterSets":["SLH-DSA-SHA2-128s","SLH-DSA-SHA2-256s"],"messageLength":[{"min":8,"max":65536,"increment":8}]}],"signatureInterfaces":["internal"]},
 {"algorithm":"EDDSA","mode":"keyGen","revision":"1.0","curve":["ED-25519"]},
 {"algorithm":"EDDSA","mode":"keyVer","revision":"1.0","curve":["ED-25519"]},
 {"algorithm":"EDDSA","mode":"sigGen","revision":"1.0","pure":true,"preHash":false,"curve":["ED-25519"]},
 {"algorithm":"EDDSA","mode":"sigVer","revision":"1.0","pure":true,"preHash":false,"curve":["ED-25519"]},
 {"algorithm":"KAS-ECC-SSC","revision":"Sp800-56Ar3","scheme":{"ephemeralUnified":{"kasRole":["initiator","responder"]}},"domainParameterGenerationMethods":["P-384"]}
]"#;

fn n<const N: usize>(b: &[u8], what: &str) -> Result<[u8; N], String> {
    b.try_into().map_err(|_| format!("{what}: expected {N} bytes, got {}", b.len()))
}
fn u32le(b: &[u8], what: &str) -> Result<usize, String> {
    Ok(u32::from_le_bytes(n::<4>(b, what)?) as usize)
}
fn flag(ok: bool) -> Vec<u8> {
    vec![ok as u8]
}
fn want(args: &[&[u8]], k: usize, cmd: &str) -> Result<(), String> {
    if args.len() == k { Ok(()) } else { Err(format!("{cmd}: expected {k} arguments, got {}", args.len())) }
}

/// SHA-2 Monte Carlo (ACVP SHA spec): MD0 = MD1 = MD2 = seed; MDi = H(MDi-3 || MDi-2 || MDi-1), 1000 times.
fn sha512_mct(seed: &[u8]) -> Vec<u8> {
    let (mut a, mut b, mut c) = (seed.to_vec(), seed.to_vec(), seed.to_vec());
    for _ in 0..1000 {
        let d = sha512(&[&a, &b, &c]).to_vec();
        (a, b, c) = (b, c, d);
    }
    c
}
/// SHA-3 Monte Carlo (ACVP SHA-3 spec): MDi = H(MDi-1), 1000 times.
fn sha3_mct(seed: &[u8]) -> Vec<u8> {
    let mut md = seed.to_vec();
    for _ in 0..1000 {
        md = sha3_256(&[&md]).to_vec();
    }
    md
}
/// SHAKE Monte Carlo (ACVP SHA-3 spec, byte lengths): Mi = leftmost 16 bytes of Outputi-1 (zero-padded);
/// Outputi = SHAKE(Mi, len); len = min + (rightmost 2 bytes of Outputi as integer) mod (max - min + 1).
fn shake_mct(seed: &[u8], min: usize, max: usize, mut len: usize) -> (Vec<u8>, usize) {
    let mut out = seed.to_vec();
    let range = max - min + 1;
    for _ in 0..1000 {
        let mut m = [0u8; 16];
        let k = out.len().min(16);
        m[..k].copy_from_slice(&out[..k]);
        out = vec![0u8; len];
        shake256(&m, &mut out);
        let r = u16::from_be_bytes([out[out.len() - 2], out[out.len() - 1]]) as usize;
        len = min + r % range;
    }
    (out, len)
}

fn mlkem_keygen<D: ExpandedKeyEncoding>(seed: &[u8], from_seed: fn(Seed) -> D, ek: fn(&D) -> Vec<u8>) -> R {
    let mut s = Seed::default();
    if seed.len() != s.len() {
        return Err("ML-KEM keyGen: seed must be d || z (64 bytes)".into());
    }
    s.copy_from_slice(seed);
    let dk = from_seed(s);
    Ok(vec![ek(&dk), dk.to_expanded_bytes().to_vec()])
}

fn mldsa<P: MlDsaParams>(op: &str, a: &[&[u8]]) -> R {
    match op {
        "keyGen" => {
            want(a, 1, "ML-DSA keyGen")?;
            let seed = ml_dsa::B32::try_from(a[0]).map_err(|_| "ML-DSA keyGen: seed must be 32 bytes")?;
            let sk = ExpandedSigningKey::<P>::from_seed(&seed);
            Ok(vec![sk.verifying_key().encode().to_vec(), sk.to_expanded().to_vec()])
        }
        "sigGen" => {
            want(a, 5, "ML-DSA sigGen")?;
            let (sk, msg, rnd, ctx, mu) = (a[0], a[1], a[2], a[3], a[4]);
            if !mu.is_empty() {
                return Err("ML-DSA sigGen: external mu is not registered".into());
            }
            if ctx.len() > 255 {
                return Err("ML-DSA sigGen: context > 255 bytes".into());
            }
            let enc: ml_dsa::ExpandedSigningKeyBytes<P> = sk.try_into().map_err(|_| "ML-DSA sigGen: secret key length")?;
            let rnd = ml_dsa::B32::try_from(rnd).map_err(|_| "ML-DSA sigGen: randomizer must be 32 bytes")?;
            // The key bytes are only read inside; a panic leaves no shared state behind.
            let sig = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let key = ExpandedSigningKey::<P>::from_expanded(&enc);
                // External, pure interface: M' = 0x00 || len(ctx) || ctx || M (FIPS 204 Alg. 2).
                key.sign_internal(&[&[0u8, ctx.len() as u8], ctx, msg], &rnd).encode().to_vec()
            }))
            .map_err(|_| "ML-DSA sigGen: malformed secret key")?;
            Ok(vec![sig])
        }
        "sigVer" => {
            want(a, 5, "ML-DSA sigVer")?;
            let (pk, msg, sig, ctx, mu) = (a[0], a[1], a[2], a[3], a[4]);
            if !mu.is_empty() {
                return Err("ML-DSA sigVer: external mu is not registered".into());
            }
            let ok = (|| {
                let epk = EncodedVerifyingKey::<P>::try_from(pk).ok()?;
                let esig = EncodedSignature::<P>::try_from(sig).ok()?;
                let s = ml_dsa::Signature::<P>::decode(&esig)?;
                Some(ml_dsa::VerifyingKey::<P>::decode(&epk).verify_with_context(msg, ctx, &s))
            })()
            .unwrap_or(false);
            Ok(vec![flag(ok)])
        }
        _ => Err(format!("ML-DSA: unknown operation {op}")),
    }
}

fn slh_sigver<P: ParameterSet>(a: &[&[u8]]) -> R {
    want(a, 3, "SLH-DSA sigVer")?;
    let ok = match (slh_dsa::VerifyingKey::<P>::try_from(a[0]), slh_dsa::Signature::<P>::try_from(a[2])) {
        (Ok(vk), Ok(s)) => vk.slh_verify_internal(&[a[1]], &s).is_ok(),
        _ => false,
    };
    Ok(vec![flag(ok)])
}

fn p384_point(x: &[u8], y: &[u8]) -> Result<p384::PublicKey, String> {
    if x.len() > 48 || y.len() > 48 {
        return Err("ECDH/P-384: coordinate longer than 48 bytes".into());
    }
    let mut enc = [0u8; 97];
    enc[0] = 0x04;
    enc[1 + 48 - x.len()..49].copy_from_slice(x);
    enc[49 + 48 - y.len()..].copy_from_slice(y);
    let p = p384::Sec1Point::from_bytes(&enc[..]).map_err(|_| "ECDH/P-384: bad point encoding")?;
    p384::PublicKey::from_sec1_point(&p).into_option().ok_or_else(|| "ECDH/P-384: point not on curve".to_string())
}

/// Answer one command. `Ok(None)` means: no response (flush).
pub fn handle(cmd: &str, a: &[&[u8]]) -> Result<Option<Out>, String> {
    let out: Out = match cmd {
        "getConfig" => vec![CONFIG.as_bytes().to_vec()],
        "flush" => return Ok(None),
        "SHA2-512" => { want(a, 1, cmd)?; vec![sha512(&[a[0]]).to_vec()] }
        "SHA3-256" => { want(a, 1, cmd)?; vec![sha3_256(&[a[0]]).to_vec()] }
        "SHA2-512/MCT" => { want(a, 1, cmd)?; vec![sha512_mct(a[0])] }
        "SHA3-256/MCT" => { want(a, 1, cmd)?; vec![sha3_mct(a[0])] }
        "SHAKE-256" | "SHAKE-256/VOT" => {
            want(a, 2, cmd)?;
            let mut o = vec![0u8; u32le(a[1], cmd)?];
            shake256(a[0], &mut o);
            vec![o]
        }
        "SHAKE-256/MCT" => {
            want(a, 4, cmd)?;
            let (min, max, len) = (u32le(a[1], cmd)?, u32le(a[2], cmd)?, u32le(a[3], cmd)?);
            if min == 0 || min > max || len < 2 {
                return Err("SHAKE-256/MCT: bad lengths".into());
            }
            let (o, next) = shake_mct(a[0], min, max, len);
            vec![o, (next as u32).to_le_bytes().to_vec()]
        }
        "AES-GCM/seal" => {
            want(a, 5, cmd)?;
            if u32le(a[0], cmd)? != 16 {
                return Err("AES-GCM: only 128-bit tags are registered".into());
            }
            vec![aes_gcm_seal(&n::<32>(a[1], "AES-GCM key")?, &n::<12>(a[3], "AES-GCM IV")?, a[4], a[2])]
        }
        "AES-GCM/open" => {
            want(a, 5, cmd)?;
            if u32le(a[0], cmd)? != 16 {
                return Err("AES-GCM: only 128-bit tags are registered".into());
            }
            match aes_gcm_open(&n::<32>(a[1], "AES-GCM key")?, &n::<12>(a[3], "AES-GCM IV")?, a[4], a[2]) {
                Ok(pt) => vec![vec![1], pt],
                Err(_) => vec![vec![0], vec![]],
            }
        }
        "HKDF/SHA2-512" => {
            want(a, 4, cmd)?;
            let mut o = vec![0u8; u32le(a[3], cmd)?];
            hkdf(a[0], a[1], a[2], &mut o);
            vec![o]
        }
        "ML-KEM-768/keyGen" => { want(a, 1, cmd)?; mlkem_keygen(a[0], DecapsulationKey768::from_seed, |d| d.encapsulation_key().to_bytes().to_vec())? }
        "ML-KEM-1024/keyGen" => { want(a, 1, cmd)?; mlkem_keygen(a[0], DecapsulationKey1024::from_seed, |d| d.encapsulation_key().to_bytes().to_vec())? }
        "ML-KEM-768/encap" | "ML-KEM-1024/encap" => {
            want(a, 2, cmd)?;
            let mut m = ml_kem::B32::default();
            if a[1].len() != m.len() {
                return Err("ML-KEM encap: m must be 32 bytes".into());
            }
            m.copy_from_slice(a[1]);
            if cmd.starts_with("ML-KEM-768") {
                let ek = EncapsulationKey768::new(a[0].try_into().map_err(|_| "ML-KEM-768 ek length")?).map_err(|_| "ML-KEM-768 ek invalid")?;
                let (c, k) = ek.encapsulate_deterministic(&m);
                vec![c.to_vec(), k.to_vec()]
            } else {
                let ek = EncapsulationKey1024::new(a[0].try_into().map_err(|_| "ML-KEM-1024 ek length")?).map_err(|_| "ML-KEM-1024 ek invalid")?;
                let (c, k) = ek.encapsulate_deterministic(&m);
                vec![c.to_vec(), k.to_vec()]
            }
        }
        "ML-KEM-768/decap" => {
            want(a, 2, cmd)?;
            let dk = DecapsulationKey768::from_expanded_bytes(a[0].try_into().map_err(|_| "ML-KEM-768 dk length")?).map_err(|_| "ML-KEM-768 dk invalid")?;
            vec![dk.decapsulate_slice(a[1]).map_err(|_| "ML-KEM-768 ciphertext length")?.to_vec()]
        }
        "ML-KEM-1024/decap" => {
            want(a, 2, cmd)?;
            let dk = DecapsulationKey1024::from_expanded_bytes(a[0].try_into().map_err(|_| "ML-KEM-1024 dk length")?).map_err(|_| "ML-KEM-1024 dk invalid")?;
            vec![dk.decapsulate_slice(a[1]).map_err(|_| "ML-KEM-1024 ciphertext length")?.to_vec()]
        }
        "ML-KEM-768/decap/seed" | "ML-KEM-1024/decap/seed" => {
            want(a, 2, cmd)?;
            let mut s = Seed::default();
            if a[0].len() != s.len() {
                return Err("ML-KEM decap/seed: seed must be 64 bytes".into());
            }
            s.copy_from_slice(a[0]);
            let ss = if cmd.starts_with("ML-KEM-768") {
                DecapsulationKey768::from_seed(s).decapsulate_slice(a[1]).map_err(|_| "ML-KEM-768 ciphertext length")?.to_vec()
            } else {
                DecapsulationKey1024::from_seed(s).decapsulate_slice(a[1]).map_err(|_| "ML-KEM-1024 ciphertext length")?.to_vec()
            };
            vec![ss]
        }
        "ML-KEM-768/encapKeyCheck" => { want(a, 1, cmd)?; vec![flag(a[0].try_into().ok().and_then(|k| EncapsulationKey768::new(k).ok()).is_some())] }
        "ML-KEM-1024/encapKeyCheck" => { want(a, 1, cmd)?; vec![flag(a[0].try_into().ok().and_then(|k| EncapsulationKey1024::new(k).ok()).is_some())] }
        "ML-KEM-768/decapKeyCheck" => { want(a, 1, cmd)?; vec![flag(a[0].try_into().ok().and_then(|k| DecapsulationKey768::from_expanded_bytes(k).ok()).is_some())] }
        "ML-KEM-1024/decapKeyCheck" => { want(a, 1, cmd)?; vec![flag(a[0].try_into().ok().and_then(|k| DecapsulationKey1024::from_expanded_bytes(k).ok()).is_some())] }
        c if c.starts_with("ML-DSA-65/") => mldsa::<MlDsa65>(&c["ML-DSA-65/".len()..], a)?,
        c if c.starts_with("ML-DSA-87/") => mldsa::<MlDsa87>(&c["ML-DSA-87/".len()..], a)?,
        "SLH-DSA-SHA2-128s/sigVer" => slh_sigver::<Sha2_128s>(a)?,
        "SLH-DSA-SHA2-256s/sigVer" => slh_sigver::<Sha2_256s>(a)?,
        "EDDSA/keyGen" => {
            want(a, 1, cmd)?;
            let sk = ed25519_dalek::SigningKey::from_bytes(&random::<32>());
            vec![sk.to_bytes().to_vec(), sk.verifying_key().to_bytes().to_vec()]
        }
        "EDDSA/keyVer" => { want(a, 2, cmd)?; vec![flag(n::<32>(a[1], "q").ok().and_then(|q| ed25519_dalek::VerifyingKey::from_bytes(&q).ok()).is_some())] }
        "EDDSA/sigGen" => {
            want(a, 5, cmd)?;
            if a[0] != &b"ED-25519"[..] || a[3] != &[0u8][..] || !a[4].is_empty() {
                return Err("EDDSA sigGen: only pure Ed25519 without context is registered".into());
            }
            vec![ed25519_dalek::SigningKey::from_bytes(&n::<32>(a[1], "Ed25519 seed")?).sign(a[2]).to_bytes().to_vec()]
        }
        "EDDSA/sigVer" => {
            want(a, 5, cmd)?;
            if a[0] != &b"ED-25519"[..] || a[4] != &[0u8][..] {
                return Err("EDDSA sigVer: only pure Ed25519 is registered".into());
            }
            let ok = (|| {
                let vk = ed25519_dalek::VerifyingKey::from_bytes(&n::<32>(a[2], "q").ok()?).ok()?;
                let s = ed25519_dalek::Signature::from_bytes(&n::<64>(a[3], "sig").ok()?);
                Some(vk.verify(a[1], &s).is_ok())
            })()
            .unwrap_or(false);
            vec![flag(ok)]
        }
        "ECDH/P-384" => {
            want(a, 3, cmd)?;
            let peer = p384_point(a[0], a[1])?;
            let sk = if a[2].is_empty() {
                loop {
                    if let Ok(k) = p384::SecretKey::from_slice(&random::<48>()) {
                        break k;
                    }
                }
            } else {
                let mut k = [0u8; 48];
                if a[2].len() > 48 {
                    return Err("ECDH/P-384: private key longer than 48 bytes".into());
                }
                k[48 - a[2].len()..].copy_from_slice(a[2]);
                p384::SecretKey::from_slice(&k).map_err(|_| "ECDH/P-384: private key out of range")?
            };
            let pt = sk.public_key().to_sec1_point(false);
            let b = pt.as_bytes();
            let z = sk.diffie_hellman(&peer);
            vec![b[1..49].to_vec(), b[49..97].to_vec(), z.raw_secret_bytes().to_vec()]
        }
        _ => return Err(format!("unsupported command {cmd:?}")),
    };
    Ok(Some(out))
}

fn read_u32<Rd: Read>(r: &mut Rd) -> io::Result<Option<u32>> {
    let mut b = [0u8; 4];
    match r.read_exact(&mut b) {
        Ok(()) => Ok(Some(u32::from_le_bytes(b))),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e),
    }
}

/// Read one request; `None` at a clean end of input.
pub fn read_request<Rd: Read>(r: &mut Rd) -> Result<Option<Vec<Vec<u8>>>, String> {
    let Some(count) = read_u32(r).map_err(|e| e.to_string())? else { return Ok(None) };
    if count == 0 || count > 64 {
        return Err(format!("bad argument count {count}"));
    }
    let mut lens = Vec::with_capacity(count as usize);
    let mut total = 0usize;
    for _ in 0..count {
        let l = read_u32(r).map_err(|e| e.to_string())?.ok_or("truncated request")? as usize;
        total = total.checked_add(l).filter(|t| *t <= 1 << 30).ok_or("request too large")?;
        lens.push(l);
    }
    let mut args = Vec::with_capacity(lens.len());
    for l in lens {
        let mut v = vec![0u8; l];
        r.read_exact(&mut v).map_err(|_| "truncated request")?;
        args.push(v);
    }
    Ok(Some(args))
}

pub fn write_response<W: Write>(w: &mut W, out: &[Vec<u8>]) -> io::Result<()> {
    w.write_all(&(out.len() as u32).to_le_bytes())?;
    for o in out {
        w.write_all(&(o.len() as u32).to_le_bytes())?;
    }
    for o in out {
        w.write_all(o)?;
    }
    w.flush()
}

fn main() {
    // The C ABI's power-on self-tests guard the module; the wrapper refuses to answer if they fail too.
    if let Err(e) = uvpq::selftest::ensure() {
        eprintln!("uvpq-acvp-wrapper: self-test failed: {e:?}");
        std::process::exit(1);
    }
    let (mut stdin, mut stdout) = (io::stdin().lock(), io::stdout().lock());
    loop {
        let args = match read_request(&mut stdin) {
            Ok(Some(a)) => a,
            Ok(None) => return,
            Err(e) => {
                eprintln!("uvpq-acvp-wrapper: {e}");
                std::process::exit(1);
            }
        };
        let cmd = String::from_utf8_lossy(&args[0]).into_owned();
        let rest: Vec<&[u8]> = args[1..].iter().map(|v| v.as_slice()).collect();
        match handle(&cmd, &rest) {
            Ok(Some(out)) => {
                if let Err(e) = write_response(&mut stdout, &out) {
                    eprintln!("uvpq-acvp-wrapper: write failed: {e}");
                    std::process::exit(1);
                }
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("uvpq-acvp-wrapper: {cmd}: {e}");
                std::process::exit(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KAT: &[u8] = include_bytes!("../selftest_kat.bin");
    fn kat() -> Vec<&'static [u8]> {
        let mut r = uvpq::encoding::Reader::new(KAT);
        let mut v = Vec::new();
        while r.remaining() > 0 {
            v.push(r.bytes().unwrap());
        }
        v
    }
    fn one(cmd: &str, a: &[&[u8]]) -> Out {
        handle(cmd, a).unwrap().unwrap()
    }

    #[test]
    fn framing_round_trip_and_limits() {
        let mut req = Vec::new();
        write_response(&mut req, &[b"SHA2-512".to_vec(), b"abc".to_vec()]).unwrap();
        let args = read_request(&mut &req[..]).unwrap().unwrap();
        assert_eq!(args, vec![b"SHA2-512".to_vec(), b"abc".to_vec()]);
        assert!(read_request(&mut &[][..]).unwrap().is_none());
        assert!(read_request(&mut &req[..req.len() - 1]).is_err());
        assert!(read_request(&mut &0u32.to_le_bytes()[..]).is_err());
        assert!(handle("flush", &[]).unwrap().is_none());
        assert!(handle("no-such-command", &[]).is_err());
        let cfg = one("getConfig", &[]);
        assert!(cfg[0].starts_with(b"[") && cfg[0].ends_with(b"]"));
    }

    #[test]
    fn answers_match_the_independent_known_answers() {
        let k = kat();
        assert_eq!(one("SHA3-256", &[k[0]])[0], k[1]);
        assert_eq!(one("SHA2-512", &[k[2]])[0], k[3]);
        assert_eq!(one("SHAKE-256", &[k[4], &64u32.to_le_bytes()])[0], k[5]);
        assert_eq!(one("HKDF/SHA2-512", &[k[6], k[7], k[8], &64u32.to_le_bytes()])[0], k[9]);
        let tag = 16u32.to_le_bytes();
        assert_eq!(one("AES-GCM/seal", &[&tag, k[10], k[13], k[11], k[12]])[0], k[14]);
        assert_eq!(one("AES-GCM/open", &[&tag, k[10], k[14], k[11], k[12]]), vec![vec![1], k[13].to_vec()]);
        let mut bad = k[14].to_vec();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(one("AES-GCM/open", &[&tag, k[10], &bad, k[11], k[12]])[0], vec![0]);
        // ML-KEM: keyGen from (d || z), decap via the expanded key and via the seed.
        for (p, s, ek, ct, ss) in [("ML-KEM-768", 15, 16, 17, 18), ("ML-KEM-1024", 19, 20, 21, 22)] {
            let kg = one(&format!("{p}/keyGen"), &[k[s]]);
            assert_eq!(kg[0], k[ek]);
            assert_eq!(one(&format!("{p}/decap"), &[&kg[1], k[ct]])[0], k[ss]);
            assert_eq!(one(&format!("{p}/decap/seed"), &[k[s], k[ct]])[0], k[ss]);
            assert_eq!(one(&format!("{p}/encapKeyCheck"), &[k[ek]])[0], vec![1]);
            assert_eq!(one(&format!("{p}/decapKeyCheck"), &[&kg[1]])[0], vec![1]);
            let mut dk = kg[1].clone();
            let h = dk.len() - 64; // H(ek) sits before z
            dk[h] ^= 1;
            assert_eq!(one(&format!("{p}/decapKeyCheck"), &[&dk])[0], vec![0]);
            let m = [7u8; 32];
            let e = one(&format!("{p}/encap"), &[k[ek], &m]);
            assert_eq!(one(&format!("{p}/decap/seed"), &[k[s], &e[0]])[0], e[1]);
        }
        // ML-DSA: keyGen from xi, verification KAT, and sign -> verify through the wrapper.
        for (p, xi, pk, msg, ctx, sig) in [("ML-DSA-65", 23, 24, 25, 26, 27), ("ML-DSA-87", 28, 29, 30, 31, 32)] {
            let kg = one(&format!("{p}/keyGen"), &[k[xi]]);
            assert_eq!(kg[0], k[pk]);
            assert_eq!(one(&format!("{p}/sigVer"), &[k[pk], k[msg], k[sig], k[ctx], b""])[0], vec![1]);
            assert_eq!(one(&format!("{p}/sigVer"), &[k[pk], b"other", k[sig], k[ctx], b""])[0], vec![0]);
            let s = one(&format!("{p}/sigGen"), &[&kg[1], b"acvp", &[0u8; 32], b"ctx", b""]);
            assert_eq!(one(&format!("{p}/sigVer"), &[&kg[0], b"acvp", &s[0], b"ctx", b""])[0], vec![1]);
        }
        // SLH-DSA (internal interface: the message is M' = 0x00 || len(ctx) || ctx || M).
        for (p, pk, msg, ctx, sig) in [("SLH-DSA-SHA2-128s", 33, 34, 35, 36), ("SLH-DSA-SHA2-256s", 37, 38, 39, 40)] {
            let mp = [&[0u8, k[ctx].len() as u8][..], k[ctx], k[msg]].concat();
            assert_eq!(one(&format!("{p}/sigVer"), &[k[pk], &mp, k[sig]])[0], vec![1]);
            assert_eq!(one(&format!("{p}/sigVer"), &[k[pk], k[msg], k[sig]])[0], vec![0]);
        }
        // Ed25519 and P-384 ECDH.
        assert_eq!(one("EDDSA/sigGen", &[b"ED-25519", k[41], k[43], &[0], b""])[0], k[44]);
        assert_eq!(one("EDDSA/sigVer", &[b"ED-25519", k[43], k[42], k[44], &[0]])[0], vec![1]);
        assert_eq!(one("EDDSA/keyVer", &[b"ED-25519", k[42]])[0], vec![1]);
        let z = one("ECDH/P-384", &[&k[49][1..49], &k[49][49..97], k[48]]);
        assert_eq!(z[2], k[50]);
        let fresh = one("ECDH/P-384", &[&k[49][1..49], &k[49][49..97], b""]);
        assert_eq!(fresh.len(), 3);
    }

    #[test]
    fn monte_carlo_shapes() {
        assert_eq!(one("SHA2-512/MCT", &[&[1u8; 64]])[0].len(), 64);
        assert_eq!(one("SHA3-256/MCT", &[&[1u8; 32]])[0].len(), 32);
        let r = one("SHAKE-256/MCT", &[&[1u8; 16], &16u32.to_le_bytes(), &512u32.to_le_bytes(), &64u32.to_le_bytes()]);
        let next = u32::from_le_bytes(r[1].clone().try_into().unwrap()) as usize;
        assert!((16..=512).contains(&next));
    }
}
