//! Full FrodoKEM-1344-SHAKE known-answer test for the FrodoKEM component of KEM suite 0x0004
//! (FRODO1344-MLKEM1024-P384), against the FrodoKEM team's own KAT file
//! (microsoft/PQCrypto-LWEKE, FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp: the ISO/IEC 18033-2 Amd 2 salted variant,
//! ct = 21 696 bytes). The file is cloned in CI at a pinned commit (conformance.yml), never committed.
//!
//! For EVERY `count` entry: the NIST PQC KAT generator's AES-256 CTR_DRBG (rng.c, SP 800-90A without derivation
//! function) is seeded with `seed`; its first 112 bytes are KeyGen's randomness (s || seedSE || z), the next 96
//! bytes Encaps' randomness (mu || salt), exactly as ts/tools/gen-frodo-kat-vector.ts derives KAT 0
//! (vectors/frodokem1344shake-kat0.json). Then, on the same code path the suite uses
//! (`frodo_component_kat`): pk == pk, sk == sk, ct == ct, encapsulated ss == ss, decaps(sk, ct) == ss.
//! Exit status 1 on any mismatch or on a file that is not the FrodoKEM-1344-SHAKE KAT.
//!   cargo run --release --example frodo_kat -- <PQCkemKAT_43088_shake.rsp>
use aes_gcm::aes::cipher::{Block, BlockCipherEncrypt, KeyInit};
use aes_gcm::aes::Aes256;
use uvpq::frodo1344_mlkem1024_p384::frodo_component_kat;

const KEYGEN_RANDOMNESS: usize = 112;
const ENCAPS_RANDOMNESS: usize = 96;

fn aes256(key: &[u8; 32], block: &[u8; 16]) -> [u8; 16] {
    let c = Aes256::new_from_slice(key).expect("32-byte AES-256 key");
    let mut b = Block::<Aes256>::from(*block);
    c.encrypt_block(&mut b);
    let mut out = [0u8; 16];
    out.copy_from_slice(b.as_slice());
    out
}

/// NIST SP 800-90A AES-256 CTR_DRBG without derivation function, as in the NIST PQC KAT generator (rng.c:
/// randombytes_init / randombytes); same as NistKatDrbg in ts/tools/gen-frodo-kat-vector.ts.
struct NistKatDrbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl NistKatDrbg {
    fn new(seed: &[u8; 48]) -> Self {
        let mut d = NistKatDrbg { key: [0u8; 32], v: [0u8; 16] };
        d.update(Some(seed));
        d
    }
    /// V = V + 1 (big-endian), then AES-256(Key, V).
    fn block(&mut self) -> [u8; 16] {
        for j in (0..16).rev() {
            if self.v[j] == 0xff {
                self.v[j] = 0;
            } else {
                self.v[j] += 1;
                break;
            }
        }
        aes256(&self.key, &self.v)
    }
    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let mut t = [0u8; 48];
        for i in 0..3 {
            let b = self.block();
            t[16 * i..16 * i + 16].copy_from_slice(&b);
        }
        if let Some(p) = provided {
            for (x, y) in t.iter_mut().zip(p.iter()) {
                *x ^= y;
            }
        }
        self.key.copy_from_slice(&t[..32]);
        self.v.copy_from_slice(&t[32..]);
    }
    fn randombytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n + 16);
        while out.len() < n {
            let b = self.block();
            out.extend_from_slice(&b);
        }
        out.truncate(n);
        self.update(None);
        out
    }
}

#[derive(Default)]
struct Entry {
    count: Option<u64>,
    seed: Option<Vec<u8>>,
    pk: Option<Vec<u8>>,
    sk: Option<Vec<u8>>,
    ct: Option<Vec<u8>>,
    ss: Option<Vec<u8>>,
}

fn unhex(s: &str, line: usize) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| {
        eprintln!("line {line}: not hex ({e})");
        std::process::exit(1);
    })
}

fn parse(text: &str) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(" = ") else {
            eprintln!("line {}: unexpected {:?}", i + 1, &line[..line.len().min(40)]);
            std::process::exit(1);
        };
        let v = v.trim();
        if k == "count" {
            out.push(Entry { count: Some(v.parse().expect("count is a number")), ..Entry::default() });
            continue;
        }
        let Some(e) = out.last_mut() else {
            eprintln!("line {}: field before the first count", i + 1);
            std::process::exit(1);
        };
        let slot = match k {
            "seed" => &mut e.seed,
            "pk" => &mut e.pk,
            "sk" => &mut e.sk,
            "ct" => &mut e.ct,
            "ss" => &mut e.ss,
            _ => {
                eprintln!("line {}: unknown field {k:?}", i + 1);
                std::process::exit(1);
            }
        };
        if slot.is_some() {
            eprintln!("line {}: duplicate field {k:?}", i + 1);
            std::process::exit(1);
        }
        *slot = Some(unhex(v, i + 1));
    }
    out
}

fn main() {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: frodo_kat <PQCkemKAT_43088_shake.rsp>");
        std::process::exit(2);
    };
    // The DRBG itself first: FIPS 197 Appendix C.3 (AES-256).
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    let pt: [u8; 16] = hex::decode("00112233445566778899aabbccddeeff").unwrap().try_into().unwrap();
    assert_eq!(hex::encode(aes256(&k, &pt)), "8ea2b7ca516745bfeafc49904b496089", "AES-256 known answer (FIPS 197 C.3)");

    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("{path}: {e}");
        std::process::exit(1);
    });
    if !text.starts_with("# FrodoKEM-1344-SHAKE") {
        eprintln!("{path}: not the FrodoKEM-1344-SHAKE KAT file");
        std::process::exit(1);
    }
    let entries = parse(&text);
    let (mut pass, mut fail) = (0usize, 0usize);
    for (i, e) in entries.iter().enumerate() {
        let count = e.count.unwrap_or(u64::MAX);
        let (Some(seed), Some(pk), Some(sk), Some(ct), Some(ss)) = (&e.seed, &e.pk, &e.sk, &e.ct, &e.ss) else {
            println!("FAIL count {count}: incomplete entry");
            fail += 1;
            continue;
        };
        if count != i as u64 || seed.len() != 48 || (pk.len(), sk.len(), ct.len(), ss.len()) != (21_520, 43_088, 21_696, 32) {
            println!("FAIL count {count}: unexpected numbering or field lengths ({}, {}, {}, {}, {})", seed.len(), pk.len(), sk.len(), ct.len(), ss.len());
            fail += 1;
            continue;
        }
        let mut drbg = NistKatDrbg::new(<&[u8; 48]>::try_from(&seed[..]).expect("48 bytes"));
        let kg = drbg.randombytes(KEYGEN_RANDOMNESS);
        let en = drbg.randombytes(ENCAPS_RANDOMNESS);
        let mut bad = Vec::new();
        match frodo_component_kat(&kg, &en) {
            Ok((pk2, sk2, ct2, ss_enc, ss_dec)) => {
                for (what, got, want) in [("pk", &pk2, pk), ("sk", &sk2, sk), ("ct", &ct2, ct), ("ss (encaps)", &ss_enc, ss), ("ss (decaps)", &ss_dec, ss)] {
                    if got != want {
                        bad.push(what);
                    }
                }
            }
            Err(err) => {
                println!("FAIL count {count}: {err}");
                fail += 1;
                continue;
            }
        }
        if bad.is_empty() {
            pass += 1;
        } else {
            println!("FAIL count {count}: {} differ", bad.join(", "));
            fail += 1;
        }
    }
    let n = entries.len();
    println!("FrodoKEM-1344-SHAKE (salted, ISO/IEC 18033-2 Amd 2) via uvpq 0x0004 component: {pass}/{n} KATs pass");
    if fail != 0 || n == 0 {
        std::process::exit(1);
    }
}
