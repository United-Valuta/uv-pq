//! TS <-> Rust interop; mirror of uv-pq/ts/tools/interop.ts (same JSON).
//!   cargo run --release --example interop -- produce <out.json>
//!   cargo run --release --example interop -- consume <in.json>
//! The file holds throwaway test keys only; delete it after the run.

use serde_json::{json, Value};
use uvpq::keys::{protect_secret_key, unprotect_secret_key, Argon2Params, Protector, RotationArgs};
use uvpq::suites::Policy;
use uvpq::{mlkem1024_p384, objects, open, rewrap, seal, OpenOptions, SealOptions, KIND};

const SUITES: [u16; 3] = [uvpq::SIG_MLDSA65_ED25519, uvpq::SIG_MLDSA87_ED25519, uvpq::SIG_SLHDSA128S_ED25519];
const ARGON: Argon2Params = Argon2Params { memory_kib: 19 * 1024, passes: 2, parallelism: 1 };
const KEK: [u8; 32] = [0x4b; 32];
const PASS: &str = "correct horse battery staple";

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn produce(path: &str) -> Result<(), uvpq::Error> {
    let alice = objects::generate_kem_key();
    let bob = objects::generate_kem_key();
    let signers: Vec<_> = SUITES.iter().map(|s| objects::generate_sig_key(*s)).collect::<Result<_, _>>()?;
    let big: Vec<u8> = (0..150_000u32).map(|i| ((i * 7 + 3) & 0xff) as u8).collect();
    let msg = b"UV-PQ interop message".to_vec();
    let mut envs = vec![(
        "uv-interop/plain",
        msg.clone(),
        seal(&msg, &SealOptions { context: "uv-interop/plain", recipients: &[alice.public_key.clone()], signer: None })?,
        Value::Null,
    )];
    for (i, s) in signers.iter().enumerate() {
        let pt = if i == 2 { big.clone() } else { msg.clone() };
        let rec = [bob.public_key.clone(), alice.public_key.clone()];
        let obj = seal(&pt, &SealOptions { context: "uv-interop/signed", recipients: &rec, signer: Some(s) })?;
        envs.push(("uv-interop/signed", pt, obj, json!(s.suite)));
    }
    // legacy v1 envelope (deprecated writer): readers must keep opening it
    let rec = [bob.public_key.clone(), alice.public_key.clone()];
    #[allow(deprecated)]
    let v1 = uvpq::seal_v1(&msg, &SealOptions { context: "uv-interop/legacy-v1", recipients: &rec, signer: None })?;
    envs.push(("uv-interop/legacy-v1", msg.clone(), v1, Value::Null));
    let re = rewrap(&envs[0].2, &[&alice], &[bob.public_key.clone()], &[alice.public_key.kid], &Policy::default())?;
    envs.push(("uv-interop/plain", msg.clone(), re, Value::Null));
    let new_kem = objects::generate_kem_key();
    let new_sig = objects::generate_sig_key(uvpq::SIG_MLDSA87_ED25519)?;
    // KEM suite 0x0002 (MLKEM1024-P384): raw KEM and a signed two-suite envelope.
    let carol = objects::generate_kem_key_suite(uvpq::KEM_MLKEM1024_P384)?;
    let (raw_ss, raw_ct) = mlkem1024_p384::encapsulate(&carol.public_key.key)?;
    let ll_rec = [bob.public_key.clone(), carol.public_key.clone()];
    let ll_obj = seal(&big, &SealOptions { context: "uv-interop/long-lived", recipients: &ll_rec, signer: Some(&signers[1]) })?;
    let rot = |old: &objects::PublicKey, new: &objects::PublicKey, ns: Option<&objects::SecretKey>, reason| {
        uvpq::issue_rotation(&RotationArgs {
            authority: &signers[0], old_key: old, new_key: new, new_secret: ns,
            issued_at_ms: 1_765_000_000_000, old_key_not_after_ms: 1_766_000_000_000, reason,
        })
    };
    let out = json!({
        "producer": "rust",
        "alice": hex::encode(&*objects::encode_secret_key(&alice)),
        "carol": hex::encode(&*objects::encode_secret_key(&carol)),
        "carol_raw": {"ct": hex::encode(&raw_ct), "ss": hex::encode(&raw_ss[..])},
        "long_lived": {"context": "uv-interop/long-lived", "plaintext": hex::encode(&big), "object": hex::encode(&ll_obj), "signer": signers[1].suite},
        "signer_publics": signers.iter().map(|s| hex::encode(objects::encode_public_key(&s.public_key))).collect::<Vec<_>>(),
        "envelopes": envs.iter().map(|(c, p, o, s)| json!({"context": c, "plaintext": hex::encode(p), "object": hex::encode(o), "signer": s})).collect::<Vec<_>>(),
        "signatures": signers.iter().map(|s| Ok(json!({"suite": s.suite, "context": "uv-interop/sig", "message": hex::encode(&msg),
            "object": hex::encode(objects::sign(s, "uv-interop/sig", &msg)?)}))).collect::<Result<Vec<_>, uvpq::Error>>()?,
        "protected": [
            {"method": "kek", "kid": hex::encode(alice.public_key.kid), "kind": KIND::KEM_SECRET_KEY, "label": "interop-kek",
             "blob": hex::encode(protect_secret_key(&alice, &Protector::Kek(&KEK), "interop-kek")?)},
            {"method": "argon2id", "kid": hex::encode(signers[0].public_key.kid), "kind": KIND::SIG_SECRET_KEY, "label": "interop-pass",
             "blob": hex::encode(protect_secret_key(&signers[0], &Protector::Passphrase(PASS, ARGON), "interop-pass")?)},
        ],
        "rotations": [
            {"new_kid": hex::encode(new_kem.public_key.kid), "stmt": hex::encode(rot(&alice.public_key, &new_kem.public_key, None, 1)?)},
            {"new_kid": hex::encode(new_sig.public_key.kid), "stmt": hex::encode(rot(&signers[1].public_key, &new_sig.public_key, Some(&new_sig), 3)?)},
        ],
    });
    std::fs::write(path, serde_json::to_string_pretty(&out).unwrap()).unwrap();
    println!("rust produced {} envelopes + 1 KEM-0x0002 envelope/raw pair, 3 signatures, 2 protected keys, 2 rotations -> {path}", envs.len());
    Ok(())
}

fn check(c: bool, what: &str) {
    assert!(c, "interop FAIL: {what}");
}

fn consume(path: &str) -> Result<(), uvpq::Error> {
    let j: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let p = Policy::default();
    let alice = objects::decode_secret_key(&hx(&j["alice"]), KIND::KEM_SECRET_KEY, &p)?;
    let signers: Vec<_> = j["signer_publics"].as_array().unwrap().iter().map(|s| objects::decode_public_key(&hx(s), KIND::SIG_PUBLIC_KEY, &p)).collect::<Result<_, _>>()?;
    let envs = j["envelopes"].as_array().unwrap();
    let mut n = 0;
    let versions: Vec<u8> = envs.iter().map(|e| hx(&e["object"])[4]).collect();
    check(versions.contains(&1) && versions.contains(&2), &format!("producer made v1 and v2 envelopes (got {versions:?})"));
    check(hx(&j["long_lived"]["object"])[4] == 2, "default seal writes envelope v2");
    for (i, e) in envs.iter().enumerate() {
        let keys = [&alice];
        // LEGACY ONLY: this interop check reads the producer's v1 vectors on purpose. v1 is allowed for exactly the
        // envelopes that are v1, and unsigned only for the ones made without a signer; never copy a blanket true.
        let is_v1 = hx(&e["object"])[4] == 1;
        let o = OpenOptions { allow_v1: is_v1, context: e["context"].as_str().unwrap(), keys: &keys, signers: &signers, require_signature: !e["signer"].is_null(), allow_unsigned: e["signer"].is_null(), policy: p.clone() };
        match open(&hx(&e["object"]), &o) {
            Ok(r) => {
                check(*r.plaintext == hx(&e["plaintext"]), "envelope plaintext");
                check(r.version == hx(&e["object"])[4], "opened envelope version");
                check(r.signer.map(|s| json!(s.suite)).unwrap_or(Value::Null) == e["signer"], "envelope signer suite");
            }
            // the rewrapped envelope (last) was moved to bob only; alice must be refused there
            Err(err) => check(err.code() == "NO_KEY" && i == envs.len() - 1, &format!("envelope open: {err}")),
        }
        n += 1;
    }
    for s in j["signatures"].as_array().unwrap() {
        let pk = signers.iter().find(|k| json!(k.suite) == s["suite"]).unwrap();
        let ctx = s["context"].as_str().unwrap();
        check(objects::verify(pk, ctx, &hx(&s["message"]), &hx(&s["object"]), &p)?, &format!("signature suite {}", s["suite"]));
        check(!objects::verify(pk, ctx, b"tampered", &hx(&s["object"]), &p)?, "signature must reject other message");
        n += 1;
    }
    for pr in j["protected"].as_array().unwrap() {
        let prot = if pr["method"] == "kek" { Protector::Kek(&KEK) } else { Protector::Passphrase(PASS, ARGON) };
        let (k, label) = unprotect_secret_key(&hx(&pr["blob"]), &prot, pr["kind"].as_u64().unwrap() as u8, &p)?;
        check(hex::encode(k.public_key.kid) == pr["kid"].as_str().unwrap() && label == pr["label"].as_str().unwrap(), "protected key");
        n += 1;
    }
    for r in j["rotations"].as_array().unwrap() {
        let rot = uvpq::verify_rotation(&hx(&r["stmt"]), &signers[0], &p)?;
        check(hex::encode(rot.new_key.kid) == r["new_kid"].as_str().unwrap(), "rotation new key");
        n += 1;
    }
    check(!j["carol"].is_null(), "producer made KEM suite 0x0002 objects");
    let carol = objects::decode_secret_key(&hx(&j["carol"]), KIND::KEM_SECRET_KEY, &p)?;
    check(carol.suite == uvpq::KEM_MLKEM1024_P384, "carol is KEM suite 0x0002");
    let ss = mlkem1024_p384::decapsulate(&hx(&j["carol_raw"]["ct"]), &carol.key)?;
    check(ss.to_vec() == hx(&j["carol_raw"]["ss"]), "MLKEM1024-P384 raw decapsulation");
    let ll = &j["long_lived"];
    let ck = [&carol];
    let o = OpenOptions { allow_v1: false, context: ll["context"].as_str().unwrap(), keys: &ck, signers: &signers, require_signature: true, allow_unsigned: false, policy: p.clone() };
    let r = open(&hx(&ll["object"]), &o)?;
    check(*r.plaintext == hx(&ll["plaintext"]) && json!(r.signer.map(|s| s.suite)) == ll["signer"], "KEM-0x0002 envelope");
    n += 2;
    println!("rust consumed {n} objects from {}: all ok", j["producer"].as_str().unwrap());
    Ok(())
}

fn main() -> Result<(), uvpq::Error> {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("produce") => produce(&a[2]),
        Some("consume") => consume(&a[2]),
        _ => panic!("usage: interop produce|consume <file>"),
    }
}
