// SUITE_REGISTRY.json against the Rust crate, in both directions (Lab R8-4 / R8-5, 2026-12-30). The registry is
// generated from the TypeScript reference (ts/tools/suite-registry.ts --check gates it there); this test makes the
// Rust side gate it too: every suite id the crate accepts (found by asking the crate for every u16, not from a list
// written here) must be in the registry with role and "rust", every registry suite with "rust" must be known to the
// crate, and each policy name must list exactly the suites the crate's policy of that name allows.
use std::collections::BTreeSet;
use uvpq::{Error, Policy};

fn registry() -> serde_json::Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../SUITE_REGISTRY.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("SUITE_REGISTRY.json")).expect("valid JSON")
}

fn known(role: &str) -> BTreeSet<u16> {
    let all = Policy::all_suites();
    (0..=u16::MAX)
        .filter(|&id| {
            let r = match role {
                "kem" => all.require_kem(id).map(|_| ()),
                "sig" => all.require_sig(id).map(|_| ()),
                _ => all.require_aead(id).map(|_| ()),
            };
            !matches!(r, Err(Error::Suite(_)))
        })
        .collect()
}

fn policy(name: &str) -> Policy {
    match name {
        "default" => Policy::default(),
        "cat5" => Policy::cat5(),
        "cnsa2" => Policy::cnsa2(),
        "eu-strict" => Policy::eu_strict(),
        "all" => Policy::all_suites(),
        other => panic!("registry policy {other:?} has no Rust counterpart in this test"),
    }
}

const NAMES: [&str; 5] = ["default", "cat5", "cnsa2", "eu-strict", "all"];

#[test]
fn registry_matches_the_crate_in_both_directions() {
    let reg = registry();
    let suites = reg["suites"].as_array().expect("suites");
    for role in ["kem", "sig", "aead"] {
        let in_reg: BTreeSet<u16> = suites
            .iter()
            .filter(|s| s["role"] == role && s["implementations"].as_array().unwrap().iter().any(|i| i == "rust"))
            .map(|s| u16::from_str_radix(s["id"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap())
            .collect();
        assert_eq!(known(role), in_reg, "{role}: suites the crate accepts vs registry entries marked rust");
    }
    for s in suites {
        let id = u16::from_str_radix(s["id"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let role = s["role"].as_str().unwrap();
        let listed: BTreeSet<&str> = s["policies"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect();
        for p in &listed {
            assert!(NAMES.contains(p), "{}: unknown policy name {p}", s["id"]);
        }
        let allowed: BTreeSet<&str> = NAMES
            .into_iter()
            .filter(|n| {
                let p = policy(n);
                match role {
                    "kem" => p.kem.contains(&id),
                    "sig" => p.sig.contains(&id),
                    _ => p.aead.contains(&id),
                }
            })
            .collect();
        assert_eq!(allowed, listed, "{}: policies of the crate vs registry", s["id"]);
    }
}
