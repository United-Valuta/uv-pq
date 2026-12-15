# OSS-Fuzz application (prepared, not submitted)

`projects/uv-pq/` holds the three files that go into a PR at github.com/google/oss-fuzz under `projects/uv-pq/`. The
Founder submits that PR from their own GitHub account. Before submitting, `primary_contact` in project.yaml must be filled in
with a Google-account e-mail address that receives the bug reports.

The same build runs today, with no acceptance needed, through ClusterFuzzLite (`.clusterfuzzlite/`, workflow `cflite`).
A green `cflite` run is the evidence that `build.sh` works, because the OSS-Fuzz helper (`infra/helper.py build_fuzzers` /
`check_build`) needs Docker and the base-builder-rust image. That did not fit the local machine or the Acer
(2026-12-15: about 1.5 GB RAM free on each, and the Acer disk 93 % full).

## PR text

**Title:** Add uv-pq: hybrid post-quantum library on NIST FIPS 203/204/205 (Rust, cargo-fuzz)

UV-PQ is an Apache-2.0 library from United Valuta. It hybridises ML-KEM / ML-DSA / SLH-DSA with X25519, P-384 and
Ed25519. It defines no new primitive. The ML-KEM and ML-DSA backends are libcrux (hax/F*-verified parts), and the
object formats, envelopes and key protection are its own.

What is fuzzed (12 cargo-fuzz targets, ASan + libFuzzer, seed corpora generated from the shared test vectors):
- parsers and decoders: public/secret key objects, signature objects, release statements, rotation statements,
  provenance records;
- opening: envelope and streaming open, including the hybrid KEM combiners and AEAD;
- decapsulation and verification: raw KEM decapsulation (incl. FrodoKEM hybrid), signature verification;
- differential: RustCrypto vs libcrux for ML-KEM-768/1024 and ML-DSA-65/87 (a mismatch is a crash).

Existing assurance, all public in the repo: ACVP and Wycheproof vectors; ProVerif, CryptoVerif and Kani models in
CI; constant-time memcheck runs; reproducible builds; and the same fuzz targets on ClusterFuzzLite.

The project is a preview (0.1.0-preview.10), not yet externally audited, and not yet published to package registries.
Users: UV's own products (messaging, authentication, release signing) are integrating it. There is no large external
user base yet.

## Honest assessment (2026-12-15)
OSS-Fuzz accepts projects with "a significant user base and/or [that are] critical to the global IT infrastructure".
UV-PQ is a preview with 0 GitHub stars and no registry release, so it **probably does not qualify now**. Reassess after
the first published release and external adoption. Until then ClusterFuzzLite gives the same fuzzers, engine and
sanitizer for free in GitHub Actions, with no acceptance needed.
