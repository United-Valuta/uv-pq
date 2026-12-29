# Kani proofs of the Rust core (draft 2026-12-09, toward 0.1.0-preview.10)

Status: **written, not yet run**. The harnesses need Linux and the Kani verifier; they run in CI
(`publish/workflows/kani.yml`, copied to the public repo's `.github/workflows/`) after the next push. Until that
CI run is green, nothing below may be called proved.

CI state (public branch adoption-20261209 @ 84931b1, run of 2026-12-09): `chunk_nonce_injective`, `stream_framing`
and `stream_truncation_detected` reported VERIFICATION SUCCESSFUL; the runner was then killed during
`stream_extension_detected` (CaDiCaL on 25M variables / 111M clauses, exit 143), so it and the harnesses after it
did not run, and the job counts as failed. Fix attempt 1 (2026-12-11, `writer_plan` preallocates capacity):
the harness was stopped again on CI (run of 0d919e1). Fix 2 (2026-12-11, not yet run): the extension harness is
split into `stream_extension_detected_k0`..`k4` by plaintext-length range, covering the same lengths. That run (d0301b6) was also
killed, about a minute into `k0` (one record), so the cause is not the length range; not diagnosed. Since
2026-12-11 the extension harnesses run in a separate, non-blocking job (`kani-extension`): **the extension property
was not proved** by that route. Since 2026-12-11 it is proved compositionally (VERIFICATION SUCCESSFUL on CI, runs of 149667c and 5ae0ff4): `writer_last_is_final`
(the writer's last record, and only it, carries the final nonce) and `final_nonce_not_last_rejected` (the reader
rejects a final nonce at any non-last position, for up to 6 arbitrary records). Appending a record makes the old
final record non-last, so both together give the extension property. Both run in the main, blocking job.

Kani is a bounded model checker for Rust (CBMC underneath). A harness is a theorem about the real function for
**all** values of its symbolic inputs (within the stated bounds); a pass means no input violates an assertion and
no input causes a panic, overflow or out-of-bounds access in the code it reaches.

| Harness | File | Property | Bounds |
|---|---|---|---|
| `chunk_nonce_injective` | `envelope.rs` | the STREAM nonce is injective in (index, final); layout `0^7 ‖ u32 index ‖ final` | none (all u32 × bool) |
| `stream_framing`, `stream_truncation_detected`, `writer_last_is_final` + `final_nonce_not_last_rejected` (extension, compositional), `stream_reorder_detected` | `envelope.rs` | writer/reader agree: every written payload is accepted with its exact length; dropping trailing records, appending a record and swapping two records are all rejected (four harnesses since 2026-12-09: one combined harness ran out of memory on a CI runner) | plaintext length ≤ 4 × 64 KiB + 1, ideal AEAD |
| `kdf_labels_separated` | `envelope.rs` | the v1/v2 wrap, payload and commitment HKDF labels are pairwise distinct and prefix-free | none (constants) |
| `stanza_binding_injective` | `envelope.rs` | stanza AAD (core hash ‖ suite ‖ kid) and the key-wrap HKDF info are injective in their inputs | none (all 32+2+16-byte inputs) |
| `xwing_combine_preimage_matches_draft` | `kem.rs` | the X-Wing combiner input is exactly `ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ XWingLabel` (draft-11 §5.3), 134 bytes | none (all 32-byte inputs) |
| `xwing_length_checks_do_not_panic` | `kem.rs` | wrong ciphertext or peer lengths are errors, never panics | lengths ≤ 2048 / ≤ 64 |
| `reader_is_panic_free_and_bounded` | `encoding.rs` | the strict decoder never panics or reads past its input; consumption is accounted for exactly | inputs ≤ 12 bytes, 4 reads |
| `stream_header_short_prefix_rejected`, `envelope_header_short_prefix_rejected` | `envelope.rs` | written 2026-12-24. LAB VM run (Kani, 2026-12-24): `stream_header_short_prefix_rejected` passed; `envelope_header_short_prefix_rejected` ran out of memory at 32 GB (no result, no counterexample) and was rewritten with one symbolic prefix length (same coverage), **rerun pending**; rerun of the rewritten harness on a 32 GB LAB VM (2026-12-24/25) ended without a result: the VM shut itself down after about 3 h 20 min and no harness log was uploaded, so the cause (memory or otherwise) is unknown; **still no result**; P1 LAB VM run (64 GB, 2026-12-27) ran the original loop form (input = commit c6ae6382) and it ran out of memory again (CBMC, no counterexample); the harness now also targets `parse_head`, the first step of `parse` (fixed fields + context length; no SHA3 / UTF-8 code); that `parse` returns `parse_head`'s error is a structural step read from the code, not checked by Kani; P1b LAB VM run (Kani, 2026-12-28, input `envelope.rs` of commit 54d14fcc, sha256 65e43b69…): the `parse_head` form **VERIFICATION SUCCESSFUL** in 8 s, peak RSS 0.5 GB; CI run still pending for both: the real header decoders (`StreamIn::header` of `open_stream`, `parse` of `open`/`rewrap`) reject every input prefix shorter than the context-length byte and never panic; short input is DECODE "truncated" | every prefix of inputs ≤ 10 bytes |
| `stream_record_lookahead_detects_extension`, `payload_first_record_detects_extension` | `envelope.rs` | written 2026-12-24. LAB VM run (Kani, 2026-12-24): `payload_first_record_detects_extension` passed; `stream_record_lookahead_detects_extension` ran out of memory at 32 GB (no result, no counterexample) and was rewritten with two symbolic prefix lengths k <= l (every pair still covered, plus a non-vacuity `cover!`), **rerun pending**; rerun of the rewritten harness on a 32 GB LAB VM (2026-12-24/25) ended without a result: the VM shut itself down after about 3 h 20 min and no harness log was uploaded, so the cause (memory or otherwise) is unknown; **still no result** for the rewritten form; P1 LAB VM run (64 GB, 2026-12-27) ran the original all-prefix form (input = commit c6ae6382): **VERIFICATION SUCCESSFUL** in 60 min, peak RSS 54 GB; P1b LAB VM run (Kani, 2026-12-28, input `envelope.rs` of commit 54d14fcc): the rewritten two-length form **VERIFICATION SUCCESSFUL** in 29 min, peak RSS 41 GB; CI run still pending for both: the real record decoders (`StreamIn::record`, `first_record`) accept a record exactly when its declared length fits, mark it final exactly when no byte follows, and appending bytes turns a final record non-final (the decoder half of the extension property; the AEAD half is `chunk_nonce_injective` + ideal AEAD) | every prefix of inputs ≤ 10 bytes (≤ 6 ciphertext bytes) |

## What this does not prove
- **SHA3-256, HKDF, AES-GCM, ML-KEM, ML-DSA, SLH-DSA, X25519, Ed25519, P-384 themselves.** These are third-party
  implementations. Evidence for them: NIST ACVP and Wycheproof vectors, byte-for-byte differential tests against
  libcrux (whose ML-KEM/ML-DSA arithmetic is verified with hax/F*), the power-on KATs (`SELF_TESTS.md`).
- **Constant time.** Kani does not reason about timing. Evidence: the Valgrind taint check (`rust/ct-valgrind`),
  with the documented gap for ML-DSA/SLH-DSA signing.
- **The STREAM model's AEAD is ideal.** `stream_framing` proves the framing logic (nonces, final flag, record
  rule) using the real `chunk_nonce` and `record_ok`; that AES-GCM authenticates is assumed, as in the ProVerif
  model `formal/stream.pvl`.
- **Equivalence of the whole Rust core with SPEC.md.** hax/F*, Cryptol/SAW or Aeneas-style full functional
  proofs of the envelope, rewrap and rotation logic are not started.

## Run locally (Linux or macOS)
```
cargo install --locked kani-verifier && cargo kani setup
cd rust/uvpq && cargo kani --features acvp-wrapper --harness stream_framing
```
