# UV-PQ Rust core

Status: **built and tested locally (2026-12-07); not published, not externally audited.**
Built on NIST FIPS 203/204/205 via RustCrypto, always hybrid with X25519, P-384 or Ed25519.
No primitive is implemented here: the crate does protocol, encoding and key management only.

## What is in `uvpq/`
| Module | SPEC | Content |
|---|---|---|
| `encoding` | §2 | strict big-endian Writer/Reader, 64 MiB field ceiling |
| `suites` | §3 | suite ids, `Policy` allow-list (unknown → `SUITE`, not allowed → `POLICY`) |
| `primitives` | — | thin wrappers: SHA3-256, SHA-512, SHAKE256, HKDF-SHA-512, AES-256-GCM, CSPRNG |
| `kem` | §5.1.1 | X-Wing (draft-11) + UV low-order X25519 refusal |
| `mlkem1024_p384` | §5.1.2 | MLKEM1024-P384 (concrete-hybrid-kems-04, CG framework), P-384 via RustCrypto `p384` |
| `kem_suite` | §3 | KEM suite id -> implementation dispatch |
| `sig` | §5.2 | ML-DSA-65/87 or SLH-DSA-128s **and** Ed25519 (both must verify) |
| `objects` | §4 | headers, key ids, key objects, detached signatures |
| `envelope` | §6 | multi-recipient seal/open, 64 KiB STREAM, optional hidden signature, rewrap |
| `keys` | §7–8 | protected secret keys (KEK or Argon2id), rotation statements, keyring |

`#![forbid(unsafe_code)]`; every secret sits in `Zeroizing`. Error codes equal the TS
reference (`Error::code()`).

## Tests
```
cargo test --release --workspace   # tests/vectors.rs + tests/fuzz.rs
```
- `xwing_draft11_vector`: IETF keygen, deterministic encaps (eseed) and decaps match byte for byte.
- `mlkem1024_p384_draft04_vectors`: all 10 Appendix B.3 vectors: keygen, deterministic encaps
  (randomness = m || P-384 seed) and decaps byte for byte. `mlkem1024_p384_roundtrip_and_rejections`,
  `profiles_and_suite_0002_objects`: off-curve/non-uncompressed points rejected, profiles, policy refusal.
- `liboqs_crosscheck`: all 20 liboqs 0.16.0 cases (ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA).
- `uvpq_v1_signatures` / `uvpq_v1_envelopes`: every vector made by the TS reference decodes,
  verifies and opens. Wrong context, a tampered byte and rewrap (payload untouched, old key refused) are also checked.
- `sig_suites_roundtrip_and_negatives`: each suite; a flipped byte in the PQ part or in the
  Ed25519 part each makes verification fail.

Interop with the TS reference, both ways (throwaway keys; delete the JSON afterwards):
```
cargo run --release --example interop -- produce rs.json
node ../ts/tools/interop.ts consume rs.json
node ../ts/tools/interop.ts produce ts.json
cargo run --release --example interop -- consume ts.json
```
Result 2026-12-07: 12/12 objects each way (5 envelopes incl. a 150 kB SLH-signed one and a
rewrapped one, 3 signatures, KEK- and Argon2id-protected keys, KEM and signing-key rotation with PoP).

## Fuzzing and timing
```
UVPQ_FUZZ_ITERS=20000 UVPQ_FUZZ_SEED=1 cargo test --release --test fuzz -- --nocapture
cargo run --release --example ct_check -- 3000
```
- `tests/fuzz.rs`: mutation fuzzer over envelopes, signatures, protected keys, rotations and
  key decoders (cargo-fuzz needs a C++ compiler this laptop lacks). Properties: no panic; a mutated signature,
  rotation or protected key is never accepted; a mutated envelope fails, or yields exactly the
  original plaintext. The second case is only possible inside the *other* recipient's stanza, which SPEC §6 documents.
  2026-12-07: 3 seeds × 20,000 rounds, 0 failures.
- `examples/ct_check.rs`: dudect-style Welch t-test (indicative, not a proof). 2026-12-07:
  decaps valid vs invalid t=0.04, two valid ciphertexts t=0.00, GCM tag first vs last byte t=2.75,
  hybrid verify PQ-broken vs Ed-broken t=0.80; all well under the |t|>10 alarm.

## `uvpq-ffi` — C ABI and JNI
- `include/uvpq.h`: generate, public_key, key_id, seal, open, rewrap, sign, verify,
  protect/unprotect (KEK, passphrase). Outputs are freed (and zeroized) with `uvpq_buf_free`;
  panics never cross the boundary; lists are u32-framed.
- `--features jni`: `Java_com_unitedvaluta_pq_UvPqNative_*` for `uv-pq/jvm` (Kotlin/Java).
- Consumers: `uv-pq/dart/uvpq` (5/5 tests) and `uv-pq/jvm` (37/37 checks), both opening TS-made vectors.

## Build notes (this laptop)
- Cargo workspace at `rust/` (members `uvpq`, `uvpq-ffi`); one shared `target/`.
- Toolchain `stable-x86_64-pc-windows-gnu`, not on PATH: `export PATH="$HOME/.cargo/bin:$PATH"`.
- `.cargo/config.toml` selects getrandom's `windows_legacy` backend for this GNU target only
  (no MinGW assembler for raw-dylib); see `PROVENANCE.md`.
- Remove `target/` after use (C: is nearly full).

## Android (arm64) — built and run on a device
```
rustup target add aarch64-linux-android
NDKB=$LOCALAPPDATA/Android/Sdk/ndk/27.0.12077973/toolchains/llvm/prebuilt/windows-x86_64/bin
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$NDKB/aarch64-linux-android24-clang.cmd AR_aarch64_linux_android=$NDKB/llvm-ar.exe
# Google Play requires 16 KB page alignment for 64-bit native libraries; NDK 27 links at 4 KB by default.
# (Same for x86_64-linux-android: CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS.)
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
cargo build --release --target aarch64-linux-android -p uvpq-ffi --features jni   # libuvpq_ffi.so (1.2 MB)
cargo build --release --target aarch64-linux-android -p uvpq --example interop --example ct_check
```
2026-12-07 on a Samsung Galaxy A54 (SM-A546B, Android 17), with the binaries run from `/data/local/tmp` over adb
(no app installed, the folder removed afterwards):
- the phone opened/verified all 12 objects the laptop made with TypeScript;
- the laptop (TS) opened/verified all 12 objects the phone made;
- timing check on the phone: t = 0.27 / 1.16 / -3.98 / 0.25, no alarm.

Check the alignment with `llvm-readelf -l libuvpq_ffi.so`: every `LOAD` segment must show `Align 0x4000`. (Reported by
the app lane, 2026-12-30: a build without the flag was 4 KB aligned; the same source rebuilt with it exported the same
symbols and passed the native tests.)

Not yet tested here: `libuvpq_ffi.so` loaded through JNI inside a real APK (and through Flutter's FFI
inside the UV app). That needs an app build; product repos are out of scope here.

Also built: `armv7-linux-androideabi` (855 kB; interop 12/12 both ways on the same A54) and
`x86_64-linux-android` (1.2 MB; for emulators, not run). Same env vars with
`armv7a-linux-androideabi24-clang.cmd` / `x86_64-linux-android24-clang.cmd`.

## WebAssembly
`cargo build --release --target wasm32-unknown-unknown -p uvpq-ffi` → `uvpq_ffi.wasm` (603 kB). Its only
import is `env.uvpq_host_random` (getrandom `custom` backend, `src/wasm.rs`). Loader and tests: `../wasm/`.

## Next (not built yet)
- iOS static library + Swift wrapper over `uvpq.h` (needs Xcode/macOS).
- cargo-fuzz (libFuzzer) on a machine with a C++ toolchain; `aws-lc-rs` backend (UV Browser ships it).
