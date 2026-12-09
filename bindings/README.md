# UV-PQ language bindings

All bindings call the same Rust core through one C ABI (`rust/uvpq-ffi/include/uvpq.h`), so every language gets
the same power-on self-tests, policies and error codes. No binding contains its own primitives.

| Language | Where | How | Tests | Status (2026-12-09) |
|---|---|---|---|---|
| TypeScript | `ts/` | reference (OpenSSL 3.5) + WASM | `ts/test/` | runs locally and in CI |
| Rust | `rust/uvpq` | core | `cargo test` | CI |
| C | `rust/uvpq-ffi` | C ABI | `rust/uvpq-ffi/tests` | CI |
| Dart / Flutter | `dart/uvpq` | `dart:ffi` | `dart/uvpq/test` | CI |
| JVM / Android | `jvm/` | JNA | `jvm/src/test` | CI |
| Python | `python/uvpq` | `ctypes`, standard library only | `python/tests` | written 2026-12-09; library tests not yet run (no compiled library on the dev machine), run in `bindings.yml` |
| Go | `go/uvpq` | cgo | `go/uvpq/uvpq_test.go` | written 2026-12-09; not yet compiled or run, runs in `bindings.yml` |
| Swift | `swift/` | SwiftPM, C module `CUvPq` | `swift/Tests` | written 2026-12-09; not yet compiled or run; `bindings.yml` runs it on Linux; Apple devices need an XCFramework build on a Mac |

The Python, Go and Swift tests use the same vectors as the Dart and JVM bindings:
`vectors/uvpq-v1-vectors.json` (made by the TS reference), `vectors/xwing-draft11-vector1.json` and
`vectors/hpke-pq-05-kem-vectors.json`, plus the same behavioural checks (NO_KEY, SIGNER_UNKNOWN, tamper, rewrap,
implicit rejection, CNSA 2.0 policy refusal of hybrids and the default policy's refusal of pure signatures).

`swift/Sources/CUvPq/include/uvpq.h` is a copy of the C header; CI fails if the two differ.

Run locally once a library is built (`cargo build --release -p uvpq-ffi`):

```
UVPQ_LIB=rust/target/release/libuvpq_ffi.so python3 -I -m unittest discover -s python/tests
cd go && CGO_CFLAGS=-I../rust/uvpq-ffi/include CGO_LDFLAGS="-L../rust/target/release -luvpq_ffi" go test ./...
cd swift && swift test -Xlinker -L../rust/target/release -Xlinker -luvpq_ffi
```

Nothing is published to PyPI, a Go proxy or a Swift registry.
