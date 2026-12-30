# UV-PQ language bindings

All bindings call the same Rust core through one C ABI (`rust/uvpq-ffi/include/uvpq.h`), so every language gets
the same power-on self-tests, policies and error codes. No binding contains its own primitives.

| Language | Where | How | Tests | Status (2026-12-09) |
|---|---|---|---|---|
| TypeScript | `ts/` | reference (OpenSSL 3.5) + WASM | `ts/test/` | runs locally and in CI |
| Rust | `rust/uvpq` | core | `cargo test` | CI |
| C | `rust/uvpq-ffi` | C ABI | `rust/uvpq-ffi/tests` | CI |
| Dart / Flutter | `dart/uvpq` | `dart:ffi` | `dart/uvpq/test` | CI; 2026-12-28: 9/9 locally on Windows (Dart 3.8.1), including the opt-in EU strict policy (`verifyEuStrict`, `open(..., euStrict: true)`) |
| JVM / Android | `jvm/` | JNA | `jvm/src/test` | CI; 2026-12-28: `UvPqTest` 76/76 locally on Windows (JDK 21, `uvpq_ffi.dll` with `--features jni`), including the opt-in EU strict policy (`verifyEuStrict`, `open(..., euStrict)`) |
| Python | `python/uvpq` | `ctypes`, standard library only | `python/tests` | written 2026-12-09; 2026-12-27: 8/8 pass locally on Windows (Python 3.12, `uvpq_ffi.dll` built with Rust 1.101 GNU) |
| Go | `go/uvpq` | cgo | `go/uvpq/uvpq_test.go` | written 2026-12-09; not yet compiled or run, runs in `bindings.yml` |
| Swift | `swift/` | SwiftPM, C module `CUvPq` | `swift/Tests` | written 2026-12-09; not yet compiled or run; `bindings.yml` runs it on Linux; Apple devices need an XCFramework build on a Mac |
| .NET (C#) | `dotnet/UvPq` | P/Invoke, `netstandard2.0` (.NET Framework 4.8) + `net8.0`, no NuGet dependencies | `dotnet/UvPq.Tests` | written 2026-12-24; all 8 checks pass in private CI (ubuntu, .NET 8, run 51673661868); 2026-12-27 locally on Windows: 9/9 pass on .NET 8.0.34 and 9/9 on .NET Framework 4.8 (`netstandard2.0` build); 2026-12-30 on Linux (ubuntu 24.04, .NET 8.0.34): 9/9 pass; public CI job `dotnet` in `bindings.yml` (ubuntu, windows incl. .NET Framework 4.8, macOS). Preview, not published to NuGet |
| PHP | `php/src` | `ext/ffi`, no Composer packages | `php/tests/run.php` | written 2026-12-24; 2026-12-27: 8/8 pass locally on Windows (PHP 8.4 NTS, ext/ffi enabled); CI not yet run |
| Ruby | `ruby/lib` | `fiddle` (standard library) | `ruby/test` (minitest) | written 2026-12-24; 8 tests / 106 assertions pass in private CI (ubuntu, run 51673661868) and locally on Windows (Ruby 3.4, 2026-12-27) |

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

Nothing is published to PyPI, a Go proxy, a Swift registry, NuGet, Packagist or RubyGems.
