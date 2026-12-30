# UnitedValuta.Pq (.NET)

.NET binding for **UV-PQ**: hybrid post-quantum encryption and signatures built on NIST FIPS 203 (ML-KEM),
FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), always combined with X25519, P-384 or Ed25519.

It calls the UV-PQ C ABI through P/Invoke (`netstandard2.0` for .NET Framework 4.8, and `net8.0`; no NuGet
dependencies): build `uvpq-ffi` from the Rust core and
set `UVPQ_LIB` to the library path, or put `uvpq_ffi.dll` / `libuvpq_ffi.so` where the runtime finds it.

```csharp
using UnitedValuta.Pq;

var kem = UvPq.GenerateKemKey(KemSuite.MlKem1024P384);
var signer = UvPq.GenerateSigKey(SigSuite.MlDsa65Ed25519);
var env = UvPq.Seal("invoice 2026-001"u8.ToArray(), "acme/invoices", new[] { kem.Public }, signer.Secret);
var opened = UvPq.Open(env, "acme/invoices", new[] { kem.Secret }, new[] { signer.Public }, requireSignature: true);
```

Errors are `UvPqException` with the same `Code` strings as the other bindings (`NO_KEY`, `POLICY`, ...).
Secret keys come back as managed `byte[]` copies; `KeyPair` is `IDisposable` and `Dispose()` overwrites the secret
with zeros (or call `UvPq.Wipe`). Store secret keys only protected (`ProtectWithKek`, `ProtectWithPassphrase`).
On .NET Framework set `UVPQ_LIB` (Windows) or place `uvpq_ffi.dll` next to the application.

Tests (`dotnet/UvPq.Tests`, the same vectors and checks as the Python, Go and Swift bindings):

```
cargo build --release -p uvpq-ffi            # in rust/
UVPQ_LIB=rust/target/release/libuvpq_ffi.so dotnet run --project dotnet/UvPq.Tests -f net8.0
# Windows, .NET Framework 4.8: set UVPQ_LIB to uvpq_ffi.dll and use -f net48
```

**Preview, not externally audited, not certified.** Not published to NuGet. Licence: Apache-2.0 OR MIT.
Project: https://github.com/United-Valuta/uv-pq · Security reports: security@unitedvaluta.com
