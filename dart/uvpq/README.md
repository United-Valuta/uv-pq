# uvpq (Dart / Flutter)

United Valuta PQ (UV-PQ v1) for Dart and Flutter, over the Rust core's C ABI.
Built on NIST FIPS 203/204/205, always hybrid with X25519/Ed25519. **Not yet externally audited.**
Preview, Apache-2.0. Not on pub.dev yet (planned).

```dart
final uv = UvPq.load();                       // uvpq_ffi.dll / libuvpq_ffi.so / .dylib; iOS: static
final me = uv.generateKemKey();
final signer = uv.generateSigKey(SigSuite.mlDsa65Ed25519);
final env = uv.seal(bytes, 'uvchat/attachment', [me.public], signer: signer.secret);
final r = uv.open(env, 'uvchat/attachment', [me.secret], signers: [signer.public], requireSignature: true);
final stored = uv.protectWithKek(me.secret, kekFromSecureStorage);   // never store me.secret raw
```

Tests (Windows example):
```
cd ../../rust && cargo build --release -p uvpq-ffi
cd ../dart/uvpq && dart pub get && dart test
```
Result 2026-12-07: 5/5. The tests rebuild the TS-made vector keys, verify the TS signatures, open the TS envelopes,
then do seal/open/rewrap with all three signature suites (150 kB, SLH-DSA included), plus
KEK/passphrase-protected keys and the error codes (CONTEXT, NO_KEY, SIGNER_UNKNOWN, UNSIGNED, AUTH, POLICY).

Flutter packaging (not done yet): ship `uvpq_ffi` per ABI — Android `jniLibs/<abi>/libuvpq_ffi.so`
(build with the Android NDK targets), iOS static `libuvpq_ffi.a` (Xcode), desktop dynamic library.
