# UV-PQ for Kotlin / Java (Android, JVM)

`com.unitedvaluta.pq.UvPq` over the Rust core (`uvpq-ffi`, feature `jni`).
Built on NIST FIPS 203/204/205, always hybrid with X25519/Ed25519. **Not yet externally audited.**

Kotlin uses the Java class directly:
```kotlin
System.loadLibrary("uvpq_ffi")                       // Android: jniLibs/<abi>/libuvpq_ffi.so
val (sec, pub) = UvPq.generateKemKey()
val env = UvPq.seal(bytes, "uv-mail/body", listOf(pub), null)
val opened = UvPq.open(env, "uv-mail/body", listOf(sec), emptyList(), false)
val stored = UvPq.protectWithKek(sec, kekFromAndroidKeystore, "device")
```
(The Kotlin snippet is illustrative; no Kotlin compiler is installed here. The Java API it calls is tested.)

Test with a plain JDK (no Gradle/JUnit):
```
cd ../rust && cargo build --release -p uvpq-ffi --features jni
cd ../jvm
javac -d out src/main/java/com/unitedvaluta/pq/*.java src/test/java/com/unitedvaluta/pq/*.java
java -cp out com.unitedvaluta.pq.UvPqTest <abs path>/uvpq_ffi.dll ../vectors/uvpq-v1-vectors.json
```
Result 2026-12-07 on JDK 21: 37 checks passed. Again 2026-12-27 on Windows x86_64, Temurin 21.0.13.1, `uvpq_ffi.dll` built with `--features jni`: 71 checks passed
(the test has grown since). That includes a TS-made vector envelope, all three signature suites, rewrap,
KEK/passphrase-protected keys and the error codes.

## JCA/JCE provider (`com.unitedvaluta.pq.jca`, 2026-12-27, preview)

`Security.addProvider(new UvPqProvider())` (after loading the native library) gives standard Java APIs:

| Service | Algorithms |
|---|---|
| `KeyPairGenerator`, `KeyFactory` | `X-Wing`, `MLKEM1024-P384`, `UVPQ-SIG-MLDSA65-ED25519`, `UVPQ-SIG-MLDSA87-ED25519`, `UVPQ-SIG-SLHDSA128S-ED25519` |
| `KEM` (`javax.crypto.KEM`, Java 21+) | `X-Wing`, `MLKEM1024-P384` |
| `Signature` | the three `UVPQ-SIG-*` suites; a `UvPqContextSpec` must be set (no default context) |
| `KeyFactory`, `Signature` | `HSS/LMS` (RFC 8554), verification only, raw 60-byte HSS public keys; LM_SHA256_M32_H5/H10. Needs the native library built with `--features jni,lms` |

Key encodings: X-Wing public keys are X.509 SubjectPublicKeyInfo and private keys PKCS#8, with id-XWing
1.3.6.1.4.1.62253.25722 exactly as draft-connolly-cfrg-xwing-kem-11 section 5.8 (strict, byte-for-byte parsing).
MLKEM1024-P384 uses `RAW` keys and the signature suites use UV-PQ key objects (`UvPqKeySpec`): no OID is assigned
to them here, and the signature suites are UV-PQ's own hybrid construction, not the IETF composite signatures.
Every imported key is checked by the core. Randomness always comes from the operating system inside the core: a
`SecureRandom` passed to the JCA calls is not used. `UvPqPrivateKey.destroy()` wipes the key bytes it holds;
private keys refuse Java serialization.

The `KEM` class is in `src/main/java21` (multi-release jar); the rest builds for Java 17. Test with JDK 21:
```
javac -d out $(find src/main/java src/main/java21 src/test/java -name "*.java")
java -cp out com.unitedvaluta.pq.jca.UvPqProviderTest <abs path>/uvpq_ffi.dll
```
Result 2026-12-27 on Windows x86_64, Temurin 21.0.13.1: 102 checks passed (sign/verify both ways against the plain
API, wrong context/message/signature, foreign and corrupted keys, KEM round trips and sub-keys, implicit rejection,
X-Wing DER round trip and refusal of changed headers). Maven multi-release build (2026-12-27, Apache Maven 3.9.16, JDK 21): `mvn -B package` succeeds; the jar
has Java 17 classes (class file 61) plus `META-INF/versions/21` with the KEM classes (65) and `Multi-Release: true`;
all three test programs above pass against the built jar (surefire finds no JUnit tests, they are plain `main`s). Not tested yet: Android, JDK 8-16, and use inside TLS libraries.

`HssLmsTest` (2026-12-27, same setup, DLL built with `--features jni,lms`): 20 checks passed against RFC 8554
Appendix F, and on both test cases the JDK's own SUN `HSS/LMS` verifier gave the same results (valid and flipped).
```
java -cp out com.unitedvaluta.pq.jca.HssLmsTest <abs path>/uvpq_ffi.dll ../vectors/rfc8554-appendix-f.json
```

Errors arrive as `UvPqException` with `code` equal to the TS/Rust/Dart codes.
Android arm64 `libuvpq_ffi.so` is built with NDK 27 (see `rust/README.md`). The Rust core ran on a Galaxy A54
(Android 17) as a native test program. Loading the `.so` through JNI inside an APK has not been tested yet.
