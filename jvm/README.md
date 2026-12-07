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
Result 2026-12-07 on JDK 21: 37 checks passed. That includes a TS-made vector envelope, all three signature suites, rewrap,
KEK/passphrase-protected keys and the error codes.

Errors arrive as `UvPqException` with `code` equal to the TS/Rust/Dart codes.
Android arm64 `libuvpq_ffi.so` is built with NDK 27 (see `rust/README.md`). The Rust core ran on a Galaxy A54
(Android 17) as a native test program. Loading the `.so` through JNI inside an APK has not been tested yet.
