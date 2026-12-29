# UV-PQ for banks and public-sector teams

Status 2026-12-29. UV-PQ is a **preview**. It is free (Apache-2.0 OR MIT), built on NIST FIPS 203/204/205 and
hybrid by default. It is **not externally audited** and **not a FIPS 140-3 validated module**. This page says what a
Java or .NET team can use today, what is missing, and how to start a migration. Nothing here is a compliance
statement for your organisation.

## 1. Java: JCA/JCE provider

`com.unitedvaluta.pq.jca.UvPqProvider` is a standard JCA/JCE provider over the UV-PQ Rust core (through JNI).

```java
import com.unitedvaluta.pq.UvPq;
import com.unitedvaluta.pq.jca.UvPqProvider;
import java.security.*;

UvPq.load("/opt/uvpq/libuvpq_ffi.so");          // absolute path to the native library, once per JVM
Security.addProvider(new UvPqProvider());

KeyPairGenerator g = KeyPairGenerator.getInstance("UVPQ-SIG-MLDSA87-ED25519", "UVPQ");
KeyPair kp = g.generateKeyPair();
Signature s = Signature.getInstance("UVPQ-SIG-MLDSA87-ED25519", "UVPQ");
s.setParameter(new com.unitedvaluta.pq.jca.UvPqContextSpec("payments/instruction-v1")); // required, no default
```

| Service | Algorithms |
|---|---|
| `KeyPairGenerator`, `KeyFactory` | `X-Wing`, `MLKEM1024-P384`, `UVPQ-SIG-MLDSA65-ED25519`, `UVPQ-SIG-MLDSA87-ED25519`, `UVPQ-SIG-SLHDSA128S-ED25519` |
| `KEM` (`javax.crypto.KEM`, Java 21+) | `X-Wing`, `MLKEM1024-P384` |
| `Signature` | the three `UVPQ-SIG-*` suites (a context must be set) |
| `KeyFactory`, `Signature` | `HSS/LMS` (RFC 8554), verification only; native library built with `--features jni,lms` |

Details, key encodings and limits: [jvm/README.md](../jvm/README.md).

What is tested: on Windows x86_64 with JDK 21 (Temurin) the provider test program (`UvPqProviderTest`) passed
locally on 2026-12-27 (102 checks). The plain Java API test runs in public CI on Linux; the provider test is added to
public CI with this release and runs there from the next CI run on.
**Not tested yet:** JBoss EAP / WildFly modules, Spring Boot applications, application servers in general, Android,
JDK 8-16, and use inside TLS libraries. Registering the provider in an application server is ordinary JCA
(`Security.addProvider` at start-up, or the server's provider configuration); we have not run it there ourselves.

The jar builds for Java 17 with a Java 21 part for `KEM` (multi-release). **There is no Maven Central package yet**
(see section 6). Until then, build the jar from `jvm/` (`mvn -B package`) and the native library from `rust/`.

## 2. .NET

A C# binding over the C ABI (P/Invoke, `netstandard2.0` and `net8.0`) exists in the source tree of the maintainers
and passed its tests on Windows, Linux and macOS in the maintainers' CI on 2026-12-25 (an earlier commit). **It is not published yet**: not in this
repository and not on NuGet. Until it is, .NET code can call the C ABI ([rust/uvpq-ffi/include/uvpq.h](../rust/uvpq-ffi/include/uvpq.h))
with P/Invoke; we have not published a tested example of that.

## 3. Keys: KMS, HSM and PKCS #11

| What | State |
|---|---|
| Cloud KMS (AWS KMS, Google Cloud KMS, Azure Key Vault / Managed HSM, Vault / OpenBao transit) | TypeScript adapters that wrap a UV-PQ secret key with an AES-256 key held in your KMS. Tested against in-process doubles only, no real KMS contacted. See [KMS_INTEGRATION.md](../KMS_INTEGRATION.md). |
| Java / Rust / C ABI with a KMS | the key-wrapping primitive exists; no ready KMS adapters yet. |
| HSM | UV-PQ does **not** run inside an HSM and does not use ML-KEM or ML-DSA inside one. With a KMS adapter, the HSM holds only the wrapping key; the UV-PQ key is in your process memory while it is used. |
| PKCS #11 | `rust/uvpq-pkcs11` is a **software token, not an HSM**: keys live in process memory as session objects. Preview. |
| OpenSSL | `rust/uvpq-ossl-provider` is an OpenSSL 3 provider. Preview, not a FIPS module. |

## 4. FIPS 140-3 and certification

UV-PQ is **not FIPS 140-3 validated** and has no module in the CMVP process. The underlying algorithms are the
NIST standards (FIPS 203, 204, 205) through OpenSSL 3.5 and the Rust crates listed in [PROVENANCE.md](../PROVENANCE.md).
If you need a validated module, use one: the comparison in [docs/PEER_COMPARISON.md](PEER_COMPARISON.md) lists which
libraries have ML-KEM and ML-DSA inside a validated boundary. For the EU direction (hybrid, category 5), see
[docs/EU_PROFILE.md](EU_PROFILE.md). What is formally verified, model verified or tested: [docs/STATUS.md](STATUS.md).

## 5. Migration, step by step

1. **Inventory.** Find where your code uses RSA, ECDH, ECDSA and classical TLS groups. `ts/tools/cbom.ts` writes a
   CycloneDX cryptographic bill of materials from source (static and heuristic: it can miss uses and report false
   positives).
2. **Data that must stay secret for years first.** Encrypt new archives and backups with a hybrid KEM
   (`MLKEM1024-P384` or `X-Wing`), so data recorded today cannot be decrypted later with a quantum computer.
3. **TLS.** Turn on hybrid key exchange (`X25519MLKEM768`) at your edge and between services; see
   [TLS_INTEGRATION.md](../TLS_INTEGRATION.md). Check it with `tools/tls-survey/survey.py`, which reports the
   negotiated group per host.
4. **Signatures with a long life** (archives, software releases, instructions): hybrid ML-DSA-87 + Ed25519, or
   SLH-DSA for roots. Keep the classical signature next to it while relying parties still need it.
5. **Agility.** Pin suite ids, keep a revocation path for a suite, and rehearse a switch:
   [CRYPTO_AGILITY_RUNBOOK.md](../CRYPTO_AGILITY_RUNBOOK.md) and [SUITE_REGISTRY.json](../SUITE_REGISTRY.json).
6. **Before production**: your own review, an end-to-end test against your own KMS, and your own assessment of
   whether a preview library fits your risk rules. The order of work in more detail: [ADOPTION_GUIDE.md](../ADOPTION_GUIDE.md).

## 6. Not available yet

- No Maven Central and no NuGet package. Ready-built native libraries per platform will be attached to GitHub
  releases once the release workflow has run.
- No external audit, no FIPS validation, no certification of any kind.
- No support contract or response-time commitment.

## 7. Contact

Questions about using UV-PQ: open an issue in this repository. Security reports: security@unitedvaluta.com, as in
[SECURITY.md](../SECURITY.md).
