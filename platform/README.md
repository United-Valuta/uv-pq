# Hardware-backed protection of UV-PQ long-lived secrets (SPEC §8 method 3)

Status 2026-12-09: **core SOURCE_READY + CI-tested with a software double; platform code SOURCE_READY;
device proof DEVICE_VERIFY_REQUIRED; C-ABI/JNI/Swift callback bridge not yet written.**
Not certified, not externally audited.

## Why a wrap and not "PQ keys in hardware"
No StrongBox, TEE Keystore or Secure Enclave available to apps today offers ML-KEM or ML-DSA. The hybrid
secret key therefore cannot live in hardware. Method 3 keeps it encrypted at rest under a 32-byte DEK, and
only the DEK is wrapped by a non-exportable hardware key. An attacker with a copy of the app's files (backup,
forensic image, malware without code execution on an unlocked device) gets nothing usable off the device.

## Construction
```
blob = header(0x40, 0x0201) | 3 | platform | short(alias) | bytes(wrappedDEK) | short(label) | nonce | bytes(AEAD(K, nonce, aad, sk))
wrappedDEK = HW-Wrap(DEK, aad = "UVPQ-v1-HWWRAP\0" || header..alias)
K = HKDF-SHA-512(DEK, "", "UVPQ-v1-PROTECT-HW\0", 32)
```
* Android: AES-256-GCM key in StrongBox (platform 1); TEE (platform 2) only if the caller explicitly
  allows it, and the real level is read back from `KeyInfo.securityLevel`. A software-backed key is refused.
  `setUnlockedDeviceRequired(true)`; optional biometric/device-credential gating.
* Apple: Secure Enclave P-256 key, ECIES cofactor X9.63-SHA256 AES-GCM. ECIES takes no AAD, so the wrap
  encrypts SHA-256(aad) || DEK and the unwrap checks the prefix. `WhenUnlockedThisDeviceOnly`, optional
  user presence.

## Fail-closed rules (tested in `rust/uvpq/tests/hardware.rs`; platform code in `android/` and `apple/` here)
| Case | Result |
|---|---|
| hardware refuses (locked, auth missing, key invalidated) | error `KEY`, no fallback |
| other alias or platform byte | error before any hardware call |
| same alias, new hardware key (reinstall, device reset) | error, the wrap does not open |
| method-3 blob with KEK/passphrase protector, or the reverse | error |
| wrap that the hardware cannot undo | refused at protect time (self-check) |
| any single bit flip or truncation of the blob | error |

## Consequences the product must handle (Founder/product decisions, not made here)
* A device reset or key invalidation makes method-3 blobs permanently unreadable. Recovery must therefore
  come from a separate path (wallet recovery, escrowed method-1/2 copy). Which path is a product decision.
* The platform byte is a claim. Proof that a key is hardware-backed is Android key attestation / Apple
  App Attest, verified server-side where it matters. Not implemented here.

## Not yet done
1. FFI bridge: C ABI done (`uvpq_protect_hw` / `uvpq_unprotect_hw` with `uvpq_hw_callbacks`, tested in
   `rust/uvpq-ffi/tests/ext.rs`); JNI and Swift glue on top of it not yet written.
2. Device runs on a StrongBox phone, a TEE-only phone and an iPhone; until then: DEVICE_VERIFY_REQUIRED.
3. TypeScript reference: done, with `vectors/uvpq-hwwrap-vectors.json` opened by Rust in CI.
