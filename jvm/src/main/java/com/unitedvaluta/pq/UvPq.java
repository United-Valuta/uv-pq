package com.unitedvaluta.pq;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.List;

/**
 * United Valuta PQ (UV-PQ v1) for Kotlin/Java (Android and JVM), over the Rust core.
 * Built on NIST FIPS 203/204/205, always hybrid with X25519/Ed25519. Not yet externally audited.
 *
 * <p>Load once: {@code System.loadLibrary("uvpq_ffi")} on Android (jniLibs), or
 * {@link #load(String)} with an absolute path on the JVM. Kotlin calls this class directly.
 * Keys are UV-PQ objects (SPEC.md §4); store secret objects only via protect*.
 */
public final class UvPq {
  /** X-Wing (ML-KEM-768 + X25519): the default KEM suite. */
  public static final int KEM_XWING = 0x0001;
  /** MLKEM1024-P384 (ML-KEM-1024 + P-384): long-lived data. */
  public static final int KEM_MLKEM1024_P384 = 0x0002;
  public static final int SIG_MLDSA65_ED25519 = 0x0101;
  public static final int SIG_MLDSA87_ED25519 = 0x0102;
  public static final int SIG_SLHDSA128S_ED25519 = 0x0103;

  private UvPq() {}

  public static void load(String absolutePath) {
    System.load(absolutePath);
  }

  /** {secretObject, publicObject} */
  public static byte[][] generateKemKey() {
    byte[] s = UvPqNative.kemGenerate();
    return new byte[][] {s, UvPqNative.publicKey(s)};
  }

  /** {secretObject, publicObject} for a KEM suite ({@link #KEM_XWING}, {@link #KEM_MLKEM1024_P384}). */
  public static byte[][] generateKemKey(int suite) {
    byte[] s = UvPqNative.kemGenerateSuite(suite);
    return new byte[][] {s, UvPqNative.publicKey(s)};
  }

  // ---- Raw KEM (protocol building block, e.g. a messaging handshake) ----
  // RAW keys, not UV-PQ objects: secret = 32-byte seed, public = raw encapsulation key
  // (X-Wing 1216 B, MLKEM1024-P384 1665 B). Wipe seeds and shared secrets after use.

  /** {seed(32), rawPublic} */
  public static byte[][] kemGenerateRaw(int suite) {
    byte[] both = UvPqNative.kemGenerateRaw(suite);
    byte[][] r = {java.util.Arrays.copyOfRange(both, 0, 32), java.util.Arrays.copyOfRange(both, 32, both.length)};
    java.util.Arrays.fill(both, (byte) 0);
    return r;
  }

  /** Deterministic raw public key from a 32-byte seed. */
  public static byte[] kemPublicFromSeed(int suite, byte[] seed) { return UvPqNative.kemPublicFromSeed(suite, seed); }

  /** {sharedSecret(32), ciphertext} */
  public static byte[][] kemEncapsulate(int suite, byte[] rawPublic) {
    byte[] both = UvPqNative.kemEncapsulate(suite, rawPublic);
    byte[][] r = {java.util.Arrays.copyOfRange(both, 0, 32), java.util.Arrays.copyOfRange(both, 32, both.length)};
    java.util.Arrays.fill(both, (byte) 0);
    return r;
  }

  /** 32-byte shared secret. Implicit rejection: a wrong ciphertext yields a pseudorandom secret, not an error. */
  public static byte[] kemDecapsulate(int suite, byte[] seed, byte[] ciphertext) { return UvPqNative.kemDecapsulate(suite, seed, ciphertext); }

  public static byte[][] generateSigKey(int suite) {
    byte[] s = UvPqNative.sigGenerate(suite);
    return new byte[][] {s, UvPqNative.publicKey(s)};
  }

  public static byte[] publicKey(byte[] secret) { return UvPqNative.publicKey(secret); }

  public static byte[] keyId(byte[] pub) { return UvPqNative.keyId(pub); }

  public static byte[] seal(byte[] plaintext, String context, List<byte[]> recipients, byte[] signerOrNull) {
    return UvPqNative.seal(plaintext, context, frame(recipients), signerOrNull);
  }

  public static final class Opened {
    public final byte[] plaintext;
    /** null for an unsigned envelope */
    public final byte[] signerKid;

    Opened(byte[] plaintext, byte[] signerKid) {
      this.plaintext = plaintext;
      this.signerKid = signerKid;
    }
  }

  public static Opened open(byte[] envelope, String context, List<byte[]> keys, List<byte[]> signers, boolean requireSignature) {
    return open(envelope, context, keys, signers, requireSignature, false);
  }

  /** allowV1: accept legacy v1 envelopes, which are not key-committing; refused (VERSION) unless true. */
  public static Opened open(byte[] envelope, String context, List<byte[]> keys, List<byte[]> signers, boolean requireSignature, boolean allowV1) {
    return open(envelope, context, keys, signers, requireSignature, allowV1, false);
  }

  /**
   * euStrict: open under the opt-in EU strict policy (UVPQ_OPEN_EU_STRICT); a suite it refuses (0x0103, 0x0003, 0x0105)
   * throws {@code UvPqException} POLICY. The default policy is unchanged.
   */
  public static Opened open(byte[] envelope, String context, List<byte[]> keys, List<byte[]> signers, boolean requireSignature, boolean allowV1, boolean euStrict) {
    byte[] framedKeys = frame(keys);
    try {
      byte[] r = UvPqNative.open(envelope, context, framedKeys, frame(signers), (requireSignature ? 1 : 0) | (allowV1 ? 4 : 0) | (euStrict ? 8 : 0));
      byte[] kid = Arrays.copyOfRange(r, 0, 16);
      byte[] pt = Arrays.copyOfRange(r, 16, r.length);
      Arrays.fill(r, (byte) 0);
      boolean unsigned = true;
      for (byte b : kid) unsigned &= b == 0;
      return new Opened(pt, unsigned ? null : kid);
    } finally {
      Arrays.fill(framedKeys, (byte) 0);
    }
  }

  public static byte[] rewrap(byte[] envelope, List<byte[]> keys, List<byte[]> add, List<byte[]> removeKids) {
    byte[] framedKeys = frame(keys);
    try {
      ByteArrayOutputStream rm = new ByteArrayOutputStream();
      for (byte[] k : removeKids) rm.writeBytes(k);
      return UvPqNative.rewrap(envelope, framedKeys, frame(add), rm.toByteArray());
    } finally {
      Arrays.fill(framedKeys, (byte) 0);
    }
  }

  public static byte[] sign(byte[] secret, String context, byte[] message) { return UvPqNative.sign(secret, context, message); }

  /** true only if BOTH the PQ and the Ed25519 signature verify; malformed input throws. */
  public static boolean verify(byte[] pub, String context, byte[] message, byte[] signature) {
    return UvPqNative.verify(pub, context, message, signature) == 1;
  }

  /** As {@link #verify}, under the opt-in EU strict policy: a suite it refuses (0x0103, 0x0105) throws POLICY. */
  public static boolean verifyEuStrict(byte[] pub, String context, byte[] message, byte[] signature) {
    return UvPqNative.verifyEuStrict(pub, context, message, signature) == 1;
  }

  /**
   * HSS/LMS signature verification (RFC 8554), for example firmware signatures. {@code pub} is the HSS public key
   * (u32 L || LMS public key). Supported: LM_SHA256_M32_H5 and H10 with every LM-OTS W; other types throw
   * {@code UvPqException} SUITE, malformed input throws DECODE. Needs a native library built with the Rust feature
   * {@code lms} (otherwise {@code UnsatisfiedLinkError}). Verification only: UV-PQ does not make LMS signatures.
   */
  public static boolean lmsVerifyHss(byte[] pub, byte[] message, byte[] signature) {
    return UvPqNative.lmsVerifyHss(pub, message, signature) == 1;
  }

  /**
   * One (context, message), many signers: one boolean per (public, signature) pair, in order. A malformed or
   * foreign signature is false; a reserved context or unequal array lengths throw. Quorum rules stay with the caller.
   */
  public static boolean[] verifyMany(String context, byte[] message, byte[][] publics, byte[][] signatures) {
    byte[] r = UvPqNative.verifyMany(context, message, frame(Arrays.asList(publics)), frame(Arrays.asList(signatures)));
    boolean[] ok = new boolean[r.length];
    for (int i = 0; i < r.length; i++) ok[i] = r[i] == 1;
    return ok;
  }

  public static byte[] protectWithKek(byte[] secret, byte[] kek32, String label) { return UvPqNative.protectKek(secret, kek32, label); }

  public static byte[] unprotectWithKek(byte[] blob, byte[] kek32) { return UvPqNative.unprotectKek(blob, kek32); }

  /** Argon2id; all zeros = library defaults (64 MiB, 3 passes, 1 lane). */
  public static byte[] protectWithPassphrase(byte[] secret, String passphrase, int memoryKiB, int passes, int parallelism, String label) {
    return UvPqNative.protectPassphrase(secret, passphrase, memoryKiB, passes, parallelism, label);
  }

  public static byte[] unprotectWithPassphrase(byte[] blob, String passphrase) { return UvPqNative.unprotectPassphrase(blob, passphrase); }

  /** Platform byte of a method-3 blob (SPEC §8). A claim recorded in the blob, not proof. */
  public static final int HW_ANDROID_STRONGBOX = 1;
  public static final int HW_ANDROID_TEE = 2;
  public static final int HW_APPLE_SECURE_ENCLAVE = 3;
  public static final int HW_SOFTWARE_TEST = 0xF0;

  /** SPEC §8 method 3: protect under a DEK wrapped by a hardware key (fails closed; self-checks the wrap). */
  public static byte[] protectWithHardware(byte[] secret, int platform, String alias, UvPqHwCallback cb, String label) {
    return UvPqNative.protectHw(secret, label, platform, alias, cb);
  }

  public static byte[] unprotectWithHardware(byte[] blob, int platform, String alias, UvPqHwCallback cb) {
    return UvPqNative.unprotectHw(blob, platform, alias, cb);
  }

  /** Framed list: repeated (u32 big-endian length || object). */
  static byte[] frame(List<byte[]> items) {
    ByteArrayOutputStream o = new ByteArrayOutputStream();
    for (byte[] i : items) {
      o.write(i.length >>> 24); o.write(i.length >>> 16); o.write(i.length >>> 8); o.write(i.length);
      o.writeBytes(i);
    }
    return o.toByteArray();
  }
}
