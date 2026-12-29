package com.unitedvaluta.pq;

/** Raw JNI surface of uvpq-ffi (feature "jni"). Use {@link UvPq} instead. */
final class UvPqNative {
  private UvPqNative() {}

  static native byte[] kemGenerate();
  static native byte[] kemGenerateSuite(int suite);
  static native byte[] sigGenerate(int suite);
  /** seed(32) || raw public key */
  static native byte[] kemGenerateRaw(int suite);
  static native byte[] kemPublicFromSeed(int suite, byte[] seed);
  /** sharedSecret(32) || ciphertext */
  static native byte[] kemEncapsulate(int suite, byte[] rawPublic);
  static native byte[] kemDecapsulate(int suite, byte[] seed, byte[] ciphertext);
  static native byte[] publicKey(byte[] secret);
  static native byte[] keyId(byte[] pub);
  static native byte[] seal(byte[] plaintext, String context, byte[] recipientsFramed, byte[] signerOrNull);
  /** signerKid(16, zeros if unsigned) || plaintext */
  static native byte[] open(byte[] envelope, String context, byte[] keysFramed, byte[] signersFramed, int flags);
  static native byte[] rewrap(byte[] envelope, byte[] keysFramed, byte[] addFramed, byte[] removeKids);
  static native byte[] sign(byte[] secret, String context, byte[] message);
  static native int verify(byte[] pub, String context, byte[] message, byte[] signature);
  static native int verifyEuStrict(byte[] pub, String context, byte[] message, byte[] signature);
  /** Only in native builds with the Rust feature "lms"; otherwise UnsatisfiedLinkError. */
  static native int lmsVerifyHss(byte[] pub, byte[] message, byte[] signature);
  static native byte[] protectKek(byte[] secret, byte[] kek32, String label);
  static native byte[] unprotectKek(byte[] blob, byte[] kek32);
  static native byte[] protectPassphrase(byte[] secret, String passphrase, int memoryKiB, int passes, int parallelism, String label);
  static native byte[] unprotectPassphrase(byte[] blob, String passphrase);
  static native byte[] protectHw(byte[] secret, String label, int platform, String alias, UvPqHwCallback cb);
  static native byte[] unprotectHw(byte[] blob, int platform, String alias, UvPqHwCallback cb);
  static native byte[] verifyMany(String context, byte[] message, byte[] framedPublics, byte[] framedSignatures);
}
