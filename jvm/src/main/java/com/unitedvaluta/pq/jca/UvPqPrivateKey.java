package com.unitedvaluta.pq.jca;

import java.security.PrivateKey;
import java.util.Arrays;

/**
 * A UV-PQ secret key in memory. Encodings: X-Wing "PKCS#8" (OneAsymmetricKey, id-XWing, 32-byte seed);
 * MLKEM1024-P384 "RAW" (32-byte seed); signature suites "UV-PQ" (the UV-PQ secret key object, SPEC.md section 4).
 * Call {@link #destroy()} when done: it overwrites the key bytes held by this object (copies already handed out, and
 * copies made by the JVM, are not covered). Store keys only protected (UvPq.protectWith*), never as plain encodings.
 * Not Serializable in practice: serialization is refused so a key cannot leave the process by accident.
 */
public final class UvPqPrivateKey implements PrivateKey {
  private static final long serialVersionUID = 1L;
  final Alg alg;
  private final byte[] material; // 32-byte KEM seed, or the UV-PQ secret key object
  private volatile boolean destroyed;

  UvPqPrivateKey(Alg alg, byte[] material) {
    this.alg = alg;
    this.material = material.clone();
  }

  /** A copy of the raw material; the caller wipes it. */
  byte[] material() {
    if (destroyed) throw new IllegalStateException("key destroyed");
    return material.clone();
  }

  @Override
  public String getAlgorithm() {
    return alg.jcaName;
  }

  @Override
  public String getFormat() {
    if (alg == Alg.XWING) return "PKCS#8";
    return alg.kem ? "RAW" : "UV-PQ";
  }

  @Override
  public byte[] getEncoded() {
    byte[] m = material();
    if (alg != Alg.XWING) return m;
    byte[] der = XWingDer.pkcs8(m);
    Arrays.fill(m, (byte) 0);
    return der;
  }

  @Override
  public void destroy() {
    Arrays.fill(material, (byte) 0);
    destroyed = true;
  }

  @Override
  public boolean isDestroyed() {
    return destroyed;
  }

  private void writeObject(java.io.ObjectOutputStream out) throws java.io.NotSerializableException {
    throw new java.io.NotSerializableException("UV-PQ private keys are not serializable; use UvPq.protectWith*");
  }
}
