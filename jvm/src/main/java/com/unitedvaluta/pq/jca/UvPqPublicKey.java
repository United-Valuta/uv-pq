package com.unitedvaluta.pq.jca;

import java.security.PublicKey;
import java.util.Arrays;

/**
 * A UV-PQ public key. Encodings: X-Wing "X.509" (SubjectPublicKeyInfo, id-XWing); MLKEM1024-P384 "RAW" (the
 * 1665-byte encapsulation key; no OID is assigned here); signature suites "UV-PQ" (the UV-PQ public key object,
 * SPEC.md section 4).
 */
public final class UvPqPublicKey implements PublicKey {
  private static final long serialVersionUID = 1L;
  final Alg alg;
  private final byte[] material; // raw KEM key, or the UV-PQ public key object

  UvPqPublicKey(Alg alg, byte[] material) {
    this.alg = alg;
    this.material = material.clone();
  }

  byte[] material() {
    return material.clone();
  }

  @Override
  public String getAlgorithm() {
    return alg.jcaName;
  }

  @Override
  public String getFormat() {
    if (alg == Alg.XWING) return "X.509";
    return alg.kem ? "RAW" : "UV-PQ";
  }

  @Override
  public byte[] getEncoded() {
    return alg == Alg.XWING ? XWingDer.spki(material) : material.clone();
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof UvPqPublicKey && ((UvPqPublicKey) o).alg == alg && Arrays.equals(((UvPqPublicKey) o).material, material);
  }

  @Override
  public int hashCode() {
    return 31 * alg.hashCode() + Arrays.hashCode(material);
  }
}
