package com.unitedvaluta.pq.jca;

import java.security.spec.EncodedKeySpec;

/**
 * Key material in the provider's own formats, for {@code KeyFactory}: "RAW" for MLKEM1024-P384 and X-Wing (raw
 * encapsulation key or 32-byte seed), "UV-PQ" for the signature suites (UV-PQ key objects). X-Wing also accepts
 * {@link java.security.spec.X509EncodedKeySpec} and {@link java.security.spec.PKCS8EncodedKeySpec}.
 */
public final class UvPqKeySpec extends EncodedKeySpec {
  private final String format;

  public UvPqKeySpec(byte[] encoded, String format) {
    super(encoded);
    if (!"RAW".equals(format) && !"UV-PQ".equals(format)) throw new IllegalArgumentException("format must be RAW or UV-PQ");
    this.format = format;
  }

  @Override
  public String getFormat() {
    return format;
  }
}
