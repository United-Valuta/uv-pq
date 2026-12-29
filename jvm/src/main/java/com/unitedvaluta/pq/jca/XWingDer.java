package com.unitedvaluta.pq.jca;

import java.util.Arrays;

/**
 * X.509 SubjectPublicKeyInfo and PKCS#8 OneAsymmetricKey for X-Wing, exactly as draft-connolly-cfrg-xwing-kem-11
 * section 5.8: algorithm id-XWing 1.3.6.1.4.1.62253.25722 with absent parameters; the public key BIT STRING holds the
 * 1216-byte encapsulation key; the privateKey OCTET STRING holds the 32-byte seed. Parsing is strict: only the one DER
 * encoding is accepted, compared byte for byte.
 */
final class XWingDer {
  private XWingDer() {}

  // OID 1.3.6.1.4.1.62253.25722
  private static final byte[] ALG_ID = {
    0x30, 0x0d, 0x06, 0x0b, 0x2b, 0x06, 0x01, 0x04, 0x01, (byte) 0x83, (byte) 0xe6, 0x2d, (byte) 0x81, (byte) 0xc8, 0x7a};

  // SEQUENCE(1236) { AlgId, BIT STRING(1217) { 0 unused bits, pk } }
  private static final byte[] SPKI_PREFIX = concat(new byte[] {0x30, (byte) 0x82, 0x04, (byte) 0xd4}, ALG_ID,
      new byte[] {0x03, (byte) 0x82, 0x04, (byte) 0xc1, 0x00});

  // SEQUENCE(52) { INTEGER 0, AlgId, OCTET STRING(32) seed }
  private static final byte[] PKCS8_PREFIX = concat(new byte[] {0x30, 0x34, 0x02, 0x01, 0x00}, ALG_ID,
      new byte[] {0x04, 0x20});

  static byte[] spki(byte[] rawPublic) {
    return concat(SPKI_PREFIX, rawPublic);
  }

  static byte[] pkcs8(byte[] seed) {
    return concat(PKCS8_PREFIX, seed);
  }

  /** The raw 1216-byte key, or null if the input is not exactly an X-Wing SubjectPublicKeyInfo. */
  static byte[] parseSpki(byte[] der) {
    return strip(der, SPKI_PREFIX, Alg.XWING.rawPublicBytes);
  }

  /** The 32-byte seed, or null if the input is not exactly an X-Wing OneAsymmetricKey (version 0, no attributes). */
  static byte[] parsePkcs8(byte[] der) {
    return strip(der, PKCS8_PREFIX, Alg.KEM_SEED_BYTES);
  }

  private static byte[] strip(byte[] der, byte[] prefix, int bodyLen) {
    if (der == null || der.length != prefix.length + bodyLen) return null;
    if (!Arrays.equals(der, 0, prefix.length, prefix, 0, prefix.length)) return null;
    return Arrays.copyOfRange(der, prefix.length, der.length);
  }

  static byte[] concat(byte[]... parts) {
    int n = 0;
    for (byte[] p : parts) n += p.length;
    byte[] out = new byte[n];
    int o = 0;
    for (byte[] p : parts) {
      System.arraycopy(p, 0, out, o, p.length);
      o += p.length;
    }
    return out;
  }
}
