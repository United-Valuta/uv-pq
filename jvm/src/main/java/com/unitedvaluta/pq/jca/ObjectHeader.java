package com.unitedvaluta.pq.jca;

/** Checks of the 8-byte UV-PQ object header "UVPQ" | version 1 | kind | u16 suite (big-endian), SPEC.md section 4. */
final class ObjectHeader {
  private ObjectHeader() {}

  static final int KIND_SIG_PUBLIC = 0x03;
  static final int KIND_SIG_SECRET = 0x04;

  static boolean is(byte[] obj, int kind, int suite) {
    return obj != null && obj.length > 8 && obj[0] == 'U' && obj[1] == 'V' && obj[2] == 'P' && obj[3] == 'Q'
        && obj[4] == 1 && (obj[5] & 0xff) == kind && (((obj[6] & 0xff) << 8) | (obj[7] & 0xff)) == suite;
  }
}
