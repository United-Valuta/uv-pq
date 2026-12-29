package com.unitedvaluta.pq.jca;

import com.unitedvaluta.pq.UvPq;

/** The algorithms this provider offers, with their UV-PQ suite ids and key sizes. */
enum Alg {
  XWING("X-Wing", UvPq.KEM_XWING, true, 1216, 1120),
  MLKEM1024_P384("MLKEM1024-P384", UvPq.KEM_MLKEM1024_P384, true, 1665, 1665),
  SIG_MLDSA65_ED25519("UVPQ-SIG-MLDSA65-ED25519", UvPq.SIG_MLDSA65_ED25519, false, 0, 0),
  SIG_MLDSA87_ED25519("UVPQ-SIG-MLDSA87-ED25519", UvPq.SIG_MLDSA87_ED25519, false, 0, 0),
  SIG_SLHDSA128S_ED25519("UVPQ-SIG-SLHDSA128S-ED25519", UvPq.SIG_SLHDSA128S_ED25519, false, 0, 0);

  final String jcaName;
  final int suite;
  final boolean kem;
  /** KEM only: raw public key length and ciphertext length (SPEC.md section 4 and 5.1). */
  final int rawPublicBytes;
  final int ciphertextBytes;

  Alg(String jcaName, int suite, boolean kem, int rawPublicBytes, int ciphertextBytes) {
    this.jcaName = jcaName;
    this.suite = suite;
    this.kem = kem;
    this.rawPublicBytes = rawPublicBytes;
    this.ciphertextBytes = ciphertextBytes;
  }

  static final int KEM_SEED_BYTES = 32;
}
