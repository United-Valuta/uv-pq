package com.unitedvaluta.pq.jca;

import java.security.Provider;

/**
 * JCA/JCE provider "UVPQ" over the UV-PQ Rust core (JNI). Load the native library first (UvPq.load or
 * System.loadLibrary), then {@code Security.addProvider(new UvPqProvider())} or pass the provider instance directly.
 *
 * <ul>
 *   <li>KeyPairGenerator, KeyFactory: X-Wing, MLKEM1024-P384, UVPQ-SIG-MLDSA65-ED25519, UVPQ-SIG-MLDSA87-ED25519,
 *       UVPQ-SIG-SLHDSA128S-ED25519</li>
 *   <li>KEM ({@code javax.crypto.KEM}, Java 21 and later): X-Wing, MLKEM1024-P384</li>
 *   <li>Signature: the three UVPQ-SIG suites (context required, see {@link UvPqContextSpec})</li>
 *   <li>KeyFactory, Signature: HSS/LMS (RFC 8554), verification only; needs the native feature "lms"</li>
 * </ul>
 *
 * Built on NIST FIPS 203/204/205 through the Rust core; not FIPS 140 validated, not yet externally audited. On Java 17
 * to 20 the KEM entries are registered but cannot be instantiated (the {@code KEM} API does not exist there).
 */
public final class UvPqProvider extends Provider {
  private static final long serialVersionUID = 1L;
  public static final String NAME = "UVPQ";
  private static final String P = "com.unitedvaluta.pq.jca.";

  public UvPqProvider() {
    super(NAME, "0.1.0-preview.10", "UV-PQ hybrid post-quantum KEMs and signatures (preview, not audited)");
    reg("X-Wing", "XWing", true);
    reg("MLKEM1024-P384", "MlKem1024P384", true);
    reg("UVPQ-SIG-MLDSA65-ED25519", "MlDsa65Ed25519", false);
    reg("UVPQ-SIG-MLDSA87-ED25519", "MlDsa87Ed25519", false);
    reg("UVPQ-SIG-SLHDSA128S-ED25519", "SlhDsa128sEd25519", false);
    put("KeyFactory.HSS/LMS", P + "UvPqHssLms$Factory");
    put("Signature.HSS/LMS", P + "UvPqHssLms$Verifier");
    put("Alg.Alias.KeyPairGenerator.OID.1.3.6.1.4.1.62253.25722", "X-Wing");
    put("Alg.Alias.KeyPairGenerator.1.3.6.1.4.1.62253.25722", "X-Wing");
    put("Alg.Alias.KeyFactory.OID.1.3.6.1.4.1.62253.25722", "X-Wing");
    put("Alg.Alias.KeyFactory.1.3.6.1.4.1.62253.25722", "X-Wing");
  }

  private void reg(String name, String cls, boolean kem) {
    put("KeyPairGenerator." + name, P + "UvPqKeyPairGenerator$" + cls);
    put("KeyFactory." + name, P + "UvPqKeyFactory$" + cls);
    if (kem) put("KEM." + name, P + "UvPqKem$" + cls);
    else put("Signature." + name, P + "UvPqSignature$" + cls);
  }
}
