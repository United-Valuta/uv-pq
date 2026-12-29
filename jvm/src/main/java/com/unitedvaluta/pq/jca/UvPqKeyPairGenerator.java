package com.unitedvaluta.pq.jca;

import com.unitedvaluta.pq.UvPq;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidParameterException;
import java.security.KeyPair;
import java.security.KeyPairGeneratorSpi;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;

/**
 * Key generation in the Rust core. The randomness comes from the operating system inside the core: a
 * {@code SecureRandom} passed to {@code initialize} is NOT used (so a seeded test RNG does not make keys
 * reproducible). Each algorithm has one parameter set, so {@code initialize} takes no key size and no parameters.
 */
public abstract class UvPqKeyPairGenerator extends KeyPairGeneratorSpi {
  private final Alg alg;

  UvPqKeyPairGenerator(Alg alg) {
    this.alg = alg;
  }

  @Override
  public void initialize(int keysize, SecureRandom random) {
    throw new InvalidParameterException(alg.jcaName + " has a single parameter set; do not pass a key size");
  }

  @Override
  public void initialize(AlgorithmParameterSpec params, SecureRandom random) throws InvalidAlgorithmParameterException {
    if (params != null) throw new InvalidAlgorithmParameterException(alg.jcaName + " takes no parameters");
  }

  @Override
  public KeyPair generateKeyPair() {
    if (alg.kem) {
      byte[][] k = UvPq.kemGenerateRaw(alg.suite);
      try {
        return new KeyPair(new UvPqPublicKey(alg, k[1]), new UvPqPrivateKey(alg, k[0]));
      } finally {
        Arrays.fill(k[0], (byte) 0);
      }
    }
    byte[][] k = UvPq.generateSigKey(alg.suite);
    try {
      return new KeyPair(new UvPqPublicKey(alg, k[1]), new UvPqPrivateKey(alg, k[0]));
    } finally {
      Arrays.fill(k[0], (byte) 0);
    }
  }

  public static final class XWing extends UvPqKeyPairGenerator { public XWing() { super(Alg.XWING); } }
  public static final class MlKem1024P384 extends UvPqKeyPairGenerator { public MlKem1024P384() { super(Alg.MLKEM1024_P384); } }
  public static final class MlDsa65Ed25519 extends UvPqKeyPairGenerator { public MlDsa65Ed25519() { super(Alg.SIG_MLDSA65_ED25519); } }
  public static final class MlDsa87Ed25519 extends UvPqKeyPairGenerator { public MlDsa87Ed25519() { super(Alg.SIG_MLDSA87_ED25519); } }
  public static final class SlhDsa128sEd25519 extends UvPqKeyPairGenerator { public SlhDsa128sEd25519() { super(Alg.SIG_SLHDSA128S_ED25519); } }
}
