package com.unitedvaluta.pq.jca;

import com.unitedvaluta.pq.UvPq;
import com.unitedvaluta.pq.UvPqException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import java.util.Objects;
import javax.crypto.DecapsulateException;
import javax.crypto.KEM;
import javax.crypto.KEMSpi;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/**
 * {@code javax.crypto.KEM} (Java 21+) for X-Wing and MLKEM1024-P384. Shared secret 32 bytes. Randomness comes from
 * the operating system inside the core: a passed {@code SecureRandom} is NOT used. Decapsulation uses implicit
 * rejection: a wrong ciphertext of the right length yields a pseudorandom secret, not an error (FIPS 203); a
 * ciphertext of the wrong length is refused with {@code DecapsulateException}.
 */
public abstract class UvPqKem implements KEMSpi {
  private final Alg alg;

  UvPqKem(Alg alg) {
    this.alg = alg;
  }

  @Override
  public EncapsulatorSpi engineNewEncapsulator(PublicKey key, AlgorithmParameterSpec spec, SecureRandom random)
      throws InvalidAlgorithmParameterException, InvalidKeyException {
    if (spec != null) throw new InvalidAlgorithmParameterException(alg.jcaName + " takes no parameters");
    if (!(key instanceof UvPqPublicKey) || ((UvPqPublicKey) key).alg != alg) throw new InvalidKeyException("need a " + alg.jcaName + " public key from this provider");
    byte[] pk = ((UvPqPublicKey) key).material();
    return new EncapsulatorSpi() {
      @Override
      public KEM.Encapsulated engineEncapsulate(int from, int to, String algorithm) {
        Objects.checkFromToIndex(from, to, 32);
        Objects.requireNonNull(algorithm, "algorithm");
        byte[][] r = UvPq.kemEncapsulate(alg.suite, pk);
        try {
          SecretKey k = new SecretKeySpec(r[0], from, to - from, algorithm);
          return new KEM.Encapsulated(k, r[1], null);
        } finally {
          Arrays.fill(r[0], (byte) 0);
        }
      }

      @Override
      public int engineSecretSize() {
        return 32;
      }

      @Override
      public int engineEncapsulationSize() {
        return alg.ciphertextBytes;
      }
    };
  }

  @Override
  public DecapsulatorSpi engineNewDecapsulator(PrivateKey key, AlgorithmParameterSpec spec)
      throws InvalidAlgorithmParameterException, InvalidKeyException {
    if (spec != null) throw new InvalidAlgorithmParameterException(alg.jcaName + " takes no parameters");
    if (!(key instanceof UvPqPrivateKey) || ((UvPqPrivateKey) key).alg != alg) throw new InvalidKeyException("need a " + alg.jcaName + " private key from this provider");
    if (key.isDestroyed()) throw new InvalidKeyException("key destroyed");
    UvPqPrivateKey sk = (UvPqPrivateKey) key;
    return new DecapsulatorSpi() {
      @Override
      public SecretKey engineDecapsulate(byte[] ct, int from, int to, String algorithm) throws DecapsulateException {
        Objects.checkFromToIndex(from, to, 32);
        Objects.requireNonNull(algorithm, "algorithm");
        if (ct == null || ct.length != alg.ciphertextBytes) throw new DecapsulateException("wrong ciphertext length");
        byte[] seed = null;
        byte[] ss = null;
        try {
          seed = sk.material();
          ss = UvPq.kemDecapsulate(alg.suite, seed, ct);
          return new SecretKeySpec(ss, from, to - from, algorithm);
        } catch (UvPqException | IllegalStateException e) {
          throw new DecapsulateException("decapsulation refused: " + e.getMessage());
        } finally {
          if (seed != null) Arrays.fill(seed, (byte) 0);
          if (ss != null) Arrays.fill(ss, (byte) 0);
        }
      }

      @Override
      public int engineSecretSize() {
        return 32;
      }

      @Override
      public int engineEncapsulationSize() {
        return alg.ciphertextBytes;
      }
    };
  }

  public static final class XWing extends UvPqKem { public XWing() { super(Alg.XWING); } }
  public static final class MlKem1024P384 extends UvPqKem { public MlKem1024P384() { super(Alg.MLKEM1024_P384); } }
}
