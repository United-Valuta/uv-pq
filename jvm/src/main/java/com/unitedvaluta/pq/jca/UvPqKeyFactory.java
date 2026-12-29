package com.unitedvaluta.pq.jca;

import com.unitedvaluta.pq.UvPq;
import com.unitedvaluta.pq.UvPqException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactorySpi;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * Imports and exports keys. Every import is checked: exact lengths and DER for X-Wing; for MLKEM1024-P384 and
 * X-Wing raw public keys the core must accept the key (a trial encapsulation); for signature suites the object
 * header must name this suite, and a secret key must yield a public key in the core (which re-derives it from the
 * seed). Foreign or malformed keys are refused with {@code InvalidKeySpecException}.
 */
public abstract class UvPqKeyFactory extends KeyFactorySpi {
  private final Alg alg;

  UvPqKeyFactory(Alg alg) {
    this.alg = alg;
  }

  @Override
  protected PublicKey engineGeneratePublic(KeySpec spec) throws InvalidKeySpecException {
    byte[] m = null;
    if (spec instanceof X509EncodedKeySpec && alg == Alg.XWING) {
      m = XWingDer.parseSpki(((X509EncodedKeySpec) spec).getEncoded());
    } else if (spec instanceof UvPqKeySpec && formatFits(((UvPqKeySpec) spec).getFormat())) {
      m = ((UvPqKeySpec) spec).getEncoded();
    } else {
      throw new InvalidKeySpecException("unsupported key spec for " + alg.jcaName);
    }
    if (m == null) throw new InvalidKeySpecException("not an " + alg.jcaName + " public key");
    if (alg.kem) {
      if (m.length != alg.rawPublicBytes) throw new InvalidKeySpecException("wrong " + alg.jcaName + " public key length");
      try {
        byte[][] t = UvPq.kemEncapsulate(alg.suite, m); // the core checks the key (ML-KEM modulus check, curve point)
        Arrays.fill(t[0], (byte) 0);
      } catch (UvPqException e) {
        throw new InvalidKeySpecException("public key refused by the core: " + e.code);
      }
    } else if (!ObjectHeader.is(m, ObjectHeader.KIND_SIG_PUBLIC, alg.suite)) {
      throw new InvalidKeySpecException("not a " + alg.jcaName + " public key object");
    } else {
      try {
        UvPq.keyId(m); // the core decodes the whole object
      } catch (UvPqException e) {
        throw new InvalidKeySpecException("public key refused by the core: " + e.code);
      }
    }
    return new UvPqPublicKey(alg, m);
  }

  @Override
  protected PrivateKey engineGeneratePrivate(KeySpec spec) throws InvalidKeySpecException {
    byte[] m = null;
    if (spec instanceof PKCS8EncodedKeySpec && alg == Alg.XWING) {
      byte[] der = ((PKCS8EncodedKeySpec) spec).getEncoded();
      m = XWingDer.parsePkcs8(der);
      Arrays.fill(der, (byte) 0);
    } else if (spec instanceof UvPqKeySpec && formatFits(((UvPqKeySpec) spec).getFormat())) {
      m = ((UvPqKeySpec) spec).getEncoded();
    } else {
      throw new InvalidKeySpecException("unsupported key spec for " + alg.jcaName);
    }
    if (m == null) throw new InvalidKeySpecException("not an " + alg.jcaName + " private key");
    try {
      if (alg.kem) {
        if (m.length != Alg.KEM_SEED_BYTES) throw new InvalidKeySpecException("wrong " + alg.jcaName + " seed length");
      } else {
        if (!ObjectHeader.is(m, ObjectHeader.KIND_SIG_SECRET, alg.suite)) throw new InvalidKeySpecException("not a " + alg.jcaName + " secret key object");
        try {
          UvPq.publicKey(m); // re-derives from the seed; SLH-DSA: re-checks PK.root (SPEC.md section 4)
        } catch (UvPqException e) {
          throw new InvalidKeySpecException("secret key refused by the core: " + e.code);
        }
      }
      return new UvPqPrivateKey(alg, m);
    } finally {
      Arrays.fill(m, (byte) 0);
    }
  }

  @Override
  @SuppressWarnings("unchecked")
  protected <T extends KeySpec> T engineGetKeySpec(Key key, Class<T> type) throws InvalidKeySpecException {
    if (key instanceof UvPqPublicKey && ((UvPqPublicKey) key).alg == alg) {
      UvPqPublicKey k = (UvPqPublicKey) key;
      if (type.isAssignableFrom(X509EncodedKeySpec.class) && alg == Alg.XWING) return (T) new X509EncodedKeySpec(k.getEncoded());
      if (type.isAssignableFrom(UvPqKeySpec.class)) return (T) new UvPqKeySpec(k.material(), alg.kem ? "RAW" : "UV-PQ");
    } else if (key instanceof UvPqPrivateKey && ((UvPqPrivateKey) key).alg == alg) {
      UvPqPrivateKey k = (UvPqPrivateKey) key;
      if (type.isAssignableFrom(PKCS8EncodedKeySpec.class) && alg == Alg.XWING) return (T) new PKCS8EncodedKeySpec(k.getEncoded());
      if (type.isAssignableFrom(UvPqKeySpec.class)) return (T) new UvPqKeySpec(k.material(), alg.kem ? "RAW" : "UV-PQ");
    }
    throw new InvalidKeySpecException("cannot export this key as " + type.getSimpleName() + " from " + alg.jcaName);
  }

  @Override
  protected Key engineTranslateKey(Key key) throws InvalidKeyException {
    if (key instanceof UvPqPublicKey && ((UvPqPublicKey) key).alg == alg) return key;
    if (key instanceof UvPqPrivateKey && ((UvPqPrivateKey) key).alg == alg) return key;
    throw new InvalidKeyException("not a " + alg.jcaName + " key from this provider");
  }

  private boolean formatFits(String f) {
    return alg.kem ? "RAW".equals(f) : "UV-PQ".equals(f);
  }

  public static final class XWing extends UvPqKeyFactory { public XWing() { super(Alg.XWING); } }
  public static final class MlKem1024P384 extends UvPqKeyFactory { public MlKem1024P384() { super(Alg.MLKEM1024_P384); } }
  public static final class MlDsa65Ed25519 extends UvPqKeyFactory { public MlDsa65Ed25519() { super(Alg.SIG_MLDSA65_ED25519); } }
  public static final class MlDsa87Ed25519 extends UvPqKeyFactory { public MlDsa87Ed25519() { super(Alg.SIG_MLDSA87_ED25519); } }
  public static final class SlhDsa128sEd25519 extends UvPqKeyFactory { public SlhDsa128sEd25519() { super(Alg.SIG_SLHDSA128S_ED25519); } }
}
