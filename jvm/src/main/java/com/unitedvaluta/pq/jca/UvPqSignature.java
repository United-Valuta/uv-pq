package com.unitedvaluta.pq.jca;

import com.unitedvaluta.pq.UvPq;
import com.unitedvaluta.pq.UvPqException;
import java.io.ByteArrayOutputStream;
import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;

/**
 * UV-PQ hybrid signatures (PQ + Ed25519; valid only if both verify), over the whole message: the core signs the
 * message itself, so {@code update} buffers it in memory. A {@link UvPqContextSpec} must be set before sign or
 * verify. The signature is the UV-PQ detached signature object (SPEC.md section 5.2). These are UV-PQ suites, not the
 * IETF composite signatures, and they carry no X.509 OID.
 */
public abstract class UvPqSignature extends SignatureSpi {
  private final Alg alg;
  private final ByteArrayOutputStream buf = new ByteArrayOutputStream();
  private String context;
  private UvPqPrivateKey signKey;
  private UvPqPublicKey verifyKey;

  UvPqSignature(Alg alg) {
    this.alg = alg;
  }

  @Override
  protected void engineInitSign(PrivateKey key) throws InvalidKeyException {
    if (!(key instanceof UvPqPrivateKey) || ((UvPqPrivateKey) key).alg != alg) throw new InvalidKeyException("need a " + alg.jcaName + " private key from this provider");
    if (key.isDestroyed()) throw new InvalidKeyException("key destroyed");
    signKey = (UvPqPrivateKey) key;
    verifyKey = null;
    buf.reset();
  }

  @Override
  protected void engineInitVerify(PublicKey key) throws InvalidKeyException {
    if (!(key instanceof UvPqPublicKey) || ((UvPqPublicKey) key).alg != alg) throw new InvalidKeyException("need a " + alg.jcaName + " public key from this provider");
    verifyKey = (UvPqPublicKey) key;
    signKey = null;
    buf.reset();
  }

  @Override
  protected void engineSetParameter(AlgorithmParameterSpec params) throws InvalidAlgorithmParameterException {
    if (!(params instanceof UvPqContextSpec)) throw new InvalidAlgorithmParameterException("expected UvPqContextSpec");
    context = ((UvPqContextSpec) params).getContext();
  }

  @Override
  protected AlgorithmParameters engineGetParameters() {
    return null;
  }

  @Override
  protected void engineUpdate(byte b) {
    buf.write(b);
  }

  @Override
  protected void engineUpdate(byte[] b, int off, int len) {
    buf.write(b, off, len);
  }

  @Override
  protected byte[] engineSign() throws SignatureException {
    if (signKey == null) throw new SignatureException("not initialised for signing");
    if (context == null) throw new SignatureException("set a UvPqContextSpec first");
    byte[] msg = buf.toByteArray();
    buf.reset();
    byte[] sk = null;
    try {
      sk = signKey.material();
      return UvPq.sign(sk, context, msg);
    } catch (UvPqException | IllegalStateException e) {
      throw new SignatureException("sign failed: " + e.getMessage());
    } finally {
      if (sk != null) Arrays.fill(sk, (byte) 0);
    }
  }

  @Override
  protected boolean engineVerify(byte[] sig) throws SignatureException {
    if (verifyKey == null) throw new SignatureException("not initialised for verification");
    if (context == null) throw new SignatureException("set a UvPqContextSpec first");
    byte[] msg = buf.toByteArray();
    buf.reset();
    try {
      return UvPq.verify(verifyKey.material(), context, msg, sig);
    } catch (UvPqException e) {
      // BAD_SIGNATURE and a wrong context or suite are "does not verify"; anything else is malformed input.
      if ("BAD_SIGNATURE".equals(e.code) || "CONTEXT".equals(e.code) || "SUITE".equals(e.code)) return false;
      throw new SignatureException("malformed signature: " + e.code);
    }
  }

  @Override
  @Deprecated
  protected void engineSetParameter(String param, Object value) {
    throw new UnsupportedOperationException("use setParameter(UvPqContextSpec)");
  }

  @Override
  @Deprecated
  protected Object engineGetParameter(String param) {
    throw new UnsupportedOperationException();
  }

  public static final class MlDsa65Ed25519 extends UvPqSignature { public MlDsa65Ed25519() { super(Alg.SIG_MLDSA65_ED25519); } }
  public static final class MlDsa87Ed25519 extends UvPqSignature { public MlDsa87Ed25519() { super(Alg.SIG_MLDSA87_ED25519); } }
  public static final class SlhDsa128sEd25519 extends UvPqSignature { public SlhDsa128sEd25519() { super(Alg.SIG_SLHDSA128S_ED25519); } }
}
