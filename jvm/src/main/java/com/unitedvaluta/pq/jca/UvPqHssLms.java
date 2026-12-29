package com.unitedvaluta.pq.jca;

import com.unitedvaluta.pq.UvPq;
import com.unitedvaluta.pq.UvPqException;
import java.io.ByteArrayOutputStream;
import java.security.AlgorithmParameters;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactorySpi;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.util.Arrays;

/**
 * "HSS/LMS" (RFC 8554), verification only, for firmware and software-update signatures. Keys come in as
 * {@code UvPqKeySpec(hssPublicKey, "RAW")} (u32 L || LMS public key); no X.509 encoding is offered here. Supported:
 * LM_SHA256_M32_H5 and H10 with every LM-OTS W; other types are refused at verification with
 * {@code SignatureException}. Needs a native library built with the Rust feature {@code lms}. Signing is refused:
 * LMS is stateful and UV-PQ has no state management for it.
 */
public final class UvPqHssLms {
  private UvPqHssLms() {}

  /** An HSS public key (raw RFC 8554 encoding). */
  public static final class HssPublicKey implements PublicKey {
    private static final long serialVersionUID = 1L;
    private final byte[] raw;

    HssPublicKey(byte[] raw) {
      this.raw = raw.clone();
    }

    byte[] raw() {
      return raw.clone();
    }

    @Override public String getAlgorithm() { return "HSS/LMS"; }
    @Override public String getFormat() { return "RAW"; }
    @Override public byte[] getEncoded() { return raw.clone(); }
    @Override public boolean equals(Object o) { return o instanceof HssPublicKey && Arrays.equals(((HssPublicKey) o).raw, raw); }
    @Override public int hashCode() { return Arrays.hashCode(raw); }
  }

  public static final class Factory extends KeyFactorySpi {
    @Override
    protected PublicKey engineGeneratePublic(KeySpec spec) throws InvalidKeySpecException {
      if (!(spec instanceof UvPqKeySpec) || !"RAW".equals(((UvPqKeySpec) spec).getFormat())) throw new InvalidKeySpecException("HSS/LMS takes UvPqKeySpec(key, \"RAW\")");
      byte[] k = ((UvPqKeySpec) spec).getEncoded();
      // u32 L (1..8) || u32 LMS type || u32 LM-OTS type || I (16) || T[1] (32): exactly 60 bytes for n = 32.
      if (k.length != 60) throw new InvalidKeySpecException("HSS public key must be 60 bytes");
      int levels = ((k[0] & 0xff) << 24) | ((k[1] & 0xff) << 16) | ((k[2] & 0xff) << 8) | (k[3] & 0xff);
      if (levels < 1 || levels > 8) throw new InvalidKeySpecException("HSS levels must be 1..8");
      return new HssPublicKey(k);
    }

    @Override
    protected PrivateKey engineGeneratePrivate(KeySpec spec) throws InvalidKeySpecException {
      throw new InvalidKeySpecException("HSS/LMS is verification only");
    }

    @Override
    @SuppressWarnings("unchecked")
    protected <T extends KeySpec> T engineGetKeySpec(Key key, Class<T> type) throws InvalidKeySpecException {
      if (key instanceof HssPublicKey && type.isAssignableFrom(UvPqKeySpec.class)) return (T) new UvPqKeySpec(((HssPublicKey) key).raw(), "RAW");
      throw new InvalidKeySpecException("cannot export this key as " + type.getSimpleName());
    }

    @Override
    protected Key engineTranslateKey(Key key) throws InvalidKeyException {
      if (key instanceof HssPublicKey) return key;
      throw new InvalidKeyException("not an HSS/LMS key from this provider");
    }
  }

  public static final class Verifier extends SignatureSpi {
    private final ByteArrayOutputStream buf = new ByteArrayOutputStream();
    private HssPublicKey key;

    @Override
    protected void engineInitVerify(PublicKey k) throws InvalidKeyException {
      if (!(k instanceof HssPublicKey)) throw new InvalidKeyException("need an HSS/LMS public key from this provider");
      key = (HssPublicKey) k;
      buf.reset();
    }

    @Override
    protected void engineInitSign(PrivateKey k) throws InvalidKeyException {
      throw new InvalidKeyException("HSS/LMS is verification only");
    }

    @Override protected void engineUpdate(byte b) { buf.write(b); }
    @Override protected void engineUpdate(byte[] b, int off, int len) { buf.write(b, off, len); }

    @Override
    protected byte[] engineSign() throws SignatureException {
      throw new SignatureException("HSS/LMS is verification only");
    }

    @Override
    protected boolean engineVerify(byte[] sig) throws SignatureException {
      if (key == null) throw new SignatureException("not initialised for verification");
      byte[] msg = buf.toByteArray();
      buf.reset();
      try {
        return UvPq.lmsVerifyHss(key.raw(), msg, sig);
      } catch (UvPqException e) {
        throw new SignatureException(("SUITE".equals(e.code) ? "unsupported LMS/LM-OTS type" : "malformed HSS signature") + " (" + e.code + ")");
      }
    }

    @Override protected AlgorithmParameters engineGetParameters() { return null; }
    @Override @Deprecated protected void engineSetParameter(String p, Object v) { throw new UnsupportedOperationException(); }
    @Override @Deprecated protected Object engineGetParameter(String p) { throw new UnsupportedOperationException(); }
  }
}
