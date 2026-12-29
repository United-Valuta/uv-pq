package com.unitedvaluta.pq.jca;

import com.unitedvaluta.pq.UvPq;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * HSS/LMS verify through JCA against RFC 8554 Appendix F, cross-checked with the JDK's own SUN "HSS/LMS" verifier.
 * java -cp out com.unitedvaluta.pq.jca.HssLmsTest <abs path to uvpq_ffi built with --features jni,lms> <rfc8554-appendix-f.json>
 */
public final class HssLmsTest {
  static int checks;

  static void check(boolean c, String what) {
    if (!c) throw new AssertionError("FAIL: " + what);
    checks++;
  }

  interface Body { void run() throws Exception; }

  static void throwsA(Class<? extends Throwable> t, Body b, String what) {
    try {
      b.run();
    } catch (Throwable e) {
      check(t.isInstance(e), what + " (got " + e + ")");
      return;
    }
    check(false, what + " (no exception)");
  }

  static byte[] der(int tag, byte[] body) {
    int n = body.length;
    byte[] len = n < 128 ? new byte[] {(byte) n} : n < 256 ? new byte[] {(byte) 0x81, (byte) n} : new byte[] {(byte) 0x82, (byte) (n >> 8), (byte) n};
    return XWingDer.concat(new byte[] {(byte) tag}, len, body);
  }

  /** SubjectPublicKeyInfo with id-alg-hss-lms-hashsig; the key either directly in the BIT STRING or wrapped in an OCTET STRING. */
  static byte[] spki(byte[] raw, boolean wrapped) {
    byte[] oid = {0x06, 0x0b, 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x11};
    byte[] key = wrapped ? der(0x04, raw) : raw;
    return der(0x30, XWingDer.concat(der(0x30, oid), der(0x03, XWingDer.concat(new byte[] {0}, key))));
  }

  public static void main(String[] args) throws Exception {
    UvPq.load(args[0]);
    String json = new String(Files.readAllBytes(Paths.get(args[1])), "UTF-8");
    List<byte[][]> cases = new ArrayList<>();
    Matcher m = Pattern.compile("\"public_key\": \"([0-9a-f]+)\",\\s*\"message\": \"([0-9a-f]+)\",\\s*\"signature\": \"([0-9a-f]+)\"").matcher(json);
    HexFormat hex = HexFormat.of();
    while (m.find()) cases.add(new byte[][] {hex.parseHex(m.group(1)), hex.parseHex(m.group(2)), hex.parseHex(m.group(3))});
    check(cases.size() == 2, "two RFC 8554 test cases");

    UvPqProvider p = new UvPqProvider();
    KeyFactory kf = KeyFactory.getInstance("HSS/LMS", p);
    int jdkAgreed = 0;
    for (int i = 0; i < cases.size(); i++) {
      byte[] pk = cases.get(i)[0], msg = cases.get(i)[1], sig = cases.get(i)[2];
      check(UvPq.lmsVerifyHss(pk, msg, sig), "case " + i + " verifies through UvPq");
      PublicKey k = kf.generatePublic(new UvPqKeySpec(pk, "RAW"));
      Signature v = Signature.getInstance("HSS/LMS", p);
      v.initVerify(k);
      v.update(msg);
      check(v.verify(sig), "case " + i + " verifies through JCA");
      byte[] bad = sig.clone();
      bad[bad.length / 2] ^= 1;
      v.initVerify(k);
      v.update(msg);
      check(!v.verify(bad), "case " + i + " flipped signature byte refused");
      v.initVerify(k);
      v.update(msg, 0, msg.length - 1);
      check(!v.verify(sig), "case " + i + " other message refused");
      v.initVerify(k);
      v.update(msg);
      throwsA(SignatureException.class, () -> v.verify(java.util.Arrays.copyOf(sig, sig.length - 1)), "case " + i + " truncated signature is an error");
      byte[] tall = pk.clone();
      tall[7] = 7; // H15
      Signature v2 = Signature.getInstance("HSS/LMS", p);
      v2.initVerify(kf.generatePublic(new UvPqKeySpec(tall, "RAW")));
      v2.update(msg);
      throwsA(SignatureException.class, () -> v2.verify(sig), "case " + i + " H15 refused as unsupported");

      // Independent cross-check: the JDK's SUN provider (verify-only HSS/LMS since JDK 21).
      for (boolean wrapped : new boolean[] {false, true}) {
        PublicKey jk;
        try {
          jk = KeyFactory.getInstance("HSS/LMS", "SUN").generatePublic(new X509EncodedKeySpec(spki(pk, wrapped)));
        } catch (InvalidKeySpecException e) {
          continue;
        }
        Signature j = Signature.getInstance("HSS/LMS", "SUN");
        j.initVerify(jk);
        j.update(msg);
        boolean jOk = j.verify(sig);
        j.initVerify(jk);
        j.update(msg);
        boolean jBad = j.verify(bad);
        check(jOk && !jBad, "case " + i + " JDK SUN agrees (valid and flipped)");
        jdkAgreed++;
        break;
      }
    }
    throwsA(InvalidKeySpecException.class, () -> kf.generatePublic(new UvPqKeySpec(new byte[59], "RAW")), "59-byte key refused");
    byte[] zeroLevels = cases.get(0)[0].clone();
    zeroLevels[3] = 0;
    throwsA(InvalidKeySpecException.class, () -> kf.generatePublic(new UvPqKeySpec(zeroLevels, "RAW")), "L = 0 refused");
    throwsA(InvalidKeySpecException.class, () -> kf.generatePrivate(new UvPqKeySpec(new byte[32], "RAW")), "no private keys");
    throwsA(InvalidKeyException.class, () -> Signature.getInstance("HSS/LMS", p).initSign(new UvPqPrivateKey(Alg.XWING, new byte[32])), "signing refused");
    check(jdkAgreed == cases.size(), "JDK SUN cross-check ran on every case");
    System.out.println("HssLmsTest: " + checks + " checks passed; JDK SUN cross-check on " + jdkAgreed + " of " + cases.size() + " cases");
  }
}
