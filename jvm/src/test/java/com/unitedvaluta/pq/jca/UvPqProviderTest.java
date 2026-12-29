package com.unitedvaluta.pq.jca;

import com.unitedvaluta.pq.UvPq;
import java.io.ByteArrayOutputStream;
import java.io.NotSerializableException;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import javax.crypto.DecapsulateException;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

/** Plain-JDK test (no JUnit): java -cp out com.unitedvaluta.pq.jca.UvPqProviderTest <abs path to uvpq_ffi library>. */
public final class UvPqProviderTest {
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

  static final String[] SIGS = {"UVPQ-SIG-MLDSA65-ED25519", "UVPQ-SIG-MLDSA87-ED25519", "UVPQ-SIG-SLHDSA128S-ED25519"};
  static final int[] SIG_SUITES = {UvPq.SIG_MLDSA65_ED25519, UvPq.SIG_MLDSA87_ED25519, UvPq.SIG_SLHDSA128S_ED25519};

  public static void main(String[] args) throws Exception {
    UvPq.load(args[0]);
    Provider p = new UvPqProvider();
    Security.addProvider(p);
    byte[] msg = "pay 10 to account 42".getBytes(StandardCharsets.UTF_8);

    // ---- Signatures ----
    for (int i = 0; i < SIGS.length; i++) {
      String a = SIGS[i];
      KeyPair kp = KeyPairGenerator.getInstance(a, "UVPQ").generateKeyPair();
      check("UV-PQ".equals(kp.getPublic().getFormat()) && "UV-PQ".equals(kp.getPrivate().getFormat()), a + " formats");
      byte[] pub = kp.getPublic().getEncoded();
      check(pub[5] == 0x03 && ((pub[6] & 0xff) << 8 | (pub[7] & 0xff)) == SIG_SUITES[i], a + " public object header");

      Signature s = Signature.getInstance(a, "UVPQ");
      s.initSign(kp.getPrivate());
      s.update(msg);
      throwsA(SignatureException.class, s::sign, a + " sign without context refused");
      s.setParameter(new UvPqContextSpec("uv-test/jca"));
      s.initSign(kp.getPrivate());
      s.update(msg, 0, 4);
      s.update(msg, 4, msg.length - 4);
      byte[] sig = s.sign();

      Signature v = Signature.getInstance(a, p);
      v.setParameter(new UvPqContextSpec("uv-test/jca"));
      v.initVerify(kp.getPublic());
      v.update(msg);
      check(v.verify(sig), a + " verifies");
      check(UvPq.verify(pub, "uv-test/jca", msg, sig), a + " verifies through UvPq directly");
      v.initVerify(kp.getPublic());
      v.update(Arrays.copyOf(msg, msg.length - 1));
      check(!v.verify(sig), a + " other message refused");
      v.setParameter(new UvPqContextSpec("uv-test/other"));
      v.initVerify(kp.getPublic());
      v.update(msg);
      check(!v.verify(sig), a + " other context refused");
      byte[] bad = sig.clone();
      bad[bad.length - 1] ^= 1;
      v.setParameter(new UvPqContextSpec("uv-test/jca"));
      v.initVerify(kp.getPublic());
      v.update(msg);
      check(!v.verify(bad), a + " flipped signature byte refused");

      byte[] direct = UvPq.sign(kp.getPrivate().getEncoded(), "uv-test/jca", msg);
      v.initVerify(kp.getPublic());
      v.update(msg);
      check(v.verify(direct), a + " UvPq-made signature verifies through JCA");

      // Key import: own format round trip; another suite's object refused.
      KeyFactory kf = KeyFactory.getInstance(a, p);
      PublicKey pub2 = kf.generatePublic(new UvPqKeySpec(pub, "UV-PQ"));
      check(pub2.equals(kp.getPublic()), a + " public key round trip");
      check(Arrays.equals(kf.generatePrivate(new UvPqKeySpec(kp.getPrivate().getEncoded(), "UV-PQ")).getEncoded(), kp.getPrivate().getEncoded()), a + " private key round trip");
      String other = SIGS[(i + 1) % SIGS.length];
      KeyPair okp = KeyPairGenerator.getInstance(other, p).generateKeyPair();
      throwsA(InvalidKeySpecException.class, () -> kf.generatePublic(new UvPqKeySpec(okp.getPublic().getEncoded(), "UV-PQ")), a + " foreign suite public object refused");
      throwsA(InvalidKeySpecException.class, () -> kf.generatePrivate(new UvPqKeySpec(okp.getPrivate().getEncoded(), "UV-PQ")), a + " foreign suite secret object refused");
      throwsA(InvalidKeySpecException.class, () -> kf.generatePublic(new UvPqKeySpec(kp.getPrivate().getEncoded(), "UV-PQ")), a + " secret object as public refused");
      throwsA(InvalidKeyException.class, () -> Signature.getInstance(a, p).initSign(okp.getPrivate()), a + " key of another suite refused by Signature");
      byte[] broken = kp.getPrivate().getEncoded();
      broken[9] ^= 1;
      if (SIG_SUITES[i] == UvPq.SIG_SLHDSA128S_ED25519) {
        throwsA(InvalidKeySpecException.class, () -> kf.generatePrivate(new UvPqKeySpec(broken, "UV-PQ")), a + " corrupted SLH-DSA secret refused (PK.root re-check)");
      }

      // destroy()
      UvPqPrivateKey sk = (UvPqPrivateKey) kf.generatePrivate(new UvPqKeySpec(kp.getPrivate().getEncoded(), "UV-PQ"));
      sk.destroy();
      check(sk.isDestroyed(), a + " destroyed");
      throwsA(IllegalStateException.class, sk::getEncoded, a + " destroyed key has no encoding");
      throwsA(InvalidKeyException.class, () -> Signature.getInstance(a, p).initSign(sk), a + " destroyed key refused");
      throwsA(NotSerializableException.class, () -> new ObjectOutputStream(new ByteArrayOutputStream()).writeObject(kp.getPrivate()), a + " private key not serializable");
    }

    // ---- KEMs ----
    for (String a : new String[] {"X-Wing", "MLKEM1024-P384"}) {
      KeyPair kp = KeyPairGenerator.getInstance(a, p).generateKeyPair();
      KEM kem = KEM.getInstance(a, p);
      KEM.Encapsulator e = kem.newEncapsulator(kp.getPublic());
      KEM.Encapsulated enc = e.encapsulate();
      check(enc.encapsulation().length == e.encapsulationSize(), a + " ciphertext size as announced");
      check(enc.key().getEncoded().length == 32 && e.secretSize() == 32, a + " 32-byte secret");
      KEM.Decapsulator d = kem.newDecapsulator(kp.getPrivate());
      SecretKey k2 = d.decapsulate(enc.encapsulation());
      check(Arrays.equals(enc.key().getEncoded(), k2.getEncoded()), a + " decapsulated secret matches");
      KEM.Encapsulated part = e.encapsulate(0, 16, "AES");
      check(part.key().getEncoded().length == 16 && "AES".equals(part.key().getAlgorithm()), a + " 16-byte AES key from the secret");
      check(Arrays.equals(part.key().getEncoded(), d.decapsulate(part.encapsulation(), 0, 16, "AES").getEncoded()), a + " AES key matches");
      byte[] ct = enc.encapsulation().clone();
      ct[0] ^= 1;
      check(!Arrays.equals(d.decapsulate(ct).getEncoded(), k2.getEncoded()), a + " modified ciphertext gives another secret (implicit rejection)");
      throwsA(DecapsulateException.class, () -> d.decapsulate(Arrays.copyOf(enc.encapsulation(), enc.encapsulation().length - 1)), a + " short ciphertext refused");
      check(Arrays.equals(UvPq.kemDecapsulate(a.equals("X-Wing") ? UvPq.KEM_XWING : UvPq.KEM_MLKEM1024_P384, ((UvPqPrivateKey) kp.getPrivate()).material(), enc.encapsulation()), k2.getEncoded()), a + " matches the raw UvPq API");

      KeyFactory kf = KeyFactory.getInstance(a, p);
      byte[] raw = ((UvPqPublicKey) kp.getPublic()).material();
      throwsA(InvalidKeySpecException.class, () -> kf.generatePublic(new UvPqKeySpec(Arrays.copyOf(raw, raw.length - 1), "RAW")), a + " short raw public key refused");
      throwsA(InvalidKeySpecException.class, () -> kf.generatePrivate(new UvPqKeySpec(new byte[31], "RAW")), a + " short seed refused");
      throwsA(InvalidKeySpecException.class, () -> kf.generatePublic(new UvPqKeySpec(raw, "UV-PQ")), a + " wrong format name refused");
      check(kf.generatePublic(new UvPqKeySpec(raw, "RAW")).equals(kp.getPublic()), a + " raw public key round trip");
    }

    // ---- X-Wing X.509 / PKCS#8 (draft-connolly-cfrg-xwing-kem-11 section 5.8) ----
    KeyPair xw = KeyPairGenerator.getInstance("X-Wing", p).generateKeyPair();
    byte[] spki = xw.getPublic().getEncoded();
    byte[] pkcs8 = xw.getPrivate().getEncoded();
    check("X.509".equals(xw.getPublic().getFormat()) && spki.length == 1240, "X-Wing SPKI is 1240 bytes");
    check("PKCS#8".equals(xw.getPrivate().getFormat()) && pkcs8.length == 54, "X-Wing PKCS#8 is 54 bytes");
    KeyFactory xkf = KeyFactory.getInstance("1.3.6.1.4.1.62253.25722", p);
    PublicKey xpub = xkf.generatePublic(new X509EncodedKeySpec(spki));
    check(xpub.equals(xw.getPublic()), "X-Wing SPKI round trip (KeyFactory by OID)");
    UvPqPrivateKey xpriv = (UvPqPrivateKey) xkf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
    KEM.Encapsulated xe = KEM.getInstance("X-Wing", p).newEncapsulator(xpub).encapsulate();
    check(Arrays.equals(xe.key().getEncoded(), KEM.getInstance("X-Wing", p).newDecapsulator(xpriv).decapsulate(xe.encapsulation()).getEncoded()), "X-Wing keys imported from DER work together");
    check(Arrays.equals(UvPq.kemPublicFromSeed(UvPq.KEM_XWING, xpriv.material()), ((UvPqPublicKey) xpub).material()), "PKCS#8 seed derives the SPKI key");
    check(Arrays.equals(xkf.getKeySpec(xpub, X509EncodedKeySpec.class).getEncoded(), spki), "X-Wing getKeySpec X.509");
    for (int i : new int[] {0, 1, 6, 10, 14, 19, 23}) {
      byte[] t = spki.clone();
      t[i] ^= 1;
      throwsA(InvalidKeySpecException.class, () -> xkf.generatePublic(new X509EncodedKeySpec(t)), "X-Wing SPKI with header byte " + i + " changed refused");
    }
    throwsA(InvalidKeySpecException.class, () -> xkf.generatePublic(new X509EncodedKeySpec(Arrays.copyOf(spki, spki.length + 1))), "X-Wing SPKI with trailing byte refused");
    throwsA(InvalidKeySpecException.class, () -> xkf.generatePrivate(new PKCS8EncodedKeySpec(Arrays.copyOf(pkcs8, pkcs8.length - 1))), "truncated PKCS#8 refused");
    byte[] v1 = pkcs8.clone();
    v1[4] = 1; // version 1 (with public key) is not what we emit or accept
    throwsA(InvalidKeySpecException.class, () -> xkf.generatePrivate(new PKCS8EncodedKeySpec(v1)), "PKCS#8 version 1 refused");
    throwsA(InvalidKeySpecException.class, () -> KeyFactory.getInstance("MLKEM1024-P384", p).generatePublic(new X509EncodedKeySpec(spki)), "MLKEM1024-P384 has no X.509 import");

    // A key from another provider type is refused.
    KeyPair ec = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    throwsA(InvalidKeyException.class, () -> Signature.getInstance(SIGS[0], p).initVerify(ec.getPublic()), "Ed25519 key from the JDK refused");
    throwsA(InvalidKeyException.class, () -> KEM.getInstance("X-Wing", p).newEncapsulator(ec.getPublic()), "foreign key refused by KEM");
    throwsA(java.security.InvalidParameterException.class, () -> KeyPairGenerator.getInstance("X-Wing", p).initialize(768), "key size refused");

    System.out.println("UvPqProviderTest: " + checks + " checks passed");
  }
}
