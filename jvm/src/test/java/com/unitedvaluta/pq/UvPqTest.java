package com.unitedvaluta.pq;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Plain-JDK test (no Gradle/JUnit needed):
 *   javac -d out src/main/java/com/unitedvaluta/pq/*.java src/test/java/com/unitedvaluta/pq/*.java
 *   java -cp out com.unitedvaluta.pq.UvPqTest <abs path to uvpq_ffi library built with --features jni> <path to uvpq-v1-vectors.json>
 */
public final class UvPqTest {
  static int checks = 0;

  static void check(boolean c, String what) {
    if (!c) throw new AssertionError("FAIL: " + what);
    checks++;
  }

  static void throwsCode(Runnable r, String code, String what) {
    try {
      r.run();
    } catch (UvPqException e) {
      check(e.code.equals(code), what + " (got " + e.code + ")");
      return;
    }
    throw new AssertionError("FAIL (no exception): " + what);
  }

  static String field(String json, String key, String name) {
    Matcher m = Pattern.compile("\"" + key + "\"\\s*:\\s*\\{[^}]*?\"" + name + "\"\\s*:\\s*\"([0-9a-f]*)\"", Pattern.DOTALL).matcher(json);
    if (!m.find()) throw new IllegalStateException(key + "." + name);
    return m.group(1);
  }

  public static void main(String[] args) throws Exception {
    UvPq.load(args[0]);
    HexFormat hx = HexFormat.of();
    byte[] msg = "UV-PQ JVM".getBytes(StandardCharsets.UTF_8);

    // 1. vectors made by the TS reference
    String v = Files.readString(Path.of(args[1]));
    for (String k : List.of("alice_kem", "bob_kem", "carol_kem", "signer_mldsa65_ed25519", "signer_mldsa87_ed25519")) {
      byte[] sec = hx.parseHex(field(v, k, "secret_object"));
      byte[] pub = hx.parseHex(field(v, k, "public_object"));
      check(Arrays.equals(UvPq.publicKey(sec), pub), k + " public rebuilds");
      check(Arrays.equals(UvPq.keyId(pub), hx.parseHex(field(v, k, "kid"))), k + " kid");
    }
    Matcher env = Pattern.compile("\"name\":\\s*\"single-recipient\".*?\"plaintext\":\\s*\"([0-9a-f]*)\".*?\"object\":\\s*\"([0-9a-f]*)\"", Pattern.DOTALL).matcher(v);
    check(env.find(), "vector envelope present");
    UvPq.Opened o0 = UvPq.open(hx.parseHex(env.group(2)), "uv-test/envelope", List.of(hx.parseHex(field(v, "alice_kem", "secret_object"))), List.of(), false, true);
    check(Arrays.equals(o0.plaintext, hx.parseHex(env.group(1))), "TS-made envelope opens on the JVM");

    // 1b. KEM suite 0x0002 (MLKEM1024-P384)
    byte[][] longLived = UvPq.generateKemKey(UvPq.KEM_MLKEM1024_P384);
    check(longLived[1].length == 8 + 4 + 1665, "0x0002 public object size");
    byte[] ll = UvPq.seal(msg, "uv-jvm/backup", List.of(longLived[1]), null);
    check(Arrays.equals(UvPq.open(ll, "uv-jvm/backup", List.of(longLived[0]), List.of(), false, true).plaintext, msg), "0x0002 open");
    throwsCode(() -> UvPq.generateKemKey(0x00ff), "SUITE", "unknown KEM suite");

    // 2. round trips with all suites
    byte[][] alice = UvPq.generateKemKey(), bob = UvPq.generateKemKey(), carol = UvPq.generateKemKey();
    for (int suite : new int[] {UvPq.SIG_MLDSA65_ED25519, UvPq.SIG_MLDSA87_ED25519, UvPq.SIG_SLHDSA128S_ED25519}) {
      byte[][] s = UvPq.generateSigKey(suite);
      byte[] e = UvPq.seal(msg, "uv-jvm/msg", List.of(alice[1], bob[1]), s[0]);
      UvPq.Opened o = UvPq.open(e, "uv-jvm/msg", List.of(bob[0]), List.of(s[1]), true);
      check(Arrays.equals(o.plaintext, msg), "open suite " + suite);
      check(Arrays.equals(o.signerKid, UvPq.keyId(s[1])), "signer kid");
      throwsCode(() -> UvPq.open(e, "uv-jvm/other", List.of(bob[0]), List.of(s[1]), true), "CONTEXT", "wrong context");
      throwsCode(() -> UvPq.open(e, "uv-jvm/msg", List.of(carol[0]), List.of(s[1]), true), "NO_KEY", "not a recipient");
      byte[] moved = UvPq.rewrap(e, List.of(alice[0]), List.of(carol[1]), List.of(UvPq.keyId(alice[1]), UvPq.keyId(bob[1])));
      check(Arrays.equals(UvPq.open(moved, "uv-jvm/msg", List.of(carol[0]), List.of(s[1]), true).plaintext, msg), "rewrapped");
      byte[] sig = UvPq.sign(s[0], "uv-jvm/sig", msg);
      check(UvPq.verify(s[1], "uv-jvm/sig", msg, sig), "verify");
      byte[] bad = sig.clone();
      bad[bad.length - 1] ^= 1;
      check(!UvPq.verify(s[1], "uv-jvm/sig", msg, bad), "Ed25519 part required");
    }
    byte[] unsigned = UvPq.seal(msg, "uv-jvm/msg", List.of(alice[1]), null);
    throwsCode(() -> UvPq.open(unsigned, "uv-jvm/msg", List.of(alice[0]), List.of(), true), "UNSIGNED", "unsigned refused");
    check(UvPq.open(unsigned, "uv-jvm/msg", List.of(alice[0]), List.of(), false).signerKid == null, "unsigned has no kid");

    // 3. protected keys
    byte[] kek = new byte[32];
    Arrays.fill(kek, (byte) 9);
    check(Arrays.equals(UvPq.unprotectWithKek(UvPq.protectWithKek(alice[0], kek, "android-keystore"), kek), alice[0]), "KEK round trip");
    byte[] blob = UvPq.protectWithPassphrase(alice[0], "correct horse battery staple", 19 * 1024, 2, 1, "");
    check(Arrays.equals(UvPq.unprotectWithPassphrase(blob, "correct horse battery staple"), alice[0]), "passphrase round trip");
    throwsCode(() -> UvPq.unprotectWithPassphrase(blob, "wrong"), "AUTH", "wrong passphrase");
    throwsCode(() -> UvPq.publicKey(new byte[3]), "TRUNCATED", "garbage key");

    // 4. raw KEM (preview.6): X-Wing draft-11 vector, roundtrip both suites, implicit rejection, refusals
    String xw = Files.readString(Path.of(args[1]).resolveSibling("xwing-draft11-vector1.json"));
    java.util.function.Function<String, byte[]> xf = name -> {
      Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*\"([0-9a-f]*)\"").matcher(xw);
      if (!m.find()) throw new IllegalStateException(name);
      return hx.parseHex(m.group(1));
    };
    byte[] xseed = xf.apply("sk");
    check(Arrays.equals(UvPq.kemPublicFromSeed(UvPq.KEM_XWING, xseed), xf.apply("pk")), "X-Wing draft-11 pk via raw ABI");
    check(Arrays.equals(UvPq.kemDecapsulate(UvPq.KEM_XWING, xseed, xf.apply("ct")), xf.apply("ss")), "X-Wing draft-11 ss via raw ABI");
    for (int suite : new int[] {UvPq.KEM_XWING, UvPq.KEM_MLKEM1024_P384}) {
      byte[][] kp = UvPq.kemGenerateRaw(suite);
      check(kp[0].length == 32 && kp[1].length == (suite == 1 ? 1216 : 1665), "raw sizes " + suite);
      check(Arrays.equals(UvPq.kemPublicFromSeed(suite, kp[0]), kp[1]), "derand matches generate " + suite);
      byte[][] e = UvPq.kemEncapsulate(suite, kp[1]);
      check(Arrays.equals(UvPq.kemDecapsulate(suite, kp[0], e[1]), e[0]), "raw roundtrip " + suite);
      e[1][0] ^= 1;
      check(!Arrays.equals(UvPq.kemDecapsulate(suite, kp[0], e[1]), e[0]), "implicit rejection " + suite);
    }
    throwsCode(() -> UvPq.kemGenerateRaw(0x0101), "SUITE", "signature suite is not a KEM");
    throwsCode(() -> UvPq.kemPublicFromSeed(UvPq.KEM_XWING, new byte[31]), "KEY", "seed must be 32 bytes");
    throwsCode(() -> UvPq.kemEncapsulate(UvPq.KEM_XWING, new byte[1215]), "KEM", "public key length");

    // verifyMany through JNI
    byte[][][] vk = { UvPq.generateSigKey(0x0102), UvPq.generateSigKey(0x0102), UvPq.generateSigKey(0x0102) };
    byte[] vote = "vote".getBytes(StandardCharsets.UTF_8);
    byte[][] vpub = { vk[0][1], vk[1][1], vk[2][1] };
    byte[][] vsig = { UvPq.sign(vk[0][0], "uvn/vote/jvm", vote), UvPq.sign(vk[1][0], "uvn/vote/jvm", vote), UvPq.sign(vk[2][0], "uvn/vote/jvm", vote) };
    check(Arrays.equals(UvPq.verifyMany("uvn/vote/jvm", vote, vpub, vsig), new boolean[] { true, true, true }), "verifyMany all valid");
    check(Arrays.equals(UvPq.verifyMany("uvn/vote/jvm", vote, vpub, new byte[][] { vsig[1], new byte[3], vsig[2] }), new boolean[] { false, false, true }), "verifyMany per item");
    check(UvPq.verifyMany("uvn/vote/jvm", vote, new byte[0][], new byte[0][]).length == 0, "verifyMany empty");
    throwsCode(() -> UvPq.verifyMany("uvn/vote/jvm", vote, vpub, new byte[][] { vsig[0] }), "DECODE", "verifyMany unequal lengths");

    // SPEC 8 method 3 through JNI with a software "hardware" key (javax.crypto AES-GCM); device run is separate.
    SoftHw hw = new SoftHw();
    byte[][] hk = UvPq.generateKemKey();
    byte[] hblob = UvPq.protectWithHardware(hk[0], UvPq.HW_SOFTWARE_TEST, "uvpq.wallet.v1", hw, "device");
    check(hblob[8] == 3, "method byte 3");
    check(Arrays.equals(UvPq.unprotectWithHardware(hblob, UvPq.HW_SOFTWARE_TEST, "uvpq.wallet.v1", hw), hk[0]), "hardware roundtrip via JNI");
    throwsCode(() -> UvPq.unprotectWithHardware(hblob, UvPq.HW_SOFTWARE_TEST, "uvpq.wallet.v2", hw), "KEY", "other alias");
    throwsCode(() -> UvPq.unprotectWithHardware(hblob, UvPq.HW_ANDROID_STRONGBOX, "uvpq.wallet.v1", hw), "KEY", "other platform");
    throwsCode(() -> UvPq.unprotectWithHardware(hblob, UvPq.HW_SOFTWARE_TEST, "uvpq.wallet.v1", new SoftHw()), "KEY", "other hardware key");
    hw.refuse = true;
    throwsCode(() -> UvPq.unprotectWithHardware(hblob, UvPq.HW_SOFTWARE_TEST, "uvpq.wallet.v1", hw), "KEY", "callback throws");
    throwsCode(() -> UvPq.protectWithHardware(hk[0], UvPq.HW_SOFTWARE_TEST, "uvpq.wallet.v1", hw, ""), "KEY", "wrap throws");
    hw.refuse = false;
    hw.returnNull = true;
    throwsCode(() -> UvPq.unprotectWithHardware(hblob, UvPq.HW_SOFTWARE_TEST, "uvpq.wallet.v1", hw), "KEY", "callback returns null");
    hw.returnNull = false;
    throwsCode(() -> UvPq.unprotectWithHardware(hblob, UvPq.HW_SOFTWARE_TEST, "uvpq.wallet.v1", null), "NULL", "null callback");
    throwsCode(() -> UvPq.unprotectWithHardware(hblob, 300, "uvpq.wallet.v1", hw), "KEY", "platform out of range");
    byte[] tampered = hblob.clone();
    tampered[tampered.length - 1] ^= 1;
    throwsCode(() -> UvPq.unprotectWithHardware(tampered, UvPq.HW_SOFTWARE_TEST, "uvpq.wallet.v1", hw), "AUTH", "tampered blob");
    byte[] again = UvPq.protectWithHardware(hk[0], UvPq.HW_SOFTWARE_TEST, "a", hw, "");
    check(Arrays.equals(UvPq.unprotectWithHardware(again, UvPq.HW_SOFTWARE_TEST, "a", hw), hk[0]), "JNI usable after a thrown callback");

    // EU strict policy (opt-in): SLH-DSA-128s (0x0103) verifies under the default policy, is refused under EU strict
    byte[][] slh = UvPq.generateSigKey(UvPq.SIG_SLHDSA128S_ED25519);
    byte[] slhSig = UvPq.sign(slh[0], "uv-jvm/eu", msg);
    check(UvPq.verify(slh[1], "uv-jvm/eu", msg, slhSig), "0x0103 verifies under the default policy");
    throwsCode(() -> UvPq.verifyEuStrict(slh[1], "uv-jvm/eu", msg, slhSig), "POLICY", "EU strict refuses 0x0103 verify");
    byte[][] h = UvPq.generateSigKey(UvPq.SIG_MLDSA65_ED25519);
    check(UvPq.verifyEuStrict(h[1], "uv-jvm/eu", msg, UvPq.sign(h[0], "uv-jvm/eu", msg)), "EU strict accepts 0x0101");
    byte[][] ek = UvPq.generateKemKey(UvPq.KEM_XWING);
    byte[] eenv = UvPq.seal(msg, "uv-jvm/eu", List.of(ek[1]), slh[0]);
    check(Arrays.equals(UvPq.open(eenv, "uv-jvm/eu", List.of(ek[0]), List.of(slh[1]), true).plaintext, msg), "0x0103-signed envelope opens by default");
    throwsCode(() -> UvPq.open(eenv, "uv-jvm/eu", List.of(ek[0]), List.of(slh[1]), true, false, true), "POLICY", "EU strict refuses 0x0103-signed envelope");

    System.out.println("UvPqTest: " + checks + " checks passed");
  }

  /** Software double for a hardware wrapping key: wrapped = nonce(12) || AES-256-GCM(key, nonce, aad, dek). */
  static final class SoftHw implements UvPqHwCallback {
    final javax.crypto.spec.SecretKeySpec key;
    boolean refuse = false;
    boolean returnNull = false;

    SoftHw() {
      byte[] k = new byte[32];
      new java.security.SecureRandom().nextBytes(k);
      key = new javax.crypto.spec.SecretKeySpec(k, "AES");
    }

    public byte[] wrap(byte[] dek, byte[] aad) throws Exception {
      if (refuse) throw new IllegalStateException("locked");
      byte[] n = new byte[12];
      new java.security.SecureRandom().nextBytes(n);
      javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
      c.init(javax.crypto.Cipher.ENCRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, n));
      c.updateAAD(aad);
      byte[] ct = c.doFinal(dek);
      byte[] out = new byte[12 + ct.length];
      System.arraycopy(n, 0, out, 0, 12);
      System.arraycopy(ct, 0, out, 12, ct.length);
      return out;
    }

    public byte[] unwrap(byte[] wrapped, byte[] aad) throws Exception {
      if (refuse) throw new IllegalStateException("locked");
      if (returnNull) return null;
      javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
      c.init(javax.crypto.Cipher.DECRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, wrapped, 0, 12));
      c.updateAAD(aad);
      return c.doFinal(wrapped, 12, wrapped.length - 12);
    }
  }
}
