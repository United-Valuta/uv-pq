// Runs against the built native library:
//   (cd ../../rust && cargo build --release -p uvpq-ffi)
//   UVPQ_LIB=<path to uvpq_ffi.dll/.so/.dylib> dart test
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:uvpq/uvpq.dart';

Uint8List hx(String s) => Uint8List.fromList([for (var i = 0; i < s.length; i += 2) int.parse(s.substring(i, i + 2), radix: 16)]);
Uint8List b(String s) => Uint8List.fromList(utf8.encode(s));
bool eq(Uint8List a, Uint8List c) => a.length == c.length && Iterable<int>.generate(a.length).every((i) => a[i] == c[i]);

void main() {
  final lib = Platform.environment['UVPQ_LIB'] ?? '../../rust/target/release/${Platform.isWindows ? 'uvpq_ffi.dll' : Platform.isMacOS ? 'libuvpq_ffi.dylib' : 'libuvpq_ffi.so'}';
  final uv = UvPq.load(lib);
  final vectors = jsonDecode(File('../../vectors/uvpq-v1-vectors.json').readAsStringSync()) as Map<String, dynamic>;
  Map<String, dynamic> key(String n) => (vectors['keys'] as Map<String, dynamic>)[n] as Map<String, dynamic>;

  test('version states the honest status', () {
    expect(uv.version, contains('not yet externally audited'));
  });

  test('UV-PQ v1 vectors made by the TS reference open/verify through Rust', () {
    for (final n in ['alice_kem', 'bob_kem', 'carol_kem', 'signer_mldsa65_ed25519', 'signer_mldsa87_ed25519']) {
      final k = key(n);
      expect(eq(uv.publicKey(hx(k['secret_object'] as String)), hx(k['public_object'] as String)), isTrue, reason: n);
      expect(eq(uv.keyId(hx(k['public_object'] as String)), hx(k['kid'] as String)), isTrue, reason: n);
    }
    for (final s in (vectors['signatures'] as List).cast<Map<String, dynamic>>()) {
      final ctx = (s['verify_context'] ?? s['context']) as String;
      expect(uv.verify(hx(key(s['signer'] as String)['public_object'] as String), ctx, hx(s['message'] as String), hx(s['object'] as String)), s['expect']);
    }
    final signer = hx(key('signer_mldsa65_ed25519')['public_object'] as String);
    for (final e in (vectors['envelopes'] as List).cast<Map<String, dynamic>>()) {
      final sk = hx(key(e['open_with'] as String)['secret_object'] as String);
      final r = uv.open(hx(e['object'] as String), e['context'] as String, [sk], signers: [signer], requireSignature: e.containsKey('signer'), allowV1: true);
      expect(eq(r.plaintext, hx(e['plaintext'] as String)), isTrue, reason: e['name'] as String);
      expect(r.signerKid != null, e.containsKey('signer'));
      expect(() => uv.open(hx(e['object'] as String), 'uv-test/wrong', [sk]), throwsA(isA<UvPqException>().having((x) => x.code, 'code', 'CONTEXT')));
    }
  });

  test('seal / open / rewrap with all three signature suites', () {
    final alice = uv.generateKemKey(), bob = uv.generateKemKey(), carol = uv.generateKemKey();
    final big = Uint8List.fromList(List.generate(150000, (i) => (i * 7 + 3) & 0xff));
    for (final suite in [SigSuite.mlDsa65Ed25519, SigSuite.mlDsa87Ed25519, SigSuite.slhDsa128sEd25519]) {
      final s = uv.generateSigKey(suite);
      final env = uv.seal(big, 'uv-dart/file', [alice.public, bob.public], signer: s.secret);
      final r = uv.open(env, 'uv-dart/file', [bob.secret], signers: [s.public], requireSignature: true);
      expect(eq(r.plaintext, big), isTrue);
      expect(eq(r.signerKid!, uv.keyId(s.public)), isTrue);
      expect(() => uv.open(env, 'uv-dart/file', [carol.secret], signers: [s.public]), throwsA(isA<UvPqException>().having((x) => x.code, 'code', 'NO_KEY')));
      expect(() => uv.open(env, 'uv-dart/file', [bob.secret]), throwsA(isA<UvPqException>().having((x) => x.code, 'code', 'SIGNER_UNKNOWN')));
      final tampered = Uint8List.fromList(env)..[env.length - 1] ^= 1;
      expect(() => uv.open(tampered, 'uv-dart/file', [bob.secret], signers: [s.public]), throwsA(isA<UvPqException>()));
      final moved = uv.rewrap(env, [alice.secret], add: [carol.public], removeKids: [uv.keyId(alice.public), uv.keyId(bob.public)]);
      expect(eq(uv.open(moved, 'uv-dart/file', [carol.secret], signers: [s.public]).plaintext, big), isTrue);
      expect(() => uv.open(moved, 'uv-dart/file', [alice.secret], signers: [s.public]), throwsA(isA<UvPqException>().having((x) => x.code, 'code', 'NO_KEY')));
    }
    final unsigned = uv.seal(b('hi'), 'uv-dart/msg', [alice.public]);
    expect(() => uv.open(unsigned, 'uv-dart/msg', [alice.secret], requireSignature: true), throwsA(isA<UvPqException>().having((x) => x.code, 'code', 'UNSIGNED')));
    expect(uv.open(unsigned, 'uv-dart/msg', [alice.secret]).signerKid, isNull);
  });

  test('KEM suite 0x0002 (MLKEM1024-P384): seal / open / rewrap', () {
    final x = uv.generateKemKey(), l = uv.generateKemKey(KemSuite.mlKem1024P384);
    expect(l.public.length, 8 + 4 + 1665);
    final env = uv.seal(b('backup'), 'uv-dart/backup', [x.public, l.public]);
    expect(eq(uv.open(env, 'uv-dart/backup', [l.secret]).plaintext, b('backup')), isTrue);
    expect(eq(uv.open(env, 'uv-dart/backup', [x.secret]).plaintext, b('backup')), isTrue);
    final moved = uv.rewrap(env, [x.secret], removeKids: [uv.keyId(x.public)]);
    expect(eq(uv.open(moved, 'uv-dart/backup', [l.secret]).plaintext, b('backup')), isTrue);
    expect(() => uv.generateKemKey(0x00ff), throwsA(isA<UvPqException>().having((e) => e.code, 'code', 'SUITE')));
  });

  test('raw KEM: X-Wing draft-11, HPKE-PQ-05 vectors, roundtrip, implicit rejection, refusals', () {
    final xw = jsonDecode(File('../../vectors/xwing-draft11-vector1.json').readAsStringSync()) as Map<String, dynamic>;
    final seed = hx(xw['sk'] as String);
    expect(eq(uv.kemPublicFromSeed(KemSuite.xWing, seed), hx(xw['pk'] as String)), isTrue);
    expect(eq(uv.kemDecapsulate(KemSuite.xWing, seed, hx(xw['ct'] as String)), hx(xw['ss'] as String)), isTrue);
    final hp = jsonDecode(File('../../vectors/hpke-pq-05-kem-vectors.json').readAsStringSync()) as Map<String, dynamic>;
    for (final v in (hp['vectors'] as List).cast<Map<String, dynamic>>()) {
      final suite = v['uvpq_kem_suite'] as int, sd = hx(v['seed'] as String);
      expect(eq(uv.kemPublicFromSeed(suite, sd), hx(v['public_key'] as String)), isTrue, reason: 'pk HPKE ${v['hpke_kem_id']}');
      expect(eq(uv.kemDecapsulate(suite, sd, hx(v['ciphertext'] as String)), hx(v['shared_secret'] as String)), isTrue, reason: 'ss HPKE ${v['hpke_kem_id']}');
    }
    for (final suite in [KemSuite.xWing, KemSuite.mlKem1024P384]) {
      final kp = uv.kemGenerateRaw(suite);
      expect(kp.secret.length, 32);
      expect(kp.public.length, suite == KemSuite.xWing ? 1216 : 1665);
      expect(eq(uv.kemPublicFromSeed(suite, kp.secret), kp.public), isTrue);
      final e = uv.kemEncapsulate(suite, kp.public);
      expect(eq(uv.kemDecapsulate(suite, kp.secret, e.ciphertext), e.sharedSecret), isTrue);
      final bad = Uint8List.fromList(e.ciphertext)..[0] ^= 1;
      expect(eq(uv.kemDecapsulate(suite, kp.secret, bad), e.sharedSecret), isFalse);
    }
    Matcher code(String c) => throwsA(isA<UvPqException>().having((x) => x.code, 'code', c));
    expect(() => uv.kemGenerateRaw(SigSuite.mlDsa65Ed25519), code('SUITE'));
    expect(() => uv.kemPublicFromSeed(KemSuite.xWing, Uint8List(31)), code('KEY'));
    expect(() => uv.kemEncapsulate(KemSuite.xWing, Uint8List(1215)), code('KEM'));
    expect(() => uv.kemDecapsulate(KemSuite.xWing, Uint8List(32), Uint8List(1119)), code('KEM'));
  });

  test('sign / verify: both components required, context bound', () {
    final s = uv.generateSigKey(SigSuite.mlDsa65Ed25519);
    final sig = uv.sign(s.secret, 'uv-dart/sig', b('message'));
    expect(uv.verify(s.public, 'uv-dart/sig', b('message'), sig), isTrue);
    expect(uv.verify(s.public, 'uv-dart/other', b('message'), sig), isFalse);
    expect(uv.verify(s.public, 'uv-dart/sig', b('messagf'), sig), isFalse);
    for (final off in [sig.length - 100, sig.length - 1]) {
      final t = Uint8List.fromList(sig)..[off] ^= 0x80;
      expect(uv.verify(s.public, 'uv-dart/sig', b('message'), t), isFalse);
    }
    expect(() => uv.verify(s.public, 'uv-dart/sig', b('message'), Uint8List(10)), throwsA(isA<UvPqException>()));
  });

  test('EU strict policy (opt-in): 0x0103 refused, 0x0101 accepted, default unchanged', () {
    final s = uv.generateSigKey(SigSuite.slhDsa128sEd25519);
    final sig = uv.sign(s.secret, 'uv-dart/eu', b('m'));
    expect(uv.verify(s.public, 'uv-dart/eu', b('m'), sig), isTrue);
    expect(() => uv.verifyEuStrict(s.public, 'uv-dart/eu', b('m'), sig), throwsA(isA<UvPqException>().having((x) => x.code, 'code', 'POLICY')));
    final h = uv.generateSigKey(SigSuite.mlDsa65Ed25519);
    expect(uv.verifyEuStrict(h.public, 'uv-dart/eu', b('m'), uv.sign(h.secret, 'uv-dart/eu', b('m'))), isTrue);
    final k = uv.generateKemKey();
    final env = uv.seal(b('eu'), 'uv-dart/eu', [k.public], signer: s.secret);
    expect(uv.open(env, 'uv-dart/eu', [k.secret], signers: [s.public]).plaintext, b('eu'));
    expect(() => uv.open(env, 'uv-dart/eu', [k.secret], signers: [s.public], euStrict: true), throwsA(isA<UvPqException>().having((x) => x.code, 'code', 'POLICY')));
  });

  test('verifyMany: one bool per signer, malformed is false', () {
    final ks = [for (var i = 0; i < 3; i++) uv.generateSigKey(SigSuite.mlDsa87Ed25519)];
    final vote = b('vote');
    final sigs = [for (final k in ks) uv.sign(k.secret, 'uvn/vote/dart', vote)];
    final pubs = [for (final k in ks) k.public];
    expect(uv.verifyMany('uvn/vote/dart', vote, pubs, sigs), [true, true, true]);
    expect(uv.verifyMany('uvn/vote/dart', vote, pubs, [sigs[1], Uint8List(3), sigs[2]]), [false, false, true]);
    expect(uv.verifyMany('uvn/vote/other', vote, pubs, sigs), [false, false, false]);
    expect(() => uv.verifyMany('uvn/vote/dart', vote, pubs, sigs.sublist(1)), throwsA(isA<UvPqException>()));
    expect(uv.verifyMany('uvn/vote/dart', vote, const [], const []), isEmpty);
  });

  test('protected secret keys: KEK and passphrase', () {
    final k = uv.generateKemKey(), s = uv.generateSigKey(SigSuite.mlDsa87Ed25519);
    final kek = Uint8List.fromList(List.generate(32, (i) => i));
    expect(eq(uv.unprotectWithKek(uv.protectWithKek(k.secret, kek, label: 'device'), kek), k.secret), isTrue);
    final wrong = Uint8List.fromList(kek)..[0] ^= 1;
    expect(() => uv.unprotectWithKek(uv.protectWithKek(k.secret, kek), wrong), throwsA(isA<UvPqException>().having((x) => x.code, 'code', 'AUTH')));
    final blob = uv.protectWithPassphrase(s.secret, 'correct horse battery staple', memoryKiB: 19 * 1024, passes: 2, parallelism: 1);
    expect(eq(uv.unprotectWithPassphrase(blob, 'correct horse battery staple'), s.secret), isTrue);
    expect(() => uv.unprotectWithPassphrase(blob, 'wrong'), throwsA(isA<UvPqException>().having((x) => x.code, 'code', 'AUTH')));
    expect(() => uv.protectWithPassphrase(s.secret, 'x', memoryKiB: 1024, passes: 1, parallelism: 1), throwsA(isA<UvPqException>().having((x) => x.code, 'code', 'POLICY')));
  });
}
