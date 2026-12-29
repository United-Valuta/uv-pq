/// United Valuta PQ (UV-PQ v1) for Dart and Flutter.
///
/// Thin binding over the Rust core's C ABI (`uv-pq/rust/uvpq-ffi/include/uvpq.h`).
/// Built on NIST FIPS 203/204/205, always hybrid with X25519/Ed25519.
/// **Not yet externally audited.** Keys are UV-PQ objects (SPEC.md §4); store secret
/// objects only protected ([UvPq.protectWithKek] / [UvPq.protectWithPassphrase]).
library;

import 'dart:convert' show utf8;
import 'dart:ffi';
import 'dart:io' show Platform;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

/// KEM suites (SPEC.md §3): X-Wing is the default; MLKEM1024-P384 for long-lived data.
abstract final class KemSuite {
  static const xWing = 0x0001;
  static const mlKem1024P384 = 0x0002;
}

/// Signature suites (SPEC.md §3).
abstract final class SigSuite {
  static const mlDsa65Ed25519 = 0x0101;
  static const mlDsa87Ed25519 = 0x0102;
  static const slhDsa128sEd25519 = 0x0103;
}

const _codes = <int, String>{
  -1: 'ENCODE', -2: 'DECODE', -3: 'VERSION', -4: 'SUITE', -5: 'POLICY', -6: 'CONTEXT',
  -7: 'NO_KEY', -8: 'AUTH', -9: 'TRUNCATED', -10: 'UNSIGNED', -11: 'SIGNER_UNKNOWN',
  -12: 'BAD_SIGNATURE', -13: 'KEY', -14: 'KEM', -15: 'BACKEND', -20: 'NULL', -99: 'PANIC',
};

/// Error with the same codes as the TypeScript and Rust cores (`UvPqError.code`).
class UvPqException implements Exception {
  UvPqException(this.status) : code = _codes[status] ?? 'UNKNOWN';
  final int status;
  final String code;
  @override
  String toString() => 'UvPqException($code)';
}

class KeyPair {
  KeyPair(this.secret, this.public);
  /// Secret key object. Wipe/protect it; never log or store it raw.
  final Uint8List secret;
  final Uint8List public;
}

class Encapsulated {
  Encapsulated(this.ciphertext, this.sharedSecret);
  final Uint8List ciphertext;
  /// 32 bytes. Wipe after deriving keys.
  final Uint8List sharedSecret;
}

class Opened {
  Opened(this.plaintext, this.signerKid);
  final Uint8List plaintext;
  /// Key id of the verified signer, or null for an unsigned envelope.
  final Uint8List? signerKid;
}

final class _Buf extends Struct {
  external Pointer<Uint8> ptr;
  @Size()
  external int len;
}

typedef _GenN = Int32 Function(Pointer<_Buf>, Pointer<_Buf>);
typedef _GenD = int Function(Pointer<_Buf>, Pointer<_Buf>);
typedef _SigGenN = Int32 Function(Uint16, Pointer<_Buf>, Pointer<_Buf>);
typedef _SigGenD = int Function(int, Pointer<_Buf>, Pointer<_Buf>);
typedef _FreeN = Void Function(Pointer<_Buf>);
typedef _FreeD = void Function(Pointer<_Buf>);
typedef _P = Pointer<Uint8>;
typedef _In1OutN = Int32 Function(_P, Size, Pointer<_Buf>);
typedef _In1OutD = int Function(_P, int, Pointer<_Buf>);
typedef _KidN = Int32 Function(_P, Size, _P);
typedef _KidD = int Function(_P, int, _P);
typedef _SealN = Int32 Function(_P, Size, _P, Size, _P, Size, _P, Size, Pointer<_Buf>);
typedef _SealD = int Function(_P, int, _P, int, _P, int, _P, int, Pointer<_Buf>);
typedef _OpenN = Int32 Function(_P, Size, _P, Size, _P, Size, _P, Size, Int32, Pointer<_Buf>, _P);
typedef _OpenD = int Function(_P, int, _P, int, _P, int, _P, int, int, Pointer<_Buf>, _P);
typedef _RewrapN = Int32 Function(_P, Size, _P, Size, _P, Size, _P, Size, Pointer<_Buf>);
typedef _RewrapD = int Function(_P, int, _P, int, _P, int, _P, int, Pointer<_Buf>);
typedef _SignN = Int32 Function(_P, Size, _P, Size, _P, Size, Pointer<_Buf>);
typedef _SignD = int Function(_P, int, _P, int, _P, int, Pointer<_Buf>);
typedef _VerifyN = Int32 Function(_P, Size, _P, Size, _P, Size, _P, Size);
typedef _VerifyD = int Function(_P, int, _P, int, _P, int, _P, int);
typedef _VerifyManyN = Int32 Function(_P, Size, _P, Size, _P, Size, _P, Size, Pointer<_Buf>);
typedef _VerifyManyD = int Function(_P, int, _P, int, _P, int, _P, int, Pointer<_Buf>);
typedef _ProtKekN = Int32 Function(_P, Size, _P, _P, Size, Pointer<_Buf>);
typedef _ProtKekD = int Function(_P, int, _P, _P, int, Pointer<_Buf>);
typedef _ProtPassN = Int32 Function(_P, Size, _P, Size, Uint32, Uint32, Uint32, _P, Size, Pointer<_Buf>);
typedef _ProtPassD = int Function(_P, int, _P, int, int, int, int, _P, int, Pointer<_Buf>);
typedef _UnKekN = Int32 Function(_P, Size, _P, Pointer<_Buf>);
typedef _UnKekD = int Function(_P, int, _P, Pointer<_Buf>);
typedef _UnPassN = Int32 Function(_P, Size, _P, Size, Pointer<_Buf>);
typedef _UnPassD = int Function(_P, int, _P, int, Pointer<_Buf>);
typedef _RawDerandN = Int32 Function(Uint16, _P, Size, Pointer<_Buf>);
typedef _RawDerandD = int Function(int, _P, int, Pointer<_Buf>);
typedef _EncapsN = Int32 Function(Uint16, _P, Size, Pointer<_Buf>, _P);
typedef _EncapsD = int Function(int, _P, int, Pointer<_Buf>, _P);
typedef _DecapsN = Int32 Function(Uint16, _P, Size, _P, Size, _P);
typedef _DecapsD = int Function(int, _P, int, _P, int, _P);
typedef _VersionN = Pointer<Utf8> Function();
typedef _VersionD = Pointer<Utf8> Function();

/// One loaded copy of the native library. Thread-safe (the library has no global state).
class UvPq {
  UvPq._(DynamicLibrary l)
      : _free = l.lookupFunction<_FreeN, _FreeD>('uvpq_buf_free'),
        _version = l.lookupFunction<_VersionN, _VersionD>('uvpq_version'),
        _kemGen = l.lookupFunction<_GenN, _GenD>('uvpq_kem_generate'),
        _kemGenSuite = l.lookupFunction<_SigGenN, _SigGenD>('uvpq_kem_generate_suite'),
        _sigGen = l.lookupFunction<_SigGenN, _SigGenD>('uvpq_sig_generate'),
        _kemRawGen = l.lookupFunction<_SigGenN, _SigGenD>('uvpq_kem_generate_raw'),
        _kemDerand = l.lookupFunction<_RawDerandN, _RawDerandD>('uvpq_kem_generate_derand'),
        _kemEncaps = l.lookupFunction<_EncapsN, _EncapsD>('uvpq_kem_encapsulate'),
        _kemDecaps = l.lookupFunction<_DecapsN, _DecapsD>('uvpq_kem_decapsulate'),
        _pub = l.lookupFunction<_In1OutN, _In1OutD>('uvpq_public_key'),
        _kid = l.lookupFunction<_KidN, _KidD>('uvpq_key_id'),
        _seal = l.lookupFunction<_SealN, _SealD>('uvpq_seal'),
        _open = l.lookupFunction<_OpenN, _OpenD>('uvpq_open'),
        _rewrap = l.lookupFunction<_RewrapN, _RewrapD>('uvpq_rewrap'),
        _sign = l.lookupFunction<_SignN, _SignD>('uvpq_sign'),
        _verify = l.lookupFunction<_VerifyN, _VerifyD>('uvpq_verify'),
        _verifyEuStrict = l.lookupFunction<_VerifyN, _VerifyD>('uvpq_verify_eu_strict'),
        _verifyMany = l.lookupFunction<_VerifyManyN, _VerifyManyD>('uvpq_verify_many'),
        _protKek = l.lookupFunction<_ProtKekN, _ProtKekD>('uvpq_protect_kek'),
        _protPass = l.lookupFunction<_ProtPassN, _ProtPassD>('uvpq_protect_passphrase'),
        _unKek = l.lookupFunction<_UnKekN, _UnKekD>('uvpq_unprotect_kek'),
        _unPass = l.lookupFunction<_UnPassN, _UnPassD>('uvpq_unprotect_passphrase');

  /// Load the library. Default name per platform (`uvpq_ffi.dll`, `libuvpq_ffi.so`,
  /// `libuvpq_ffi.dylib`); on iOS it is linked statically (`DynamicLibrary.process()`).
  factory UvPq.load([String? path]) {
    if (path != null) return UvPq._(DynamicLibrary.open(path));
    if (Platform.isIOS) return UvPq._(DynamicLibrary.process());
    final name = Platform.isWindows ? 'uvpq_ffi.dll' : Platform.isMacOS ? 'libuvpq_ffi.dylib' : 'libuvpq_ffi.so';
    return UvPq._(DynamicLibrary.open(name));
  }

  final _FreeD _free;
  final _VersionD _version;
  final _GenD _kemGen;
  final _SigGenD _kemGenSuite;
  final _SigGenD _sigGen;
  final _SigGenD _kemRawGen;
  final _RawDerandD _kemDerand;
  final _EncapsD _kemEncaps;
  final _DecapsD _kemDecaps;
  final _In1OutD _pub;
  final _KidD _kid;
  final _SealD _seal;
  final _OpenD _open;
  final _RewrapD _rewrap;
  final _SignD _sign;
  final _VerifyD _verify;
  final _VerifyD _verifyEuStrict;
  final _VerifyManyD _verifyMany;
  final _ProtKekD _protKek;
  final _ProtPassD _protPass;
  final _UnKekD _unKek;
  final _UnPassD _unPass;

  String get version => _version().toDartString();

  /// X-Wing by default (unchanged); pass [KemSuite.mlKem1024P384] for long-lived data.
  KeyPair generateKemKey([int suite = KemSuite.xWing]) =>
      suite == KemSuite.xWing ? _pair(_kemGen) : _pair((s, p) => _kemGenSuite(suite, s, p));
  KeyPair generateSigKey(int suite) => _pair((s, p) => _sigGen(suite, s, p));

  // ---- Raw KEM (protocol building block, e.g. a messaging handshake) ----
  // RAW keys, not UV-PQ objects: `secret` = 32-byte seed, `public` = raw encapsulation key
  // (X-Wing 1216 B, MLKEM1024-P384 1665 B). Wipe seeds and shared secrets after use.

  /// Raw key pair ([KeyPair.secret] is the 32-byte seed).
  KeyPair kemGenerateRaw([int suite = KemSuite.xWing]) => _pair((s, p) => _kemRawGen(suite, s, p));

  /// Deterministic raw public key from a 32-byte seed (test vectors, re-derivation).
  Uint8List kemPublicFromSeed(int suite, Uint8List seed) =>
      _call((a, out) => _kemDerand(suite, a.p(seed), seed.length, out), secret: true);

  /// Encapsulate to a raw public key.
  Encapsulated kemEncapsulate(int suite, Uint8List public) {
    late Uint8List ss;
    final ct = _call((a, out) {
      final s = a.arena<Uint8>(32);
      try {
        final r = _kemEncaps(suite, a.p(public), public.length, out, s);
        if (r == 0) ss = Uint8List.fromList(s.asTypedList(32));
        return r;
      } finally {
        s.asTypedList(32).fillRange(0, 32, 0);
      }
    }, secret: true);
    return Encapsulated(ct, ss);
  }

  /// 32-byte shared secret. Implicit rejection: a wrong ciphertext yields a pseudorandom
  /// secret, not an error, so authenticate keys derived from it.
  Uint8List kemDecapsulate(int suite, Uint8List seed, Uint8List ciphertext) => using((arena) {
        final a = _Arena(arena, true);
        final s = arena<Uint8>(32);
        try {
          _check(_kemDecaps(suite, a.p(seed), seed.length, a.p(ciphertext), ciphertext.length, s));
          return Uint8List.fromList(s.asTypedList(32));
        } finally {
          s.asTypedList(32).fillRange(0, 32, 0);
          a.wipe();
        }
      });

  Uint8List publicKey(Uint8List secret) => _call((a, out) => _pub(a.p(secret), secret.length, out), secret: true);

  Uint8List keyId(Uint8List public) => using((arena) {
        final a = _Arena(arena, false);
        final out = arena<Uint8>(16);
        _check(_kid(a.p(public), public.length, out));
        return Uint8List.fromList(out.asTypedList(16));
      });

  Uint8List seal(Uint8List plaintext, String context, List<Uint8List> recipients, {Uint8List? signer}) =>
      _call((a, out) {
        final ctx = _utf8(context), rec = frame(recipients), s = signer ?? Uint8List(0);
        return _seal(a.p(plaintext), plaintext.length, a.p(ctx), ctx.length, a.p(rec), rec.length, a.p(s), s.length, out);
      }, secret: true);

  Opened open(Uint8List envelope, String context, List<Uint8List> keys,
      {List<Uint8List> signers = const [], bool? requireSignature, bool allowV1 = false, bool euStrict = false}) {
    // euStrict: the opt-in EU strict policy (UVPQ_OPEN_EU_STRICT); a suite it refuses throws POLICY. Default unchanged.
    // null = default (giving signers requires a signature), true = always, false = allow unsigned.
    Uint8List? kid;
    final pt = _call((a, out) {
      final ctx = _utf8(context), ks = frame(keys), ss = frame(signers);
      final kidOut = a.arena<Uint8>(16);
      final r = _open(a.p(envelope), envelope.length, a.p(ctx), ctx.length, a.p(ks), ks.length, a.p(ss), ss.length,
          (requireSignature == true ? 1 : requireSignature == false ? 2 : 0) | (allowV1 ? 4 : 0) | (euStrict ? 8 : 0), out, kidOut);
      if (r == 0) {
        final k = Uint8List.fromList(kidOut.asTypedList(16));
        kid = k.every((b) => b == 0) ? null : k;
      }
      ks.fillRange(0, ks.length, 0);
      return r;
    }, secret: true);
    return Opened(pt, kid);
  }

  Uint8List rewrap(Uint8List envelope, List<Uint8List> keys, {List<Uint8List> add = const [], List<Uint8List> removeKids = const []}) =>
      _call((a, out) {
        final ks = frame(keys), ad = frame(add);
        final rm = Uint8List.fromList(removeKids.expand((k) => k).toList());
        final r = _rewrap(a.p(envelope), envelope.length, a.p(ks), ks.length, a.p(ad), ad.length, a.p(rm), rm.length, out);
        ks.fillRange(0, ks.length, 0);
        return r;
      }, secret: true);

  Uint8List sign(Uint8List secret, String context, Uint8List message) => _call((a, out) {
        final ctx = _utf8(context);
        return _sign(a.p(secret), secret.length, a.p(ctx), ctx.length, a.p(message), message.length, out);
      }, secret: true);

  /// True only if BOTH the PQ and the Ed25519 signature verify. Malformed input throws.
  bool verify(Uint8List public, String context, Uint8List message, Uint8List signature) =>
      _verifyWith(_verify, public, context, message, signature);

  /// As [verify], under the opt-in EU strict policy: a suite it refuses (0x0103, 0x0105) throws POLICY.
  bool verifyEuStrict(Uint8List public, String context, Uint8List message, Uint8List signature) =>
      _verifyWith(_verifyEuStrict, public, context, message, signature);

  bool _verifyWith(_VerifyD f, Uint8List public, String context, Uint8List message, Uint8List signature) => using((arena) {
        final a = _Arena(arena, false);
        final ctx = _utf8(context);
        final r = f(a.p(public), public.length, a.p(ctx), ctx.length, a.p(message), message.length, a.p(signature), signature.length);
        if (r < 0) throw UvPqException(r);
        return r == 1;
      });

  /// One (context, message), many signers: one bool per (public, signature) pair, in order.
  /// A malformed or foreign signature is false; only a reserved context or unequal lengths throw.
  /// Quorum rules (distinct signers, threshold) stay with the caller.
  List<bool> verifyMany(String context, Uint8List message, List<Uint8List> publics, List<Uint8List> signatures) {
    if (publics.length != signatures.length) throw UvPqException(-2); // UVPQ_ERR_DECODE
    final fp = frame(publics), fs = frame(signatures);
    final r = _call((a, out) {
      final ctx = _utf8(context);
      return _verifyMany(a.p(ctx), ctx.length, a.p(message), message.length, a.p(fp), fp.length, a.p(fs), fs.length, out);
    });
    return [for (final v in r) v == 1];
  }

  Uint8List protectWithKek(Uint8List secret, Uint8List kek32, {String label = ''}) {
    if (kek32.length != 32) throw UvPqException(-13);
    return _call((a, out) {
      final l = _utf8(label);
      return _protKek(a.p(secret), secret.length, a.p(kek32), a.p(l), l.length, out);
    }, secret: true);
  }

  /// Argon2id; zeros = library defaults (64 MiB, 3 passes, 1 lane). Minimum 19 MiB / 2 passes.
  Uint8List protectWithPassphrase(Uint8List secret, String passphrase, {String label = '', int memoryKiB = 0, int passes = 0, int parallelism = 0}) =>
      _call((a, out) {
        final p = _utf8(passphrase), l = _utf8(label);
        final r = _protPass(a.p(secret), secret.length, a.p(p), p.length, memoryKiB, passes, parallelism, a.p(l), l.length, out);
        p.fillRange(0, p.length, 0);
        return r;
      }, secret: true);

  Uint8List unprotectWithKek(Uint8List blob, Uint8List kek32) {
    if (kek32.length != 32) throw UvPqException(-13);
    return _call((a, out) => _unKek(a.p(blob), blob.length, a.p(kek32), out), secret: true);
  }

  Uint8List unprotectWithPassphrase(Uint8List blob, String passphrase) => _call((a, out) {
        final p = _utf8(passphrase);
        final r = _unPass(a.p(blob), blob.length, a.p(p), p.length, out);
        p.fillRange(0, p.length, 0);
        return r;
      }, secret: true);

  /// Framed list: repeated (u32 big-endian length || object).
  static Uint8List frame(List<Uint8List> items) {
    final b = BytesBuilder(copy: false);
    for (final i in items) {
      b.add((ByteData(4)..setUint32(0, i.length)).buffer.asUint8List());
      b.add(i);
    }
    return b.takeBytes();
  }

  // ---- internals ----

  KeyPair _pair(int Function(Pointer<_Buf>, Pointer<_Buf>) f) => using((a) {
        final s = a<_Buf>(), p = a<_Buf>();
        final r = f(s, p);
        if (r != 0) throw UvPqException(r);
        return KeyPair(_take(s), _take(p));
      });

  Uint8List _call(int Function(_Arena a, Pointer<_Buf> out) f, {bool secret = false}) => using((arena) {
        final a = _Arena(arena, secret);
        final out = arena<_Buf>();
        try {
          final r = f(a, out);
          if (r != 0) {
            _free(out);
            throw UvPqException(r);
          }
          return _take(out);
        } finally {
          a.wipe();
        }
      });

  Uint8List _take(Pointer<_Buf> b) {
    final v = Uint8List.fromList(b.ref.len == 0 ? const [] : b.ref.ptr.asTypedList(b.ref.len));
    _free(b);
    return v;
  }

  static Uint8List _utf8(String s) => utf8.encode(s);

  static void _check(int r) {
    if (r != 0) throw UvPqException(r);
  }
}

/// Copies inputs into native memory; wipes copies of secret inputs afterwards.
class _Arena {
  _Arena(this.arena, this.secret);
  final Arena arena;
  final bool secret;
  final _copies = <(Pointer<Uint8>, int)>[];

  Pointer<Uint8> p(Uint8List data) {
    if (data.isEmpty) return nullptr;
    final ptr = arena<Uint8>(data.length);
    ptr.asTypedList(data.length).setAll(0, data);
    _copies.add((ptr, data.length));
    return ptr;
  }

  void wipe() {
    if (!secret) return;
    for (final (ptr, n) in _copies) {
      ptr.asTypedList(n).fillRange(0, n, 0);
    }
  }
}
