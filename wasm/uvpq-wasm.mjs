// United Valuta PQ (UV-PQ v1) in the browser: loader for uvpq_ffi.wasm (the Rust core built for
// wasm32-unknown-unknown). Built on NIST FIPS 203/204/205, always hybrid with X25519/Ed25519.
// Not yet externally audited. Zero dependencies; works in browsers, Node >= 19, Deno, Workers.
//
//   const uv = await UvPqWasm.load(await fetch('/uvpq_ffi.wasm').then((r) => r.arrayBuffer()));
//   const env = uv.seal(bytes, 'uvchat/web', [pub]);
//
// Keys are UV-PQ objects (SPEC.md §4), byte-identical to the TS, Rust, Dart and Kotlin cores.

const CODES = {
  '-1': 'ENCODE', '-2': 'DECODE', '-3': 'VERSION', '-4': 'SUITE', '-5': 'POLICY', '-6': 'CONTEXT',
  '-7': 'NO_KEY', '-8': 'AUTH', '-9': 'TRUNCATED', '-10': 'UNSIGNED', '-11': 'SIGNER_UNKNOWN',
  '-12': 'BAD_SIGNATURE', '-13': 'KEY', '-14': 'KEM', '-15': 'BACKEND', '-20': 'NULL', '-99': 'PANIC',
};

export class UvPqWasmError extends Error {
  constructor(status) {
    super(CODES[status] ?? 'UNKNOWN');
    this.status = status;
    this.code = CODES[status] ?? 'UNKNOWN';
  }
}

export const SigSuite = { MLDSA65_ED25519: 0x0101, MLDSA87_ED25519: 0x0102, SLHDSA128S_ED25519: 0x0103 };
/** KEM suites: 0x0001 X-Wing (default), 0x0002 MLKEM1024-P384 (long-lived data). */
export const KemSuite = { XWING: 0x0001, MLKEM1024_P384: 0x0002 };

const enc = new TextEncoder();

/** Framed list: repeated (u32 big-endian length || object). */
export function frame(items) {
  const total = items.reduce((n, i) => n + 4 + i.length, 0);
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  let off = 0;
  for (const i of items) {
    dv.setUint32(off, i.length);
    out.set(i, off + 4);
    off += 4 + i.length;
  }
  return out;
}

export class UvPqWasm {
  static async load(source) {
    let memory;
    const imports = {
      env: {
        uvpq_host_random(ptr, len) {
          try {
            globalThis.crypto.getRandomValues(new Uint8Array(memory.buffer, ptr, len));
            return 0;
          } catch {
            return 1; // fail closed
          }
        },
      },
    };
    const { instance } = source instanceof WebAssembly.Module
      ? { instance: await WebAssembly.instantiate(source, imports) }
      : await WebAssembly.instantiate(source, imports);
    memory = instance.exports.memory;
    return new UvPqWasm(instance.exports);
  }

  constructor(x) {
    this.x = x;
  }

  get version() {
    const p = this.x.uvpq_version();
    const m = new Uint8Array(this.x.memory.buffer);
    let e = p;
    while (m[e] !== 0) e++;
    return new TextDecoder().decode(m.subarray(p, e));
  }

  // ---- memory helpers: every call copies inputs in, wipes secret copies, frees everything ----
  #run(fn, secret) {
    const allocs = [];
    const put = (bytes) => {
      const b = bytes ?? new Uint8Array(0);
      if (b.length === 0) return [0, 0];
      const p = this.x.uvpq_alloc(b.length);
      new Uint8Array(this.x.memory.buffer, p, b.length).set(b);
      allocs.push([p, b.length]);
      return [p, b.length];
    };
    const raw = (n) => {
      const p = this.x.uvpq_alloc(n);
      new Uint8Array(this.x.memory.buffer, p, n).fill(0);
      allocs.push([p, n]);
      return p;
    };
    try {
      return fn(put, raw);
    } finally {
      for (const [p, n] of allocs) {
        if (secret) new Uint8Array(this.x.memory.buffer, p, n).fill(0);
        this.x.uvpq_dealloc(p, n); // also zeroizes
      }
    }
  }

  #take(bufPtr) {
    const dv = new DataView(this.x.memory.buffer);
    const p = dv.getUint32(bufPtr, true), n = dv.getUint32(bufPtr + 4, true);
    const out = new Uint8Array(new Uint8Array(this.x.memory.buffer, p, n)); // copy
    this.x.uvpq_buf_free(bufPtr);
    return out;
  }

  #check(r, bufPtr) {
    if (r < 0) {
      if (bufPtr) this.x.uvpq_buf_free(bufPtr);
      throw new UvPqWasmError(r);
    }
    return r;
  }

  #pair(call) {
    return this.#run((put, raw) => {
      const s = raw(8), p = raw(8);
      this.#check(call(s, p));
      return { secret: this.#take(s), public: this.#take(p) };
    }, true);
  }

  /** Default X-Wing (unchanged); pass KemSuite.MLKEM1024_P384 for long-lived data. */
  generateKemKey(suite = KemSuite.XWING) {
    return this.#pair((s, p) => this.x.uvpq_kem_generate_suite(suite, s, p));
  }

  generateSigKey(suite) {
    return this.#pair((s, p) => this.x.uvpq_sig_generate(suite, s, p));
  }

  // Raw KEM (protocol building block): RAW keys, not UV-PQ objects. secret = 32-byte seed.
  /** { seed, public } raw key pair of KEM `suite` (0x0001 X-Wing, 0x0002 MLKEM1024-P384). */
  kemGenerateRaw(suite = KemSuite.XWING) {
    const { secret, public: pub } = this.#pair((s, p) => this.x.uvpq_kem_generate_raw(suite, s, p));
    return { seed: secret, public: pub };
  }

  /** Deterministic raw public key from a 32-byte seed (test vectors, re-derivation). */
  kemPublicFromSeed(suite, seed) {
    return this.#run((put, raw) => {
      const out = raw(8);
      this.#check(this.x.uvpq_kem_generate_derand(suite, ...put(seed), out), out);
      return this.#take(out);
    }, true);
  }

  /** { ciphertext, sharedSecret } for a raw public key. Wipe sharedSecret after use. */
  kemEncapsulate(suite, pub) {
    return this.#run((put, raw) => {
      const ct = raw(8), ss = raw(32);
      this.#check(this.x.uvpq_kem_encapsulate(suite, ...put(pub), ct, ss), ct);
      const sharedSecret = new Uint8Array(new Uint8Array(this.x.memory.buffer, ss, 32));
      return { ciphertext: this.#take(ct), sharedSecret };
    }, true);
  }

  /** 32-byte shared secret (implicit rejection: a wrong ciphertext gives a random secret). */
  kemDecapsulate(suite, seed, ciphertext) {
    return this.#run((put, raw) => {
      const ss = raw(32);
      this.#check(this.x.uvpq_kem_decapsulate(suite, ...put(seed), ...put(ciphertext), ss));
      return new Uint8Array(new Uint8Array(this.x.memory.buffer, ss, 32));
    }, true);
  }

  publicKey(secret) {
    return this.#run((put, raw) => {
      const out = raw(8);
      this.#check(this.x.uvpq_public_key(...put(secret), out), out);
      return this.#take(out);
    }, true);
  }

  keyId(pub) {
    return this.#run((put, raw) => {
      const out = raw(16);
      this.#check(this.x.uvpq_key_id(...put(pub), out));
      return new Uint8Array(new Uint8Array(this.x.memory.buffer, out, 16));
    }, false);
  }

  seal(plaintext, context, recipients, signer) {
    return this.#run((put, raw) => {
      const out = raw(8);
      this.#check(this.x.uvpq_seal(...put(plaintext), ...put(enc.encode(context)), ...put(frame(recipients)), ...put(signer), out), out);
      return this.#take(out);
    }, true);
  }

  /**
   * Returns { plaintext, signerKid } (signerKid null when unsigned). Like the TS reference: giving `signers`
   * requires a signature unless `requireSignature: false` is passed explicitly.
   */
  open(envelope, context, keys, { signers = [], requireSignature, allowV1 = false } = {}) {
    return this.#run((put, raw) => {
      const out = raw(8), kid = raw(16);
      this.#check(this.x.uvpq_open(...put(envelope), ...put(enc.encode(context)), ...put(frame(keys)), ...put(frame(signers)),
        (requireSignature === true ? 1 : requireSignature === false ? 2 : 0) | (allowV1 === true ? 4 : 0), out, kid), out);
      const k = new Uint8Array(new Uint8Array(this.x.memory.buffer, kid, 16));
      return { plaintext: this.#take(out), signerKid: k.every((b) => b === 0) ? null : k };
    }, true);
  }

  rewrap(envelope, keys, { add = [], removeKids = [] } = {}) {
    return this.#run((put, raw) => {
      const out = raw(8);
      const rm = new Uint8Array(removeKids.length * 16);
      removeKids.forEach((k, i) => rm.set(k, i * 16));
      this.#check(this.x.uvpq_rewrap(...put(envelope), ...put(frame(keys)), ...put(frame(add)), ...put(rm), out), out);
      return this.#take(out);
    }, true);
  }

  sign(secret, context, message) {
    return this.#run((put, raw) => {
      const out = raw(8);
      this.#check(this.x.uvpq_sign(...put(secret), ...put(enc.encode(context)), ...put(message), out), out);
      return this.#take(out);
    }, true);
  }

  /** One (context, message), many signers: one boolean per [public, signature] pair. Malformed or foreign = false;
   *  a reserved context or unequal lengths throw. Quorum rules stay with the caller. */
  verifyMany(context, message, items) {
    return this.#run((put, raw) => {
      const out = raw(8);
      this.#check(this.x.uvpq_verify_many(...put(enc.encode(context)), ...put(message), ...put(frame(items.map((i) => i[0]))),
        ...put(frame(items.map((i) => i[1]))), out), out);
      return Array.from(this.#take(out), (b) => b === 1);
    }, false);
  }

  /** true only if BOTH the PQ and the Ed25519 signature verify; malformed input throws. */
  verify(pub, context, message, signature) {
    return this.#run((put) => this.#check(this.x.uvpq_verify(...put(pub), ...put(enc.encode(context)), ...put(message), ...put(signature))) === 1, false);
  }

  protectWithKek(secret, kek32, label = '') {
    if (kek32.length !== 32) throw new UvPqWasmError(-13);
    return this.#run((put, raw) => {
      const out = raw(8);
      this.#check(this.x.uvpq_protect_kek(...put(secret), put(kek32)[0], ...put(enc.encode(label)), out), out);
      return this.#take(out);
    }, true);
  }

  unprotectWithKek(blob, kek32) {
    if (kek32.length !== 32) throw new UvPqWasmError(-13);
    return this.#run((put, raw) => {
      const out = raw(8);
      this.#check(this.x.uvpq_unprotect_kek(...put(blob), put(kek32)[0], out), out);
      return this.#take(out);
    }, true);
  }

  /** Argon2id; zeros = defaults (64 MiB, 3 passes, 1 lane). Minimum 19 MiB / 2 passes. */
  protectWithPassphrase(secret, passphrase, { memoryKiB = 0, passes = 0, parallelism = 0, label = '' } = {}) {
    return this.#run((put, raw) => {
      const out = raw(8);
      this.#check(this.x.uvpq_protect_passphrase(...put(secret), ...put(enc.encode(passphrase)), memoryKiB, passes, parallelism, ...put(enc.encode(label)), out), out);
      return this.#take(out);
    }, true);
  }

  unprotectWithPassphrase(blob, passphrase) {
    return this.#run((put, raw) => {
      const out = raw(8);
      this.#check(this.x.uvpq_unprotect_passphrase(...put(blob), ...put(enc.encode(passphrase)), out), out);
      return this.#take(out);
    }, true);
  }
}
