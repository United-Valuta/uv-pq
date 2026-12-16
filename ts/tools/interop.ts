// TS <-> Rust interop (uv-pq/rust/uvpq/examples/interop.rs writes/reads the same JSON).
//   node tools/interop.ts produce <out.json>   fresh keys + objects made by the TS core
//   node tools/interop.ts consume <in.json>    open/verify everything the other side made
// The file holds throwaway test keys only; delete it after the run.

import { readFileSync, writeFileSync } from 'node:fs';
import {
  KemSuite, Kind, SigSuite, decodePublicKey, mlkem1024p384Decapsulate, mlkem1024p384Encapsulate, decodeSecretKey, encodePublicKey, encodeSecretKey, generateKemKey, generateSigKey,
  issueRotation, open, protectSecretKey, rewrap, seal, sign, unprotectSecretKey, verify, verifyRotation,
} from '../src/index.ts';
import type { PublicKey, SecretKey } from '../src/index.ts';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const unhex = (s: string) => Buffer.from(s, 'hex');
const SUITES = [SigSuite.MLDSA65_ED25519, SigSuite.MLDSA87_ED25519, SigSuite.SLHDSA128S_ED25519];
const ARGON = { memoryKiB: 19 * 1024, passes: 2, parallelism: 1 };
const KEK = Buffer.alloc(32, 0x4b);

function produce(path: string): void {
  const alice = generateKemKey();
  const bob = generateKemKey();
  const signers = SUITES.map((s) => generateSigKey(s));
  const big = Buffer.alloc(150_000);
  for (let i = 0; i < big.length; i++) big[i] = (i * 7 + 3) & 0xff;
  const msg = Buffer.from('UV-PQ interop message');
  const envelopes = [
    { context: 'uv-interop/plain', plaintext: msg, object: seal(msg, { context: 'uv-interop/plain', recipients: [alice.publicKey] }), signer: null },
    ...signers.map((s, i) => {
      const pt = i === 2 ? big : msg;
      return { context: 'uv-interop/signed', plaintext: pt, object: seal(pt, { context: 'uv-interop/signed', recipients: [bob.publicKey, alice.publicKey], signer: s }), signer: s.suite };
    }),
  ];
  // legacy v1 envelope (deprecated writer option): readers must keep opening it
  envelopes.push({ context: 'uv-interop/legacy-v1', plaintext: msg, object: seal(msg, { context: 'uv-interop/legacy-v1', recipients: [bob.publicKey, alice.publicKey], version: 1 }), signer: null });
  const rewrapped = rewrap(envelopes[0].object, { using: [alice], add: [bob.publicKey], remove: [alice.publicKey.kid] });
  envelopes.push({ context: 'uv-interop/plain', plaintext: msg, object: rewrapped, signer: null });
  const newKem = generateKemKey();
  const newSig = generateSigKey(SigSuite.MLDSA87_ED25519);
  // KEM suite 0x0002 (MLKEM1024-P384): raw KEM and a signed two-suite envelope.
  const carol = generateKemKey(KemSuite.MLKEM1024_P384);
  const raw = mlkem1024p384Encapsulate(carol.publicKey.key);
  const llObject = seal(big, { context: 'uv-interop/long-lived', recipients: [bob.publicKey, carol.publicKey], signer: signers[1] });
  const out = {
    producer: 'ts',
    alice: hex(encodeSecretKey(alice)),
    carol: hex(encodeSecretKey(carol)),
    carol_raw: { ct: hex(raw.ciphertext), ss: hex(raw.sharedSecret) },
    long_lived: { context: 'uv-interop/long-lived', plaintext: hex(big), object: hex(llObject), signer: signers[1].suite },
    signer_publics: signers.map((s) => hex(encodePublicKey(s.publicKey))),
    envelopes: envelopes.map((e) => ({ context: e.context, plaintext: hex(e.plaintext), object: hex(e.object), signer: e.signer })),
    signatures: signers.map((s) => ({ suite: s.suite, context: 'uv-interop/sig', message: hex(msg), object: hex(sign(s, 'uv-interop/sig', msg)) })),
    protected: [
      { method: 'kek', kid: hex(alice.publicKey.kid), kind: Kind.KemSecretKey, label: 'interop-kek', blob: hex(protectSecretKey(alice, { kek: KEK }, 'interop-kek')) },
      { method: 'argon2id', kid: hex(signers[0].publicKey.kid), kind: Kind.SigSecretKey, label: 'interop-pass', blob: hex(protectSecretKey(signers[0], { passphrase: 'correct horse battery staple', argon2: ARGON }, 'interop-pass')) },
    ],
    rotations: [
      { new_kid: hex(newKem.publicKey.kid), stmt: hex(issueRotation({ authority: signers[0], oldKey: alice.publicKey, newKey: newKem.publicKey, issuedAtMs: 1_765_000_000_000n, oldKeyNotAfterMs: 1_766_000_000_000n, reason: 1 })) },
      { new_kid: hex(newSig.publicKey.kid), stmt: hex(issueRotation({ authority: signers[0], oldKey: signers[1].publicKey, newKey: newSig.publicKey, newSecret: newSig, issuedAtMs: 1_765_000_000_000n, oldKeyNotAfterMs: 1_766_000_000_000n, reason: 3 })) },
    ],
  };
  writeFileSync(path, JSON.stringify(out, null, 1));
  console.log(`ts produced ${envelopes.length} envelopes + 1 KEM-0x0002 envelope/raw pair, ${out.signatures.length} signatures, 2 protected keys, 2 rotations -> ${path}`);
}

function check(cond: boolean, what: string): void {
  if (!cond) throw new Error(`interop FAIL: ${what}`);
}

function consume(path: string): void {
  const j = JSON.parse(readFileSync(path, 'utf8'));
  const alice: SecretKey = decodeSecretKey(unhex(j.alice), Kind.KemSecretKey);
  const signers: PublicKey[] = j.signer_publics.map((p: string) => decodePublicKey(unhex(p), Kind.SigPublicKey));
  let n = 0;
  const versions = new Set<number>(j.envelopes.map((e: { object: string }) => unhex(e.object)[4]));
  check(versions.has(1) && versions.has(2), `producer made v1 and v2 envelopes (got ${[...versions]})`);
  check(unhex(j.long_lived.object)[4] === 2, 'default seal writes envelope v2');
  for (const e of j.envelopes) {
    // the rewrapped envelope was moved to bob only; alice must be refused there
    try {
      const r = open(unhex(e.object), { context: e.context, keys: [alice], signers, requireSignature: e.signer !== null, allowV1: true });
      check(r.plaintext.equals(unhex(e.plaintext)), `envelope plaintext (${e.context})`);
      check((r.signer?.suite ?? null) === e.signer, 'envelope signer suite');
    } catch (err) {
      check((err as { code?: string }).code === 'NO_KEY' && e === j.envelopes[j.envelopes.length - 1], `envelope open: ${(err as Error).message}`);
    }
    n++;
  }
  for (const s of j.signatures) {
    const pk = signers.find((p) => p.suite === s.suite)!;
    check(verify(pk, s.context, unhex(s.message), unhex(s.object)), `signature suite 0x${s.suite.toString(16)}`);
    check(!verify(pk, s.context, Buffer.from('tampered'), unhex(s.object)), 'signature must reject other message');
    n++;
  }
  for (const p of j.protected) {
    const prot = p.method === 'kek' ? { kek: KEK } : { passphrase: 'correct horse battery staple' };
    const r = unprotectSecretKey(unhex(p.blob), prot, p.kind);
    check(hex(r.key.publicKey.kid) === p.kid && r.label === p.label, `protected key (${p.method})`);
    n++;
  }
  for (const r of j.rotations) {
    const rot = verifyRotation(unhex(r.stmt), signers[0]);
    check(hex(rot.newKey.kid) === r.new_kid, 'rotation new key');
    n++;
  }
  if (j.carol) {
    const carol: SecretKey = decodeSecretKey(unhex(j.carol), Kind.KemSecretKey);
    check(carol.suite === KemSuite.MLKEM1024_P384, 'carol is KEM suite 0x0002');
    check(mlkem1024p384Decapsulate(unhex(j.carol_raw.ct), carol.key).equals(unhex(j.carol_raw.ss)), 'MLKEM1024-P384 raw decapsulation');
    const ll = j.long_lived;
    const r = open(unhex(ll.object), { context: ll.context, keys: [carol], signers, requireSignature: true, allowV1: true });
    check(r.plaintext.equals(unhex(ll.plaintext)) && r.signer?.suite === ll.signer, 'KEM-0x0002 envelope');
    n += 2;
  } else {
    throw new Error(`interop FAIL: ${j.producer} produced no KEM suite 0x0002 objects`);
  }
  console.log(`ts consumed ${n} objects from ${j.producer}: all ok`);
}

const [mode, file] = process.argv.slice(2);
if (mode === 'produce') produce(file);
else if (mode === 'consume') consume(file);
else throw new Error('usage: interop.ts produce|consume <file>');
