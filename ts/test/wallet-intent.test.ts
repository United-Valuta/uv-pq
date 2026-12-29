// Wallet intents: UV-internal wallet instructions signed with a hybrid key. On-chain keys and addresses are untouched.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as uv from '../src/index.ts';

const code = (c: string) => (e: unknown) => e instanceof uv.UvPqError && e.code === c;

const key = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
const other = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
const payload = Buffer.from('{"chain":"eip155:56","to":"0x00000000000000000000000000000000000000b2","amount":"1000","nonce":7}');
const T = 1_800_000_000_000n;

function intent(over: Partial<uv.WalletIntent> = {}): uv.WalletIntent {
  return {
    account: 'acct_1', wallet: 'wal_1', chain: 'eip155:56', operation: 'op_1',
    from: '0x00000000000000000000000000000000000000a1', to: '0x00000000000000000000000000000000000000b2',
    asset: 'native', amount: '1000', nonce: Buffer.alloc(16, 3), notBeforeMs: T, expiresMs: T + 300_000n,
    policy: 'wallet-send/v1', payloadHash: uv.intentPayloadHash(payload), ...over,
  };
}

function verifier(seen = new Set<string>()) {
  return (now = T + 1n, p: Uint8Array = payload, over: Partial<uv.WalletIntentExpect> = {}): uv.WalletIntentExpect => ({
    account: 'acct_1', wallet: 'wal_1', chain: 'eip155:56', payload: p, nowMs: now,
    nonceSeen: (n) => seen.has(n.toString('hex')), ...over,
  });
}

test('a signed intent verifies and binds every field; the nonce is single use', () => {
  const seen = new Set<string>();
  const ex = verifier(seen);
  const signed = uv.signWalletIntent(key, intent());
  const got = uv.verifyWalletIntent(key.publicKey, signed, ex());
  assert.equal(got.amount, '1000');
  assert.equal(got.to, '0x00000000000000000000000000000000000000b2');
  seen.add(got.nonce.toString('hex'));
  assert.throws(() => uv.verifyWalletIntent(key.publicKey, signed, ex()), code('AUTH'), 'replay');
  assert.equal(uv.WALLET_INTENT_CONTEXT, 'uv-wallet/intent');
});

test('substitution is refused: account, wallet, chain, payload; window and signer', () => {
  const ex = verifier();
  const signed = uv.signWalletIntent(key, intent());
  assert.throws(() => uv.verifyWalletIntent(key.publicKey, signed, ex(T + 1n, payload, { account: 'acct_2' })), code('AUTH'));
  assert.throws(() => uv.verifyWalletIntent(key.publicKey, signed, ex(T + 1n, payload, { wallet: 'wal_2' })), code('AUTH'));
  assert.throws(() => uv.verifyWalletIntent(key.publicKey, signed, ex(T + 1n, payload, { chain: 'eip155:97' })), code('AUTH'));
  const swapped = Buffer.from(payload.toString().replace('1000', '9000'));
  assert.throws(() => uv.verifyWalletIntent(key.publicKey, signed, ex(T + 1n, swapped)), code('AUTH'), 'other payload');
  assert.throws(() => uv.verifyWalletIntent(key.publicKey, signed, ex(T - 1n)), code('AUTH'), 'not yet valid');
  assert.throws(() => uv.verifyWalletIntent(key.publicKey, signed, ex(T + 300_000n)), code('AUTH'), 'expired');
  assert.throws(() => uv.verifyWalletIntent(other.publicKey, signed, ex()), code('BAD_SIGNATURE'));
  for (const i of [20, 100, signed.length - 1]) {
    const bad = Buffer.from(signed);
    bad[i] ^= 1;
    assert.throws(() => uv.verifyWalletIntent(key.publicKey, bad, ex()));
  }
  // signatures from other UV-PQ contexts (a log checkpoint by the same key) are not intents
  const cp = uv.signCheckpoint(key, { log: 'l', seq: 0n, size: 1n, head: Buffer.alloc(32, 1), timeMs: 1n, prev: uv.GENESIS });
  assert.throws(() => uv.verifyWalletIntent(key.publicKey, cp, ex()));
  // reader policy applies (category-5 policy refuses an ML-DSA-65 key)
  assert.throws(() => uv.verifyWalletIntent(key.publicKey, signed, ex(), uv.CAT5_POLICY), code('POLICY'));
});

test('malformed intents cannot be signed: amount, nonce, window, payload hash, empty fields', () => {
  for (const amount of ['', '-1', '01', '1.5', '1e3', '0x10', '1'.repeat(79)]) {
    assert.throws(() => uv.signWalletIntent(key, intent({ amount })), code('ENCODE'), amount);
  }
  assert.equal(uv.verifyWalletIntent(key.publicKey, uv.signWalletIntent(key, intent({ amount: '0' })), verifier()()).amount, '0');
  assert.throws(() => uv.signWalletIntent(key, intent({ nonce: Buffer.alloc(15) })), code('ENCODE'));
  assert.throws(() => uv.signWalletIntent(key, intent({ expiresMs: T })), code('ENCODE'), 'empty window');
  assert.throws(() => uv.signWalletIntent(key, intent({ expiresMs: T + uv.WALLET_INTENT_MAX_WINDOW_MS + 1n })), code('ENCODE'), 'window > 15 min');
  assert.throws(() => uv.signWalletIntent(key, intent({ payloadHash: Buffer.alloc(32) })), code('ENCODE'));
  assert.throws(() => uv.signWalletIntent(key, intent({ to: '' })), code('ENCODE'));
});

test('A-F2: the wallet intent context is reserved for the library', () => {
  // public sign/verify/verifyMany refuse it, so a caller-chosen (context, message) signer is never an intent oracle
  assert.throws(() => uv.sign(key, uv.WALLET_INTENT_CONTEXT, Buffer.from('x')), code('CONTEXT'));
  const any = uv.sign(key, 'app/other', Buffer.from('x'));
  assert.throws(() => uv.verify(key.publicKey, uv.WALLET_INTENT_CONTEXT, Buffer.from('x'), any), code('CONTEXT'));
  assert.throws(() => uv.verifyMany(uv.WALLET_INTENT_CONTEXT, Buffer.from('x'), [[key.publicKey, any]]), code('CONTEXT'));
  // positive control: neighbouring contexts stay usable, and real intents still sign and verify
  assert.ok(uv.verify(key.publicKey, 'uv-wallet/intent2', Buffer.from('x'), uv.sign(key, 'uv-wallet/intent2', Buffer.from('x'))));
  const got = uv.verifyWalletIntent(key.publicKey, uv.signWalletIntent(key, intent()), verifier()());
  assert.equal(got.amount, '1000');
});
