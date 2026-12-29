// Offline check of the framework fields uvpq-scan adds for the negotiated TLS key exchange (no network).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { keyExchangeFrameworks } from '../tools/scan.ts';

test('hybrid X25519MLKEM768: handbook score 0, ACM v3 R, no EU roadmap deadline', () => {
  const f = keyExchangeFrameworks('X25519MLKEM768', true);
  assert.equal(f.nlHandbookQuantumWeakness, '0');
  assert.match(f.eccgAcm3, /^R: TLS 1\.3 supported group/);
  assert.equal(f.euRoadmap, undefined);
});

test('classical X25519 fallback: handbook score 2, EU roadmap deadline, ACM v3 A with hybrid advice', () => {
  const f = keyExchangeFrameworks('X25519', false);
  assert.equal(f.nlHandbookQuantumWeakness, '2');
  assert.match(f.euRoadmap, /2030/);
  assert.match(f.eccgAcm3, /^A \(admissible\); quantum-vulnerable/);
});

test('classical NIST curve fallback is reported as ECDH and still quantum-vulnerable', () => {
  const f = keyExchangeFrameworks('prime256v1', false);
  assert.equal(f.nlHandbookQuantumWeakness, '2');
  assert.match(f.eccgAcm3, /^A \(admissible\)/);
});
