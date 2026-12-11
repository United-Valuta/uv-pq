// UV-PQ TLS profile (src/tls.ts, TLS_INTEGRATION.md): real TLS 1.3 handshakes on loopback through node:tls /
// OpenSSL 3.5. The test certificate is made per run with the openssl CLI (test-only, deleted afterwards); without
// the CLI the handshake tests are skipped, unless UVPQ_REQUIRE_OPENSSL_CLI=1 (CI).
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import type { ConnectionOptions, TLSSocket, TlsOptions } from 'node:tls';
import { connect, createServer } from 'node:tls';
import {
  SigSuite, UvPqError, assertPqTls, checkPqTls, generateSigKey, pqTlsClientOptions, pqTlsGroups, pqTlsInfo, pqTlsServerOptions,
  signTlsBinding, verifyTlsBinding,
} from '../src/index.ts';

const code = (c: string) => (e: unknown) => e instanceof UvPqError && e.code === c;
let dir = '';
let pem: { key: Buffer; cert: Buffer } | null = null;

before(() => {
  dir = mkdtempSync(join(tmpdir(), 'uvpq-tls-'));
  const cnf = join(dir, 'empty.cnf');
  writeFileSync(cnf, '');
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem'),
      '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'], { stdio: 'ignore', env: { ...process.env, OPENSSL_CONF: cnf, MSYS_NO_PATHCONV: '1' } });
    pem = { key: readFileSync(join(dir, 'k.pem')), cert: readFileSync(join(dir, 'c.pem')) };
  } catch {
    if (process.env.UVPQ_REQUIRE_OPENSSL_CLI === '1') throw new Error('openssl CLI required');
  }
});
after(() => rmSync(dir, { recursive: true, force: true }));

/** Start a server, connect a client, hand both sockets to `fn`. */
async function pair(server: TlsOptions, client: ConnectionOptions, fn: (c: TLSSocket, s: TLSSocket) => void | Promise<void>): Promise<void> {
  const srv = createServer(server);
  const serverSide = new Promise<TLSSocket>((res) => srv.once('secureConnection', res));
  srv.on('tlsClientError', () => {});
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address() as AddressInfo;
  try {
    const c = await new Promise<TLSSocket>((res, rej) => {
      const s = connect({ ...client, host: '127.0.0.1', port, servername: 'localhost', ca: pem!.cert });
      s.once('secureConnect', () => res(s));
      s.once('error', rej);
    });
    const s = await serverSide;
    try { await fn(c, s); } finally { c.destroy(); s.destroy(); }
  } finally {
    srv.close();
  }
}

const srvOpts = (mode: 'prefer' | 'require') => pqTlsServerOptions(mode, { key: pem!.key, cert: pem!.cert });
const skip = () => (pem ? false : 'openssl CLI not available');

test('profile options: TLS 1.3 only, hybrid groups first, the profile cannot be weakened', () => {
  assert.equal(pqTlsGroups('require'), 'X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768');
  assert.equal(pqTlsGroups('prefer'), 'X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519:secp384r1');
  assert.equal(pqTlsClientOptions('require').minVersion, 'TLSv1.3');
  assert.throws(() => pqTlsServerOptions('prefer', { minVersion: 'TLSv1.2' }), code('TLS'));
  assert.throws(() => pqTlsClientOptions('require', { ecdhCurve: 'X25519' }), code('TLS'));
  assert.throws(() => pqTlsGroups('off' as 'prefer'), code('TLS'));
  assert.throws(() => pqTlsServerOptions('prefer', { ciphers: 'TLS_AES_128_GCM_SHA256' }), code('TLS'));
  assert.equal(pqTlsServerOptions('require').ciphers, 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256');
});

test('256-bit cipher suites only: a peer that offers only TLS_AES_128_GCM_SHA256 is refused', { skip: skip() }, async () => {
  await assert.rejects(pair(srvOpts('prefer'), { minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768', ciphers: 'TLS_AES_128_GCM_SHA256' }, () => {}));
  await pair(srvOpts('prefer'), { minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768', ciphers: 'TLS_CHACHA20_POLY1305_SHA256' }, (c) => {
    assert.equal(assertPqTls(c).cipher, 'TLS_CHACHA20_POLY1305_SHA256');
  });
});

test('hybrid handshake: X25519MLKEM768 negotiated and asserted', { skip: skip() }, async () => {
  await pair(srvOpts('prefer'), pqTlsClientOptions('require'), (c) => {
    const i = assertPqTls(c);
    assert.deepEqual(i, { protocol: 'TLSv1.3', group: 'X25519MLKEM768', hybrid: true, cipher: 'TLS_AES_256_GCM_SHA384' });
  });
});

test('category 5 links: SecP384r1MLKEM1024 when both ends ask for it', { skip: skip() }, async () => {
  await pair(srvOpts('require'), { minVersion: 'TLSv1.3', ecdhCurve: 'SecP384r1MLKEM1024' }, (c) => {
    assert.equal(assertPqTls(c).group, 'SecP384r1MLKEM1024');
  });
});

test('require mode refuses a classical-only peer; prefer mode connects it but assertPqTls says so', { skip: skip() }, async () => {
  await assert.rejects(pair(srvOpts('require'), { minVersion: 'TLSv1.3', ecdhCurve: 'X25519' }, () => {}));
  await pair(srvOpts('prefer'), { minVersion: 'TLSv1.3', ecdhCurve: 'X25519' }, (c) => {
    assert.deepEqual(pqTlsInfo(c), { protocol: 'TLSv1.3', group: 'X25519', hybrid: false, cipher: 'TLS_AES_256_GCM_SHA384' });
    assert.throws(() => assertPqTls(c), code('TLS'));
  });
});

test('checkPqTls reports what a server negotiates, with certificate checks on', { skip: skip() }, async () => {
  const srv = createServer(srvOpts('prefer'), (s) => s.end());
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address() as AddressInfo;
  try {
    assert.deepEqual(await checkPqTls('127.0.0.1', port, { servername: 'localhost', ca: pem!.cert }), { protocol: 'TLSv1.3', group: 'X25519MLKEM768', hybrid: true, cipher: 'TLS_AES_256_GCM_SHA384' });
    await assert.rejects(checkPqTls('127.0.0.1', port, { servername: 'localhost' }), code('TLS')); // untrusted certificate
  } finally {
    srv.close();
  }
});

test('channel binding: ML-DSA hybrid signature over the TLS exporter, both directions', { skip: skip() }, async () => {
  const serverKey = generateSigKey(SigSuite.MLDSA65_ED25519);
  const clientKey = generateSigKey(SigSuite.MLDSA65_ED25519);
  const other = generateSigKey(SigSuite.MLDSA65_ED25519);
  let earlier: Buffer | null = null;
  await pair(srvOpts('require'), pqTlsClientOptions('require'), (c, s) => {
    const fromServer = signTlsBinding(s, 'server', serverKey);
    verifyTlsBinding(c, 'server', serverKey.publicKey, fromServer);
    const fromClient = signTlsBinding(c, 'client', clientKey);
    verifyTlsBinding(s, 'client', clientKey.publicKey, fromClient);
    // reflected back with the other role, or checked against another key: refused
    assert.throws(() => verifyTlsBinding(c, 'client', serverKey.publicKey, fromServer), code('BAD_SIGNATURE'));
    assert.throws(() => verifyTlsBinding(c, 'server', other.publicKey, fromServer));
    earlier = fromServer;
  });
  // a binding from an earlier session does not verify in a new one
  await pair(srvOpts('require'), pqTlsClientOptions('require'), (c) => {
    assert.throws(() => verifyTlsBinding(c, 'server', serverKey.publicKey, earlier!), code('BAD_SIGNATURE'));
  });
});

test('channel binding refuses TLS 1.2', { skip: skip() }, async () => {
  const key = generateSigKey(SigSuite.MLDSA65_ED25519);
  await pair({ key: pem!.key, cert: pem!.cert, maxVersion: 'TLSv1.2' }, { maxVersion: 'TLSv1.2' }, (c) => {
    assert.throws(() => signTlsBinding(c, 'client', key), code('TLS'));
  });
});
