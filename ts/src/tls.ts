// UV-PQ TLS profile for Node (TLS_INTEGRATION.md). UV-PQ adds no TLS code of its own: the hybrid key exchange is
// OpenSSL 3.5's (X25519MLKEM768 = draft-ietf-tls-ecdhe-mlkem, SecP384r1MLKEM1024), reached through node:tls.
// What this module adds: (1) one vetted set of options per mode, (2) a check that a connection really negotiated a
// hybrid group, (3) an optional channel binding: a UV-PQ hybrid signature over the TLS exporter, so a session can be
// authenticated with ML-DSA keys while WebPKI certificates are still classical.
import type { ConnectionOptions, SecureContextOptions, TLSSocket, TlsOptions } from 'node:tls';
import { connect } from 'node:tls';
import { UvPqError } from './encoding.ts';
import type { PublicKey, SecretKey } from './objects.ts';
import { sign, verify } from './objects.ts';
import type { Policy } from './suites.ts';
import { DEFAULT_POLICY } from './suites.ts';

/** Hybrid ML-KEM groups, in preference order (OpenSSL 3.5 names). */
export const PQ_TLS_HYBRID_GROUPS = ['X25519MLKEM768', 'SecP384r1MLKEM1024', 'SecP256r1MLKEM768'] as const;
/**
 * TLS 1.3 cipher suites: 256-bit keys only (CNSA 2.0 requires AES-256; a 128-bit key keeps a technical margin,
 * a 256-bit key a physical one). TLS_AES_128_GCM_SHA256, OpenSSL's third default, is not offered.
 */
export const PQ_TLS_CIPHERSUITES = ['TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256'] as const;
/** Classical groups kept in `prefer` mode for peers without ML-KEM. */
export const PQ_TLS_CLASSICAL_FALLBACK = ['X25519', 'secp384r1'] as const;

/**
 * `prefer`: hybrid groups first, classical fallback for older peers (for public endpoints).
 * `require`: hybrid groups only; a peer without ML-KEM fails the handshake (for service-to-service links you control).
 */
export type PqTlsMode = 'prefer' | 'require';

export function pqTlsGroups(mode: PqTlsMode): string {
  if (mode !== 'prefer' && mode !== 'require') throw new UvPqError('TLS', 'mode must be prefer or require');
  return [...PQ_TLS_HYBRID_GROUPS, ...(mode === 'prefer' ? PQ_TLS_CLASSICAL_FALLBACK : [])].join(':');
}

const base = (mode: PqTlsMode): SecureContextOptions => ({ minVersion: 'TLSv1.3', ecdhCurve: pqTlsGroups(mode), ciphers: PQ_TLS_CIPHERSUITES.join(':') });

/** Options for `tls.createServer` / `https.createServer`; your key, cert etc. go in `extra` and cannot weaken the profile. */
export function pqTlsServerOptions(mode: PqTlsMode, extra: TlsOptions = {}): TlsOptions {
  guard(extra);
  return { ...extra, ...base(mode) };
}

/** Options for `tls.connect` / `https.request`. */
export function pqTlsClientOptions(mode: PqTlsMode, extra: ConnectionOptions = {}): ConnectionOptions {
  guard(extra);
  return { ...extra, ...base(mode) };
}

function guard(extra: SecureContextOptions): void {
  for (const k of ['minVersion', 'maxVersion', 'ecdhCurve', 'ciphers', 'secureProtocol', 'secureOptions'] as const) {
    if (extra[k] !== undefined) throw new UvPqError('TLS', `option ${k} is set by the UV-PQ TLS profile`);
  }
}

export interface PqTlsInfo {
  protocol: string | null;
  /**
   * Negotiated key-exchange group as reported by OpenSSL; null when Node does not report it (server side, and on the
   * client side of older Node 24 builds: measured 2026-12-29, Node 24.12.0 reports no hybrid group, 24.22.1 does).
   * null is never read as hybrid, so assertPqTls then fails closed.
   */
  group: string | null;
  hybrid: boolean;
  /** Negotiated TLS 1.3 cipher suite (IANA name). */
  cipher: string | null;
}

/** What a client-side socket negotiated. */
export function pqTlsInfo(socket: TLSSocket): PqTlsInfo {
  const info = socket.getEphemeralKeyInfo() as { type?: string; name?: string } | null;
  const group = info && typeof info.name === 'string' ? info.name : null;
  const c = socket.getCipher() as { standardName?: string; name?: string } | null;
  const cipher = c ? (c.standardName ?? c.name ?? null) : null;
  return { protocol: socket.getProtocol(), group, hybrid: group !== null && (PQ_TLS_HYBRID_GROUPS as readonly string[]).includes(group), cipher };
}

/** Throws `TLS` unless the (client-side) socket is TLS 1.3 with a hybrid ML-KEM group and a 256-bit cipher suite. Call it before sending data. */
export function assertPqTls(socket: TLSSocket): PqTlsInfo {
  const i = pqTlsInfo(socket);
  if (i.protocol !== 'TLSv1.3') throw new UvPqError('TLS', `protocol ${i.protocol} is not TLS 1.3`);
  if (!i.hybrid) throw new UvPqError('TLS', `key exchange ${i.group ?? 'unknown'} is not a hybrid ML-KEM group`);
  if (i.cipher === null || !(PQ_TLS_CIPHERSUITES as readonly string[]).includes(i.cipher)) {
    throw new UvPqError('TLS', `cipher suite ${i.cipher ?? 'unknown'} is not a 256-bit suite of the profile`);
  }
  return i;
}

/**
 * Connect and report the negotiated protocol and group (for checking your own endpoints). Certificate checks stay
 * on: pass `ca` for a private CA. Offers hybrid groups first and the classical fallback, so the answer shows what
 * the server picks.
 */
export function checkPqTls(host: string, port: number, opts: { servername?: string; ca?: ConnectionOptions['ca']; timeoutMs?: number } = {}): Promise<PqTlsInfo> {
  return new Promise((resolve, reject) => {
    const s = connect(pqTlsClientOptions('prefer', { host, port, servername: opts.servername ?? host, ca: opts.ca }));
    const t = setTimeout(() => { s.destroy(); reject(new UvPqError('TLS', 'timeout')); }, opts.timeoutMs ?? 10_000);
    s.once('secureConnect', () => { clearTimeout(t); const i = pqTlsInfo(s); s.end(); resolve(i); });
    s.once('error', (e) => { clearTimeout(t); reject(new UvPqError('TLS', `handshake failed: ${e.message}`)); });
  });
}

// ---- channel binding ------------------------------------------------------------------------------------------

/** Signature context for channel bindings (distinct from every other UV-PQ context). */
export const TLS_BINDING_CONTEXT = 'uvpq-tls/channel-binding/v1';
const EXPORTER_LABEL = 'EXPORTER-uvpq-channel-binding-v1';
export type TlsRole = 'client' | 'server';

/**
 * The message a party signs: role byte || 32-byte TLS 1.3 exporter (RFC 8446 §7.5). Both ends derive the same
 * exporter; the role byte stops a signature from being reflected back to its signer.
 */
function bindingMessage(socket: TLSSocket, role: TlsRole): Buffer {
  if (role !== 'client' && role !== 'server') throw new UvPqError('TLS', 'role must be client or server');
  if (socket.getProtocol() !== 'TLSv1.3') throw new UvPqError('TLS', 'channel binding needs TLS 1.3');
  return Buffer.concat([Buffer.from([role === 'client' ? 1 : 2]), socket.exportKeyingMaterial(32, EXPORTER_LABEL, Buffer.alloc(0))]);
}

/** Sign this TLS session with a UV-PQ signing key. Send the result to the peer over the same connection. */
export function signTlsBinding(socket: TLSSocket, role: TlsRole, key: SecretKey): Buffer {
  return sign(key, TLS_BINDING_CONTEXT, bindingMessage(socket, role));
}

/**
 * Check the peer's binding against its pinned public key. `peerRole` is the role of the party that signed.
 * Throws `BAD_SIGNATURE` when it does not belong to this session or key (a binding from another session, a
 * reflected one, or one made with another key), `POLICY` when the key's suite is refused.
 */
export function verifyTlsBinding(socket: TLSSocket, peerRole: TlsRole, peerKey: PublicKey, signature: Uint8Array, policy: Policy = DEFAULT_POLICY): void {
  if (!verify(peerKey, TLS_BINDING_CONTEXT, bindingMessage(socket, peerRole), signature, policy)) {
    throw new UvPqError('BAD_SIGNATURE', 'TLS channel binding does not verify for this session and key');
  }
}
