# UV-PQ TLS integration

Status 2026-12-09. Post-quantum TLS today means a **hybrid key exchange**: classical ECDH combined with ML-KEM
(FIPS 203), so recorded traffic stays confidential if either part holds. UV-PQ does not implement TLS. It gives
you one vetted profile, a way to check what a connection really negotiated, and an optional post-quantum
authentication of the session (§4). Certificates stay classical: publicly trusted ML-DSA certificates are not
available from browsers and public CAs yet, and UV-PQ cannot change that alone.

## 1. The profile

| | `prefer` (public endpoints) | `require` (links you control on both ends) |
|---|---|---|
| Protocol | TLS 1.3 only | TLS 1.3 only |
| Groups, in order | `X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`, then `X25519`, `secp384r1` | the three hybrid groups only |
| Cipher suites | `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` (256-bit keys only; since 2026-12-09) | same |
| Peer without ML-KEM | connects classically | handshake fails |

`X25519MLKEM768` is the hybrid most clients offer today; `SecP384r1MLKEM1024` is the category 5 choice for
long-lived secrets on service-to-service links. Group names are OpenSSL 3.5's. `TLS_AES_128_GCM_SHA256`, the third
OpenSSL default, is not offered: CNSA 2.0 requires AES-256, and a 256-bit key removes the questions about Grover
and multi-target attacks for little cost. A peer that offers only AES-128 fails the handshake; `assertPqTls` also
refuses a session whose suite is not in the list.

## 2. Node.js (tested)

```ts
// tested: tls-profile
import { createServer } from 'node:tls';
import * as uv from '@united-valuta/uvpq';

// Your certificate and key as usual; the profile sets protocol and groups and refuses to be weakened.
const serverOptions = uv.pqTlsServerOptions('prefer', { /* key, cert, ALPNProtocols, ... */ });
if (serverOptions.minVersion !== 'TLSv1.3' || !String(serverOptions.ecdhCurve).startsWith('X25519MLKEM768')) throw new Error('profile');
const server = createServer(serverOptions); // or https.createServer(serverOptions, app)
server.close();

// Client side: refuse to send anything unless the session is TLS 1.3 with a hybrid group.
const clientOptions = uv.pqTlsClientOptions('require', { host: 'api.example.com', port: 443 });
// const socket = tls.connect(clientOptions, () => { uv.assertPqTls(socket); socket.write(request); });
let refused = false;
try { uv.pqTlsClientOptions('require', { minVersion: 'TLSv1.2' }); } catch (e) { refused = (e as uv.UvPqError).code === 'TLS'; }
if (!refused || clientOptions.ecdhCurve !== 'X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768') throw new Error('guard');
```

What is tested (`ts/test/tls.test.ts`, real loopback handshakes on Node 24 / OpenSSL 3.5): X25519MLKEM768 is
negotiated and asserted; SecP384r1MLKEM1024 when both ends ask for it; a peer offering only
TLS_AES_128_GCM_SHA256 is refused and ChaCha20-Poly1305 is accepted; `require` refuses a classical-only peer;
`prefer` connects it and `assertPqTls` reports it; `checkPqTls` reports what a server picks with certificate
checks on; the channel binding of §4 in both directions, across sessions and refusing TLS 1.2.

## 3. Other servers (configuration from vendor documentation; not run by UV-PQ)

Check every endpoint afterwards with §5. Hybrid groups need a TLS library that has them: OpenSSL 3.5 or later,
BoringSSL/AWS-LC builds with ML-KEM, or Go 1.24 or later.

**nginx** (built against OpenSSL ≥ 3.5)
```
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1;   # 'require': leave out X25519:secp384r1
ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;   # nginx >= 1.19.4
```

**HAProxy** (built against OpenSSL ≥ 3.5)
```
global
    ssl-default-bind-options ssl-min-ver TLSv1.3
    ssl-default-bind-curves X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1
    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
```

**Apache httpd** (mod_ssl with OpenSSL ≥ 3.5)
```
SSLProtocol -all +TLSv1.3
SSLOpenSSLConfCmd Groups X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1
SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
```

**Go** (1.24 or later: `X25519MLKEM768` is in the default curve list when `CurvePreferences` is nil). To make
it explicit:
```go
cfg := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
```
Go's `crypto/tls` does not let you choose TLS 1.3 cipher suites, so the 256-bit restriction cannot be set there.

**OpenSSL-based clients** (curl, Python `ssl`, Ruby, PHP, …): with OpenSSL 3.5 the default group list already
offers X25519MLKEM768 first; nothing to configure unless the application overrides the groups.

**Java**: ML-KEM is in the JDK's JCA since JDK 24 (JEP 496); hybrid groups in JSSE depend on the JDK version.
Check your JDK's release notes; UV-PQ has not verified a JSSE configuration.

**CDNs and load balancers**: the hybrid applies between the client and the edge; set it on the edge provider and
separately on the edge-to-origin link (where `require` is usually possible).

## 4. Channel binding: post-quantum authentication of a session (optional)

A hybrid key exchange protects confidentiality. Authentication still rests on the classical certificate. For
links where both ends know each other's UV-PQ public key (service-to-service, an app talking to its own backend),
each side can sign the session's TLS exporter with a UV-PQ hybrid key:

* `signTlsBinding(socket, 'server', serverKey)` → send the bytes to the peer over the same connection;
* the peer calls `verifyTlsBinding(socket, 'server', pinnedServerPublicKey, bytes)` before trusting the session.

The signed message is a role byte plus the RFC 8446 exporter (`EXPORTER-uvpq-channel-binding-v1`, 32 bytes),
under signature context `uvpq-tls/channel-binding/v1`. A binding from another session, reflected back to its
signer, or made with another key fails (`BAD_SIGNATURE`); TLS 1.2 is refused (`TLS`). Limits: it proves the peer
holds the pinned key *now*, in *this* session; key distribution and pinning are yours (or key transparency). It
does not replace the certificate check, which stays on.

## 5. Check your endpoints

```
node ts/tools/uvpq-tls-check.ts example.com            # protocol, group, hybrid yes/no; exit 0 only if hybrid
node ts/tools/uvpq-tls-check.ts api.internal:8443 --ca ca.pem
node ts/tools/cbom.ts ./your-repo --tls example.com --summary   # inventory incl. TLS endpoints (CycloneDX CBOM)
```
`checkPqTls()` is the same check as a function. It connects with certificate checks on and reports what the
server chose when offered hybrid groups first.

## 6. What this does not give you

No ML-DSA certificates in the WebPKI (§ intro); no protection for traffic already recorded under a classical-only
key exchange; nothing for TLS 1.2 (refused by the profile). Not externally audited.
