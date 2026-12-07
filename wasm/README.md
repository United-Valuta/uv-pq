# UV-PQ in the browser (WebAssembly)

`uvpq-wasm.mjs` loads `uvpq_ffi.wasm`, which is the Rust core (`rust/uvpq-ffi`) built for `wasm32-unknown-unknown`.
Zero dependencies. The module's only import is `env.uvpq_host_random`, backed by `crypto.getRandomValues`.
If randomness is unavailable, every operation that needs it fails closed.
Built on NIST FIPS 203/204/205, always hybrid with X25519/Ed25519. **Not yet externally audited.**

```js
import { UvPqWasm, SigSuite } from './uvpq-wasm.mjs';
const uv = await UvPqWasm.load(await fetch('/uvpq_ffi.wasm').then((r) => r.arrayBuffer()));
const me = uv.generateKemKey();
const env = uv.seal(bytes, 'uvchat/web', [me.public]);
const { plaintext } = uv.open(env, 'uvchat/web', [me.secret]);
```

Build and test:
```
cd ../rust && cargo build --release --target wasm32-unknown-unknown -p uvpq-ffi   # 603 kB
cd .. && node --test wasm/test.mjs
```
Result 2026-12-07 (Node 24, V8): 4/4.
- The WASM build opens and verifies every TS-made vector.
- TS opens envelopes made by WASM and vice versa (150 kB, two recipients, all three signature suites).
- Signatures, rewrap and KEK/Argon2id-protected keys interoperate in both directions.
- 100 failing calls leave the instance usable.

Notes
- Not yet run inside a browser tab; Node uses the same WebAssembly engine and Web Crypto
  `getRandomValues`. Bundling it into a site is the product team's step.
- On wasm32-unknown-unknown a Rust panic aborts (traps) instead of returning `UVPQ_ERR_PANIC`;
  reload the instance after a trap. The fuzzer found no panics in the core.
- Argon2id at the 64 MiB default is slow in WASM; use a KEK from WebAuthn/OS where possible.
