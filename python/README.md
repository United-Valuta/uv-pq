# uvpq (Python)

Python binding for **UV-PQ**: hybrid post-quantum encryption and signatures built on NIST FIPS 203 (ML-KEM),
FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), always combined with X25519, P-384 or Ed25519.

It calls the UV-PQ C ABI through `ctypes`: build `uvpq-ffi` from the Rust core and set `UVPQ_LIB` to the library path.

```python
from uvpq import UvPq, KemSuite, SigSuite
uv = UvPq()
kem = uv.generate_kem_key(KemSuite.MLKEM1024_P384)
signer = uv.generate_sig_key(SigSuite.MLDSA65_ED25519)
env = uv.seal(b"invoice 2026-001", "acme/invoices", [kem.public], signer=signer.secret)
opened = uv.open(env, "acme/invoices", [kem.secret], signers=[signer.public], require_signature=True)
```

**Preview, not externally audited, not certified.** Licence: Apache-2.0 OR MIT.
Project: https://github.com/United-Valuta/uv-pq · Security reports: security@unitedvaluta.com
