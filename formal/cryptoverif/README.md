# Computational proofs of the hybrid KEM combiners (CryptoVerif, started 2026-12-11)

The ProVerif models in `formal/` are symbolic: they assume perfect primitives. These CryptoVerif models are
computational: they state the hybrid claim as a reduction with explicit probabilities, under named assumptions.

| Model | Combiner | Attacker controls | Assumptions | Status |
|---|---|---|---|---|
| `xwing_classical_broken.ocv` | KEM 0x0001 X-Wing | the whole classical half (chooses ss_X, ct_X, pk_X) | ML-KEM IND-CCA2; SHA3-256 random oracle | first CI run pending |
| `xwing_pq_broken.ocv` | KEM 0x0001 X-Wing | the whole ML-KEM half (chooses ss_M) | Gap-DH in a prime-order group; SHA3-256 random oracle; ML-KEM C2PRI on paper (see file header) | first CI run pending |

Query in both: the challenge shared secret is indistinguishable from random while every other decapsulation
is answered (IND-CCA). Run: `bash formal/cryptoverif/check.sh` (needs `cryptoverif`; CI installs it with opam).

Not yet modelled: KEM 0x0002 (ML-KEM-1024 + P-384, same combiner shape, so the same two models apply with
P-384 for the group), KEM 0x0004 (three components), X25519's cofactor and the low-order refusal, and the
C2PRI step as a machine-checked game.
