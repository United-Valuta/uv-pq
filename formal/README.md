# Formal model: envelope v2 (R-09, 2026-12-08)

A symbolic (Dolev-Yao) ProVerif model of the UV-PQ envelope (SPEC.md §6) with a hybrid KEM wrap
and a hybrid signature. It checks the one property that makes "hybrid" worth having:

| Scenario | Attacker gets | Payload secret? | Only sender's messages accepted? |
|---|---|---|---|
| `classical_broken` | X25519/P-384 and Ed25519 secret keys | must be **true** | must be **true** |
| `pq_broken` | ML-KEM and ML-DSA/SLH-DSA secret keys | must be **true** | must be **true** |
| `all_broken` (sanity check) | all of the above | must be **false** | must be **false** |

The third row shows that the model is not vacuously true. `check.sh` fails CI unless all six
results are as listed. Run: `bash formal/check.sh` (needs `proverif`; CI installs it with apt).

Limits, stated plainly:
- Symbolic model: primitives are perfect black boxes. It says nothing about the strength of
  ML-KEM, X25519 or ML-DSA themselves, about side channels or about implementation bugs.
- Not modelled yet: multi-recipient key commitment (v2 `commitment` field; covered by the
  cross-implementation vectors in `vectors/uvpq-keycommit-vectors.json`), STREAM chunking and
  truncation, rotation statements, rewrap, replay across contexts. These are the next models.
- This is UV's own model, not an external audit or certification.
