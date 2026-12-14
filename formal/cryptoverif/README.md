# Computational proofs of the hybrid KEM combiners (CryptoVerif, started 2026-12-11)

The ProVerif models in `formal/` are symbolic: they assume perfect primitives. These CryptoVerif models are
computational: they state the hybrid claim as a reduction with explicit probabilities, under named assumptions.

| Model | Combiner | Attacker controls | Assumptions | Status |
|---|---|---|---|---|
| `xwing_classical_broken.ocv` | KEM 0x0001 X-Wing | the whole classical half (chooses ss_X, ct_X, pk_X) | ML-KEM IND-CCA2; SHA3-256 random oracle | **proved** (CryptoVerif 2.13, CI run 48737853613): Adv ≤ 2·Penc(t,1,1,Nd) + 10·Nd·Pctxtcoll + 4(NH+Nd)/\|ssm\| |
| `xwing_pq_broken.ocv` | KEM 0x0001 X-Wing | the whole ML-KEM half (chooses ss_M) | Gap-DH in a prime-order group; SHA3-256 random oracle; ML-KEM C2PRI on paper (see file header) | **proved** (same run): Adv ≤ 2·pGDH(t, 2·NH) + 4·pDistRerandom + 2(NH+Nd)/\|Z\| |
| `xwing_pq_broken_bind.ocv` | KEM 0x0001 X-Wing | the whole ML-KEM half (gets sk_M, chooses ct_M); real oracle refusing only the challenge ciphertext pair | Gap-DH; SHA3-256 random oracle; ML-KEM LEAK-BIND-K-CT (ePrint 2023/1933) as a collision statement, replacing the paper C2PRI step | **proved** (CI run 48840086911): Adv ≤ 2·pGDH(t, 2·NH) + 4·pDistRerandom + 2(NH+Nd)/\|Z\| + 4·Pbind |
| `xwing_pq_broken_x25519.ocv` | KEM 0x0001 X-Wing | as `xwing_pq_broken_bind.ocv` | the real X25519 group: CryptoVerif macro DH_X25519 (RFC 7748, cofactor 8, clamping), Gap-DH on the prime-order subgroup; low-order refusal modelled; ML-KEM LEAK-BIND-K-CT; SHA3-256 random oracle; attacker hash queries on the X25519 slot restricted to the subgroup image (documented ROM domain restriction) | **proved** (CI run 49421428070): Adv ≤ 2·pGDH(t, 2·NH) + 4·pDistRerandom + 4(NH+Nd)·Pcoll1rand(Zth) + 4·Pbind |
| `frodo_hybrid_frodo_broken.ocv` | KEM 0x0004 universal combiner | the whole FrodoKEM component (chooses ss_F, ct_F, ek_F) | suite 0x0002 IND-CCA2 (proved above); SHA3-256 random oracle | **proved** (CI run 48810323574): Adv ≤ 2·Penc(t,1,1,Nd) + 6·Nd·Pctxtcoll + 4·NH/\|ssm\| |
| `frodo_hybrid_t_broken.ocv` | KEM 0x0004 universal combiner | the whole 0x0002 component (chooses ss_T, ct_T, ek_T) | FrodoKEM-1344 IND-CCA2; SHA3-256 random oracle; no C2PRI needed (both ciphertexts hashed) | **proved** (CI run 48810323574): Adv ≤ 2·Penc(t,1,1,Nd) + 6·Nd·Pctxtcoll + 4·NH/\|ssm\| |

All six proofs were found by CryptoVerif's automatic mode, no manual proof steps. Penc is the IND-CCA2 advantage
against ML-KEM, pGDH the Gap-DH advantage, NH the number of hash queries, Nd the number of decapsulation queries;
|ssm| = 2^256 and |Z| is the group order. Query in both: the challenge shared secret is indistinguishable from random while every other decapsulation
is answered (IND-CCA). Run: `bash formal/cryptoverif/check.sh` (needs `cryptoverif`; CI installs it with opam).

KEM 0x0002 (ML-KEM-1024 + P-384) has the same combiner shape, SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label), so
the same two abstract models cover it with ML-KEM-1024 as the KEM and P-384 as the group (a second file would be
textually identical). X25519's cofactor, clamping and low-order refusal are modelled in `xwing_pq_broken_x25519.ocv`; the C2PRI paper
step is replaced by the machine-checked binding step. Remaining paper step: the random-oracle domain restriction
described in that file's header.
