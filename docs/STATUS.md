# UV-PQ status matrix

Generated from the UV-PQ evidence register. Status: **formally verified** = machine-checked proof (CryptoVerif) with a
green CI run; **model verified** = a protocol model (ProVerif, Tamarin) checked with a green CI run, which covers the model, not the code;
**tested** = tests/CI green; **designed** = written, not yet run or built; **planned** = not started. UV-PQ is a
preview and not yet externally audited.

| Item | Status | Date | What it means |
|---|---|---|---|
| SUITES | tested | 2026-12-15 | UV-PQ combines NIST FIPS 203/204/205 algorithms with classical ones, so an attacker has to break both. It is a preview and not yet externally audited. |
| CV-COMBINERS | formally verified | 2026-12-15 | Machine-checked CryptoVerif proofs show that each hybrid key exchange stays secure as long as one of its components is secure. One step (random-oracle domain separation) is still argued on paper. |
| KANI-STREAM | model verified | 2026-12-11 | Bounded model checking (Kani) proves that cut, reordered or extended encrypted streams are detected. |
| PV-UVSM-PQR | model verified | 2026-12-15 | A ProVerif model of the UVChat PQ ratchet confirms that confidentiality recovers after a compromise. It also showed one limit, which led to the authenticated designs below. |
| PV-UVSM-SIGNED | model verified | 2026-12-15 | A ProVerif model shows that, with post-quantum signatures on the ratchet, a UVChat conversation recovers both confidentiality and authenticity after a compromise, even if ML-KEM were broken. |
| PV-UVSM-AUTH | designed | 2026-12-16 | Models for post-quantum authenticity with deniability are written; ProVerif has not yet finished them. |
| KYBERSLASH | tested | 2026-12-15 | Every build is scanned for division instructions in ML-KEM, the timing leak known as KyberSlash. None were found on x86 or ARM. |
| CT-VALGRIND | tested | 2026-12-15 | Constant-time behaviour is checked in CI. On x86, every ML-DSA signing report matches the rejection steps of the standard. On ARM, five reports are still being analysed. |
| REVOCATION | tested | 2026-12-15 | If an algorithm is ever broken, a signed revocation can turn it off in every verifier that checks it. The procedure is documented and will be rehearsed. |
| FUZZ | designed | 2026-12-15 | Every parser and decryption path is fuzzed continuously. |
| RELEASE-SIGNING | tested | 2026-12-10 | Releases will be signed with hash-based and lattice signatures that need several independent roots. The root ceremony has not yet taken place. |
| CBOM | tested | 2026-12-10 | UV keeps an inventory of every algorithm it uses, so it knows what has to move to post-quantum. |
| GAP-DESIGN | designed | 2026-12-15 | There is a plan to close the remaining post-quantum gaps. |
