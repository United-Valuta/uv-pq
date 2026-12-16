#!/usr/bin/env bash
# Runs every ProVerif model and fails unless each query result, in order, is the expected one.
set -euo pipefail
cd "$(dirname "$0")"
fail=0
run() { # lib scenario "expected results in query order"
  local t0=$SECONDS
  # Per-scenario limit (UVPQ_PV_TIMEOUT seconds, default 1200): a scenario that does not terminate is reported as
  # "timeout" (never as a pass) and the other scenarios still run.
  full=$(timeout "${UVPQ_PV_TIMEOUT:-1200}" proverif -lib "$1" "$2.pv" 2>&1 || true)
  out=$(echo "$full" | grep '^RESULT' || true)
  echo "== $2 ($((SECONDS - t0)) s)"; echo "${out:-no RESULT lines (timeout or error)}"
  # Without a RESULT line show ProVerif's own last lines, so a parse or type error is visible in the CI log.
  [ -n "$out" ] || echo "$full" | tail -n 6 | sed 's/^/  proverif: /'
  got=$(echo "$out" | sed -E 's/.* is (true|false)\.$/\1/; t; s/.*/other/' | xargs)
  if [ "$got" != "$3" ]; then echo "UNEXPECTED in $2: got '$got', wanted '$3'"; fail=1; fi
}
# Envelope v2: hybrid secrecy + authenticity (query 1 secrecy, query 2 authenticity).
run envelope_v2 classical_broken "true true"
run envelope_v2 pq_broken "true true"
run envelope_v2 all_broken "false false"
# Multi-recipient key commitment.
run keycommit keycommit_v1 "false"
run keycommit keycommit_v2 "true"
# STREAM payload.
run stream stream_spec "true true"
run stream stream_nolast "false"
# Rotation statement (Q1 authority authenticity, Q2 proof of possession).
run rotation rotation_classical_broken "true true"
run rotation rotation_pq_broken "true true"
run rotation rotation_authority_broken "false true"
run rotation rotation_no_context "false true"
# Rewrap (migration wraps only the sealed DEK).
run rewrap rewrap_spec "true"
run rewrap rewrap_nocommit "false"
# Context binding (no replay across contexts, reserved contexts).
run contexts contexts_spec "true"
run contexts contexts_noreserve "false"
# Release verification (k-of-n distinct roots, release key, root-set update).
run release release_one_root_compromised "true true"
run release release_two_roots_compromised "false false"
run release release_no_distinct "false false"
# Provenance statements (tool-call chain, media manifest, context separation from other uses of the key).
run provenance provenance_spec "true true true"
run provenance provenance_no_context "false false false"
run provenance provenance_key_leaked "false false false"
# KEM suite 0x0004 (FrodoKEM-1344 + 0x0002, universal combiner): DEK secrecy, payload secrecy.
run diverse_kem diverse_frodo_broken "true true"
run diverse_kem diverse_t_broken "true true"
run diverse_kem diverse_all_broken "false false"
# KEM suite 0x0003 (pure ML-KEM-1024, no combiner): DEK secrecy, payload secrecy.
run pure_kem pure_mlkem_intact "true true"
run pure_kem pure_mlkem_broken "false false"
# UVChat UVSM PQ ratchet, one epoch + hybrid root step (post-compromise healing; Q1 secrecy, Q2 message
# authenticity, Q3 owner accepts only the encapsulator's ciphertext).
run uvsm_pqr uvsm_pqr_pcs_quantum "true true true"
run uvsm_pqr uvsm_pqr_pcs_pq_broken "true false true"
run uvsm_pqr uvsm_pqr_pcs_all_broken "false false true"
run uvsm_pqr uvsm_pqr_pcs_active "false false false"
# Design proposal: UVSM PQR with identity-signed ratchet keys (Ed25519 on DH keys, Ed25519+ML-DSA on PQR objects);
# attacker active everywhere, session state leaked.
run uvsm_pqr_auth uvsm_pqra_pq_broken "true true true"
run uvsm_pqr_auth uvsm_pqra_quantum "true true true"
run uvsm_pqr_auth uvsm_pqra_pq_broken_nosig "false false false"
run uvsm_pqr_auth uvsm_pqra_all_broken "false false false"
run uvsm_pqr_auth uvsm_pqra_identity_leaked "false false false"
# Design proposal: UVSM PQR with implicit (deniable) authentication (static-ephemeral DH + KEM to identity keys);
# attacker active everywhere, session state leaked. Q3 is false by design (no explicit acceptance).
run uvsm_pqr_deniable uvsm_pqrd_pq_broken "true true false"
run uvsm_pqr_deniable uvsm_pqrd_quantum "true true false"
run uvsm_pqr_deniable uvsm_pqrd_pq_broken_no_static "false false false"
run uvsm_pqr_deniable uvsm_pqrd_kci "false true false"
run uvsm_pqr_deniable uvsm_pqrd_all_broken "false false false"
run uvsm_pqr_deniable uvsm_pqrd_identity_leaked "false false false"
# Design proposal: UVSM asynchronous handshake with PQ deniable authentication (KEM-only vs 2-member ring signature).
# Q1 msg0 secret, Q2 B accepts msg0 only from A, Q3 B accepts msg2 only from A, Q4 A accepts msg1 only from B.
run uvsm_hs uvsm_hs_kem_spec "true false true true"
run uvsm_hs uvsm_hs_kem_kci_a "true false false true"
run uvsm_hs uvsm_hs_kem_kci_b "false false true false"
run uvsm_hs uvsm_hs_kem_pq_broken "false false false false"
run uvsm_hs uvsm_hs_ring_spec "true true true true"
run uvsm_hs uvsm_hs_ring_kci_b "true false true true"
# Deniable ratchet, single session per role (no replication): the replicated scenarios above did not terminate
# within ~1.5 h in run 49654499357. Same expectations; replay across sessions is not covered by these.
run uvsm_pqr_deniable uvsm_pqrd1_pq_broken "true true false"
run uvsm_pqr_deniable uvsm_pqrd1_quantum "true true false"
run uvsm_pqr_deniable uvsm_pqrd1_pq_broken_no_static "false false false"
run uvsm_pqr_deniable uvsm_pqrd1_kci "false true false"
run uvsm_pqr_deniable uvsm_pqrd1_all_broken "false false false"
run uvsm_pqr_deniable uvsm_pqrd1_identity_leaked "false false false"
exit $fail
