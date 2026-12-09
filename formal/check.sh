#!/usr/bin/env bash
# Runs every ProVerif model and fails unless each query result, in order, is the expected one.
set -euo pipefail
cd "$(dirname "$0")"
fail=0
run() { # lib scenario "expected results in query order"
  out=$(proverif -lib "$1" "$2.pv" | grep '^RESULT')
  echo "== $2"; echo "$out"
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
exit $fail
