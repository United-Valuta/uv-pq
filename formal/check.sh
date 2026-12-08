#!/usr/bin/env bash
# Runs the ProVerif model in every scenario and fails unless each result is the expected one.
set -euo pipefail
cd "$(dirname "$0")"
fail=0
run() { # lib scenario expected(true|false) count
  out=$(proverif -lib "$1" "$2.pv" | grep '^RESULT')
  echo "== $2"; echo "$out"
  total=$(echo "$out" | grep -c "^RESULT") || true
  n=$(echo "$out" | grep -c "is $3\.") || true
  if [ "$n" -ne "$4" ] || [ "$total" -ne "$4" ]; then echo "UNEXPECTED: wanted $4 queries '$3' in $2"; fail=1; fi
}
expect() { run envelope_v2 "$1" "$2" 2; }
expect classical_broken true
expect pq_broken true
expect all_broken false
run keycommit keycommit_v1 false 1
run keycommit keycommit_v2 true 1
run stream stream_spec true 2
run stream stream_nolast false 1
exit $fail
