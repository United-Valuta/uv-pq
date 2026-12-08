#!/usr/bin/env bash
# Runs the ProVerif model in every scenario and fails unless each result is the expected one.
set -euo pipefail
cd "$(dirname "$0")"
fail=0
expect() { # scenario expected(true|false)
  out=$(proverif -lib envelope_v2 "$1.pv" | grep '^RESULT')
  echo "== $1"; echo "$out"
  n=$(echo "$out" | grep -c "is $2\.") || true
  if [ "$n" -ne 2 ]; then echo "UNEXPECTED: wanted both queries '$2' in $1"; fail=1; fi
}
expect classical_broken true
expect pq_broken true
expect all_broken false
exit $fail
