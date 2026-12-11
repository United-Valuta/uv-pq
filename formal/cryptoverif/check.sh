#!/usr/bin/env bash
# Runs every CryptoVerif model in this directory and fails unless each one ends with "All queries proved."
# (2026-12-11). The full output is kept in cryptoverif-out/ for the CI artifact.
set -u
cd "$(dirname "$0")"
mkdir -p cryptoverif-out
fail=0
for f in *.ocv; do
  out="cryptoverif-out/${f%.ocv}.txt"
  cryptoverif "$f" > "$out" 2>&1
  rc=$?
  if [ $rc -eq 0 ] && grep -q "All queries proved." "$out"; then
    echo "PROVED  $f"
  else
    echo "FAILED  $f (exit $rc)"; tail -40 "$out"; fail=1
  fi
  grep -E "^RESULT|Adv\[|probability" "$out" | tail -8
done
exit $fail
