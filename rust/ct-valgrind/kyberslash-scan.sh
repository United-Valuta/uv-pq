#!/usr/bin/env bash
# KyberSlash-class check (CVE-2023-49603 family): variable-time integer division in lattice code.
# Memcheck does not see this (division timing depends on operand values, not on control flow), so we
# disassemble the release binary and list every hardware divide inside ML-KEM / ML-DSA / FrodoKEM functions.
# Usage: kyberslash-scan.sh <binary>. Exit 1 if any divide is found in an ML-KEM function (the KyberSlash
# surface); divides elsewhere are printed for triage (division by a public constant is fine, by secret is not).
# kyberslash-scan.sh <binary> --control: negative control (T-NODIV, block C); exit 0 only if the scan FINDS the
# deliberate divide in uvpq_nodiv_control (so a broken objdump pattern cannot pass silently).
set -euo pipefail
bin="$1"
if [ "${2:-}" = "--control" ]; then
  n=$(objdump -d --no-show-raw-insn "$bin" | awk '/^[0-9a-f]+ <uvpq_nodiv_control>:$/ {p=1; next} /^[0-9a-f]+ <.*>:$/ {p=0}
      p && /\t(div|idiv|divl|divq|idivl|idivq|udiv|sdiv)[ \t]/ {c++} END {print c+0}')
  echo "divides found in the control function: $n"
  [ "$n" -gt 0 ] || { echo "CONTROL FAILED: the scan did not find the deliberate divide"; exit 1; }
  echo "control divide found, as required"; exit 0
fi
objdump -d --no-show-raw-insn --demangle "$bin" | awk '
  /^[0-9a-f]+ <.*>:$/ { fn=$0; next }
  /\t(div|idiv|divl|divq|idivl|idivq|udiv|sdiv)[ \t]/ {
    if (fn ~ /ml_kem|mlkem|ml_dsa|mldsa|frodo/) { print fn; print "    " $0 }
  }' > divides.txt || true
echo "hardware divides in lattice functions: $(grep -c '^    ' divides.txt || true)"
cat divides.txt
if grep -A1 -E 'ml_kem|mlkem' divides.txt | grep -q '^    '; then
  echo "FINDING: hardware divide inside an ML-KEM function (KyberSlash class)"; exit 1
fi
echo "no hardware divide inside ML-KEM functions"
