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
    if (fn ~ /ml_kem|mlkem|ml_dsa|mldsa|frodo/) {
      # Reviewed exception (2026-12-24, public run of 727da02, arm opt-level s): core'"'"'s Zip::new over slice
      # Chunks/ChunksMut divides the slice length by the chunk size (Chunks fields +8 / +16, zero-checked first) to
      # get the iterator length. Both are public lengths fixed by the parameter set, not coefficients. Listed, not
      # gated. Only this exact constructor shape is exempt; any other divide still fails.
      if (fn ~ /^[0-9a-f]+ <<core::iter::adapters::zip::Zip<core::slice::iter::Chunks(Mut)?<[^ ]*, core::slice::iter::Chunks(Mut)?<u8>> as core::iter::adapters::zip::ZipImpl<.*>>::new>:$/) {
        print "    [exempt: core Zip::new over slice Chunks, public lengths] " fn; next
      }
      print fn; print "    " $0
    }
  }' > divides.txt || true
# Triage context (2026-12-24): the 16 instructions before each lattice divide, so a reviewer can see where the
# operands come from (public slice length vs secret coefficient). Context only; the gate below is unchanged.
objdump -d --no-show-raw-insn --demangle "$bin" | awk '
  /^[0-9a-f]+ <.*>:$/ { fn=$0; n=0; next }
  { buf[n % 16] = $0; n++ }
  /\t(div|idiv|divl|divq|idivl|idivq|udiv|sdiv)[ \t]/ && fn ~ /ml_kem|mlkem|ml_dsa|mldsa|frodo/ {
    print "--- context: " fn; k = (n > 16) ? n - 16 : 0; for (i = k; i < n; i++) print "    " buf[i % 16]
  }' > divides-context.txt || true
[ -s divides-context.txt ] && cat divides-context.txt
echo "exempt divides (reviewed, public lengths): $(grep -c 'exempt:' divides.txt || true)"
echo "hardware divides in lattice functions: $(grep -c '^    [^[]' divides.txt || true)"
cat divides.txt
if grep -v 'exempt:' divides.txt | grep -A1 -E 'ml_kem|mlkem' | grep -q '^    '; then
  echo "FINDING: hardware divide inside an ML-KEM function (KyberSlash class)"; exit 1
fi
echo "no hardware divide inside ML-KEM functions"
