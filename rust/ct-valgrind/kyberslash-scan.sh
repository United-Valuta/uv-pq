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
      # get the iterator length. Both are public lengths fixed by the parameter set, not coefficients. The code is
      # RustCrypto ml-kem 0.3.4 (reference / differential tests), NOT the shipping libcrux backend. Listed; the
      # element type is pinned and the number of exempt divides must equal KS_EXPECT_EXEMPT (Lab R30-2).
      # 2026-12-24 (private run of 7981ac82, arm opt-level s): the same two Zip::new bodies appeared under the
      # ml_dsa BaseField name instead (identical generic code is folded into one symbol, whose name comes from either
      # crate). Same instructions (Chunks +8 / +16, cbz zero check, udiv), so the pin allows ml_kem or ml_dsa
      # BaseField; the count stays pinned at KS_EXPECT_EXEMPT, so a third instance still fails.
      if (fn ~ /^[0-9a-f]+ <<core::iter::adapters::zip::Zip<core::slice::iter::Chunks(Mut)?<module_lattice::algebra::Elem<ml_(kem|dsa)::algebra::BaseField>>, core::slice::iter::Chunks(Mut)?<u8>> as core::iter::adapters::zip::ZipImpl<.*>>::new>:$/) {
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
ex=$(grep -c 'exempt:' divides.txt || true)
# 2026-12-30 (public run of 079da21, arm opt-level s, rustc 1.101.0; reproduced on a GCP t2a arm64 build of ab713a46):
# the two reviewed Zip::new divides are no longer inlined; rustc calls core's shared helpers
# <Chunks<u8> / ChunksMut<u8> as TrustedRandomAccessNoCoerce>::size, which hold a udiv (slice length / chunk size).
# Those helpers carry a u8 name and are shared with non-lattice code: on the public run of b41773b they hold 2 divides
# at opt-level 1 and s on BOTH targets, and 0 at opt-level 2 and 3. So an outlined divide is NOT attributable to lattice
# code by name. Both counts are therefore pinned exactly per configuration (Lab review of 4c97ff37):
#   KS_EXPECT_EXEMPT  = inline reviewed Zip::new divides, KS_EXPECT_OUTLINED = divides in those two core helpers.
# Any difference in either count is a finding (a new toolchain re-opens the review; that is the point of the pin).
# Limitation, stated: divides in shared core/std helpers are attributed by name only; the gates that do not depend on
# names are the memcheck taint runs (every opt-level, both targets) and the libcrux shipping path.
# Self-test of this rule with replayed disassembly: kyberslash-scan-selftest.sh (runs in CI before the build).
outl=$(objdump -d --no-show-raw-insn --demangle "$bin" | awk '
  /^[0-9a-f]+ <.*>:$/ { fn=$0; next }
  /\t(udiv|sdiv|div|idiv|divl|divq|idivl|idivq)[ \t]/ && fn ~ /^[0-9a-f]+ <<core::slice::iter::Chunks(Mut)?<u8> as core::iter::adapters::zip::TrustedRandomAccessNoCoerce>::size>:$/ { print fn; print "    " $0 }')
nout=$(printf '%s\n' "$outl" | grep -c '^    ' || true)
echo "exempt divides (reviewed, public lengths): $ex inline (expected ${KS_EXPECT_EXEMPT:-0}), $nout in core's outlined Chunks<u8> size helpers (expected ${KS_EXPECT_OUTLINED:-0})"
[ "$nout" -gt 0 ] && printf '%s\n' "$outl" | sed 's/^/    [outlined core helper, shared, public lengths] /'
if [ "$ex" != "${KS_EXPECT_EXEMPT:-0}" ] || [ "$nout" != "${KS_EXPECT_OUTLINED:-0}" ]; then
  echo "FINDING: exempt divide counts $ex inline / $nout outlined differ from the reviewed counts ${KS_EXPECT_EXEMPT:-0} / ${KS_EXPECT_OUTLINED:-0}: review the new instance"; exit 1
fi
echo "hardware divides in lattice functions: $(grep -c '^    [^[]' divides.txt || true)"
cat divides.txt
if grep -v 'exempt:' divides.txt | grep -A1 -E 'ml_kem|mlkem' | grep -q '^    '; then
  echo "FINDING: hardware divide inside an ML-KEM function (KyberSlash class)"; exit 1
fi
echo "no hardware divide inside ML-KEM functions"
