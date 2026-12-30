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
# the two reviewed Zip::new divides are no longer inlined. rustc now calls core's shared, non-generic-over-element
# helpers <Chunks<u8> / ChunksMut<u8> as TrustedRandomAccessNoCoerce>::size, which hold the same udiv (slice length /
# chunk size, both public). Their names carry u8, not a lattice crate, so the name filter above cannot attribute them.
# So the reviewed count may be met in one of two forms, each exact: KS_EXPECT_EXEMPT inline Zip::new divides, or zero
# inline plus KS_EXPECT_EXEMPT outlined size-helper divides. Anything else (a third instance, a missing one, a mix)
# is a finding. Limitation, stated: divides in shared core/std helpers are attributed by name only; the gates that do
# not depend on names are the memcheck taint runs (every opt-level, both targets) and the libcrux shipping path.
outl=$(objdump -d --no-show-raw-insn --demangle "$bin" | awk '
  /^[0-9a-f]+ <.*>:$/ { fn=$0; next }
  /\t(udiv|sdiv|div|idiv|divl|divq|idivl|idivq)[ \t]/ && fn ~ /^[0-9a-f]+ <<core::slice::iter::Chunks(Mut)?<u8> as core::iter::adapters::zip::TrustedRandomAccessNoCoerce>::size>:$/ { print fn; print "    " $0 }')
nout=$(printf '%s\n' "$outl" | grep -c '^    ' || true)
echo "exempt divides (reviewed, public lengths): $ex inline, $nout in core's outlined Chunks<u8> size helpers (expected ${KS_EXPECT_EXEMPT:-0})"
[ "$nout" -gt 0 ] && printf '%s\n' "$outl" | sed 's/^/    [outlined core helper, public lengths] /'
if [ "$ex" = "${KS_EXPECT_EXEMPT:-0}" ]; then :
elif [ "$ex" = 0 ] && [ "${KS_EXPECT_EXEMPT:-0}" != 0 ] && [ "$nout" = "${KS_EXPECT_EXEMPT:-0}" ]; then
  echo "reviewed divides found in their outlined form (core Chunks<u8> size helpers), count exact"
else
  echo "FINDING: exempt divide count $ex inline / $nout outlined differs from the reviewed count ${KS_EXPECT_EXEMPT:-0}: review the new instance"; exit 1
fi
echo "hardware divides in lattice functions: $(grep -c '^    [^[]' divides.txt || true)"
cat divides.txt
if grep -v 'exempt:' divides.txt | grep -A1 -E 'ml_kem|mlkem' | grep -q '^    '; then
  echo "FINDING: hardware divide inside an ML-KEM function (KyberSlash class)"; exit 1
fi
echo "no hardware divide inside ML-KEM functions"
