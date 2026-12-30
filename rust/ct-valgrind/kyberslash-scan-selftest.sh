#!/usr/bin/env bash
# Self-test of kyberslash-scan.sh's exempt-divide pin (Lab review of 4c97ff37, 2026-12-30). A fake objdump replays
# disassembly lines in the shape of the real arm64 output (GCP t2a build of ab713a46, rustc 1.101.0), so the rule is
# tested without a build. Each case: expected exit code, KS_EXPECT_EXEMPT, KS_EXPECT_OUTLINED, the functions present.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin"; cd "$t"
H1='000000000008db18 <<core::slice::iter::ChunksMut<u8> as core::iter::adapters::zip::TrustedRandomAccessNoCoerce>::size>:'
H2='000000000009370c <<core::slice::iter::Chunks<u8> as core::iter::adapters::zip::TrustedRandomAccessNoCoerce>::size>:'
Z='0000000000001000 <<core::iter::adapters::zip::Zip<core::slice::iter::Chunks<module_lattice::algebra::Elem<ml_kem::algebra::BaseField>>, core::slice::iter::Chunks<u8>> as core::iter::adapters::zip::ZipImpl<A, B>>::new>:'
K='0000000000002000 <ml_kem::algebra::reduce>:'
D=$'\t   8db28:\tudiv\tx10, x8, x9'
printf '#!/bin/bash\ncat "%s/dis.txt"\n' "$t" > bin/objdump; chmod +x bin/objdump
fail=0
case_() { # name want_exit exempt outlined fn...
  local name=$1 want=$2 ex=$3 ou=$4; shift 4
  : > dis.txt; for f in "$@"; do printf '%s\n%s\n' "$f" "$D" >> dis.txt; done
  PATH="$t/bin:$PATH" KS_EXPECT_EXEMPT=$ex KS_EXPECT_OUTLINED=$ou bash "$here/kyberslash-scan.sh" fake > out.txt 2>&1; got=$?
  if [ "$got" = "$want" ]; then echo "ok    $name"; else echo "FAIL  $name (exit $got, want $want)"; cat out.txt; fail=1; fi
}
case_ "arm s today: 0 inline + 2 outlined, pinned 0/2"          0 0 2 "$H1" "$H2"
case_ "older toolchain: 2 inline + 0 outlined, pinned 2/0"      0 2 0 "$Z" "$Z"
case_ "opt 2/3: nothing, pinned 0/0"                            0 0 0
case_ "third outlined divide, pinned 0/2"                       1 0 2 "$H1" "$H2" "$H2"
case_ "one outlined missing, pinned 0/2"                        1 0 2 "$H1"
case_ "inline matches but extra outlined (Lab hole 1), 2/0"     1 2 0 "$Z" "$Z" "$H1"
case_ "outlined where none expected (Lab hole 2), 0/0"          1 0 0 "$H1" "$H2"
case_ "old form under the new pin, pinned 0/2"                  1 0 2 "$Z" "$Z"
case_ "pins met but a divide inside ML-KEM, 0/2"                1 0 2 "$H1" "$H2" "$K"
exit $fail
