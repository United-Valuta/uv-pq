#!/usr/bin/env bash
# Non-gating ProVerif runs for models that have NOT yet terminated (UVSM deniable ratchet design proposal).
# Each query of each scenario runs alone, in parallel, with a long limit (UVPQ_PV_TIMEOUT seconds, default 18000).
# A result is reported only if ProVerif prints it; "timeout" is never a pass. Expected values are the design
# expectations from README.md; a mismatch or timeout fails this job but not the gating formal job.
set -uo pipefail
cd "$(dirname "$0")"
lib=uvsm_pqr_deniable
scen=(pqrd1_pq_broken:"true true false" pqrd1_quantum:"true true false" pqrd1_pq_broken_no_static:"false false false"
      pqrd1_kci:"false true false" pqrd1_all_broken:"false false false" pqrd1_identity_leaked:"false false false"
      pqrd_pq_broken:"true true false" pqrd_quantum:"true true false" pqrd_pq_broken_no_static:"false false false"
      pqrd_kci:"false true false" pqrd_all_broken:"false false false" pqrd_identity_leaked:"false false false")
only="${UVPQ_RESEARCH_ONLY:-}"   # e.g. "pqrd1_" to run the single-session scenarios only
work=$(mktemp -d); jobs=()
for q in 1 2 3; do  # one library per query: keep query line q, drop the others
  awk -v want="$q" '/^query /{n++; if (n!=want) next} {print}' "$lib.pvl" > "$work/${lib}_q$q.pvl"
done
for entry in "${scen[@]}"; do
  name=${entry%%:*}; [[ -n "$only" && "$name" != $only* ]] && continue
  for q in 1 2 3; do cp "uvsm_$name.pv" "$work/uvsm_${name}_q$q.pv"; jobs+=("$name $q"); done
done
runone() { # name q
  local t0=$SECONDS r
  r=$(cd "$work" && timeout "${UVPQ_PV_TIMEOUT:-18000}" proverif -lib "${lib}_q$2" "uvsm_$1_q$2.pv" 2>&1 | grep '^RESULT' | sed -E 's/.* is (true|false)\.$/\1/; t; s/.*/other/')
  echo "$1 q$2 ${r:-timeout} $((SECONDS - t0))s"
}
export -f runone; export work lib
printf '%s\n' "${jobs[@]}" | xargs -P "${UVPQ_PV_JOBS:-$(nproc)}" -L1 bash -c 'runone $0 $1' | sort > "$work/results.txt"
cat "$work/results.txt"; fail=0
for entry in "${scen[@]}"; do
  name=${entry%%:*}; [[ -n "$only" && "$name" != $only* ]] && continue
  read -r -a want <<< "${entry#*:}"
  for q in 1 2 3; do
    got=$(awk -v n="$name" -v q="q$q" '$1==n && $2==q {print $3}' "$work/results.txt")
    [[ "$got" == "${want[$((q-1))]}" ]] || { echo "UNEXPECTED $name q$q: got '$got', wanted '${want[$((q-1))]}'"; fail=1; }
  done
done
exit $fail
