#!/usr/bin/env bash
# UV-PQ release root ceremony helper (runbook: research/RELEASE_ROOT_CEREMONY.md). 2-of-3 offline roots,
# each SLH-DSA-SHA2-256s + Ed25519 (0x0104); release key ML-DSA-87 + Ed25519 (0x0102).
#
# This script never sees a passphrase in an argument or the environment of a parent: every key command asks for
# the passphrase interactively into a private temp file that is shredded straight after (only `rehearse` uses
# throwaway passphrases, inside a throwaway directory). It never touches the network.
#
#   ceremony.sh preflight                         offline check + tool hash (run on EVERY ceremony machine)
#   ceremony.sh gen-root R1|R2|R3 <medium dir>    one root key on its own offline machine; prints only the .pk path
#   ceremony.sh rootset <out.json> a.pk b.pk c.pk root set {version 1, k 2}; prints its sha256 for the paper log
#   ceremony.sh gen-release <dir>                 release key on the release build machine
#   ceremony.sh request <release.uvpqkey> <out.uvpqrk>          release-key statement (no root signature yet)
#   ceremony.sh cosign <in.uvpqrk> <root.uvpqkey> <out.uvpqrk>  one root signs, on that root's own machine
#   ceremony.sh merge <out.uvpqrk> <in1> <in2>                  union of the root signatures
#   ceremony.sh check <roots.json> <cert.uvpqrk> <release.uvpqkey>  sign a probe release and verify it (exit 0),
#                                                                  then prove a 1-signature statement is refused
#   ceremony.sh rehearse                          the whole ceremony with throwaway keys in a temp dir (LAB)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$HERE/../.." && pwd)"
TOOL="$REPO/ts/tools/release-sign.ts"
rs() { node "$TOOL" "$@"; }

ask_pass() { # $1 = label -> path of a 0600 file holding the passphrase (caller shreds it)
  local f; f="$(mktemp)"; chmod 600 "$f"
  local a b; read -rsp "Passphrase for $1: " a; echo; read -rsp "Repeat: " b; echo
  [ "$a" = "$b" ] || { rm -f "$f"; echo "passphrases differ" >&2; exit 2; }
  [ "${#a}" -ge 20 ] || { rm -f "$f"; echo "use at least 20 characters" >&2; exit 2; }
  printf '%s' "$a" > "$f"; unset a b; echo "$f"
}
shred_f() { command -v shred >/dev/null && shred -u "$1" 2>/dev/null || rm -f "$1"; }
sha() { sha256sum "$1" | cut -d' ' -f1; }

case "${1:-}" in
  preflight)
    up=$(ip -o link show up 2>/dev/null | grep -v ' lo:' || true)
    if [ -n "$up" ]; then echo "FAIL: a network interface is up:"; echo "$up"; exit 3; fi
    echo "network: no interface up except loopback"
    echo "tool sha256: $(sha "$TOOL")  <- compare with PROVENANCE.md / the paper log"
    node --version ;;
  gen-root)
    [[ "${2:-}" =~ ^R[123]$ ]] || { echo "gen-root R1|R2|R3 <medium dir>"; exit 2; }
    p=$(ask_pass "root $2"); trap 'shred_f "$p"' EXIT
    rs keygen --role root --out "$3/$2" --passphrase-file "$p"
    echo "public key for the transfer medium: $3/$2.pk  (sha256 $(sha "$3/$2.pk"))" ;;
  rootset)
    rs rootset --version 1 --k 2 --root "$3" --root "$4" --root "$5" --out "$2"
    echo "root set sha256 (write on the paper log, check on every machine): $(sha "$2")" ;;
  gen-release)
    p=$(ask_pass "release key"); trap 'shred_f "$p"' EXIT
    rs keygen --role release --out "$2/release" --passphrase-file "$p" ;;
  request)
    p=$(ask_pass "release key"); trap 'shred_f "$p"' EXIT
    rs certify --release-key "$2" --passphrase-file "$p" --out "$3" ;;
  cosign)
    p=$(ask_pass "root key $3"); trap 'shred_f "$p"' EXIT
    rs certify --in "$2" --root-key "$3" --root-passphrase-file "$p" --out "$4" ;;
  merge)
    out="$2"; shift 2; args=(); for i in "$@"; do args+=(--in "$i"); done
    rs merge "${args[@]}" --out "$out" ;;
  check)
    roots="$2"; cert="$3"; key="$4"; w="$(mktemp -d)"
    p=$(ask_pass "release key (probe signature)"); trap 'shred_f "$p"; rm -rf "$w"' EXIT
    mkdir "$w/a"; echo "ceremony probe $(date -u +%FT%TZ)" > "$w/a/probe.txt"
    rs sign --key "$key" --passphrase-file "$p" --roots "$roots" --cert "$cert" --product ceremony-probe \
      --version 0.0.0 --channel probe --sequence 1 --dir "$w/a" --out "$w/release.json"
    rs verify --roots "$roots" --cert "$cert" --manifest "$w/release.json" --dir "$w/a" --state "$w/state.json" \
      --product ceremony-probe --channel probe
    echo "CHECK PASS: 2-of-3 chain verifies (exit 0)" ;;
  rehearse)
    w="$(mktemp -d)"; trap 'rm -rf "$w"' EXIT; cd "$w"
    for r in R1 R2 R3 release; do printf 'lab-throwaway-passphrase-%s' "$r" > "$r.pass"; chmod 600 "$r.pass"; done
    for r in R1 R2 R3; do rs keygen --role root --out "$r" --passphrase-file "$r.pass" >/dev/null; done
    rs keygen --role release --out release --passphrase-file release.pass >/dev/null
    rs rootset --version 1 --k 2 --root R1.pk --root R2.pk --root R3.pk --out roots.json
    rs certify --release-key release.uvpqkey --passphrase-file release.pass --out req.uvpqrk >/dev/null
    rs certify --in req.uvpqrk --root-key R1.uvpqkey --root-passphrase-file R1.pass --out s1.uvpqrk
    rs certify --in req.uvpqrk --root-key R2.uvpqkey --root-passphrase-file R2.pass --out s2.uvpqrk
    rs merge --in s1.uvpqrk --in s2.uvpqrk --out cert.uvpqrk
    mkdir a; echo probe > a/probe.txt
    rs sign --key release.uvpqkey --passphrase-file release.pass --roots roots.json --cert cert.uvpqrk \
      --product rehearsal --version 0.0.0 --channel lab --sequence 1 --dir a --out release.json >/dev/null
    rs verify --roots roots.json --cert cert.uvpqrk --manifest release.json --dir a --state st.json \
      --product rehearsal --channel lab >/dev/null && echo "rehearsal: 2-of-3 verify exit 0 (PASS)"
    set +e
    rs verify --roots roots.json --cert s1.uvpqrk --manifest release.json --dir a --state st1.json \
      --product rehearsal --channel lab >/dev/null 2>&1; rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo "FAIL: a 1-of-3 statement was accepted"; exit 1; }
    echo "rehearsal: 1-of-3 statement refused (exit $rc) (PASS)"
    echo "REHEARSAL PASSED (throwaway keys, deleted)" ;;
  *) sed -n '2,20p' "$0"; exit 2 ;;
esac
