#!/usr/bin/env bash
# UV-PQ against NIST ACVTS via BoringSSL's acvptool and the UV-PQ module wrapper (rust/uvpq/src/bin/uvpq-acvp-wrapper.rs).
#   acvp-demo.sh regcap   offline: acvptool drives the wrapper's getConfig and prints the registration (no server)
#   acvp-demo.sh run      online: full session on the DEMO server (https://demo.acvts.nist.gov/), sample vectors,
#                         never publishable. Needs ACVP_DEMO_CERT_PEM, ACVP_DEMO_KEY_PEM, ACVP_DEMO_TOTP_SEED
#                         (base64, as NIST issues it). Fails closed when anything is missing.
# BoringSSL is fetched at BORINGSSL_COMMIT (pin it after the first green run; until then the commit used is logged).
set -euo pipefail
mode="${1:-run}"
root="$(cd "$(dirname "$0")/.." && pwd)"
wrapper="$root/rust/target/release/uvpq-acvp-wrapper"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [ ! -x "$wrapper" ]; then
  echo "NOT_BUILT: $wrapper (cargo build --release -p uvpq --features acvp-wrapper --bin uvpq-acvp-wrapper)" >&2
  exit 1
fi

git -C "$work" init -q boringssl
git -C "$work/boringssl" remote add origin https://boringssl.googlesource.com/boringssl
ref="${BORINGSSL_COMMIT:-main}"
git -C "$work/boringssl" fetch -q --depth 1 origin "$ref"
git -C "$work/boringssl" checkout -q FETCH_HEAD
echo "BoringSSL acvptool at $(git -C "$work/boringssl" rev-parse HEAD)"
(cd "$work/boringssl/util/fipstools/acvp/acvptool" && go build -o "$work/acvptool" .)

case "$mode" in
  regcap)
    # -regcap only talks to the wrapper; it never contacts NIST.
    "$work/acvptool" -wrapper "$wrapper" -regcap | tee "$work/regcap.json"
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); algs=[a["algorithm"] for x in d if "algorithms" in x for a in x["algorithms"]]; print("registered:", sorted(set(algs))); assert len(algs) >= 10' "$work/regcap.json"
    ;;
  run)
    for v in ACVP_DEMO_CERT_PEM ACVP_DEMO_KEY_PEM ACVP_DEMO_TOTP_SEED; do
      if [ -z "${!v:-}" ]; then
        echo "NOT_CONFIGURED: $v is not set (NIST demo credentials are a maintainer decision)" >&2
        exit 1
      fi
    done
    umask 077
    printf '%s\n' "$ACVP_DEMO_CERT_PEM" > "$work/cert.pem"
    printf '%s\n' "$ACVP_DEMO_KEY_PEM" > "$work/key.pem"
    # The secret goes into the config file itself (acvptool reads TOTPSecret as base64), never into the log.
    python3 - "$work" <<'PY'
import json, os, sys
w = sys.argv[1]
json.dump({"ACVPServer": "https://demo.acvts.nist.gov/", "CertPEMFile": f"{w}/cert.pem", "PrivateKeyFile": f"{w}/key.pem",
           "TOTPSecret": os.environ["ACVP_DEMO_TOTP_SEED"], "SessionTokensCache": f"{w}/tokens"}, open(f"{w}/config.json", "w"))
PY
    algs="SHA2-512,SHA3-256,SHAKE-256,ACVP-AES-GCM,KDA,ML-KEM,ML-DSA,SLH-DSA,EDDSA,KAS-ECC-SSC"
    "$work/acvptool" -config "$work/config.json" -wrapper "$wrapper" -run "$algs"
    ;;
  *)
    echo "usage: $0 regcap|run" >&2
    exit 2
    ;;
esac
