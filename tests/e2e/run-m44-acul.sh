#!/usr/bin/env bash
# ACUL lane: an operator bundle built with @auth0/auth0-acul-js against the
# advanced rendering of the login screen (Plan 44).
set -euo pipefail
cd "$(dirname "$0")/../.."
exec 9>"${TMPDIR:-/tmp}/zeroauthy-acul.lock"
flock 9
work=$(mktemp -d)
pids=()
cleanup() {
  trap - EXIT INT TERM
  for p in "${pids[@]}"; do kill -TERM -- "-$p" 2>/dev/null || kill "$p" 2>/dev/null || true; done
  if [[ ${E2E_KEEP_WORK:-0} == 1 ]]; then echo "ACUL artifacts: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=ACUL test' \
  -addext 'subjectAltName=DNS:localhost' -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
mkdir "$work/mail" "$work/cdn"
npm --prefix tests/e2e ci --no-audit --no-fund
tests/e2e/node_modules/.bin/esbuild tests/e2e/acul/app.mjs --bundle --format=esm --target=es2022 --outfile="$work/cdn/app.js" --log-level=warning
sri="sha384-$(openssl dgst -sha384 -binary "$work/cdn/app.js" | openssl base64 -A)"
setsid node tests/e2e/acul/cdn.mjs "$work/cdn" "$work/cert.pem" "$work/key.pem" 8444 >"$work/cdn.log" 2>&1 &
pids+=($!)
export ZEROAUTHY_SERVER__TLS_CERT_FILE="$work/cert.pem" ZEROAUTHY_SERVER__TLS_KEY_FILE="$work/key.pem"
export ZEROAUTHY_STORAGE__DSN="sqlite://$work/acul.db" ZEROAUTHY_STORAGE__AUTO_MIGRATE=true
export ZEROAUTHY_SECURITY__MASTER_KEY="$(openssl rand -base64 32)" ZEROAUTHY_EMAIL__DIR="$work/mail"
export ZEROAUTHY_SEED="$PWD/tests/e2e/seed.yaml"
CGO_ENABLED=0 go build -o "$work/zeroauthy" ./cmd/zeroauthy
setsid "$work/zeroauthy" serve --config tests/e2e/config.yaml >"$work/server.log" 2>&1 &
pids+=($!)
ready=0
for _ in $(seq 1 150); do
  if curl -fsS --cacert "$work/cert.pem" https://localhost:8443/healthz >/dev/null 2>&1 && curl -fsS --cacert "$work/cert.pem" https://localhost:8444/app.js >/dev/null 2>&1; then ready=1; break; fi
  sleep 0.2
done
if [[ $ready != 1 ]]; then tail -20 "$work/server.log" >&2; echo 'ACUL lane failed to start' >&2; exit 1; fi
cd tests/e2e
if [[ -z ${E2E_CHROMIUM:-} ]]; then node_modules/.bin/playwright install chromium; fi
E2E_M44=1 E2E_ACUL_SRC=https://localhost:8444/app.js E2E_ACUL_SRI="$sri" NODE_EXTRA_CA_CERTS="$work/cert.pem" \
  node_modules/.bin/playwright test m44-acul.spec.mjs "$@"
echo "Plan44 ACUL: SDK bundle rendered login from window.universal_login_context, wrong-password error, SDK post signed in, SRI-less script refused, standard page restored"
