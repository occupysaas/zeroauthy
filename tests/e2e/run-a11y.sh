#!/usr/bin/env bash
# Console-only TLS harness: real operator login, SQLite, embedded console.
set -euo pipefail
cd "$(dirname "$0")/../.."
exec 9>"${TMPDIR:-/tmp}/zeroauthy-a11y.lock"
flock 9
work=$(mktemp -d)
pid=''
cleanup() {
  trap - EXIT INT TERM
  if [[ -n "$pid" ]]; then kill -TERM -- "-$pid" 2>/dev/null || true; wait "$pid" || true; fi
  if [[ ${E2E_KEEP_WORK:-0} == 1 ]]; then echo "Accessibility artifacts: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Console accessibility test' \
  -addext 'subjectAltName=DNS:localhost,DNS:system.localhost' \
  -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
mkdir "$work/mail"
export ZEROAUTHY_SERVER__TLS_CERT_FILE="$work/cert.pem" ZEROAUTHY_SERVER__TLS_KEY_FILE="$work/key.pem"
export ZEROAUTHY_STORAGE__DSN="sqlite://$work/a11y.db" ZEROAUTHY_STORAGE__AUTO_MIGRATE=true
export ZEROAUTHY_SECURITY__MASTER_KEY="$(openssl rand -base64 32)" ZEROAUTHY_EMAIL__DIR="$work/mail"
npm --prefix tests/e2e ci --no-audit --no-fund
export E2E_A11Y_VAULT_TOKEN="$(openssl rand -hex 24)"
node tests/e2e/a11y-seed.mjs "$work/seed.yaml"
export ZEROAUTHY_SEED="$work/seed.yaml"
CGO_ENABLED=0 go build -o "$work/zeroauthy" ./cmd/zeroauthy
setsid "$work/zeroauthy" serve --config tests/e2e/config.yaml >"$work/server.log" 2>&1 &
pid=$!
ready=0
for _ in $(seq 1 100); do
  if curl -fsS --cacert "$work/cert.pem" https://localhost:8443/healthz >/dev/null 2>&1; then ready=1; break; fi
  if ! kill -0 "$pid" 2>/dev/null; then break; fi
  sleep 0.2
done
if [[ $ready != 1 ]]; then echo 'Accessibility server failed to start' >&2; exit 1; fi
export E2E_ADMIN_SETUP_URL
E2E_ADMIN_SETUP_URL=$("$work/zeroauthy" admin create --email operator@e2e.local --config tests/e2e/config.yaml | grep '^https://')
cd tests/e2e
if [[ -z ${E2E_CHROMIUM:-} ]]; then node_modules/.bin/playwright install chromium; fi
E2E_A11Y=1 NODE_EXTRA_CA_CERTS="$work/cert.pem" node_modules/.bin/playwright test m45c-a11y.spec.mjs "$@"
