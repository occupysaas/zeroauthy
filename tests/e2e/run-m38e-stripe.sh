#!/usr/bin/env bash
# Plan 38e Stripe customer Action acceptance with a loopback fake.
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ -n ${E2E_STRIPE_TEST_KEY:-} && ! ${E2E_STRIPE_TEST_KEY} =~ ^sk_test_ ]]; then
 echo 'E2E_STRIPE_TEST_KEY must start with sk_test_; refusing non-test Stripe credentials' >&2
 exit 1
fi
for tool in node go openssl curl flock; do
 command -v "$tool" >/dev/null || { echo "e2e-stripe unavailable: missing $tool" >&2; exit 1; }
done
[[ -x tests/e2e/node_modules/.bin/playwright ]] || { echo "e2e-stripe unavailable: installed Playwright is required" >&2; exit 1; }
exec 9>/tmp/zeroauthy-e2e-social.lock
flock 9
work=$(mktemp -d)
pids=()
start() { setsid "$@" & pids+=("$!"); }
cleanup() {
 trap - EXIT INT TERM
 for p in "${pids[@]}"; do kill -TERM -- "-$p" 2>/dev/null || true; done
 if [[ ${E2E_KEEP_WORK:-0} == 1 ]]; then echo "Plan 38e artifacts: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Plan 38e local test root' \
 -addext 'subjectAltName=DNS:sdk.e2e.test,DNS:idp.e2e.test,DNS:system.e2e.test,DNS:callback.e2e.test,DNS:rbac.custom.e2e.test,DNS:*.origin.e2e.test' \
 -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
export E2E_CERT="$work/cert.pem" E2E_KEY="$work/key.pem" E2E_DATABASE="$work/rbac.db" E2E_SETUP_FILE="$work/setup" E2E_SEED="$work/seed.yaml"
export E2E_M27=1 E2E_ACTIONS_CACHE="$work/actions-cache"
export NODE_EXTRA_CA_CERTS="$work/cert.pem"
cat > "$work/seed.yaml" <<'YAML'
tenants:
  - name: rbac
    friendly_name: Stripe acceptance
    domains: [sdk.e2e.test]
    skip_non_verifiable_callback_uri_confirmation_prompt: true
    default_directory: Username-Password-Authentication
    clients:
      - {client_id: m24-admin, app_type: non_interactive, client_secret: m24-admin-secret-not-for-production, grant_types: [client_credentials]}
      - {client_id: m26-password, app_type: regular_web, client_secret: m26-password-secret-not-for-production, grant_types: [password, 'http://auth0.com/oauth/grant-type/password-realm', refresh_token]}
    client_grants:
      - client_id: m24-admin
        audience: https://sdk.e2e.test/api/v2/
        scopes: [read:actions, create:actions, update:actions, delete:actions, read:users, create:users, read:resource_servers, create:resource_servers, read:logs]
    connections:
      - name: Username-Password-Authentication
        is_domain_connection: true
        enabled_clients: [m26-password]
    users:
      - {connection: Username-Password-Authentication, email: rbac-user@e2e.local, password: Plan26-User-Password-2026, email_verified: true, name: Stripe User}
YAML
go build -o "$work/fakestripe" ./tests/e2e/fakestripe
start "$work/fakestripe" >"$work/stripe.log" 2>&1
export E2E_M38E=1 E2E_STRIPE_SERVER_LOG="$work/server.log"
go build -o "$work/harness" ./tests/e2e/social/harness
start "$work/harness" >"$work/server.log" 2>&1
PROXY_PORT=9198 TARGET_PORT=9543 start node tests/e2e/connect-proxy.mjs >"$work/proxy.log" 2>&1
PROXY_PORT=9199 TARGET_PORT=9544 start node tests/e2e/connect-proxy.mjs >"$work/proxy2.log" 2>&1
for _ in $(seq 1 150); do
 if curl -fsS http://127.0.0.1:9173/healthz >/dev/null 2>&1 && curl -fsS http://127.0.0.1:9186/control >/dev/null 2>&1 && curl -s http://127.0.0.1:9198 >/dev/null && curl -s http://127.0.0.1:9199 >/dev/null; then break; fi
 sleep 0.1
done
curl -fsS http://127.0.0.1:9173/healthz >/dev/null || { cat "$work/server.log"; exit 1; }
( cd tests/e2e && ./node_modules/.bin/playwright test m38e-stripe.spec.mjs --config playwright.config.mjs --output "$work/playwright-results" )
echo 'e2e-stripe: fake Stripe acceptance passed'
