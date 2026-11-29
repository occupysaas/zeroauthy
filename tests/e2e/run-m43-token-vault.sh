#!/usr/bin/env bash
# make e2e-token-vault (Plan 43): a browser application signs in with
# @auth0/auth0-spa-js 2.28.3 for the My Account API, connects an account of
# the mock OpenID provider through the Connected Accounts flow, then a Node
# backend exchanges the application's refresh token for the provider access
# token (refreshed once by the Token Vault) and calls the provider's API.
# Disconnecting revokes the provider token. No live provider is contacted.
set -euo pipefail
cd "$(dirname "$0")/../.."
for tool in node go openssl curl flock setsid; do command -v "$tool" >/dev/null || { echo "e2e-token-vault: missing $tool" >&2; exit 1; }; done
[[ -x tests/e2e/node_modules/.bin/playwright ]] || { echo 'Install tests/e2e dependencies with npm ci' >&2; exit 1; }
exec 9>/tmp/zeroauthy-e2e-social.lock
flock 9
work=$(mktemp -d)
pids=()
start() { setsid "$@" & pids+=("$!"); }
cleanup() {
 trap - EXIT INT TERM
 for p in "${pids[@]}"; do kill -TERM -- "-$p" 2>/dev/null || true; done
 if [[ ${E2E_KEEP_WORK:-0} == 1 ]]; then echo "Plan43 artifacts: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Plan43 local test root' \
 -addext 'subjectAltName=DNS:sdk.e2e.test,DNS:idp.e2e.test,DNS:system.e2e.test,DNS:callback.e2e.test' \
 -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
export E2E_CERT="$work/cert.pem" E2E_KEY="$work/key.pem" E2E_DATABASE="$work/vault.db" E2E_SETUP_FILE="$work/setup" E2E_SEED="$work/seed.yaml"
export NODE_EXTRA_CA_CERTS="$work/cert.pem"
cat > "$work/seed.yaml" <<'YAML'
tenants:
  - name: vault
    friendly_name: Token Vault acceptance
    domains: [sdk.e2e.test]
    skip_non_verifiable_callback_uri_confirmation_prompt: true
    default_directory: Username-Password-Authentication
    my_account_api: {active: true}
    clients:
      - client_id: m43-spa
        name: Token Vault agent
        app_type: spa
        is_first_party: true
        token_endpoint_auth_method: none
        grant_types: [authorization_code, refresh_token, "urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token"]
        refresh_token: {rotation_type: non-rotating, expiration_type: expiring, token_lifetime: 86400, idle_token_lifetime: 3600}
        callbacks: [https://callback.e2e.test/]
        web_origins: [https://callback.e2e.test]
        allowed_origins: [https://callback.e2e.test]
    client_grants:
      - client_id: m43-spa
        audience: https://sdk.e2e.test/me/
        subject_type: user
        scopes: [create:me:connected_accounts, read:me:connected_accounts, delete:me:connected_accounts]
    connections:
      - name: Username-Password-Authentication
        is_domain_connection: true
        enabled_clients: [m43-spa]
      - name: corp-vault
        strategy: oidc
        enabled_clients: [m43-spa]
        connected_accounts: {active: true}
        options: {type: back_channel, client_id: m24-upstream-client, client_secret: m24-upstream-secret-not-for-production, scope: "openid email", discovery_url: "https://idp.e2e.test/oidc/.well-known/openid-configuration"}
    users:
      - {connection: Username-Password-Authentication, email: vault-user@e2e.local, password: Plan43-Vault-Password-2026, email_verified: true}
YAML
go build -o "$work/harness" ./tests/e2e/social/harness
start "$work/harness" >"$work/server.log" 2>&1
PROXY_PORT=9198 TARGET_PORT=9543 start node tests/e2e/connect-proxy.mjs >"$work/proxy.log" 2>&1
for _ in $(seq 1 150); do
 if curl -fsS http://127.0.0.1:9173/healthz >/dev/null 2>&1 && curl -s http://127.0.0.1:9198 >/dev/null; then break; fi
 sleep 0.1
done
if ! curl -fsS http://127.0.0.1:9173/healthz >/dev/null; then cat "$work/server.log"; exit 1; fi
( cd tests/e2e && E2E_M43=1 ./node_modules/.bin/playwright test m43-token-vault.spec.mjs --config playwright.config.mjs --output "$work/playwright-results" )
# Secret scan: no provider token, refresh token or connect value in the logs.
if grep -E 'refresh-vault-agent|"connect_code"|auth_session=' "$work/server.log" >/dev/null; then echo 'e2e-token-vault: a secret reached the server log' >&2; exit 1; fi
echo 'e2e-token-vault: connect, exchange with one provider refresh, provider API call and revoking disconnect passed'
