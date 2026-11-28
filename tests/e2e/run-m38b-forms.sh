#!/usr/bin/env bash
# Plan 38b local browser acceptance: an Action renders a progressive-profiling
# form whose flow updates user_metadata through the tenant's own Management
# API, then login completes. Reuses the Actions lane's harness, then runs the
# Plan 38b Deploy CLI lane.
set -euo pipefail
cd "$(dirname "$0")/../.."
for tool in node go openssl curl tar flock; do
 command -v "$tool" >/dev/null || { echo "e2e-forms unavailable: missing $tool" >&2; exit 1; }
done
[[ -x tests/e2e/node_modules/.bin/playwright ]] || { echo "e2e-forms unavailable: installed Playwright is required" >&2; exit 1; }
exec 9>/tmp/zeroauthy-e2e-social.lock
flock 9
work=$(mktemp -d)
pids=()
start() { setsid "$@" & pids+=("$!"); }
cleanup() {
 trap - EXIT INT TERM
 for p in "${pids[@]}"; do kill -TERM -- "-$p" 2>/dev/null || true; done
 if [[ ${E2E_KEEP_WORK:-0} == 1 ]]; then echo "Plan 38b artifacts: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Plan 38b local test root' \
 -addext 'subjectAltName=DNS:sdk.e2e.test,DNS:idp.e2e.test,DNS:system.e2e.test,DNS:callback.e2e.test,DNS:rbac.custom.e2e.test,DNS:*.origin.e2e.test' \
 -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
export E2E_CERT="$work/cert.pem" E2E_KEY="$work/key.pem" E2E_DATABASE="$work/rbac.db" E2E_SETUP_FILE="$work/setup" E2E_SEED="$work/seed.yaml"
export E2E_M27=1 E2E_M38B=1 E2E_M27_STATE="$work/actions.json" E2E_M38B_MGMT_SECRET=m24-admin-secret-not-for-production E2E_ACTIONS_CACHE="$work/actions-cache" E2E_NPM_REGISTRY=http://127.0.0.1:9187/
export NODE_EXTRA_CA_CERTS="$work/cert.pem" E2E_M26=1 E2E_M26_STATE="$work/rbac.json"
cat > "$work/seed.yaml" <<'YAML'
tenants:
  - name: rbac
    friendly_name: RBAC acceptance
    domains: [sdk.e2e.test]
    skip_non_verifiable_callback_uri_confirmation_prompt: true
    default_directory: Username-Password-Authentication
    clients:
      - {client_id: m24-admin, app_type: non_interactive, client_secret: m24-admin-secret-not-for-production, grant_types: [client_credentials]}
      - {client_id: m24-reader, app_type: non_interactive, client_secret: m24-reader-secret-not-for-production, grant_types: [client_credentials]}
      - {client_id: m26-password, app_type: regular_web, client_secret: m26-password-secret-not-for-production, grant_types: [password, 'http://auth0.com/oauth/grant-type/password-realm', refresh_token]}
      - client_id: m24-spa
        web_origins: [https://callback.e2e.test]
        name: Actions browser
        redirection_policy: open_redirect_protection
        app_type: spa
        grant_types: [authorization_code, refresh_token]
        callbacks: [https://callback.e2e.test/, https://callback.e2e.test/spa]
    client_grants:
      - client_id: m24-admin
        audience: https://sdk.e2e.test/api/v2/
        scopes: [read:client_grants, create:client_grants, update:client_grants, delete:client_grants, read:actions, create:actions, update:actions, delete:actions, read:roles, create:roles, update:roles, delete:roles, read:role_members, create:role_members, delete:role_members, read:users, create:users, update:users, delete:users, read:resource_servers, create:resource_servers, update:resource_servers, delete:resource_servers, read:connections, create:connections, update:connections, delete:connections, read:clients, create:clients, update:clients, delete:clients, read:custom_domains, create:custom_domains, update:custom_domains, delete:custom_domains, read:forms, read:flows, read:flows_executions]
      - client_id: m24-reader
        audience: https://sdk.e2e.test/api/v2/
        scopes: [read:users]
    connections:
      - name: Username-Password-Authentication
        is_domain_connection: true
        enabled_clients: [m24-spa, m26-password]
    users:
      - {connection: Username-Password-Authentication, email: rbac-user@e2e.local, password: Plan26-User-Password-2026, email_verified: true, name: Forms User}
    flows_vault_connections:
      - id: ac_mgmt
        name: Tenant Management API
        app_id: AUTH0
        setup: {type: OAUTH_APP, client_id: m24-admin, client_secret: "${E2E_M38B_MGMT_SECRET}", domain: sdk.e2e.test}
    flows:
      - id: af_saveprofile
        name: Save profile
        actions:
          - {id: save, type: AUTH0, action: UPDATE_USER, params: {connection_id: ac_mgmt, user_id: "{{context.user.user_id}}", changes: {user_metadata: {full_name: "{{fields.full_name}}", plan: "{{vars.plan}}"}}}}
    forms:
      - id: ap_profile
        name: Progressive profile
        languages: {primary: en}
        start: {next_node: about}
        nodes:
          - id: about
            type: STEP
            config:
              next_node: save
              components:
                - {id: intro, category: BLOCK, type: RICH_TEXT, config: {content: "<p>Tell us about <b>yourself</b><script>window.injected=1</script></p>"}}
                - {id: full_name, category: FIELD, type: TEXT, label: Full name, required: true, config: {max_length: 80}}
                - {id: next, category: BLOCK, type: NEXT_BUTTON, config: {text: Continue}}
          - {id: save, type: FLOW, config: {flow_id: af_saveprofile, next_node: $ending}}
        ending: {resume_flow: true}
YAML
node tests/e2e/fixtures/npm-registry/build.mjs "$work/registry"
start node tests/e2e/fixtures/npm-registry/serve.mjs "$work/registry" >"$work/registry.log" 2>&1
export E2E_NPM_REGISTRY
go build -o "$work/harness" ./tests/e2e/social/harness
start "$work/harness" >"$work/server.log" 2>&1
PROXY_PORT=9198 TARGET_PORT=9543 start node tests/e2e/connect-proxy.mjs >"$work/proxy.log" 2>&1
for _ in $(seq 1 150); do
 if curl -fsS http://127.0.0.1:9173/healthz >/dev/null 2>&1 && curl -s http://127.0.0.1:9198 >/dev/null; then break; fi
 sleep 0.1
done
if ! curl -fsS http://127.0.0.1:9173/healthz >/dev/null; then cat "$work/server.log"; exit 1; fi
( cd tests/e2e && ./node_modules/.bin/playwright test m38b-forms.spec.mjs --config playwright.config.mjs --output "$work/playwright-results" )
for p in "${pids[@]}"; do kill -TERM -- "-$p" 2>/dev/null || true; done
pids=()
flock -u 9
./tests/e2e/run-m38b-forms-deploy.sh
echo 'e2e-forms: browser form journey and Deploy CLI round trip passed'
