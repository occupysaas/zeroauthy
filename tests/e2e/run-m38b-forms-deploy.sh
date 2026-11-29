#!/usr/bin/env bash
# Actual pinned Deploy CLI 9.1.0 round trip of Plan 38b forms, flows and
# Flows Vault connections between two zeroauthy tenants: YAML and directory
# formats, each into a fresh target and into a target that already holds
# same-name resources (the update path).
set -euo pipefail
exec 9>/tmp/zeroauthy-e2e8443.lock
flock 9
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
chmod 700 "$work"
pids=()
started=''
start() { setsid "$@" & started=$!; pids+=("$started"); }
cleanup() {
 trap - EXIT INT TERM
 for p in "${pids[@]}"; do kill -TERM -- "-$p" 2>/dev/null || true; done
 if [[ ${E2E_KEEP_WORK:-0} == 1 ]]; then echo "Forms Deploy CLI artifacts: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Forms deploy test root' \
 -addext 'subjectAltName=DNS:localhost,DNS:cli.e2e.test,DNS:target.cli.e2e.test' \
 -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
CGO_ENABLED=0 go build -o "$work/zeroauthy" ./cmd/zeroauthy
start node tests/e2e/deploy-cli/connect-proxy.mjs >"$work/proxy.log" 2>&1
export ZEROAUTHY_SERVER__TLS_CERT_FILE="$work/cert.pem" ZEROAUTHY_SERVER__TLS_KEY_FILE="$work/key.pem"
export ZEROAUTHY_STORAGE__AUTO_MIGRATE=true ZEROAUTHY_SEED_MODE=create_only
export ZEROAUTHY_SECURITY__MASTER_KEY="$(openssl rand -base64 32)"
export E2E_M38B_SOURCE_ADMIN_SECRET="$(openssl rand -hex 24)" E2E_M38B_TARGET_ADMIN_SECRET="$(openssl rand -hex 24)"
export E2E_M38B_VAULT_TOKEN="$(openssl rand -hex 24)"
export NODE_EXTRA_CA_CERTS="$work/cert.pem" SSL_CERT_FILE="$work/cert.pem"
export ZEROAUTHY_EMAIL__DIR="$work/mail"
mkdir "$work/mail"
serve() {
 start "$work/zeroauthy" serve --config tests/e2e/config.yaml >"$E2E_M38B_WORK/$1-server.log" 2>&1
 server_pid=$started
 for _ in $(seq 1 100); do
  if curl -fsS --cacert "$work/cert.pem" "https://localhost:$2/healthz" >/dev/null 2>&1; then return; fi
  if ! kill -0 "$server_pid" 2>/dev/null; then break; fi
  sleep 0.1
 done
 echo "Forms deploy $1 server failed to start; inspect protected artifacts" >&2
 return 1
}
for target in fresh existing; do
 for format in yaml directory; do
  export E2E_M38B_TARGET="$target" E2E_M38B_FORMAT="$format" E2E_M38B_WORK="$work/$target-$format"
  mkdir -m 700 "$E2E_M38B_WORK"
  node --input-type=module <<'JS'
import {writeFile} from 'node:fs/promises';
import {dump} from './tests/e2e/node_modules/js-yaml/index.js';
const scopes=['read:forms','create:forms','update:forms','delete:forms','read:flows','create:flows','update:flows','delete:flows','read:flows_vault_connections','create:flows_vault_connections','update:flows_vault_connections','delete:flows_vault_connections','read:flows_executions'];
for(const side of ['source','target']){
 const host=side==='source'?'cli.e2e.test':'target.cli.e2e.test';
 const client=`forms-${side}-admin`;
 const doc={tenants:[{name:`forms-${side}`,domains:[host],clients:[{client_id:client,name:`Forms ${side} admin`,app_type:'non_interactive',client_secret:process.env[`E2E_M38B_${side.toUpperCase()}_ADMIN_SECRET`],grant_types:['client_credentials']}],client_grants:[{client_id:client,audience:`https://${host}/api/v2/`,scopes}]}]};
 await writeFile(`${process.env.E2E_M38B_WORK}/${side}-seed.yaml`,dump(doc),{mode:0o600});
}
JS
  export ZEROAUTHY_STORAGE__DSN="sqlite://$E2E_M38B_WORK/source.db" ZEROAUTHY_SEED="$E2E_M38B_WORK/source-seed.yaml" ZEROAUTHY_SERVER__LISTEN=:8443
  serve source 8443
  source_pid=$server_pid
  export ZEROAUTHY_STORAGE__DSN="sqlite://$E2E_M38B_WORK/target.db" ZEROAUTHY_SEED="$E2E_M38B_WORK/target-seed.yaml" ZEROAUTHY_SERVER__LISTEN=:8444
  serve target 8444
  node tests/e2e/m38b-forms-deploy.mjs
  kill -TERM -- "-$server_pid"; wait "$server_pid" || true
  kill -TERM -- "-$source_pid"; wait "$source_pid" || true
 done
done
echo 'Forms deploy: four cells passed (YAML/directory × fresh/existing target)'
