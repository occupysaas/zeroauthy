#!/usr/bin/env bash
# tests/e2e/run-browser.sh: build zeroauthy, serve it and the test apps over
# TLS, and drive the browser SDK specs (m*-*.spec.mjs) with Playwright.
# Storage is SQLite (auto-migrated), so the SQL driver is exercised end to end.
# E2E_IN_CONTAINER=1 runs Playwright in the official container image
# (docker or podman) instead of on the host. Arguments are passed to
# `playwright test` (for example a spec file name).
# E2E_CHROMIUM: path to a Chromium already on the host, when Playwright's own
# download is not available (offline containers); never run `playwright install`
# there.
#
# Node: >= 22.13 (m9-import). Playwright's sync module-loader hooks (Node
# 22.15+) break require() of ESM packages from CommonJS ones
# (express-openid-connect -> openid-client -> oauth4webapi fails with "request
# for 'oauth4webapi' is from a module not been linked"), so the async loader
# is forced below and one Node works for every spec.
set -euo pipefail
cd "$(dirname "$0")/../.."

work="$(mktemp -d)"
mkdir -p "$work/mail"
export E2E_MAIL_DIR="$work/mail"
export PLAYWRIGHT_FORCE_ASYNC_LOADER=1
pids=()

# start CMD...: run in the background in its own session and process group, so
# cleanup can kill the whole tree (next-server, wrappers, ...). The pid is
# appended to pids and left in $started.
started=""
start() {
  setsid "$@" &
  started=$!
  pids+=("$started")
}
cleanup() {
  trap - EXIT INT TERM
  for p in "${pids[@]}"; do kill -TERM -- "-$p" 2>/dev/null || kill "$p" 2>/dev/null || true; done
  sleep 0.3
  for p in "${pids[@]}"; do kill -KILL -- "-$p" 2>/dev/null || true; done
  # m10-device's client containers poll for up to 900 s if Playwright dies.
  { podman ps -aq --filter name=za-e2e-device- | xargs -r podman rm -f; } >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# wait_for URL [PID]: poll until it answers, failing fast after ~20 s or as
# soon as PID (the server being waited for) has exited.
wait_for() {
  for _ in $(seq 1 100); do
    curl -sf --cacert "$work/cert.pem" -o /dev/null "$1" && return 0
    if [[ -n "${2:-}" ]] && ! kill -0 "$2" 2>/dev/null; then
      echo "process $2 exited while waiting for $1" >&2
      return 1
    fi
    sleep 0.2
  done
  echo "timed out waiting for $1" >&2
  return 1
}

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,DNS:system.localhost,DNS:secondary.localhost,DNS:m47.localhost,DNS:m47b.localhost,DNS:cli.e2e.test,IP:127.0.0.1" \
  -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
chmod 644 "$work/key.pem"

if [[ "${E2E_M21_HARNESS:-0}" == 1 ]]; then
  export SSL_CERT_FILE="$work/cert.pem"
  CGO_ENABLED=0 go build -o "$work/email-server" ./tests/e2e/email-server
  E2E_SMTP_CERT="$work/cert.pem" E2E_SMTP_KEY="$work/key.pem" \
    start "$work/email-server" >"$work/email-server.log" 2>&1
  smtp_pid=$started
  export E2E_EMAIL_SINK_URL=http://127.0.0.1:2527
  wait_for "$E2E_EMAIL_SINK_URL/messages" "$smtp_pid"
fi

if curl -sf -H "Authorization: Bearer e2e-legacy-token" http://127.0.0.1:8099/stats >/dev/null; then
  echo "port 8099 is already in use by another legacy store" >&2
  exit 1
fi
LEGACY_TOKEN=e2e-legacy-token start node tests/e2e/legacy-store.mjs >"$work/legacy.log" 2>&1
legacy_pid=$started
for _ in $(seq 1 50); do
  curl -sf -H "Authorization: Bearer e2e-legacy-token" http://127.0.0.1:8099/stats >/dev/null && break
  sleep 0.2
done
if ! curl -sf -H "Authorization: Bearer e2e-legacy-token" http://127.0.0.1:8099/stats >/dev/null || ! kill -0 "$legacy_pid" 2>/dev/null; then
  echo "legacy store did not start (is port 8099 in use?)" >&2
  cat "$work/legacy.log" >&2
  exit 1
fi

CGO_ENABLED=0 go build -o "$work/zeroauthy" ./cmd/zeroauthy
# The console's domain status check (m47-tenants) probes the server's own
# hosts: trust the test certificate alongside the system roots.
mkdir -p "$work/ca" && cp "$work/cert.pem" "$work/ca/e2e.pem"
export SSL_CERT_DIR="$work/ca:/etc/ssl/certs"
export ZEROAUTHY_SERVER__TLS_CERT_FILE="$work/cert.pem" ZEROAUTHY_SERVER__TLS_KEY_FILE="$work/key.pem" \
  ZEROAUTHY_EMAIL__DIR="$work/mail" ZEROAUTHY_STORAGE__DSN="sqlite://$work/e2e.db" \
  ZEROAUTHY_STORAGE__AUTO_MIGRATE=true ZEROAUTHY_SECURITY__MASTER_KEY="$(openssl rand -base64 32)"
if [[ "${E2E_M19_HARNESS:-0}" == 1 ]]; then
  CGO_ENABLED=0 go build -o "$work/protection-server" ./tests/e2e/protection-server
  start "$work/protection-server" >"$work/server.log" 2>&1
else
  start "$work/zeroauthy" serve --config tests/e2e/config.yaml >"$work/server.log" 2>&1
fi
server_pid=$started

cd tests/e2e
npm ci --no-audit --no-fund --silent || { echo "npm ci failed" >&2; exit 1; }
node_modules/.bin/esbuild react/app.jsx --bundle --minify --format=iife --jsx=automatic \
  --define:process.env.NODE_ENV='"production"' --outfile="$work/react.js" --log-level=warning \
  || { echo "esbuild failed" >&2; exit 1; }
E2E_CERT="$work/cert.pem" E2E_KEY="$work/key.pem" E2E_REACT_BUNDLE="$work/react.js" \
  start node spa-server.mjs >"$work/spa.log" 2>&1
spa_pid=$started
export NEXT_TELEMETRY_DISABLED=1
node_modules/.bin/next build next-app >"$work/next-build.log" 2>&1 || { cat "$work/next-build.log"; exit 1; }
AUTH0_DOMAIN=https://localhost:8443 AUTH0_CLIENT_ID=e2e-next \
  AUTH0_CLIENT_SECRET=e2e-next-secret-not-for-production \
  AUTH0_SECRET="$(openssl rand -hex 32)" APP_BASE_URL=http://localhost:3000 \
  NODE_EXTRA_CA_CERTS="$work/cert.pem" \
  start node_modules/.bin/next start next-app -p 3000 >"$work/next.log" 2>&1
next_pid=$started
AUTH0_DOMAIN=https://localhost:8443 AUTH0_CLIENT_ID=e2e-next-par \
  AUTH0_CLIENT_SECRET=e2e-next-par-secret-not-for-production \
  AUTH0_SECRET="$(openssl rand -hex 32)" APP_BASE_URL=http://localhost:3002 E2E_PAR=1 \
  NODE_EXTRA_CA_CERTS="$work/cert.pem" \
  start node_modules/.bin/next start next-app -p 3002 >"$work/next-par.log" 2>&1
next_par_pid=$started

status=0
wait_for https://localhost:8443/healthz "$server_pid" && wait_for https://localhost:3443/ "$spa_pid" \
  && wait_for http://localhost:3000/ "$next_pid" && wait_for http://localhost:3002/ "$next_par_pid" || status=$?

# The console's first operator (m13-console), as an operator would create
# it: same config and storage as the server.
if [[ $status -eq 0 ]]; then
  E2E_ADMIN_SETUP_URL="$(cd ../.. && "$work/zeroauthy" admin create --email operator@e2e.local --config tests/e2e/config.yaml | grep '^https://')" || status=$?
  export E2E_ADMIN_SETUP_URL
fi
# m14-console's own operator, so it does not depend on m13-console's.
if [[ $status -eq 0 ]]; then
  E2E_ADMIN_SETUP_URL_M14="$(cd ../.. && "$work/zeroauthy" admin create --email operator-m14@e2e.local --config tests/e2e/config.yaml | grep '^https://')" || status=$?
  export E2E_ADMIN_SETUP_URL_M14
  E2E_ADMIN_SETUP_URL_M47="$(cd ../.. && "$work/zeroauthy" admin create --email operator-m47@e2e.local --config tests/e2e/config.yaml | grep '^https://')" || status=$?
  export E2E_ADMIN_SETUP_URL_M47
fi
# m15-console's own operator.
if [[ $status -eq 0 ]]; then
  E2E_ADMIN_SETUP_URL_M15="$(cd ../.. && "$work/zeroauthy" admin create --email operator-m15@e2e.local --config tests/e2e/config.yaml | grep '^https://')" || status=$?
  export E2E_ADMIN_SETUP_URL_M15
fi

# m17-console's own operator.
if [[ $status -eq 0 ]]; then
  E2E_ADMIN_SETUP_URL_M17="$(cd ../.. && "$work/zeroauthy" admin create --email operator-m17@e2e.local --config tests/e2e/config.yaml | grep '^https://')" || status=$?
  export E2E_ADMIN_SETUP_URL_M17
fi

# Plan 18's independent console operator.
if [[ $status -eq 0 ]]; then
  E2E_ADMIN_SETUP_URL_M18="$(cd ../.. && "$work/zeroauthy" admin create --email operator-m18@e2e.local --config tests/e2e/config.yaml | grep '^https://')" || status=$?
  export E2E_ADMIN_SETUP_URL_M18
fi

if [[ $status -eq 0 && "${E2E_M19_HARNESS:-0}" == 1 ]]; then
  E2E_ADMIN_SETUP_URL_M19="$(cd ../.. && "$work/zeroauthy" admin create --email operator-m19@e2e.local --config tests/e2e/config.yaml | grep '^https://')" || status=$?
  export E2E_ADMIN_SETUP_URL_M19
fi

if [[ $status -eq 0 && "${E2E_M20_HARNESS:-0}" == 1 ]]; then
  E2E_ADMIN_SETUP_URL_M20="$(cd ../.. && "$work/zeroauthy" admin create --email operator-m20@e2e.local --config tests/e2e/config.yaml | grep '^https://')" || status=$?
  export E2E_ADMIN_SETUP_URL_M20
  NODE_EXTRA_CA_CERTS="$work/cert.pem" node m20-node-auth0.mjs || status=$?
fi

if [[ $status -eq 0 && "${E2E_M21_HARNESS:-0}" == 1 ]]; then
  E2E_ADMIN_SETUP_URL_M21="$(cd ../.. && "$work/zeroauthy" admin create --email operator-m21@e2e.local --config tests/e2e/config.yaml | grep '^https://')" || status=$?
  export E2E_ADMIN_SETUP_URL_M21
  if [[ $status -eq 0 ]]; then NODE_EXTRA_CA_CERTS="$work/cert.pem" node m21-node-auth0.mjs || status=$?; fi
fi

if [[ $status -eq 0 && "${E2E_M22_HARNESS:-0}" == 1 ]]; then
  E2E_ADMIN_SETUP_URL_M22="$(cd ../.. && "$work/zeroauthy" admin create --email operator-m22@e2e.local --config tests/e2e/config.yaml | grep '^https://')" || status=$?
  export E2E_ADMIN_SETUP_URL_M22
  if [[ $status -eq 0 ]]; then NODE_EXTRA_CA_CERTS="$work/cert.pem" node m22-node-auth0.mjs || status=$?; fi
  if [[ $status -eq 0 ]]; then
    GOBIN="$work/bin" go install github.com/auth0/auth0-cli/cmd/auth0@v1.37.0 || status=$?
    start node connect-proxy.mjs >"$work/proxy.log" 2>&1
    proxy_ready=0
    for _ in $(seq 1 50); do
      if curl -s --max-time 1 -o /dev/null http://127.0.0.1:8098; then proxy_ready=1; break; fi
      sleep 0.1
    done
    if [[ "$proxy_ready" == 1 ]]; then
      AUTH0_BIN="$work/bin/auth0" E2E_CERT="$work/cert.pem" node m22-mgmt-cli.mjs || status=$?
    else
      echo "Plan 22 CLI proxy did not become ready" >&2
      status=1
    fi
  fi
fi

# run_fg CMD...: like start, but waits for it, so a signal to this script runs
# the trap at once (and kills the group) instead of after the command ends.
run_fg() {
  start "$@"
  wait "$started"
}

if [[ $status -eq 0 ]]; then
  if [[ "${E2E_IN_CONTAINER:-0}" == 1 ]]; then
    echo "m10-device skipped: needs podman on the host"
    runtime="$(command -v docker || command -v podman)"
    run_fg "$runtime" run --rm --network host --ipc host \
      -v "$PWD:/e2e" -v "$work:$work:ro" -v "$work/mail:$work/mail" -w /e2e \
      -e NODE_EXTRA_CA_CERTS="$work/cert.pem" -e E2E_MAIL_DIR="$work/mail" \
      -e PLAYWRIGHT_FORCE_ASYNC_LOADER=1 -e E2E_ADMIN_SETUP_URL_M18 -e E2E_ADMIN_SETUP_URL_M19 -e E2E_ADMIN_SETUP_URL_M20 -e E2E_ADMIN_SETUP_URL_M21 -e E2E_ADMIN_SETUP_URL_M22 -e E2E_ADMIN_SETUP_URL_M47 -e E2E_EMAIL_SINK_URL -e E2E_M19_HARNESS -e E2E_M20_HARNESS -e E2E_M21_HARNESS \
      mcr.microsoft.com/playwright:v1.64.0-noble npx playwright test "$@" || status=$?
  else
    # m10-device's client (auth0.net) is built once here and run per test with
    # podman; /src is read-only, so the build works on a copy. Without podman
    # E2E_DOTNET_DIR stays unset and m10-device skips.
    if command -v podman >/dev/null; then
      mkdir -p "$work/dotnet"
      podman run --rm -v "$PWD/dotnet-device:/src:ro" -v "$work/dotnet:/out" -v za-e2e-nuget:/root/.nuget \
        mcr.microsoft.com/dotnet/sdk:10.0.400-noble sh -c 'cp -r /src /build && dotnet publish /build -c Release -o /out' \
        >"$work/dotnet-build.log" 2>&1 || { cat "$work/dotnet-build.log"; exit 1; }
      export E2E_DOTNET_DIR="$work/dotnet"
    else
      echo "m10-device skipped: needs podman on the host"
    fi
    [[ -n "${E2E_CHROMIUM:-}" ]] || node_modules/.bin/playwright install chromium >/dev/null
    NODE_EXTRA_CA_CERTS="$work/cert.pem" E2E_CERT="$work/cert.pem" \
      run_fg node_modules/.bin/playwright test "$@" || status=$?
  fi
fi
if [[ $status -ne 0 ]]; then
  for log in "$work"/*.log; do echo "--- $(basename "$log") ---"; cat "$log"; done
fi
exit $status
