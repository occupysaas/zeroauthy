#!/usr/bin/env bash
# tests/e2e/run-upgrade.sh: rolling-upgrade checks (docs/upgrading.md).
#
# Part A, compatibility: the release named in tests/e2e/upgrade-compat-base
# must keep working on a database migrated by this commit (old and new
# containers overlap during a deploy), unless a migration since then is
# marked "-- zeroauthy:breaks-older", in which case the old release must
# refuse the database naming that migration, and CHANGELOG's Unreleased
# section must announce it ("Breaking upgrade ... migration N").
# Skipped while upgrade-compat-base is empty.
#
# Part B, notice: a server built as release 1.0.0, reading a local releases
# feed, shows operators that 1.0.1 is available (m50-update-notice.spec.mjs).
#
# Overrides for proving Part A locally:
#   COMPAT_BASE_BINARY=<path>  use this binary as the previous release
#                              instead of downloading upgrade-compat-base
#   COMPAT_CHANGELOG=<path>    read this changelog instead of CHANGELOG.md
# Downloading the base release needs GH_TOKEN (gh release download).
set -euo pipefail
cd "$(dirname "$0")/../.."
root="$PWD"

work="$(mktemp -d)"
export PLAYWRIGHT_FORCE_ASYNC_LOADER=1
pids=()
started=""
start() {
  setsid "$@" &
  started=$!
  pids+=("$started")
}
stop_all() {
  for p in "${pids[@]}"; do kill -TERM -- "-$p" 2>/dev/null || kill "$p" 2>/dev/null || true; done
  sleep 0.3
  for p in "${pids[@]}"; do kill -KILL -- "-$p" 2>/dev/null || true; done
  pids=()
}
cleanup() {
  trap - EXIT INT TERM
  stop_all
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
fail() { echo "upgrade: $*" >&2; exit 1; }

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,DNS:system.localhost,IP:127.0.0.1" \
  -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
chmod 644 "$work/key.pem"
mkdir -p "$work/ca" && cp "$work/cert.pem" "$work/ca/e2e.pem"

# wait_ready PID LOG: poll /readyz until 200; fail if PID exits first.
wait_ready() {
  for _ in $(seq 1 150); do
    curl -sf --cacert "$work/cert.pem" -o /dev/null https://localhost:8543/readyz && return 0
    kill -0 "$1" 2>/dev/null || return 1
    sleep 0.2
  done
  cat "$2" >&2
  fail "timed out waiting for https://localhost:8543/readyz"
}

curl_json() { curl -sS --cacert "$work/cert.pem" "$@"; }

serve_env() {
  export ZEROAUTHY_SERVER__TLS_CERT_FILE="$work/cert.pem" ZEROAUTHY_SERVER__TLS_KEY_FILE="$work/key.pem" \
    ZEROAUTHY_EMAIL__DIR="$work/mail" ZEROAUTHY_STORAGE__DSN="sqlite://$1" \
    ZEROAUTHY_SECURITY__MASTER_KEY="$master_key"
}
master_key="$(openssl rand -base64 32)"
mkdir -p "$work/mail"

# ---------------------------------------------------------------- Part A
base="$(tr -d '[:space:]' < tests/e2e/upgrade-compat-base)"
changelog="${COMPAT_CHANGELOG:-CHANGELOG.md}"
if [[ -z "$base" && -z "${COMPAT_BASE_BINARY:-}" ]]; then
  echo "upgrade compat: no baseline release yet (tests/e2e/upgrade-compat-base is empty)"
else
  if [[ -n "${COMPAT_BASE_BINARY:-}" ]]; then
    base_bin="$COMPAT_BASE_BINARY"
    base_version="$("$base_bin" version | awk '{print $NF}')"
  else
    [[ "$base" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+(\.[0-9]+)?)?$ ]] || fail "upgrade-compat-base must be a release tag such as v1.0.0, not $base"
    base_version="${base#v}"
    asset="zeroauthy_${base_version}_linux_amd64"
    mkdir -p "$work/base" && (cd "$work/base" &&
      gh release download "$base" -R occupysaas/zeroauthy -p "$asset.tar.gz" -p SHA256SUMS &&
      grep " $asset.tar.gz\$" SHA256SUMS | sha256sum -c - &&
      tar -xzf "$asset.tar.gz") || fail "could not download and verify $base"
    base_bin="$work/base/$asset/zeroauthy"
  fi
  echo "upgrade compat: previous release $base_version"
  CGO_ENABLED=0 go build -o "$work/head" ./cmd/zeroauthy
  db="$work/compat.db"
  serve_env "$db"
  "$work/head" migrate --config tests/e2e/upgrade-config.yaml
  "$work/head" seed --config tests/e2e/upgrade-config.yaml
  ZEROAUTHY_STORAGE__AUTO_MIGRATE=false start "$base_bin" serve --config tests/e2e/upgrade-config.yaml >"$work/base.log" 2>&1
  base_pid=$started
  if wait_ready "$base_pid" "$work/base.log"; then
    ready="$(curl_json https://localhost:8543/readyz)"
    [[ "$(jq -r .version <<<"$ready")" == "$base_version" ]] || fail "readyz reports $(jq -c . <<<"$ready"), want version $base_version"
    # Releases with the schema field say whether the database is ahead.
    if [[ "$(jq -r '(.schema.version // 0) > (.schema.latest // 0)' <<<"$ready")" == true ]]; then
      grep -q "database schema is newer than this binary but compatible" "$work/base.log" || fail "no compatible-newer log line"
    fi
    token="$(curl_json https://localhost:8543/oauth/token -d grant_type=client_credentials -d client_id=upgrade-m2m \
      -d client_secret=upgrade-m2m-secret-not-for-production -d audience=https://localhost:8543/api/v2/ | jq -r .access_token)"
    [[ -n "$token" && "$token" != null ]] || fail "client_credentials failed on the previous release"
    id="$(curl_json -H "Authorization: Bearer $token" -H 'content-type: application/json' https://localhost:8543/api/v2/users \
      -d '{"connection":"Username-Password-Authentication","email":"probe@e2e.local","password":"Probe-Horse-Battery-9"}' | jq -r .user_id)"
    [[ -n "$id" && "$id" != null ]] || fail "user create failed on the previous release"
    [[ "$(curl_json -H "Authorization: Bearer $token" "https://localhost:8543/api/v2/users/$(jq -rn --arg v "$id" '$v|@uri')" | jq -r .email)" == probe@e2e.local ]] \
      || fail "user read failed on the previous release"
    curl -sSf --cacert "$work/cert.pem" -X DELETE -H "Authorization: Bearer $token" \
      "https://localhost:8543/api/v2/users/$(jq -rn --arg v "$id" '$v|@uri')" >/dev/null || fail "user delete failed on the previous release"
    idt="$(curl_json https://localhost:8543/oauth/token -d grant_type=http://auth0.com/oauth/grant-type/password-realm \
      -d client_id=upgrade-app -d client_secret=upgrade-app-secret-not-for-production -d realm=Username-Password-Authentication \
      -d username=upgrade@e2e.local -d password=Upgrade-Horse-Battery-9 -d scope=openid | jq -r .id_token)"
    [[ -n "$idt" && "$idt" != null ]] || fail "password-realm sign-in failed on the previous release"
    echo "upgrade compat: $base_version works on this commit's schema"
  else
    grep -q "breaks older versions" "$work/base.log" || { cat "$work/base.log" >&2; fail "the previous release exited without naming a breaking migration"; }
    n="$(grep -o 'migration [0-9]*' "$work/base.log" | head -1 | awk '{print $2}')"
    [[ -n "$n" ]] || fail "the refusal does not name the migration"
    go run ./tests/e2e/upgrade-check "$db" "$n"
    unreleased="$(awk '/^## \[?Unreleased/{on=1; next} /^## /{on=0} on' "$changelog")"
    grep -q "Breaking upgrade" <<<"$unreleased" && grep -q "migration $n\b" <<<"$unreleased" \
      || fail "$changelog's Unreleased section must say \"Breaking upgrade\" and name migration $n"
    echo "upgrade compat: $base_version refuses the database at migration $n, as announced"
  fi
  stop_all
fi

# ---------------------------------------------------------------- Part B
CGO_ENABLED=0 go build -ldflags "-X main.version=1.0.0" -o "$work/v100" ./cmd/zeroauthy
cd tests/e2e
npm ci --no-audit --no-fund --silent || fail "npm ci failed"
E2E_CERT="$work/cert.pem" E2E_KEY="$work/key.pem" start node release-feed.mjs >"$work/feed.log" 2>&1
cd "$root"
serve_env "$work/notice.db"
export ZEROAUTHY_STORAGE__AUTO_MIGRATE=true \
  ZEROAUTHY_UPDATE_CHECK__URL=https://localhost:3444/releases ZEROAUTHY_UPDATE_CHECK__ALLOW_PRIVATE_NETWORKS=true \
  SSL_CERT_DIR="$work/ca:/etc/ssl/certs" ZA_TEST_MODE=1 ZA_TEST_UPDATE_CHECK_DELAY=1s
start "$work/v100" serve --config tests/e2e/upgrade-config.yaml >"$work/notice.log" 2>&1
notice_pid=$started
wait_ready "$notice_pid" "$work/notice.log" || { cat "$work/notice.log" >&2; fail "the 1.0.0 server did not start"; }
for _ in $(seq 1 100); do grep -q "^served zeroauthy/1.0.0" "$work/feed.log" && break; sleep 0.2; done
grep -q "^served zeroauthy/1.0.0" "$work/feed.log" || { cat "$work/feed.log" "$work/notice.log" >&2; fail "the server never asked the releases feed"; }
E2E_ADMIN_SETUP_URL_M50="$("$work/v100" admin create --email operator-m50@e2e.local --config tests/e2e/upgrade-config.yaml | grep '^https://')"
export E2E_ADMIN_SETUP_URL_M50
cd tests/e2e
status=0
E2E_M50=1 npx playwright test m50-update-notice.spec.mjs "$@" || status=$?
if [[ $status -ne 0 ]]; then
  echo "--- server log" >&2; tail -50 "$work/notice.log" >&2
fi
exit $status
