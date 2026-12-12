#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
umask 077
RT=$(command -v podman || command -v docker)
export RT
work=$(mktemp -d)
binary=$(mktemp -d /tmp/za-replicas-bin.XXXXXX)
network="za-replicas-$$"
writer="$network-primary"
export READER="$network-reader"
pid=
stop_pair() {
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; pid=; fi
    "$RT" rm -fv "$READER" "$writer" >/dev/null 2>&1 || true
}
cleanup() {
    stop_pair
    "$RT" network rm "$network" >/dev/null 2>&1 || true
    rm -rf "$work" "$binary"
}
trap cleanup EXIT
CGO_ENABLED=0 go build -o "$binary/zeroauthy" ./cmd/zeroauthy
"$RT" network create "$network" >/dev/null
fixtures="$PWD/tests/load/replication"
export REPLICATION_PASSWORD POSTGRES_PASSWORD MYSQL_ROOT_PASSWORD SEED_SECRET
REPLICATION_PASSWORD=$(openssl rand -hex 16)
POSTGRES_PASSWORD=$(openssl rand -hex 24)
MYSQL_ROOT_PASSWORD=$(openssl rand -hex 24)
SEED_SECRET=$(openssl rand -hex 24)
port=${ZEROAUTHY_REPLICAS_PORT:-18543}
export ORIGIN="https://localhost:$port"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' \
    -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
export NODE_EXTRA_CA_CERTS="$work/cert.pem"
cat >"$work/seed.yaml" <<YAML
tenants:
  - name: replicas
    domains: ["localhost:$port"]
    skip_non_verifiable_callback_uri_confirmation_prompt: true
    clients:
      - client_id: seeder
        name: Fixture manager
        app_type: non_interactive
        client_secret: $SEED_SECRET
        grant_types: [client_credentials]
    client_grants:
      - client_id: seeder
        audience: $ORIGIN/api/v2/
        scopes: ["create:clients", "read:client_keys", "create:connections", "update:connections", "create:users"]
YAML
cat >"$work/config.yaml" <<YAML
server:
  listen: "127.0.0.1:$port"
  system_host: "system.localhost:$port"
  tls_cert_file: "$work/cert.pem"
  tls_key_file: "$work/key.pem"
storage:
  auto_migrate: true
  replica_max_lag: 1s
  max_open_conns: 50
seed: "$work/seed.yaml"
log: {level: info, format: json}
YAML
export ZEROAUTHY_SECURITY__MASTER_KEY
ZEROAUTHY_SECURITY__MASTER_KEY=$(openssl rand -base64 32)
wait_for() {
    local label=$1; shift
    for ((i=0;i<300;i++)); do
        if "$@" >/dev/null 2>&1; then return; fi
        if [[ -n $pid ]] && ! kill -0 "$pid" 2>/dev/null; then break; fi
        sleep 1
    done
    echo "replicas: $DB $label unavailable" >&2
    "$RT" ps -a --format '{{.Names}} {{.Status}}' >&2 || true
    for c in "$writer" "$READER"; do
        echo "--- $c (last 60 lines)" >&2
        "$RT" logs --tail 60 "$c" >&2 2>&1 || true
    done
    if [[ -n ${SERVER_LOG:-} && -s $SERVER_LOG ]]; then echo "--- server" >&2; tail -40 "$SERVER_LOG" >&2; fi
    return 1
}
mysql_query() {
    "$RT" exec "$1" sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -h127.0.0.1 -uroot -N -e "$1"' sh "$2"
}
start_pair() {
    local common=(--network "$network" -e REPLICATION_PASSWORD)
    if [[ $DB == postgres ]]; then
        local image=docker.io/library/postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3 # postgres:17
        dbport=5432
        "$RT" run -d --name "$writer" "${common[@]}" -e POSTGRES_PASSWORD -p 127.0.0.1::5432 \
            -v "$fixtures/postgres-primary.sh:/docker-entrypoint-initdb.d/10-stream.sh:ro,z" "$image" >/dev/null
        wait_for primary "$RT" exec "$writer" pg_isready -h 127.0.0.1 -U postgres
        "$RT" run -d --name "$READER" "${common[@]}" -e PRIMARY_HOST="$writer" --user postgres -p 127.0.0.1::5432 \
            -v "$fixtures:/replication:ro,z" --entrypoint /replication/postgres-replica.sh "$image" >/dev/null
        wait_for standby "$RT" exec "$READER" pg_isready -h 127.0.0.1 -U postgres
    else
        local image=docker.io/library/mysql@sha256:24989179f58856db763f418010c1169fecc944e3ec1ea7e921572d83eb070f70 # mysql:8.4
        local args=(--gtid-mode=ON --enforce-gtid-consistency=ON --innodb-flush-log-at-trx-commit=2 --sync-binlog=0)
        common+=(-e MYSQL_ROOT_PASSWORD -e MYSQL_DATABASE=replicas -e MYSQL_INITDB_SKIP_TZINFO=1)
        dbport=3306
        "$RT" run -d --name "$writer" "${common[@]}" -p 127.0.0.1::3306 \
            -v "$fixtures/mysql-primary.sh:/docker-entrypoint-initdb.d/10-stream.sh:ro,z" "$image" --server-id=1 "${args[@]}" >/dev/null
        wait_for source mysql_query "$writer" 'SELECT 1'
        "$RT" run -d --name "$READER" "${common[@]}" -e PRIMARY_HOST="$writer" -p 127.0.0.1::3306 \
            -v "$fixtures/mysql-replica.sh:/docker-entrypoint-initdb.d/10-stream.sh:ro,z" "$image" --server-id=2 --read-only=ON "${args[@]}" >/dev/null
        wait_for standby mysql_query "$READER" 'SELECT 1'
    fi
}
dsn() {
    local address
    address=$("$RT" port "$1" "$dbport/tcp")
    if [[ $DB == postgres ]]; then
        printf 'postgres://postgres:%s@%s/postgres?sslmode=disable' "$POSTGRES_PASSWORD" "$address"
    else
        printf 'mysql://root:%s@%s/replicas' "$MYSQL_ROOT_PASSWORD" "$address"
    fi
}
for DB in postgres mysql; do
    export DB SERVER_LOG="$work/$DB.log"
    start_pair
    export ZEROAUTHY_STORAGE__DSN ZEROAUTHY_STORAGE__REPLICA_DSN
    ZEROAUTHY_STORAGE__DSN=$(dsn "$writer")
    ZEROAUTHY_STORAGE__REPLICA_DSN=$(dsn "$READER")
    "$binary/zeroauthy" serve --config "$work/config.yaml" >"$SERVER_LOG" 2>&1 &
    pid=$!
    wait_for server curl --noproxy '*' --cacert "$work/cert.pem" -fsS "$ORIGIN/readyz"
    node tests/e2e/replicas/m-replicas.mjs
    stop_pair
done
