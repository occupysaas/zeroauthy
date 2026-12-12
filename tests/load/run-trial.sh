#!/usr/bin/env bash
set -euo pipefail
trap 'echo "Failure in ${BASH_SOURCE[0]} at line $LINENO" >&2' ERR
cd "$(dirname "$0")"
umask 077
db=both steps='25 50 100 200 400 800' seconds=300 flow=hosted
while (($#)); do
    case "$1" in
        --db) db=$2;; --steps) steps=$2;; --step-seconds) seconds=$2;; --flow) flow=$2;;
        *) echo "Unknown argument: $1" >&2; exit 2;;
    esac
    shift 2
done
[[ $db =~ ^(postgres|mysql|both)$ && $flow =~ ^(hosted|password)$ && $seconds =~ ^[1-9][0-9]*$ ]]
read -ra concurrency <<<"$steps"
users=0
for n in "${concurrency[@]}"; do
    [[ $n =~ ^[1-9][0-9]*$ ]]
    if ((n>users)); then users=$n; fi
done
((users>0))
export TMPDIR=${TMPDIR:-/dev/shm/za-rr-w2} GOTMPDIR=${GOTMPDIR:-/dev/shm/za-rr-w2}
mkdir -p "$TMPDIR" "$GOTMPDIR" out/build out/runtime
exec 9>out/stack.lock
flock -n 9 || { echo 'Load stack is already in use' >&2; exit 1; }
project="zaload$(pwd | cksum | cut -d' ' -f1)"
compose() { podman-compose -p "$project" -f compose.yaml "$@"; }
run="out/$(date -u +%Y%m%dT%H%M%S)-$$"
mkdir "$run"
echo "Results: $PWD/$run"
echo 'db,replica,flow,threads,logins_per_s,p50_ms,p95_ms,p99_ms,error_pct,primary_cpu_pct,replica_cpu_pct' >"$run/summary.csv"
CGO_ENABLED=0 go build -o out/build/zeroauthy ../../cmd/zeroauthy
cp server.Containerfile out/build/Dockerfile
rt=out/runtime
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=load.zeroauthy.localhost' \
    -addext 'subjectAltName=DNS:load.zeroauthy.localhost,DNS:server-a,DNS:server-b,DNS:localhost' \
    -keyout "$rt/key.pem" -out "$rt/cert.pem" 2>/dev/null
cat "$rt/cert.pem" "$rt/key.pem" >"$rt/lb.pem"
openssl rand -hex 32 | tr -d '\n' >"$rt/seed-secret"
cat >"$rt/seed.yaml" <<SEED
tenants:
  - name: load
    domains: ["load.zeroauthy.localhost:18443"]
    skip_non_verifiable_callback_uri_confirmation_prompt: true
    attack_protection:
      brute-force-protection: {max_attempts: 100}
    clients:
      - client_id: load-seeder
        name: Local seeder
        app_type: non_interactive
        client_secret: $(cat "$rt/seed-secret")
        grant_types: [client_credentials]
    client_grants:
      - client_id: load-seeder
        audience: https://load.zeroauthy.localhost:18443/api/v2/
        scopes: ["read:client_keys", "create:clients", "create:connections", "create:users"]
SEED
pw=$(openssl rand -hex 24)
cat >"$rt/db.env" <<ENV
POSTGRES_PASSWORD=$pw
POSTGRES_DB=load
MYSQL_ROOT_PASSWORD=$pw
MYSQL_DATABASE=load
MYSQL_INITDB_SKIP_TZINFO=1
REPLICATION_PASSWORD=$(openssl rand -hex 16)
ENV
master=$(openssl rand -base64 32)
touch "$rt/server.env"
cpu_pid=
cleanup() {
    if [[ -n $cpu_pid ]]; then kill "$cpu_pid" 2>/dev/null || true; wait "$cpu_pid" || true; fi
    compose down -v >/dev/null 2>&1
}
trap cleanup EXIT
compose build server-a server-b jmeter >/dev/null
wait_for() {
    for ((attempt=0; attempt<120; attempt++)); do
        if "$@" >/dev/null 2>&1; then return; fi
        if [[ -n ${waiting_for:-} && $(podman inspect -f '{{.State.Status}}' "$waiting_for") == exited ]]; then
            echo "$waiting_for exited before becoming ready" >&2
            return 1
        fi
        sleep 1
    done
    echo "Timed out waiting for $1" >&2; return 1
}
db_ready() {
    case "$engine" in
        postgres) compose exec -T "$1" pg_isready -h 127.0.0.1 -U postgres;;
        mysql) compose exec -T "$1" bash -c 'MYSQL_PWD=$MYSQL_ROOT_PASSWORD mysql -h127.0.0.1 -uroot -e "select 1"';;
    esac
}
replicating() {
    case "$engine" in
        postgres) compose exec -T "$primary" psql -U postgres -tAc "select count(*) from pg_stat_replication where state='streaming'" | grep -qx 1;;
        mysql) compose exec -T "$reader" bash -c 'MYSQL_PWD=$MYSQL_ROOT_PASSWORD mysql -uroot -e "SHOW REPLICA STATUS\G"' |
            awk '/Replica_(IO|SQL)_Running: Yes/{n++} END{exit n!=2}';;
    esac
}
app_ready() {
    podman exec "$1" node -e 'require("https").get({hostname:"localhost",port:8443,path:"/readyz",ca:require("fs").readFileSync("/runtime/cert.pem")}, r=>process.exit(r.statusCode===200?0:1)).on("error",()=>process.exit(1))'
}
sample_cpu() {
    while true; do
        # CPUNano is cumulative. Keep timestamps to exclude startup and report generation.
        local first second
        first=$(podman stats --no-stream --format '{{.CPUNano}}' "$1") || return
        second=$(podman stats --no-stream --format '{{.CPUNano}}' "$2") || return
        printf '%s,%s,%s\n' "$(date +%s%3N)" "$first" "$second" >>"$3"
        sleep 1
    done
}
engines=("$db")
if [[ $db == both ]]; then engines=(postgres mysql); fi
for engine in "${engines[@]}"; do
    for mode in primary replica; do
        cleanup
        case "$engine" in
            postgres) primary=pg-primary reader=pg-replica
                writer_dsn="postgres://postgres:$pw@$primary:5432/load?sslmode=disable";;
            mysql) primary=my-primary reader=my-replica
                writer_dsn="mysql://root:$pw@$primary:3306/load";;
        esac
        read_dsn=
        if [[ $mode == replica ]]; then read_dsn=${writer_dsn/$primary/$reader}; fi
        cat >"$rt/server.env" <<ENV
ZEROAUTHY_STORAGE__DSN=$writer_dsn
ZEROAUTHY_STORAGE__REPLICA_DSN=$read_dsn
ZEROAUTHY_SECURITY__MASTER_KEY=$master
ZEROAUTHY_SEED=/runtime/seed.yaml
ZEROAUTHY_SEED_MODE=create_only
ENV
        compose up -d "$primary" >/dev/null
        waiting_for="${project}_${primary}_1" wait_for db_ready "$primary"
        compose up -d "$reader" >/dev/null
        waiting_for="${project}_${reader}_1" wait_for db_ready "$reader"
        waiting_for="${project}_${reader}_1" wait_for replicating
        for app in server-a server-b; do
            compose up -d "$app" >/dev/null
            waiting_for="${project}_${app}_1" wait_for app_ready "${project}_${app}_1"
        done
        compose up -d lb >/dev/null
        wait_for curl --noproxy '*' --resolve load.zeroauthy.localhost:18443:127.0.0.1 --cacert "$rt/cert.pem" -fsS https://load.zeroauthy.localhost:18443/readyz
        ./seed.sh "$users"
        for n in "${concurrency[@]}"; do
            folder="$run/$engine-$mode-$n"
            mkdir "$folder"
            sample_cpu "${project}_${primary}_1" "${project}_${reader}_1" "$folder/cpu.csv" &
            cpu_pid=$!
            # JMeter warns "CookieManager superseded" on every sample; synchronous log writes
            # to out/ then stall every thread whenever the disk is busy, so drop that warning.
            compose run --rm jmeter -n -t login.jmx -Lorg.apache.jmeter.protocol.http.sampler.HTTPSamplerBase=ERROR -q out/client.env -Jport=18443 -Jthreads="$n" -Jramp=1 \
                -Jflow="$flow" -Jduration="$seconds" -Jusers_csv=out/users.csv -Jjmeter.save.saveservice.url=false \
                -l "$folder/results.jtl" -j "$folder/jmeter.log" -e -o "$folder/dashboard"
            kill "$cpu_pid" 2>/dev/null || true
            wait "$cpu_pid" || true
            cpu_pid=
            python3 summary.py "$folder" "$engine" "$mode" "$flow" "$n"
        done
    done
done
