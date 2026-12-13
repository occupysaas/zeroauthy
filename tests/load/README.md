# Login load test

Load and performance tests run in BlazeMeter only (see [BlazeMeter](#blazemeter)).
They never run in CI: shared GitHub Actions runners give numbers too noisy to
compare. The local driver below is a smoke check that `login.jmx` still completes
a login against the current code; its numbers are not performance results,
because the load generator, servers and databases share one machine.

From the repository root, check the plan with a 30-second step of two users:

```sh
tests/load/run-trial.sh --db postgres --steps 2 --step-seconds 30
tests/load/run-trial.sh --db mysql --steps 2 --step-seconds 30 --flow password
```

The driver requires Linux, Podman with podman-compose, Go, Bash, OpenSSL, curl, jq,
Python 3 and flock. It builds the current worktree, downloads pinned images and
builds stock Apache JMeter 5.6.3. Its container build checks the archive against
Apache's published SHA-512. The only published port is 127.0.0.1:18443. The
runner creates a temporary TLS identity and master key. HAProxy terminates TLS
and round-robins requests over TLS to two servers. The generated tenant seed
bootstraps a Management API client. `seed.sh <users>` uses that client to create
a regular web app, a database connection and fresh accounts.

The defaults exercise both databases, primary-only and replica-configured
servers, at 25, 50, 100, 200, 400 and 800 threads for 300 seconds each. Use
`--flow hosted` or `--flow password` to select a grant. Each mode starts with
fresh databases. Replication runs in both modes so that the comparison includes
the same replication overhead. Each server has a configured pool size of 50.
Token, authorize and other authentication API limits allow 10,000 requests/s and
20,000 burst per IP. The tenant brute-force threshold is 100 attempts. Password
hashing and the secret verification concurrency setting keep their defaults.

Inspect `tests/load/out/<run>/summary.csv` for one row per mode and step.
Throughput counts successful login transactions per second across the observed
time window. Percentiles and error percentage cover all completed login
transactions, excluding iterations interrupted by the scheduler. Use the
`login` row in the dashboard to inspect the full flow. Database CPU columns
use the change in Podman's cumulative CPU counters over the login window (one
fully utilized core is 100%). Each step also has the raw JTL, CPU samples,
and an HTML dashboard. For the smoke steps require zero errors and positive
throughput in every row. Keep the ignored `out/` directory
private: it also contains the generated users CSV, client credentials, TLS key
and database credentials.

## Replication fixtures

Mount `replication/postgres-primary.sh` in the PostgreSQL 17 init directory.
Start the reader as postgres with `postgres-replica.sh`, writable PGDATA,
and the same alphanumeric REPLICATION_PASSWORD. PRIMARY_HOST defaults to
pg-primary. The script takes a streaming base backup with `pg_basebackup -R`.
For MySQL 8.4, enable GTIDs and consistent GTID statements on both nodes,
assign distinct server IDs, and mount the corresponding init scripts in
docker-entrypoint-initdb.d. Set MYSQL_ROOT_PASSWORD and REPLICATION_PASSWORD
on both nodes (maximum 32 characters for the replication password). The reader defaults to my-primary. See compose.yaml for the
exact arguments and read-only settings.

## BlazeMeter

Upload login.jmx and a generated CSV with the header `username,password` to a
JMeter 5.6.3 test. Set `users_csv` to the uploaded filename and provide
`host`, `port`, `client_id`, `client_secret`, `redirect_uri`, `flow`, `threads`,
`ramp` and `duration` as JMeter properties. Supply the secret privately. The
default host is load.zeroauthy.localhost and default port is 8443. For a remote
run use a reachable test tenant with the same configured flows and a Load-DB
connection. Each thread clears cookies per iteration. Hosted login submits
the state and CSRF fields from the form, reads the authorization code from the
callback redirect and exchanges it without contacting the callback host. The
dashboard's login transaction measures the entire flow. The plan uses stock
JMeter components and resolves its CSV filename from a property.
