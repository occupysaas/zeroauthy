#!/bin/sh
set -eu
# Mounted in docker-entrypoint-initdb.d on the writer.
case "$REPLICATION_PASSWORD" in ''|*[!a-zA-Z0-9]*) exit 2;; esac
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<SQL
CREATE ROLE streamer WITH REPLICATION LOGIN PASSWORD '$REPLICATION_PASSWORD';
SQL
echo 'host replication streamer all scram-sha-256' >> "$PGDATA/pg_hba.conf"
