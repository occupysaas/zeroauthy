#!/bin/sh
set -eu
# Run as postgres, with a writable PGDATA volume.
umask 077
chmod 0700 "$PGDATA"
host=${PRIMARY_HOST:-pg-primary}
export PGPASSFILE="$HOME/.pgpass"
printf '%s:5432:replication:streamer:%s\n' "$host" "$REPLICATION_PASSWORD" > "$PGPASSFILE"
if [ ! -s "$PGDATA/PG_VERSION" ]; then
    pg_basebackup -d "host=$host user=streamer passfile=$PGPASSFILE" -D "$PGDATA" -R -X stream
fi
exec postgres -D "$PGDATA"
