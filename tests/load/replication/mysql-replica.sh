#!/bin/bash
set -eu
host=${PRIMARY_HOST:-my-primary}
case "$host" in ''|*[!a-zA-Z0-9.-]*) exit 2;; esac
case "$REPLICATION_PASSWORD" in ''|*[!a-zA-Z0-9]*) exit 2;; esac
(( ${#REPLICATION_PASSWORD} <= 32 )) || { echo "MySQL replication password exceeds 32 characters" >&2; exit 2; }
MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot <<SQL
CHANGE REPLICATION SOURCE TO SOURCE_HOST='$host', SOURCE_USER='streamer',
 SOURCE_PASSWORD='$REPLICATION_PASSWORD', SOURCE_AUTO_POSITION=1, GET_SOURCE_PUBLIC_KEY=1;
START REPLICA;
SET PERSIST_ONLY super_read_only=ON;
SQL
