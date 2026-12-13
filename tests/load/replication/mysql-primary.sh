#!/bin/bash
set -eu
case "$REPLICATION_PASSWORD" in ''|*[!a-zA-Z0-9]*) exit 2;; esac
(( ${#REPLICATION_PASSWORD} <= 32 )) || { echo "MySQL replication password exceeds 32 characters" >&2; exit 2; }
# The entrypoint's temporary server listens on the socket mysqld's own
# configuration names, which is not always the client's default.
socket=$(mysqld --verbose --help 2>/dev/null | awk '/^Variables/ { v = 1 } v && $1 == "socket" { print $2; exit }')
MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot --protocol=socket ${socket:+--socket="$socket"} <<SQL
CREATE USER 'streamer'@'%' IDENTIFIED BY '$REPLICATION_PASSWORD';
GRANT REPLICATION SLAVE ON *.* TO 'streamer'@'%';
SQL
