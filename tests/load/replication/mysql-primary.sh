#!/bin/bash
set -eu
case "$REPLICATION_PASSWORD" in ''|*[!a-zA-Z0-9]*) exit 2;; esac
(( ${#REPLICATION_PASSWORD} <= 32 )) || { echo "MySQL replication password exceeds 32 characters" >&2; exit 2; }
MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot <<SQL
CREATE USER 'streamer'@'%' IDENTIFIED BY '$REPLICATION_PASSWORD';
GRANT REPLICATION SLAVE ON *.* TO 'streamer'@'%';
SQL
