-- Read-replica heartbeats: each server with storage.replica_dsn writes its
-- own row on the primary and reads it back from the replica to measure lag.
CREATE TABLE replica_heartbeats (instance_id VARCHAR(64) NOT NULL PRIMARY KEY, beat_ms BIGINT NOT NULL);
