-- Keep historical corrections separate so older releases can still use
-- log_stats_daily. Only retained silent authorizations can be identified.
CREATE TABLE log_refresh_daily (
 tenant_id VARCHAR(255) NOT NULL, day VARCHAR(30) NOT NULL,
 legacy_silent BIGINT NOT NULL, refreshed_users BIGINT NOT NULL,
 created_at VARCHAR(30) NOT NULL, updated_at VARCHAR(30) NOT NULL,
 PRIMARY KEY (tenant_id, day)
);
CREATE INDEX tenant_logs_user_day ON tenant_logs (tenant_id, user_id, date);
INSERT INTO log_refresh_daily (tenant_id, day, legacy_silent, refreshed_users, created_at, updated_at)
SELECT tenant_id, CONCAT(SUBSTR(date,1,10),'T00:00:00.000000000Z'),
 SUM(CASE WHEN type='ssa' THEN 1 ELSE 0 END),
 COUNT(DISTINCT NULLIF(user_id,'')), MIN(committed_at), MAX(committed_at)
FROM tenant_logs WHERE type IN ('ssa','sertft')
GROUP BY tenant_id, CONCAT(SUBSTR(date,1,10),'T00:00:00.000000000Z');
