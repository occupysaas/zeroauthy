CREATE TABLE phone_backoff (
 tenant_id VARCHAR(255) NOT NULL,
 backoff_key VARCHAR(256) NOT NULL,
 level INTEGER NOT NULL,
 next_allowed_at BIGINT NOT NULL,
 last_send_at BIGINT NOT NULL,
 PRIMARY KEY (tenant_id,backoff_key)
);
