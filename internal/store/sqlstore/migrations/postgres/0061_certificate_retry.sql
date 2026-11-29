-- Retry metadata is carried in the versioned TLS payload. Project its due
-- time for indexed operational queries; existing assets have no retry schedule.
ALTER TABLE tls_assets ADD COLUMN retry_next_at BIGINT NOT NULL DEFAULT 0;
CREATE INDEX tls_assets_retry_due ON tls_assets (retry_next_at);
