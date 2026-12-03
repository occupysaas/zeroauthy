-- Tenant-owned connection icons.
CREATE TABLE connection_icons (
 tenant_id VARCHAR(64) NOT NULL,
 id VARCHAR(64) NOT NULL,
 content_type VARCHAR(32) NOT NULL,
 data LONGBLOB NOT NULL,
 created_at BIGINT NOT NULL,
 PRIMARY KEY (tenant_id, id)
);
CREATE INDEX connection_icons_created_at ON connection_icons (created_at);
