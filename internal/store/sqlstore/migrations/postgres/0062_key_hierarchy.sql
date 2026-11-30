CREATE TABLE tenant_master_keys (
 tenant_id VARCHAR(255) NOT NULL,
 kid VARCHAR(64) NOT NULL,
 key_type VARCHAR(32) NOT NULL,
 state VARCHAR(32) NOT NULL,
 parent_kid VARCHAR(64) NOT NULL,
 wrapped BYTEA NOT NULL,
 wrapping_private BYTEA NOT NULL,
 public_key TEXT NOT NULL,
 revision BIGINT NOT NULL,
 created_at BIGINT NOT NULL,
 updated_at BIGINT NOT NULL,
 slot VARCHAR(64) NOT NULL,
 PRIMARY KEY (tenant_id, kid),
 UNIQUE (tenant_id, slot),
 FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);
CREATE TABLE customer_root_keys (
 tenant_id VARCHAR(255) NOT NULL,
 kid VARCHAR(64) NOT NULL,
 key_type VARCHAR(32) NOT NULL,
 state VARCHAR(32) NOT NULL,
 parent_kid VARCHAR(64) NOT NULL,
 wrapped BYTEA NOT NULL,
 wrapping_private BYTEA NOT NULL,
 public_key TEXT NOT NULL,
 revision BIGINT NOT NULL,
 created_at BIGINT NOT NULL,
 updated_at BIGINT NOT NULL,
 slot VARCHAR(64) NOT NULL,
 PRIMARY KEY (tenant_id, kid),
 UNIQUE (tenant_id, slot),
 FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);
CREATE INDEX tenant_master_keys_retired ON tenant_master_keys (state, tenant_id);
