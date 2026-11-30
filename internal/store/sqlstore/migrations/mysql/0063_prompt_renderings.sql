-- Plan 44: Universal Login rendering configurations.
CREATE TABLE prompt_renderings (
 tenant_id VARCHAR(64) NOT NULL,
 prompt VARCHAR(100) NOT NULL,
 screen VARCHAR(100) NOT NULL,
 config LONGBLOB NOT NULL,
 updated_at BIGINT NOT NULL,
 PRIMARY KEY (tenant_id, prompt, screen)
);
ALTER TABLE clients ADD COLUMN client_metadata LONGBLOB;
