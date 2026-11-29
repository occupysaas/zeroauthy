-- Plan 43: Token Vault connected accounts and connect sessions.
-- Provisional number: renamed to main's latest + 1 at merge.
-- account_key is the SHA-256 (hex) of store.ConnectedAccountKey: subjects
-- are unbounded and MySQL limits index keys to 3072 bytes.
CREATE TABLE connected_accounts (
  tenant_id VARCHAR(255) NOT NULL,
  id VARCHAR(64) NOT NULL,
  user_id VARCHAR(255) NOT NULL,
  connection_id VARCHAR(64) NOT NULL,
  account_key VARCHAR(64) NOT NULL,
  subject LONGTEXT NOT NULL,
  email LONGTEXT NOT NULL,
  scopes LONGTEXT NOT NULL,
  sealed_tokens LONGBLOB NOT NULL,
  version BIGINT NOT NULL,
  status VARCHAR(16) NOT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, connection_id, account_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
CREATE INDEX connected_accounts_user ON connected_accounts (tenant_id, user_id, created_at);
CREATE TABLE connect_sessions (
  tenant_id VARCHAR(255) NOT NULL,
  session_hash VARCHAR(128) NOT NULL,
  ticket_hash VARCHAR(128) NOT NULL,
  state_hash VARCHAR(128) NULL,
  cookie_hash VARCHAR(128) NOT NULL,
  code_hash VARCHAR(128) NULL,
  user_id VARCHAR(255) NOT NULL,
  client_id VARCHAR(255) NOT NULL,
  connection_id VARCHAR(64) NOT NULL,
  revision BIGINT NOT NULL,
  origin LONGTEXT NOT NULL,
  redirect_uri LONGTEXT NOT NULL,
  app_state LONGTEXT NOT NULL,
  code_challenge LONGTEXT NOT NULL,
  scopes LONGTEXT NOT NULL,
  authorization_params LONGBLOB NULL,
  sealed_proof LONGBLOB NULL,
  sealed_result LONGBLOB NULL,
  status VARCHAR(16) NOT NULL,
  expires_at BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, session_hash),
  UNIQUE (tenant_id, ticket_hash),
  UNIQUE (tenant_id, state_hash),
  UNIQUE (tenant_id, code_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
CREATE INDEX connect_sessions_expiry ON connect_sessions (expires_at);
CREATE INDEX connect_sessions_user ON connect_sessions (tenant_id, user_id);
