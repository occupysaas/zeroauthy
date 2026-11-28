-- Plan 38b: Forms and Flows (forms, flows, vault connections, executions).
CREATE TABLE forms (
  tenant_id VARCHAR(255) NOT NULL,
  id VARCHAR(64) NOT NULL,
  name VARCHAR(255) NOT NULL,
  body TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  embedded_at BIGINT NULL,
  submitted_at BIGINT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE flows (
  tenant_id VARCHAR(255) NOT NULL,
  id VARCHAR(64) NOT NULL,
  name VARCHAR(255) NOT NULL,
  actions TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  executed_at BIGINT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE flow_vault_connections (
  tenant_id VARCHAR(255) NOT NULL,
  id VARCHAR(64) NOT NULL,
  app_id VARCHAR(64) NOT NULL,
  name VARCHAR(255) NOT NULL,
  environment VARCHAR(255) NOT NULL,
  account_name VARCHAR(255) NOT NULL,
  setup_sealed BYTEA NULL,
  fingerprint VARCHAR(255) NOT NULL,
  ready BOOLEAN NOT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  refreshed_at BIGINT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE flow_executions (
  tenant_id VARCHAR(255) NOT NULL,
  id VARCHAR(64) NOT NULL,
  flow_id VARCHAR(64) NOT NULL,
  trace_id VARCHAR(64) NOT NULL,
  journey_id VARCHAR(64) NOT NULL,
  status VARCHAR(64) NOT NULL,
  debug TEXT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  started_at BIGINT NULL,
  ended_at BIGINT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX flow_executions_flow ON flow_executions (tenant_id, flow_id, created_at);
CREATE INDEX flow_executions_created ON flow_executions (created_at);
