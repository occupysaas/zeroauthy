-- Plan 45c: per-tenant client revision (CORS origin cache).
CREATE TABLE client_revisions (
  tenant_id VARCHAR(255) NOT NULL,
  revision BIGINT NOT NULL,
  PRIMARY KEY (tenant_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
