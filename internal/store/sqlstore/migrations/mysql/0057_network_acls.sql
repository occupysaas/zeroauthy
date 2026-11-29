-- Plan 38c: tenant network ACLs and their per-tenant revision.
CREATE TABLE network_acls (
  tenant_id VARCHAR(255) NOT NULL,
  id VARCHAR(64) NOT NULL,
  description VARCHAR(1024) NOT NULL,
  active BOOLEAN NOT NULL,
  priority INTEGER NOT NULL,
  rule LONGBLOB NOT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, priority)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
CREATE TABLE network_acl_revisions (
  tenant_id VARCHAR(255) NOT NULL,
  revision BIGINT NOT NULL,
  PRIMARY KEY (tenant_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
