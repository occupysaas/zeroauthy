-- Public keys are stored data only, never OAuth grants.
CREATE TABLE device_credentials (
 tenant_id VARCHAR(255) NOT NULL,
 id VARCHAR(64) NOT NULL,
 user_id VARCHAR(128) NOT NULL,
 client_id VARCHAR(128) NOT NULL,
 device_id VARCHAR(255) NOT NULL,
 device_name TEXT NOT NULL,
 value TEXT NOT NULL,
 PRIMARY KEY (tenant_id,id),
 UNIQUE (tenant_id,user_id,client_id,device_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
