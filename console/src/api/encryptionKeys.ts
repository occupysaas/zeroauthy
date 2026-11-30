// Encryption key shapes of the Management API (Plan 45a, Auth0's /keys/encryption).
export interface EncryptionKey {
  kid: string
  type: 'environment-root-key' | 'tenant-master-key' | 'tenant-encryption-key' | 'customer-provided-root-key' | string
  state: 'pre-activation' | 'active' | 'deactivated' | 'destroyed' | string
  parent_kid: string | null
  public_key?: string
  created_at?: string
  updated_at?: string
}
export interface WrappingKey { public_key: string; algorithm: string }
// One startup self-test per Node runner pool (GET /api/system/runner-sandbox).
export interface RunnerSandbox { runner: string; mode: string; self_test: boolean; network: string }
