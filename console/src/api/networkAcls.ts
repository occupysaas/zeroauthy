// Network ACL shapes of the Management API (Plan 38c, Auth0's NetworkAclRule).
export interface Signals {
  asns?: number[]; auth0_managed?: string[]; geo_country_codes?: string[]; geo_subdivision_codes?: string[]
  ipv4_cidrs?: string[]; ipv6_cidrs?: string[]; connecting_ipv4_cidrs?: string[]; connecting_ipv6_cidrs?: string[]
  ja3_fingerprints?: string[]; ja4_fingerprints?: string[]; user_agents?: string[]; hostnames?: string[]
}
export interface Rule {
  action: { block?: true; allow?: true; log?: true; redirect?: true; redirect_uri?: string }
  scope: 'management' | 'authentication' | 'tenant' | 'dynamic_client_registration'
  match?: Signals; not_match?: Signals; match_all?: true
}
export interface NetworkAcl { id: string; description: string; active: boolean; priority: number; rule: Rule; created_at?: string; updated_at?: string }
