package tenantsetup

import (
	"context"
	"errors"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

// ManagementAPIName is the name of each tenant's Management API resource
// server (Auth0 lists its own as "Auth0 Management API").
const ManagementAPIName = "Auth0 Management API"

// ManagementAPIScopes are the Management API scopes, with Auth0's names,
// for the resources zeroauthy stores. Later slices add more.
var ManagementAPIScopes = []store.Scope{
	{Value: "read:connections_keys", Description: "read connection keys"},
	{Value: "create:connections_keys", Description: "create connection keys"},
	{Value: "update:connections_keys", Description: "update connection keys"},

	{Value: "create:guardian_enrollment_tickets", Description: "create guardian enrollment tickets"},
	{Value: "read:guardian_enrollments", Description: "read guardian enrollments"},
	{Value: "delete:guardian_enrollments", Description: "delete guardian enrollments"},
	{Value: "read:phone_providers", Description: "Read phone providers"},
	{Value: "create:phone_providers", Description: "Create phone providers"},
	{Value: "update:phone_providers", Description: "Update phone providers"},
	{Value: "delete:phone_providers", Description: "Delete phone providers"},
	{Value: "read:phone_templates", Description: "Read phone templates"},
	{Value: "create:phone_templates", Description: "Create phone templates"},
	{Value: "update:phone_templates", Description: "Update phone templates"},
	{Value: "delete:phone_templates", Description: "Delete phone templates"},
	{Value: "read:guardian_factors", Description: "read guardian factors"},
	{Value: "update:guardian_factors", Description: "update guardian factors"},
	{Value: "read:mfa_policies", Description: "read mfa policies"},
	{Value: "update:mfa_policies", Description: "update mfa policies"},
	{Value: "read:authentication_methods", Description: "read authentication methods"},
	{Value: "delete:authentication_methods", Description: "delete authentication methods"},
	{Value: "create:authentication_methods", Description: "create authentication methods"},
	{Value: "update:authentication_methods", Description: "update authentication methods"},
	{Value: "read:event_streams", Description: "Read event streams"},
	{Value: "create:event_streams", Description: "Create event streams"},
	{Value: "update:event_streams", Description: "Update event streams"},
	{Value: "delete:event_streams", Description: "Delete event streams"},
	{Value: "read:forms", Description: "Read forms"},
	{Value: "create:forms", Description: "Create forms"},
	{Value: "update:forms", Description: "Update forms"},
	{Value: "delete:forms", Description: "Delete forms"},
	{Value: "read:flows", Description: "Read flows"},
	{Value: "create:flows", Description: "Create flows"},
	{Value: "update:flows", Description: "Update flows"},
	{Value: "delete:flows", Description: "Delete flows"},
	{Value: "read:flows_vault_connections", Description: "Read Flows Vault connections"},
	{Value: "create:flows_vault_connections", Description: "Create Flows Vault connections"},
	{Value: "update:flows_vault_connections", Description: "Update Flows Vault connections"},
	{Value: "delete:flows_vault_connections", Description: "Delete Flows Vault connections"},
	{Value: "read:flows_executions", Description: "Read flow executions"},
	{Value: "read:client_summary", Description: "Read application summaries"},
	{Value: "read:user_effective_roles", Description: "Read users' effective roles"},
	{Value: "read:user_effective_permissions", Description: "Read users' effective permissions"},
	{Value: "read:user_permission_source_roles", Description: "Read the roles granting users' permissions"},
	{Value: "read:device_credentials", Description: "Read device credentials"},
	{Value: "delete:device_credentials", Description: "Delete device credentials"},
	{Value: "create:current_user_device_credentials", Description: "Create own device credentials"},
	{Value: "delete:current_user_device_credentials", Description: "Delete own device credentials"},
	{Value: "read:encryption_keys", Description: "Read encryption keys"},
	{Value: "create:encryption_keys", Description: "Create encryption keys"},
	{Value: "update:encryption_keys", Description: "Import and rekey encryption keys"},
	{Value: "delete:encryption_keys", Description: "Delete customer encryption keys"},
	{Value: "read:network_acls", Description: "Read network ACLs"},
	{Value: "create:network_acls", Description: "Create network ACLs"},
	{Value: "update:network_acls", Description: "Update network ACLs"},
	{Value: "delete:network_acls", Description: "Delete network ACLs"},
	{Value: "delete:flows_executions", Description: "Delete flow executions"},
	{Value: "read:event_deliveries", Description: "Read event deliveries"},
	{Value: "update:event_deliveries", Description: "Redeliver events"},
	{Value: "read:events", Description: "Subscribe to tenant events"},
	{Value: "read:actions", Description: "Read Actions"},
	{Value: "create:actions", Description: "Create, deploy and test Actions"},
	{Value: "update:actions", Description: "Update Actions and trigger bindings"},
	{Value: "delete:actions", Description: "Delete Actions"},
	{Value: "read:roles", Description: "read roles"},
	{Value: "create:roles", Description: "create roles"},
	{Value: "update:roles", Description: "update roles"},
	{Value: "delete:roles", Description: "delete roles"},
	{Value: "read:role_members", Description: "read role_members"},
	{Value: "create:role_members", Description: "create role_members"},
	{Value: "delete:role_members", Description: "delete role_members"},
	{Value: "read:log_streams", Description: "Read log streams"},
	{Value: "create:log_streams", Description: "Create log streams"},
	{Value: "update:log_streams", Description: "Update log streams"},
	{Value: "delete:log_streams", Description: "Delete log streams"},
	{Value: "read:logs", Description: "Read tenant logs"},
	{Value: "read:logs_users", Description: "Read user logs"},
	{Value: "read:stats", Description: "Read tenant statistics"},
	{Value: "read:organizations", Description: "Read organizations"},
	{Value: "read:organizations_summary", Description: "Read organization summaries"},
	{Value: "create:organizations", Description: "Create organizations"},
	{Value: "update:organizations", Description: "Update organizations"},
	{Value: "delete:organizations", Description: "Delete organizations"},
	{Value: "read:organization_connections", Description: "Read organization connections"},
	{Value: "create:organization_connections", Description: "Enable connections for organizations"},
	{Value: "update:organization_connections", Description: "Update organization connections"},
	{Value: "delete:organization_connections", Description: "Disable connections for organizations"},
	{Value: "read:organization_client_grants", Description: "Read organization client grants"},
	{Value: "create:organization_client_grants", Description: "Associate organization client grants"},
	{Value: "delete:organization_client_grants", Description: "Remove organization client grants"},
	{Value: "read:organization_discovery_domains", Description: "Read organization discovery domains"},
	{Value: "create:organization_discovery_domains", Description: "Create organization discovery domains"},
	{Value: "update:organization_discovery_domains", Description: "Update organization discovery domains"},
	{Value: "delete:organization_discovery_domains", Description: "Delete organization discovery domains"},
	{Value: "read:organization_invitations", Description: "Read organization invitations"},
	{Value: "create:organization_invitations", Description: "Create organization invitations"},
	{Value: "delete:organization_invitations", Description: "Delete organization invitations"},
	{Value: "read:organization_clients", Description: "Read organization applications"},
	{Value: "create:organization_clients", Description: "Associate organization applications"},
	{Value: "update:organization_clients", Description: "Update organization applications"},
	{Value: "delete:organization_clients", Description: "Remove organization applications"},
	{Value: "read:organization_members", Description: "Read organization members"},
	{Value: "create:organization_members", Description: "Add members to organizations"},
	{Value: "delete:organization_members", Description: "Remove members from organizations"},
	{Value: "read:organization_member_roles", Description: "Read organization member roles"},
	{Value: "create:organization_member_roles", Description: "Assign roles to organization members"},
	{Value: "delete:organization_member_roles", Description: "Remove roles from organization members"},
	{Value: "read:organization_member_effective_roles", Description: "Read organization member effective roles"},
	{Value: "read:organization_groups", Description: "Read organization groups"},
	{Value: "read:organization_group_roles", Description: "Read organization group roles"},
	{Value: "create:organization_group_roles", Description: "Assign organization roles to groups"},
	{Value: "delete:organization_group_roles", Description: "Remove organization roles from groups"},
	{Value: "read:organization_member_role_source_groups", Description: "Read the groups granting organization member roles"},
	{Value: "read:groups", Description: "Read directory groups"},
	{Value: "delete:groups", Description: "Delete directory groups"},
	{Value: "read:group_members", Description: "Read directory group members"},
	{Value: "read:group_roles", Description: "Read directory group roles"},
	{Value: "create:group_roles", Description: "Assign roles to directory groups"},
	{Value: "delete:group_roles", Description: "Remove roles from directory groups"},
	{Value: "read:user_role_source_groups", Description: "Read the groups granting user roles"},
	{Value: "read:scim_config", Description: "Read SCIM configurations"},
	{Value: "create:scim_config", Description: "Create SCIM configurations"},
	{Value: "update:scim_config", Description: "Update SCIM configurations"},
	{Value: "delete:scim_config", Description: "Delete SCIM configurations"},
	{Value: "read:scim_token", Description: "Read SCIM tokens"},
	{Value: "create:scim_token", Description: "Create SCIM tokens"},
	{Value: "delete:scim_token", Description: "Delete SCIM tokens"},
	{Value: "read:self_service_profiles", Description: "Read self-service SSO profiles"},
	{Value: "create:self_service_profiles", Description: "Create self-service SSO profiles"},
	{Value: "update:self_service_profiles", Description: "Update self-service SSO profiles"},
	{Value: "delete:self_service_profiles", Description: "Delete self-service SSO profiles"},
	{Value: "read:self_service_profile_custom_texts", Description: "Read self-service SSO profile custom text"},
	{Value: "update:self_service_profile_custom_texts", Description: "Update self-service SSO profile custom text"},
	{Value: "create:sso_access_tickets", Description: "Create self-service SSO tickets"},
	{Value: "delete:sso_access_tickets", Description: "Revoke self-service SSO tickets"},
	{Value: "read:connection_profiles", Description: "Read connection profiles"},
	{Value: "create:connection_profiles", Description: "Create connection profiles"},
	{Value: "update:connection_profiles", Description: "Update connection profiles"},
	{Value: "delete:connection_profiles", Description: "Delete connection profiles"},
	{Value: "read:directory_provisionings", Description: "Read directory provisioning configurations"},
	{Value: "create:directory_provisionings", Description: "Create directory provisioning configurations and synchronizations"},
	{Value: "update:directory_provisionings", Description: "Update directory provisioning configurations and synchronized groups"},
	{Value: "delete:directory_provisionings", Description: "Delete directory provisioning configurations"},

	{Value: "read:clients", Description: "Read applications"},
	{Value: "create:clients", Description: "Create applications"},
	{Value: "update:clients", Description: "Update applications"},
	{Value: "delete:clients", Description: "Delete applications"},
	{Value: "read:client_keys", Description: "Read application secrets and keys"},
	{Value: "create:client_keys", Description: "Create application secrets and keys"},
	{Value: "update:client_keys", Description: "Update application secrets and keys"},
	{Value: "delete:client_keys", Description: "Delete application secrets and keys"},
	{Value: "read:client_grants", Description: "Read application access to APIs"},
	{Value: "create:client_grants", Description: "Grant applications access to APIs"},
	{Value: "update:client_grants", Description: "Update application access to APIs"},
	{Value: "delete:client_grants", Description: "Revoke application access to APIs"},
	{Value: "read:client_credentials", Description: "Read application credentials"},
	{Value: "create:client_credentials", Description: "Create application credentials"},
	{Value: "update:client_credentials", Description: "Update application credentials"},
	{Value: "delete:client_credentials", Description: "Delete application credentials"},
	{Value: "update:credentials", Description: "Update application credentials"},
	{Value: "read:token_exchange_profiles", Description: "Read token exchange profiles"},
	{Value: "create:token_exchange_profiles", Description: "Create token exchange profiles"},
	{Value: "update:token_exchange_profiles", Description: "Update token exchange profiles"},
	{Value: "delete:token_exchange_profiles", Description: "Delete token exchange profiles"},
	{Value: "read:resource_servers", Description: "Read APIs"},
	{Value: "create:resource_servers", Description: "Create APIs"},
	{Value: "update:resource_servers", Description: "Update APIs"},
	{Value: "delete:resource_servers", Description: "Delete APIs"},
	{Value: "read:connections", Description: "Read connections"},
	{Value: "create:connections", Description: "Create connections"},
	{Value: "update:connections", Description: "Update connections"},
	{Value: "delete:connections", Description: "Delete connections"},
	{Value: "read:connections_options", Description: "Read connection options"},
	{Value: "update:connections_options", Description: "Update connection options"},
	{Value: "read:users", Description: "Read users"},
	{Value: "create:users", Description: "Create users"},
	{Value: "update:users", Description: "Update users"},
	{Value: "delete:users", Description: "Delete users"},
	{Value: "read:users_app_metadata", Description: "Read users' app_metadata"},
	{Value: "read:user_idp_tokens", Description: "Read users' upstream identity provider tokens"},
	{Value: "create:users_app_metadata", Description: "Set users' app_metadata on creation"},
	{Value: "update:users_app_metadata", Description: "Update users' app_metadata"},
	{Value: "create:user_tickets", Description: "Create password-change and email verification tickets"},
	{Value: "read:custom_domains", Description: "Read custom domains"},
	{Value: "create:custom_domains", Description: "Create custom domains"},
	{Value: "update:custom_domains", Description: "Update, verify and test custom domains"},
	{Value: "delete:custom_domains", Description: "Delete custom domains"},
	{Value: "read:grants", Description: "Read user consents"},
	{Value: "delete:grants", Description: "Revoke user consents"},
	{Value: "read:refresh_tokens", Description: "Read refresh tokens"},
	{Value: "update:refresh_tokens", Description: "Update refresh token metadata"},
	{Value: "delete:refresh_tokens", Description: "Revoke refresh tokens"},
	{Value: "read:sessions", Description: "Read sessions"},
	{Value: "update:sessions", Description: "Update session metadata"},
	{Value: "delete:sessions", Description: "Revoke sessions"},
	{Value: "read:attack_protection", Description: "Read attack protection"},
	{Value: "update:attack_protection", Description: "Update attack protection"},
	{Value: "read:anomaly_blocks", Description: "Read IP anomaly blocks"},
	{Value: "delete:anomaly_blocks", Description: "Clear IP anomaly blocks"},
	{Value: "read:tenant_settings", Description: "Read tenant settings"},
	{Value: "update:tenant_settings", Description: "Update tenant settings"},
	{Value: "read:email_provider", Description: "Read tenant email provider configuration"},
	{Value: "read:branding", Description: "Read tenant branding and themes"},
	{Value: "update:branding", Description: "Update tenant branding and templates"},
	{Value: "create:branding", Description: "Create tenant branding themes"},
	{Value: "delete:branding", Description: "Delete tenant branding themes"},
	{Value: "read:prompts", Description: "Read Universal Login prompts"},
	{Value: "update:prompts", Description: "Update Universal Login prompts"},
	{Value: "create:email_provider", Description: "Create tenant email provider configuration"},
	{Value: "update:email_provider", Description: "Update tenant email provider configuration"},
	{Value: "delete:email_provider", Description: "Delete tenant email provider configuration"},
	{Value: "read:email_templates", Description: "Read tenant email templates"},
	{Value: "create:email_templates", Description: "Create tenant email templates"},
	{Value: "update:email_templates", Description: "Update tenant email templates"},
	{Value: "read:signing_keys", Description: "Read signing keys"},
	{Value: "create:signing_keys", Description: "Rotate signing keys"},
	{Value: "update:signing_keys", Description: "Revoke signing keys"},
	{Value: "read:rules", Description: "Read retired Rules compatibility collections"},
	{Value: "read:hooks", Description: "Read retired Hooks compatibility collections"},
	{Value: "create:rules", Description: "Refused: Rules are retired"},
	{Value: "update:rules", Description: "Refused: Rules are retired"},
	{Value: "delete:rules", Description: "Delete retired Rules (none exist)"},
	{Value: "update:rules_configs", Description: "Refused: Rules are retired"},
	{Value: "delete:rules_configs", Description: "Delete retired Rules configuration (none exists)"},
	{Value: "create:hooks", Description: "Refused: Hooks are retired"},
	{Value: "update:hooks", Description: "Refused: Hooks are retired"},
	{Value: "delete:hooks", Description: "Delete retired Hooks (none exist)"},
}

// ManagementAPI creates or repairs the tenant's Management API resource
// server: the canonical identifier (tenant.ManagementAPIIdentifier), the
// scopes above, marked IsSystem. Machine-to-machine clients reach it
// through client grants; tenant users cannot get tokens for it (operators
// use the system tenant's API instead). It returns the stored API. The
// reserved system tenant has none.
func ManagementAPI(ctx context.Context, st store.Store, t *store.Tenant, baseDomain string, now time.Time) (*store.ResourceServer, error) {
	if t.Reserved {
		return nil, errors.New("tenantsetup: the system tenant has no machine-to-machine Management API; only operators manage it")
	}
	if err := ValidateManagementAPIIdentity(ctx, st, t, baseDomain); err != nil {
		return nil, err
	}
	id := tenant.ManagementAPIIdentifier(t, baseDomain)
	if id == "" {
		return nil, errors.New("tenantsetup: the tenant has no host, so no Management API identifier")
	}
	err := UpsertResourceServer(ctx, st, t.ID, id, now, func(rs *store.ResourceServer) error {
		rs.Name, rs.SigningAlg, rs.IsSystem = ManagementAPIName, "RS256", true
		rs.Scopes = append([]store.Scope(nil), ManagementAPIScopes...)
		rs.TokenLifetime = 86400
		rs.AllowOfflineAccess = false
		rs.SkipConsentForVerifiableFirstPartyClients = false
		rs.SubjectTypeAuthorization = store.SubjectTypeAuthorization{User: store.PolicyDenyAll, Client: store.PolicyRequireClientGrant}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return st.ResourceServers().GetByIdentifier(ctx, t.ID, id)
}

// UpgradeManagementAPIName updates only the name of an existing ordinary
// tenant system API. It does not create a missing resource or touch settings.
func UpgradeManagementAPIName(ctx context.Context, st store.Store, t *store.Tenant, baseDomain string) error {
	if t == nil || t.Reserved {
		return nil
	}
	identifier := tenant.ManagementAPIIdentifier(t, baseDomain)
	if identifier == "" {
		return nil
	}
	err := st.ResourceServers().RenameSystem(ctx, t.ID, identifier, ManagementAPIName)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

// IsManagementAPIScope reports whether s is one of ManagementAPIScopes.
func IsManagementAPIScope(s string) bool {
	for _, d := range ManagementAPIScopes {
		if d.Value == s {
			return true
		}
	}
	return false
}

// UpgradeManagementAPIScopes adds newly supported scopes to an existing
// Management API. Existing grants and resource-server settings are preserved.
// Missing APIs stay lazy-created; reserved tenant APIs have their own policy.
func UpgradeManagementAPIScopes(ctx context.Context, st store.Store, t *store.Tenant, baseDomain string) error {
	if t == nil || t.Reserved {
		return nil
	}
	identifier := tenant.ManagementAPIIdentifier(t, baseDomain)
	if identifier == "" {
		return nil
	}
	return st.WithTx(ctx, func(tx store.Store) error {
		api, err := tx.ResourceServers().GetByIdentifier(ctx, t.ID, identifier)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if !api.IsSystem {
			return nil
		}
		seen := make(map[string]bool, len(api.Scopes))
		for _, scope := range api.Scopes {
			seen[scope.Value] = true
		}
		changed := false
		for _, scope := range ManagementAPIScopes {
			if !seen[scope.Value] {
				api.Scopes = append(api.Scopes, scope)
				seen[scope.Value] = true
				changed = true
			}
		}
		if !changed {
			return nil
		}
		return tx.ResourceServers().Update(ctx, api)
	})
}
