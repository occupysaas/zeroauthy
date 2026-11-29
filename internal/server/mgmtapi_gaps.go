package server

import (
	"net/http"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
)

// Plan 38d (D-0240): the remaining GA Management routes.

func (a mgmtAPI) GetUserEffectiveRoles(w http.ResponseWriter, r *http.Request, id string, p mgmtapi.GetUserEffectiveRolesParams) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetUserEffectiveRoles(w, r, id, p) }, "read:user_effective_roles")
}

func (a mgmtAPI) GetUserEffectivePermissions(w http.ResponseWriter, r *http.Request, id string, p mgmtapi.GetUserEffectivePermissionsParams) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetUserEffectivePermissions(w, r, id, p) }, "read:user_effective_permissions")
}

func (a mgmtAPI) GetUserEffectivePermissionRoleSources(w http.ResponseWriter, r *http.Request, id string, p mgmtapi.GetUserEffectivePermissionRoleSourcesParams) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetUserEffectivePermissionRoleSources(w, r, id, p) }, "read:user_permission_source_roles")
}

func (a mgmtAPI) PostUserRevokeAccess(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.PostUserRevokeAccess(w, r, id) }, "delete:sessions", "delete:refresh_tokens")
}

func (a mgmtAPI) GetClientConnections(w http.ResponseWriter, r *http.Request, id string, p mgmtapi.GetClientConnectionsParams) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) {
		scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetClientConnections(w, r, id, p) }, "read:clients", "read:client_summary")
	}, "read:connections")
}

// Retired Rules and Hooks (LR38d-7) keep Auth0's scopes.
func (a mgmtAPI) PostRule(w http.ResponseWriter, r *http.Request) {
	scoped(w, r, a.h.PostRule, "create:rules")
}
func (a mgmtAPI) GetRule(w http.ResponseWriter, r *http.Request, id string, p mgmtapi.GetRuleParams) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetRule(w, r, id, p) }, "read:rules")
}
func (a mgmtAPI) PatchRule(w http.ResponseWriter, r *http.Request, id string) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.PatchRule(w, r, id) }, "update:rules")
}
func (a mgmtAPI) DeleteRule(w http.ResponseWriter, r *http.Request, id string) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.DeleteRule(w, r, id) }, "delete:rules")
}
func (a mgmtAPI) PutRulesConfig(w http.ResponseWriter, r *http.Request, key string) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.PutRulesConfig(w, r, key) }, "update:rules_configs")
}
func (a mgmtAPI) DeleteRulesConfig(w http.ResponseWriter, r *http.Request, key string) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.DeleteRulesConfig(w, r, key) }, "delete:rules_configs")
}
func (a mgmtAPI) PostHook(w http.ResponseWriter, r *http.Request) {
	scoped(w, r, a.h.PostHook, "create:hooks")
}
func (a mgmtAPI) GetHook(w http.ResponseWriter, r *http.Request, id string, p mgmtapi.GetHookParams) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetHook(w, r, id, p) }, "read:hooks")
}
func (a mgmtAPI) PatchHook(w http.ResponseWriter, r *http.Request, id string) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.PatchHook(w, r, id) }, "update:hooks")
}
func (a mgmtAPI) DeleteHook(w http.ResponseWriter, r *http.Request, id string) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.DeleteHook(w, r, id) }, "delete:hooks")
}
func (a mgmtAPI) GetHookSecrets(w http.ResponseWriter, r *http.Request, id string) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetHookSecrets(w, r, id) }, "read:hooks")
}
func (a mgmtAPI) PostHookSecrets(w http.ResponseWriter, r *http.Request, id string) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.PostHookSecrets(w, r, id) }, "update:hooks")
}
func (a mgmtAPI) PatchHookSecrets(w http.ResponseWriter, r *http.Request, id string) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.PatchHookSecrets(w, r, id) }, "update:hooks")
}
func (a mgmtAPI) DeleteHookSecrets(w http.ResponseWriter, r *http.Request, id string) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.DeleteHookSecrets(w, r, id) }, "delete:hooks")
}
