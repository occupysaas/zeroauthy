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
