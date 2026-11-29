package mgmt

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// A user's effective tenant roles and permissions (Plan 38d, D-0240):
// direct assignments plus those through directory groups (LR38d-2).
// Permissions are the ones a token for the API carries: direct ones and
// those of effective roles, limited to scopes the API still declares.

const effectiveTakeDefault, effectiveTakeMax = 50, 100

// effectivePage reads the checkpoint from and take; from is the opaque
// cursor of the last item of the previous page.
func effectivePage(r *http.Request) (after string, take int, err error) {
	q := r.URL.Query()
	take = effectiveTakeDefault
	if v := q.Get("take"); v != "" {
		n, convErr := strconv.Atoi(v)
		if convErr != nil || n < 1 || n > effectiveTakeMax {
			return "", 0, badQuery("take must be an integer from 1 to %d", effectiveTakeMax)
		}
		take = n
	}
	if v := q.Get("from"); v != "" {
		raw, decErr := base64.RawURLEncoding.DecodeString(v)
		if decErr != nil || len(raw) == 0 {
			return "", 0, badQuery("from is not a valid cursor")
		}
		after = string(raw)
	}
	return after, take, nil
}

// window returns the items after the cursor key and the next cursor.
func effectiveWindow[T any](items []T, key func(T) string, after string, take int) ([]T, string) {
	start := 0
	if after != "" {
		start = len(items)
		for i, it := range items {
			if key(it) > after {
				start = i
				break
			}
		}
	}
	end := min(start+take, len(items))
	next := ""
	if end < len(items) {
		next = base64.RawURLEncoding.EncodeToString([]byte(key(items[end-1])))
	}
	return items[start:end], next
}

type effectiveRole struct {
	role    *store.Role
	sources []string
}

// effectiveRoles is the user's tenant roles by ID, each with its sources.
func (h *Handlers) effectiveRoles(r *http.Request, tid, uid string) ([]effectiveRole, error) {
	ctx := r.Context()
	direct := map[string]*store.Role{}
	for page := 0; page < 1000; page++ {
		res, err := h.Store.RBAC().UserRoles(ctx, tid, uid, store.RBACPage{Page: page, PerPage: 100})
		if err != nil {
			return nil, err
		}
		for i := range res.Items {
			direct[res.Items[i].ID] = &res.Items[i]
		}
		if len(res.Items) < 100 {
			break
		}
	}
	groups, err := store.UserGroupRoleSources(ctx, h.Store, tid, uid, "", false)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(direct)+len(groups))
	for id := range direct {
		ids = append(ids, id)
	}
	for id := range groups {
		if direct[id] == nil {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	out := make([]effectiveRole, 0, len(ids))
	for _, id := range ids {
		role := direct[id]
		if role == nil {
			if role, err = h.Store.RBAC().GetRole(ctx, tid, id); err != nil {
				continue // deleted while assigned to a group
			}
		}
		var sources []string
		if direct[id] != nil {
			sources = append(sources, "direct")
		}
		if len(groups[id]) > 0 {
			sources = append(sources, "groups")
		}
		out = append(out, effectiveRole{role: role, sources: sources})
	}
	return out, nil
}

func (h *Handlers) effectiveUser(w http.ResponseWriter, r *http.Request, id string) bool {
	if err := h.userForSessions(r, id); err != nil {
		h.rbacFail(w, r, err)
		return false
	}
	return true
}

// rbacFail maps errors of the effective routes.
func (h *Handlers) rbacFail(w http.ResponseWriter, r *http.Request, err error) {
	if e, ok := err.(*Error); ok {
		Fail(w, e)
		return
	}
	Fail(w, internalError(h, r, "effective roles", err))
}

func effectiveRoleView(e effectiveRole) map[string]any {
	return map[string]any{"id": e.role.ID, "name": e.role.Name, "description": e.role.Description, "sources": e.sources}
}

func writeCheckpoint(w http.ResponseWriter, key string, items []map[string]any, next string) {
	out := map[string]any{key: items}
	if next != "" {
		out["next"] = next
	}
	writeJSON(w, http.StatusOK, out)
}

// GetUserEffectiveRoles serves GET /users/{id}/effective-roles.
func (h *Handlers) GetUserEffectiveRoles(w http.ResponseWriter, r *http.Request, id string, _ mgmtapi.GetUserEffectiveRolesParams) {
	after, take, err := effectivePage(r)
	if err != nil {
		Fail(w, err)
		return
	}
	if !h.effectiveUser(w, r, id) {
		return
	}
	roles, err := h.effectiveRoles(r, resolved(r).ID, id)
	if err != nil {
		h.rbacFail(w, r, err)
		return
	}
	page, next := effectiveWindow(roles, func(e effectiveRole) string { return e.role.ID }, after, take)
	items := make([]map[string]any, len(page))
	for i, e := range page {
		items[i] = effectiveRoleView(e)
	}
	writeCheckpoint(w, "roles", items, next)
}

type effectivePermission struct {
	name, description string
	direct            bool
	roles             []string // role IDs granting it
}

// effectivePermissions is the user's permissions for the API, by name.
func (h *Handlers) effectivePermissions(r *http.Request, tid, uid, audience string, roles []effectiveRole) (*store.ResourceServer, []*effectivePermission, error) {
	ctx := r.Context()
	api, err := h.Store.ResourceServers().GetByIdentifier(ctx, tid, audience)
	if err != nil {
		return nil, nil, err
	}
	declared := map[string]string{}
	for _, s := range api.Scopes {
		declared[s.Value] = s.Description
	}
	byName := map[string]*effectivePermission{}
	add := func(name string) *effectivePermission {
		p := byName[name]
		if p == nil {
			p = &effectivePermission{name: name, description: declared[name]}
			byName[name] = p
		}
		return p
	}
	for page := 0; page < 1000; page++ {
		res, err := h.Store.RBAC().UserPermissions(ctx, tid, uid, store.RBACPage{Page: page, PerPage: 100})
		if err != nil {
			return nil, nil, err
		}
		for _, g := range res.Items {
			// UserPermissions also lists role-derived grants; keep the direct ones.
			isDirect := slices.ContainsFunc(g.Sources, func(s store.PermissionSource) bool { return s.Type == "direct" })
			if _, ok := declared[g.Key.PermissionName]; ok && isDirect && g.Key.ResourceServerIdentifier == audience {
				add(g.Key.PermissionName).direct = true
			}
		}
		if len(res.Items) < 100 {
			break
		}
	}
	for _, role := range roles {
		for page := 0; page < 1000; page++ {
			res, err := h.Store.RBAC().RolePermissions(ctx, tid, role.role.ID, store.RBACPage{Page: page, PerPage: 100})
			if err != nil {
				return nil, nil, err
			}
			for _, g := range res.Items {
				if _, ok := declared[g.Key.PermissionName]; ok && g.Key.ResourceServerIdentifier == audience {
					p := add(g.Key.PermissionName)
					if !slices.Contains(p.roles, role.role.ID) {
						p.roles = append(p.roles, role.role.ID)
					}
				}
			}
			if len(res.Items) < 100 {
				break
			}
		}
	}
	out := make([]*effectivePermission, 0, len(byName))
	for _, p := range byName {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b *effectivePermission) int { return strings.Compare(a.name, b.name) })
	return api, out, nil
}

// audienceParam reads the required resource_server_identifier.
func audienceParam(r *http.Request) (string, error) {
	v := r.URL.Query().Get("resource_server_identifier")
	if v == "" || len(v) > 600 {
		return "", badQuery("resource_server_identifier is required (at most 600 characters)")
	}
	return v, nil
}

// GetUserEffectivePermissions serves GET /users/{id}/effective-permissions.
func (h *Handlers) GetUserEffectivePermissions(w http.ResponseWriter, r *http.Request, id string, _ mgmtapi.GetUserEffectivePermissionsParams) {
	after, take, err := effectivePage(r)
	if err != nil {
		Fail(w, err)
		return
	}
	audience, err := audienceParam(r)
	if err != nil {
		Fail(w, err)
		return
	}
	if !h.effectiveUser(w, r, id) {
		return
	}
	tid := resolved(r).ID
	roles, err := h.effectiveRoles(r, tid, id)
	if err != nil {
		h.rbacFail(w, r, err)
		return
	}
	api, perms, err := h.effectivePermissions(r, tid, id, audience, roles)
	if err == store.ErrNotFound {
		writeCheckpoint(w, "permissions", []map[string]any{}, "") // an unknown API grants nothing
		return
	}
	if err != nil {
		h.rbacFail(w, r, err)
		return
	}
	page, next := effectiveWindow(perms, func(p *effectivePermission) string { return p.name }, after, take)
	items := make([]map[string]any, len(page))
	for i, p := range page {
		var sources []string
		if p.direct {
			sources = append(sources, "direct")
		}
		if len(p.roles) > 0 {
			sources = append(sources, "roles")
		}
		items[i] = map[string]any{"resource_server_identifier": audience, "permission_name": p.name, "resource_server_name": api.Name, "description": p.description, "sources": sources}
	}
	writeCheckpoint(w, "permissions", items, next)
}

// GetUserEffectivePermissionRoleSources serves
// GET /users/{id}/effective-permissions/sources/effective-roles.
func (h *Handlers) GetUserEffectivePermissionRoleSources(w http.ResponseWriter, r *http.Request, id string, _ mgmtapi.GetUserEffectivePermissionRoleSourcesParams) {
	after, take, err := effectivePage(r)
	if err != nil {
		Fail(w, err)
		return
	}
	audience, err := audienceParam(r)
	if err != nil {
		Fail(w, err)
		return
	}
	name := r.URL.Query().Get("permission_name")
	if name == "" || len(name) > 280 {
		Fail(w, badQuery("permission_name is required (at most 280 characters)"))
		return
	}
	if !h.effectiveUser(w, r, id) {
		return
	}
	tid := resolved(r).ID
	roles, err := h.effectiveRoles(r, tid, id)
	if err != nil {
		h.rbacFail(w, r, err)
		return
	}
	_, perms, err := h.effectivePermissions(r, tid, id, audience, roles)
	if err == store.ErrNotFound {
		writeCheckpoint(w, "roles", []map[string]any{}, "")
		return
	}
	if err != nil {
		h.rbacFail(w, r, err)
		return
	}
	var granting []effectiveRole
	for _, p := range perms {
		if p.name == name {
			for _, role := range roles {
				if slices.Contains(p.roles, role.role.ID) {
					granting = append(granting, role)
				}
			}
		}
	}
	page, next := effectiveWindow(granting, func(e effectiveRole) string { return e.role.ID }, after, take)
	items := make([]map[string]any, len(page))
	for i, e := range page {
		items[i] = effectiveRoleView(e)
	}
	writeCheckpoint(w, "roles", items, next)
}
