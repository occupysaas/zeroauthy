package mgmt_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

type effEnv struct {
	*usersEnv
	uid string
}

const effAPI = "https://api.eff.test/"

func newEffEnv(t *testing.T) *effEnv {
	t.Helper()
	e := &effEnv{usersEnv: newUsersEnv(t)}
	ctx := context.Background()
	e.uid = e.mustCreate(t, map[string]any{"email": "eff@x.test"})["user_id"].(string)
	api := &store.ResourceServer{TenantID: e.tn.ID, ID: "rs_eff", Identifier: effAPI, Name: "Eff API", SigningAlg: "RS256", TokenLifetime: 3600, CreatedAt: now,
		Scopes: []store.Scope{{Value: "read:a", Description: "Read A"}, {Value: "write:a", Description: "Write A"}, {Value: "admin", Description: "Admin"}}}
	if err := e.st.ResourceServers().Create(ctx, api); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *effEnv) role(t *testing.T, id string, perms ...string) {
	t.Helper()
	ctx := context.Background()
	if err := e.st.RBAC().CreateRole(ctx, &store.Role{TenantID: e.tn.ID, ID: id, Name: "Role " + id, Description: "about " + id}); err != nil {
		t.Fatal(err)
	}
	var keys []store.PermissionKey
	for _, p := range perms {
		keys = append(keys, store.PermissionKey{ResourceServerIdentifier: effAPI, PermissionName: p})
	}
	if len(keys) > 0 {
		if err := e.st.RBAC().ChangeRolePermissions(ctx, e.tn.ID, id, true, keys); err != nil {
			t.Fatal(err)
		}
	}
}

func (e *effEnv) group(t *testing.T, id string, members []string, roles ...string) {
	t.Helper()
	ctx := context.Background()
	if err := e.st.Directory().CreateGroup(ctx, &store.Group{TenantID: e.tn.ID, ID: id, ConnectionID: e.conn.ID, Name: id, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Directory().UpdateGroupMembers(ctx, e.tn.ID, id, members, nil, false, now); err != nil {
		t.Fatal(err)
	}
	if len(roles) > 0 {
		if err := e.st.Directory().AddGroupRoles(ctx, e.tn.ID, id, "", roles); err != nil {
			t.Fatal(err)
		}
	}
}

func (e *effEnv) get(t *testing.T, scope, route string, fn func(w http.ResponseWriter, r *http.Request)) (int, map[string]any) {
	t.Helper()
	rec, out := e.do(t, m2mCaller(scope), "GET", route, nil, fn)
	m, _ := out.(map[string]any)
	return rec.Code, m
}

func (e *effEnv) roles(t *testing.T, uid, query string) (int, map[string]any) {
	return e.get(t, "read:user_effective_roles", "/api/v2/users/"+url.PathEscape(uid)+"/effective-roles"+query, func(w http.ResponseWriter, r *http.Request) {
		e.h.GetUserEffectiveRoles(w, r, uid, mgmtapi.GetUserEffectiveRolesParams{})
	})
}

func (e *effEnv) perms(t *testing.T, uid, query string) (int, map[string]any) {
	return e.get(t, "read:user_effective_permissions", "/api/v2/users/"+url.PathEscape(uid)+"/effective-permissions"+query, func(w http.ResponseWriter, r *http.Request) {
		e.h.GetUserEffectivePermissions(w, r, uid, mgmtapi.GetUserEffectivePermissionsParams{})
	})
}

func (e *effEnv) sources(t *testing.T, uid, query string) (int, map[string]any) {
	return e.get(t, "read:user_permission_source_roles", "/api/v2/users/"+url.PathEscape(uid)+"/effective-permissions/sources/effective-roles"+query, func(w http.ResponseWriter, r *http.Request) {
		e.h.GetUserEffectivePermissionRoleSources(w, r, uid, mgmtapi.GetUserEffectivePermissionRoleSourcesParams{})
	})
}

func effStrs(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func TestUserEffectiveRolesAndPermissions(t *testing.T) {
	e := newEffEnv(t)
	ctx := context.Background()
	e.role(t, "rol_a", "read:a")
	e.role(t, "rol_b", "write:a", "read:a")
	e.role(t, "rol_c", "admin")
	if err := e.st.RBAC().ChangeUserRoles(ctx, e.tn.ID, e.uid, true, []string{"rol_a", "rol_b"}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.RBAC().ChangeUserPermissions(ctx, e.tn.ID, e.uid, true, []store.PermissionKey{{ResourceServerIdentifier: effAPI, PermissionName: "read:a"}}); err != nil {
		t.Fatal(err)
	}
	e.group(t, "grp_1", []string{e.uid}, "rol_b", "rol_c")

	code, out := e.roles(t, e.uid, "")
	roles := out["roles"].([]any)
	if code != 200 || len(roles) != 3 || out["next"] != nil {
		t.Fatalf("roles: %d %v", code, out)
	}
	want := map[string][]string{"rol_a": {"direct"}, "rol_b": {"direct", "groups"}, "rol_c": {"groups"}}
	for i, raw := range roles {
		r := raw.(map[string]any)
		id := r["id"].(string)
		if id != []string{"rol_a", "rol_b", "rol_c"}[i] || r["name"] != "Role "+id || r["description"] != "about "+id || !slices.Equal(effStrs(r["sources"]), want[id]) {
			t.Fatalf("role %d: %v", i, r)
		}
	}
	// Checkpoint paging.
	code, out = e.roles(t, e.uid, "?take=2")
	if code != 200 || len(out["roles"].([]any)) != 2 || out["next"] == nil {
		t.Fatalf("page 1: %d %v", code, out)
	}
	code, out = e.roles(t, e.uid, "?take=2&from="+url.QueryEscape(out["next"].(string)))
	if code != 200 || len(out["roles"].([]any)) != 1 || out["roles"].([]any)[0].(map[string]any)["id"] != "rol_c" || out["next"] != nil {
		t.Fatalf("page 2: %d %v", code, out)
	}
	for _, bad := range []string{"?take=0", "?take=101", "?from=%21%21"} {
		if code, _ := e.roles(t, e.uid, bad); code != 400 {
			t.Errorf("roles %s: %d", bad, code)
		}
	}

	code, out = e.perms(t, e.uid, "?resource_server_identifier="+url.QueryEscape(effAPI))
	perms := out["permissions"].([]any)
	if code != 200 || len(perms) != 3 {
		t.Fatalf("permissions: %d %v", code, out)
	}
	wantP := map[string][]string{"admin": {"roles"}, "read:a": {"direct", "roles"}, "write:a": {"roles"}}
	for i, raw := range perms {
		p := raw.(map[string]any)
		name := p["permission_name"].(string)
		if name != []string{"admin", "read:a", "write:a"}[i] || p["resource_server_identifier"] != effAPI || p["resource_server_name"] != "Eff API" || !slices.Equal(effStrs(p["sources"]), wantP[name]) {
			t.Fatalf("permission %d: %v", i, p)
		}
	}
	if p := perms[1].(map[string]any); p["description"] != "Read A" {
		t.Fatalf("description %v", p)
	}
	if code, _ := e.perms(t, e.uid, ""); code != 400 {
		t.Fatalf("missing resource_server_identifier: %d", code)
	}
	if code, out := e.perms(t, e.uid, "?resource_server_identifier="+url.QueryEscape("https://other.test/")); code != 200 || len(out["permissions"].([]any)) != 0 {
		t.Fatalf("another API: %d %v", code, out)
	}

	code, out = e.sources(t, e.uid, "?resource_server_identifier="+url.QueryEscape(effAPI)+"&permission_name=read:a")
	src := out["roles"].([]any)
	if code != 200 || len(src) != 2 || src[0].(map[string]any)["id"] != "rol_a" || !slices.Equal(effStrs(src[1].(map[string]any)["sources"]), []string{"direct", "groups"}) {
		t.Fatalf("sources: %d %v", code, out)
	}
	if code, _ := e.sources(t, e.uid, "?resource_server_identifier="+url.QueryEscape(effAPI)); code != 400 {
		t.Fatalf("missing permission_name: %d", code)
	}

	for name, call := range map[string]func() (int, map[string]any){
		"roles": func() (int, map[string]any) { return e.roles(t, "auth0|000000000000000000000000", "") },
		"perms": func() (int, map[string]any) {
			return e.perms(t, "auth0|000000000000000000000000", "?resource_server_identifier="+url.QueryEscape(effAPI))
		},
	} {
		if code, out := call(); code != 404 || out["errorCode"] != "inexistent_user" {
			t.Errorf("%s unknown user: %d %v", name, code, out)
		}
	}
}

// TestEffectivePermissionsMatchTokens: for random role, group and direct
// grants, the endpoint lists exactly the permissions a token for the API
// gets (the same store snapshot the token endpoint uses).
func TestEffectivePermissionsMatchTokens(t *testing.T) {
	rng := rand.New(rand.NewPCG(38, 4))
	all := []string{"read:a", "write:a", "admin"}
	for round := range 15 {
		e := newEffEnv(t)
		ctx := context.Background()
		pick := func() []string {
			var out []string
			for _, p := range all {
				if rng.IntN(3) == 0 {
					out = append(out, p)
				}
			}
			return out
		}
		var direct, viaGroup []string
		for i := range 4 {
			id := fmt.Sprintf("rol_%d", i)
			e.role(t, id, pick()...)
			switch rng.IntN(3) {
			case 0:
				direct = append(direct, id)
			case 1:
				viaGroup = append(viaGroup, id)
			}
		}
		if len(direct) > 0 {
			if err := e.st.RBAC().ChangeUserRoles(ctx, e.tn.ID, e.uid, true, direct); err != nil {
				t.Fatal(err)
			}
		}
		if dp := pick(); len(dp) > 0 {
			var keys []store.PermissionKey
			for _, p := range dp {
				keys = append(keys, store.PermissionKey{ResourceServerIdentifier: effAPI, PermissionName: p})
			}
			if err := e.st.RBAC().ChangeUserPermissions(ctx, e.tn.ID, e.uid, true, keys); err != nil {
				t.Fatal(err)
			}
		}
		e.group(t, "grp", []string{e.uid}, viaGroup...)
		if round%2 == 1 {
			// The API stops declaring a scope that stays granted: neither
			// tokens nor the endpoint list it.
			api, _ := e.st.ResourceServers().GetByIdentifier(ctx, e.tn.ID, effAPI)
			api.Scopes = api.Scopes[:2]
			if err := e.st.ResourceServers().Update(ctx, api); err != nil {
				t.Fatal(err)
			}
		}
		snap, err := store.OrganizationAuthorizationSnapshot(ctx, e.st, e.tn.ID, e.uid, "", effAPI)
		if err != nil {
			t.Fatal(err)
		}
		_, out := e.perms(t, e.uid, "?take=100&resource_server_identifier="+url.QueryEscape(effAPI))
		var got []string
		for _, p := range out["permissions"].([]any) {
			got = append(got, p.(map[string]any)["permission_name"].(string))
		}
		if !slices.Equal(got, snap.Permissions) {
			t.Fatalf("round %d: endpoint %v, token %v", round, got, snap.Permissions)
		}
	}
}

var _ = mgmt.M2M
