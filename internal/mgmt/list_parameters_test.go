package mgmt_test

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/zeroauthy/zeroauthy/internal/customdomain"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

func TestDocumentedClientFilters(t *testing.T) {
	e := newClientsEnv(t)
	a := e.mustCreate(t, map[string]any{"name": "Alpha app", "app_type": "spa"})
	e.mustCreate(t, map[string]any{"name": "Beta", "app_type": "native", "is_first_party": false})
	c, err := e.st.Clients().Get(context.Background(), e.tn.ID, a["client_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	c.External = &store.ClientExternalMetadata{Type: store.ExternalMetadataCIMD, ClientID: "https://client.example/metadata.json"}
	if err = e.st.Clients().Update(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		query string
		names []string
	}{
		{"is_global=true", nil}, {"is_global=false", []string{"Alpha app", "Beta"}},
		{"external_client_id=" + url.QueryEscape(c.ExternalClientID()), []string{"Alpha app"}},
		{"external_client_id=https://missing.example/client", nil},
		{"external_client_id=" + url.QueryEscape(strings.Repeat("é", 200)), nil},
		{"app_type=spa", []string{"Alpha app"}}, {"is_first_party=false", []string{"Beta"}},
		{"q=" + url.QueryEscape(`name:"Alpha app"`), []string{"Alpha app"}},
		{"q=" + url.QueryEscape(`name:Al* AND app_type:spa OR is_first_party:false`), []string{"Alpha app", "Beta"}},
		{"q=" + url.QueryEscape(`client_id:`+c.ClientID), []string{"Alpha app"}},
	} {
		t.Run(tc.query, func(t *testing.T) {
			query := tc.query
			if strings.HasPrefix(query, "q=") {
				query += "&take=100"
			}
			rec, out := e.list(t, "?"+query)
			if strings.HasPrefix(query, "q=") && rec.Code == 200 {
				out = out.(map[string]any)["clients"]
			}
			if rec.Code != 200 {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			rows, ok := out.([]any)
			if !ok {
				t.Fatalf("%v", out)
			}
			if len(rows) != len(tc.names) {
				t.Fatalf("got %v want %v", out, tc.names)
			}
			for i, n := range tc.names {
				if rows[i].(map[string]any)["name"] != n {
					t.Fatal(out)
				}
			}
		})
	}
	for _, q := range []string{`unknown:x`, `name:*app`, `name:A?`, `NOT name:Beta`, `name:[a TO z]`, `name:a name:b`, `is_first_party:yes`, `name:"unterminated`, `name:a||b`, `name:a&&b`, `name:/foo/`} {
		t.Run(q, func(t *testing.T) {
			r, _ := e.list(t, "?take=100&q="+url.QueryEscape(q))
			if r.Code != 400 {
				t.Fatalf("%d %s", r.Code, r.Body)
			}
		})
	}

	for _, q := range []string{"is_global=maybe", "external_client_id=", "external_client_id=" + url.QueryEscape(strings.Repeat("x", 201)), "take=0", "take=101", "from=bad"} {
		r, _ := e.list(t, "?"+q)
		if r.Code != 400 {
			t.Errorf("%s: %d %s", q, r.Code, r.Body)
		}
	}
}

func TestDocumentedClientCheckpoint(t *testing.T) {
	e := newClientsEnv(t)
	e.mustCreate(t, map[string]any{"name": "A"})
	e.mustCreate(t, map[string]any{"name": "B"})
	r, o := e.list(t, "?take=1")
	if r.Code != 200 {
		t.Fatal(r.Body)
	}
	m, ok := o.(map[string]any)
	if !ok {
		t.Fatalf("checkpoint must be object: %v", o)
	}
	if len(m["clients"].([]any)) != 1 || m["clients"].([]any)[0].(map[string]any)["name"] != "A" {
		t.Fatal(o)
	}
	next, _ := m["next"].(string)
	if next == "" {
		t.Fatal(o)
	}
	r, o = e.list(t, "?take=1&from="+url.QueryEscape(next))
	if r.Code != 200 {
		t.Fatal(r.Body)
	}
	m = o.(map[string]any)
	if len(m["clients"].([]any)) != 1 || m["clients"].([]any)[0].(map[string]any)["name"] != "B" {
		t.Fatal(o)
	}
}

func TestDocumentedRolesCheckpoint(t *testing.T) {
	e := newClientsEnv(t)
	ctx := context.Background()
	for _, v := range []store.Role{{ID: "rol_a", Name: "Admin"}, {ID: "rol_b", Name: "Administrator"}, {ID: "rol_c", Name: "Reader"}} {
		v.TenantID = e.tn.ID
		if err := e.st.RBAC().CreateRole(ctx, &v); err != nil {
			t.Fatal(err)
		}
	}
	call := func(q string) (int, any) {
		r, o := e.call(t, e.tn, m2mCaller("read:roles"), "GET", "/api/v2/roles?"+q, nil, e.h.GetRoles)
		return r.Code, o
	}
	code, o := call("take=1&name_filter=ADMIN")
	if code != 200 {
		t.Fatalf("%d %v", code, o)
	}
	m := o.(map[string]any)
	if len(m["roles"].([]any)) != 1 || m["roles"].([]any)[0].(map[string]any)["name"] != "Admin" {
		t.Fatal(o)
	}
	next, _ := m["next"].(string)
	if next == "" {
		t.Fatal(o)
	}
	code, o = call("take=1&name_filter=ADMIN&from=" + url.QueryEscape(next))
	if code != 200 || o.(map[string]any)["roles"].([]any)[0].(map[string]any)["name"] != "Administrator" {
		t.Fatalf("%d %v", code, o)
	}
	for _, q := range []string{"take=101", "take=0", "from=bad"} {
		if c, o := call(q); c != 400 {
			t.Fatalf("%s %d %v", q, c, o)
		}
	}
}

func TestDocumentedUserListParameters(t *testing.T) {
	e := newUsersEnv(t)
	u := e.mustCreate(t, map[string]any{"email": "list@example.test"})
	id := u["user_id"].(string)
	e.addSession(t, "sess_a", id, now.Add(-time.Hour))
	e.addSession(t, "sess_b", id, now.Add(-2*time.Hour))
	e.addToken(t, "rt_a", id, now.Add(-time.Hour))
	e.addToken(t, "rt_b", id, now.Add(-2*time.Hour))
	for _, tc := range []struct {
		name string
		call func(*testing.T, string, string) (int, map[string]any)
		key  string
	}{{"sessions", e.sessions, "sessions"}, {"tokens", e.tokens, "tokens"}} {
		t.Run(tc.name, func(t *testing.T) {
			code, o := tc.call(t, id, "?take=1&include_totals=true")
			if code != 200 || o["total"] != float64(2) {
				t.Fatalf("%d %v", code, o)
			}
			if len(o[tc.key].([]any)) != 1 {
				t.Fatal(o)
			}
			code, o = tc.call(t, id, "?include_totals=false")
			if code != 200 || o["total"] != nil {
				t.Fatalf("%d %v", code, o)
			}
			code, o = tc.call(t, id, "?include_totals=bad")
			if code != 400 {
				t.Fatalf("%d %v", code, o)
			}
		})
	}
	for _, q := range []string{"true", "false"} {
		r, _ := e.list(t, "?primary_order="+q)
		if r.Code != 200 {
			t.Fatal(r.Body)
		}
	}
	r, _ := e.list(t, "?primary_order=bad")
	if r.Code != 400 {
		t.Fatal(r.Body)
	}
}

func TestDocumentedLogsSearchAndSort(t *testing.T) {
	e := newClientsEnv(t)
	ctx := context.Background()
	for _, v := range []struct{ typ, name string }{{"s", "Zulu"}, {"f", "Alpha"}} {
		if err := e.st.Logs().AppendLogs(ctx, []store.LogEvent{{TenantID: e.tn.ID, Type: v.typ, Date: now, Body: []byte(`{"client_name":"` + v.name + `"}`)}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{"search=type:f", "q=type:s&search=client_name:Zulu"} {
		r, o := e.call(t, e.tn, m2mCaller("read:logs"), "GET", "/api/v2/logs?"+q, nil, e.h.ListLogs)
		if r.Code != 200 || len(o.([]any)) != 1 {
			t.Fatalf("%s %d %v", q, r.Code, o)
		}
	}
	for _, field := range []string{"type", "client_name"} {
		for _, dir := range []string{"1", "-1"} {
			r, o := e.call(t, e.tn, m2mCaller("read:logs"), "GET", "/api/v2/logs?sort="+field+":"+dir+"&per_page=1", nil, e.h.ListLogs)
			if r.Code != 200 {
				t.Fatalf("%d %s", r.Code, r.Body)
			}
			want := "f"
			if dir == "-1" {
				want = "s"
			}
			if o.([]any)[0].(map[string]any)["type"] != want {
				t.Fatal(o)
			}
		}
	}
}

func TestDocumentedDomainCheckpoint(t *testing.T) {
	e := newUsersEnv(t)
	e.h.Domains = customdomain.NewService(e.st, nil, customdomain.ServiceConfig{}, nil, nil)
	e.customDomain(t, e.tn.ID, "cd_a", "a.example.test", false)
	e.customDomain(t, e.tn.ID, "cd_b", "b.example.test", false)
	call := func(q string) (int, any) {
		r, o := e.do(t, m2mCaller("read:custom_domains"), "GET", "/api/v2/custom-domains?"+q, nil, e.h.GetCustomDomains)
		return r.Code, o
	}
	code, o := call("take=1")
	if code != 200 {
		t.Fatalf("%d %v", code, o)
	}
	m := o.(map[string]any)
	if len(m["custom_domains"].([]any)) != 1 {
		t.Fatal(o)
	}
	next, _ := m["next"].(string)
	if next == "" {
		t.Fatal(o)
	}
	code, o = call("from=" + url.QueryEscape(next) + "&take=1")
	if code != 200 || o.(map[string]any)["custom_domains"].([]any)[0].(map[string]any)["domain"] != "b.example.test" {
		t.Fatalf("%d %v", code, o)
	}
	for _, q := range []string{"take=0", "take=101", "from=bad", "take=1&take=2", "from=&from="} {
		if c, o := call(q); c != 400 {
			t.Fatalf("%d %v", c, o)
		}
	}
}

func TestDocumentedClientQueryRestrictions(t *testing.T) {
	e := newClientsEnv(t)
	for _, query := range []string{"q=name:Alpha", "q=name:Alpha&take=1&app_type=spa", "q=name:Alpha&take=1&is_global=false", "q=name:Alpha&take=1&is_first_party=true", "q=name:Alpha&take=1&external_client_id=https://example.test/client"} {
		r, _ := e.list(t, "?"+query)
		if r.Code != 400 {
			t.Errorf("%s: %d %s", query, r.Code, r.Body)
		}
	}
	for _, query := range []string{"take=1&take=2", "from=one&from=two", "is_global=true&is_global=false", "q=name:a&q=name:b"} {
		r, _ := e.list(t, "?"+query)
		if r.Code != 400 {
			t.Errorf("repeated %s: %d %s", query, r.Code, r.Body)
		}
	}
}

func TestDocumentedLogSortContract(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/management.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, param := range doc.Paths.Value("/api/v2/logs").Get.Parameters {
		if param.Value.Name == "sort" {
			for _, v := range []string{"date:1", "type:-1", "client_name:1", "user_name:-1", "audience:1", "isMobile:-1"} {
				if err := param.Value.Schema.Value.VisitJSON(v); err != nil {
					t.Errorf("%s: %v", v, err)
				}
			}
			return
		}
	}
	t.Fatal("missing sort parameter")
}
