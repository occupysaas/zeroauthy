package mgmt_test

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/domaincheck"
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

// fakeChecker answers from a table and records Forget calls.
type fakeChecker struct {
	mu      sync.Mutex
	results map[string]domaincheck.Result
	forgot  []string
}

func (f *fakeChecker) Check(_ context.Context, tenantID, domain string) domaincheck.Result {
	return f.results[tenantID+" "+domain]
}

func (f *fakeChecker) Forget(tenantID, domain string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forgot = append(f.forgot, tenantID+" "+domain)
}

func TestSystemDomainStatus(t *testing.T) {
	e, raw := operatorEnv(t)
	ctx := context.Background()
	acme, err := e.st.Tenants().GetByName(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	acme.Domains = []string{"login.acme.test", "broken.acme.test"}
	if err := e.st.Tenants().Update(ctx, acme); err != nil {
		t.Fatal(err)
	}
	fc := &fakeChecker{results: map[string]domaincheck.Result{
		acme.ID + " acme.example.com": {OK: true},
		acme.ID + " login.acme.test":  {OK: true},
		acme.ID + " broken.acme.test": {Reason: domaincheck.ReasonDNS},
	}}
	h := &mgmt.Handlers{Store: e.st, BaseDomain: base, SystemHost: systemHost, DomainChecker: fc, Now: func() time.Time { return now }}
	routes := http.NewServeMux()
	routes.HandleFunc("GET /api/system/tenants/{name}/domains/status", func(w http.ResponseWriter, r *http.Request) {
		var p mgmtapi.GetTenantDomainStatusParams
		if r.URL.Query().Get("refresh") == "true" {
			v := true
			p.Refresh = &v
		}
		h.GetTenantDomainStatus(w, r, r.PathValue("name"), p)
	})
	auth := mgmt.Auth(mgmt.Config{Store: e.st, Keys: e.km, BaseDomain: base, SystemHost: systemHost, Now: func() time.Time { return now }})
	e.handler = tenant.NewResolver(e.st.Tenants(), base, false).Middleware(auth(mgmt.RequireOperator(routes)))

	rec := operatorRequest(e, "GET", "/api/system/tenants/acme/domains/status", raw, nil)
	var out mgmtapi.TenantDomainStatus
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if out.CnameTarget != systemHost {
		t.Errorf("cname_target = %q", out.CnameTarget)
	}
	type row struct {
		Domain   string
		OK       bool
		Reason   string
		Implicit bool
	}
	var got []row
	for _, d := range out.Domains {
		r := row{Domain: d.Domain, OK: d.Ok, Implicit: d.Implicit}
		if d.Reason != nil {
			r.Reason = string(*d.Reason)
		}
		got = append(got, r)
	}
	want := []row{{"acme.example.com", true, "", true}, {"login.acme.test", true, "", false}, {"broken.acme.test", false, "dns", false}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("domains = %+v", got)
	}
	if len(fc.forgot) != 0 {
		t.Fatalf("forgot without refresh: %v", fc.forgot)
	}
	if rec := operatorRequest(e, "GET", "/api/system/tenants/acme/domains/status?refresh=true", raw, nil); rec.Code != 200 || len(fc.forgot) != 3 {
		t.Fatalf("refresh: %d forgot=%v", rec.Code, fc.forgot)
	}
	if rec := operatorRequest(e, "GET", "/api/system/tenants/missing/domains/status", raw, nil); rec.Code != 404 {
		t.Fatalf("missing tenant: %d", rec.Code)
	}
	limited := e.mint(t, operator("https://"+systemHost+"/", []string{"globex"}))
	if rec := operatorRequest(e, "GET", "/api/system/tenants/acme/domains/status", limited, nil); rec.Code != 403 {
		t.Fatalf("operator without acme: %d", rec.Code)
	}
	if out.HostingManaged {
		t.Error("hosting_managed defaults to true")
	}
	h.CNAMETarget, h.HostingManaged = "cust.authrizer.com", true
	rec = operatorRequest(e, "GET", "/api/system/tenants/acme/domains/status", raw, nil)
	out = mgmtapi.TenantDomainStatus{}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.CnameTarget != "cust.authrizer.com" || !out.HostingManaged {
		t.Fatalf("hosted: %d %s", rec.Code, rec.Body)
	}
	h.DomainChecker = nil
	if rec := operatorRequest(e, "GET", "/api/system/tenants/acme/domains/status", raw, nil); rec.Code != 503 {
		t.Fatalf("no checker: %d", rec.Code)
	}
}
