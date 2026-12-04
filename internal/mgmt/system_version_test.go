package mgmt_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/buildinfo"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/updatecheck"
)

type fakeUpdates struct {
	rel updatecheck.Release
	ok  bool
}

func (f fakeUpdates) Latest() (updatecheck.Release, bool) { return f.rel, f.ok }

func TestSystemVersion(t *testing.T) {
	old := buildinfo.Version
	buildinfo.Version = "1.0.0"
	t.Cleanup(func() { buildinfo.Version = old })
	e, raw := operatorEnv(t)
	serve := func(u mgmt.UpdateSource) {
		h := &mgmt.Handlers{Store: e.st, BaseDomain: base, SystemHost: systemHost, Updates: u, Now: func() time.Time { return now }}
		routes := http.NewServeMux()
		routes.HandleFunc("GET /api/system/version", h.GetVersion)
		auth := mgmt.Auth(mgmt.Config{Store: e.st, Keys: e.km, BaseDomain: base, SystemHost: systemHost, Now: func() time.Time { return now }})
		e.handler = tenant.NewResolver(e.st.Tenants(), base, false).Middleware(auth(mgmt.RequireOperator(routes)))
	}
	for name, tc := range map[string]struct {
		src  mgmt.UpdateSource
		want string
	}{
		"newer":   {fakeUpdates{updatecheck.Release{Version: "1.0.1", URL: "https://github.com/occupysaas/zeroauthy/releases/tag/v1.0.1"}, true}, `{"current":"1.0.0","latest":"1.0.1","url":"https://github.com/occupysaas/zeroauthy/releases/tag/v1.0.1"}`},
		"nothing": {fakeUpdates{}, `{"current":"1.0.0"}`},
		"off":     {nil, `{"current":"1.0.0"}`},
	} {
		serve(tc.src)
		rec := operatorRequest(e, "GET", "/api/system/version", raw, nil)
		if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != tc.want {
			t.Errorf("%s: %d %s, want %s", name, rec.Code, rec.Body, tc.want)
		}
	}
	serve(fakeUpdates{updatecheck.Release{Version: "1.0.1"}, true})
	limited := e.mint(t, operator("https://"+systemHost+"/", []string{"acme"}))
	if rec := operatorRequest(e, "GET", "/api/system/version", limited, nil); rec.Code != 403 || !strings.Contains(rec.Body.String(), "insufficient_scope") {
		t.Fatalf("tenant-only operator: %d %s", rec.Code, rec.Body)
	}
}
