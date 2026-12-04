package mgmt_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/mgmt"
)

func TestHostingDomains(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	acme, err := e.st.Tenants().GetByName(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	// Mixed case, a port, a base-domain host and the base domain itself.
	acme.Domains = []string{"Login.Example.org", "acme.example.com", "id.example.org:8443", "example.com"}
	if err := e.st.Tenants().Update(ctx, acme); err != nil {
		t.Fatal(err)
	}
	tok := strings.Repeat("t", 40)
	h := &mgmt.Handlers{Store: e.st, BaseDomain: base, SystemHost: systemHost, HostingTokenHash: mgmt.HostingTokenHash(tok)}
	get := func(h *mgmt.Handlers, auth string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "https://"+systemHost+"/api/system/hosting/domains", nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		h.HostingDomains(w, r)
		return w
	}

	want := `{"base_domain":"example.com","domains":[{"domain":"id.example.org","tenant":"acme"},{"domain":"login.example.org","tenant":"acme"},{"domain":"login.globex.test","tenant":"globex"}]}`
	for _, auth := range []string{"Bearer " + tok, "bearer " + tok} {
		w := get(h, auth)
		if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != want {
			t.Fatalf("%q: %d %s", auth[:6], w.Code, w.Body)
		}
		if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("Cache-Control = %q", cc)
		}
	}
	for _, auth := range []string{"", "Basic eHl6", "Bearer ", "Bearer " + tok + "x", tok} {
		w := get(h, auth)
		var body struct {
			StatusCode int    `json:"statusCode"`
			Error      string `json:"error"`
		}
		if w.Code != http.StatusUnauthorized || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.StatusCode != 401 || body.Error != "Unauthorized" {
			t.Errorf("%q: %d %s", auth, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "example.org") {
			t.Errorf("%q: body leaks domains", auth)
		}
	}
	off := &mgmt.Handlers{Store: e.st, BaseDomain: base, SystemHost: systemHost}
	if w := get(off, "Bearer "+tok); w.Code != http.StatusNotFound {
		t.Errorf("unconfigured: %d %s", w.Code, w.Body)
	}
}

func TestHostingTokenHash(t *testing.T) {
	if mgmt.HostingTokenHash("") != nil {
		t.Error("empty token must disable the endpoint")
	}
}
