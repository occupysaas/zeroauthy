package server

import (
	"net/http"
	"strings"
	"testing"
)

// TestHostingDomainsRoute: the hosting provider's domain list answers on the
// system host with hosting.domains_token, outside operator auth, and
// nowhere else.
func TestHostingDomainsRoute(t *testing.T) {
	tok := strings.Repeat("h", 40)
	h, st := newMgmtEnvWith(t, func(d *Deps) { d.HostingDomainsToken = tok })
	path := "/api/system/hosting/domains"
	bearer := func(v string) map[string]string { return map[string]string{"Authorization": "Bearer " + v} }

	rec, body := send(h, "GET", "https://"+mgmtSystemHost+path, bearer(tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("system host: %d %s", rec.Code, rec.Body)
	}
	if _, ok := body["domains"].([]any); !ok {
		t.Fatalf("body = %s", rec.Body)
	}
	if rec, _ := send(h, "GET", "https://acme.example.test"+path, bearer(tok)); rec.Code != http.StatusNotFound {
		t.Errorf("tenant host: %d %s", rec.Code, rec.Body)
	}
	op, _ := operatorToken(t, st, "op@example.test")
	if rec, _ := send(h, "GET", "https://"+mgmtSystemHost+path, bearer(op)); rec.Code != http.StatusUnauthorized {
		t.Errorf("operator token: %d %s", rec.Code, rec.Body)
	}

	off, _ := newMgmtEnvWith(t, nil)
	if rec, _ := send(off, "GET", "https://"+mgmtSystemHost+path, bearer(tok)); rec.Code != http.StatusNotFound {
		t.Errorf("unconfigured: %d %s", rec.Code, rec.Body)
	}
}
