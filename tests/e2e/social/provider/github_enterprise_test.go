package provider

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// gheLogin runs the authorize form and token exchange under a GitHub
// Enterprise prefix (/ghes or /ghecom) and returns the access token.
func gheLogin(t *testing.T, p *Provider, web, subject, scope string) string {
	t.Helper()
	sum := sha256.Sum256([]byte("verifier"))
	f := url.Values{"state": {"st"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "redirect_uri": {ghCallback}, "scope": {scope}, "subject": {subject}, "decision": {"allow"}}
	req := httptest.NewRequest(http.MethodPost, "https://idp.e2e.test"+web+"/login/oauth/authorize", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("%s authorize %d %s", web, rec.Code, rec.Body)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	tf := url.Values{"client_id": {ClientID}, "client_secret": {ClientSecret}, "code": {loc.Query().Get("code")}, "redirect_uri": {ghCallback}, "code_verifier": {"verifier"}, "grant_type": {"authorization_code"}}
	req = httptest.NewRequest(http.MethodPost, "https://idp.e2e.test"+web+"/login/oauth/access_token", strings.NewReader(tf.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	var out map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out["access_token"] == "" {
		t.Fatalf("%s token %d %s", web, rec.Code, rec.Body)
	}
	return out["access_token"]
}

func gheGet(p *Provider, api, path, token string, header map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "https://idp.e2e.test"+api+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	return rec
}

var gheHeaders = map[string]string{"Accept": "application/vnd.github+json", "User-Agent": "zeroauthy"}

func TestGitHubEnterpriseRoutes(t *testing.T) {
	p, err := New("https://idp.e2e.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.RegisterGitHub(GitHubAccount{ID: "123456789012", Login: "octo", Email: "octo@ghe.e2e.test", Mode: "verified"}); err != nil {
		t.Fatal(err)
	}
	for _, host := range []struct{ web, api string }{{"/ghes", "/ghes/api/v3/"}, {"/ghecom", "/ghecom-api/"}} {
		t.Run(host.web, func(t *testing.T) {
			tok := gheLogin(t, p, host.web, "123456789012", "read:user user:email")
			rec := gheGet(p, host.api, "user", tok, gheHeaders)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"id":123456789012`) || !strings.Contains(rec.Body.String(), `"login":"octo"`) {
				t.Fatalf("user %d %s", rec.Code, rec.Body)
			}
			rec = gheGet(p, host.api, "user/emails?per_page=100", tok, gheHeaders)
			var emails []map[string]any
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &emails) != nil {
				t.Fatalf("emails %d %s", rec.Code, rec.Body)
			}
			found := false
			for _, e := range emails {
				found = found || (e["email"] == "octo@ghe.e2e.test" && e["primary"] == true && e["verified"] == true)
			}
			if !found {
				t.Fatalf("no verified primary in %s", rec.Body)
			}
		})
	}
}

func TestGitHubEnterpriseHeaders(t *testing.T) {
	p, err := New("https://idp.e2e.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.RegisterGitHub(GitHubAccount{ID: "7", Login: "h", Email: "h@ghe.e2e.test", Mode: "verified"}); err != nil {
		t.Fatal(err)
	}
	tok := gheLogin(t, p, "/ghes", "7", "read:user user:email")
	if rec := gheGet(p, "/ghes/api/v3/", "user", tok, gheHeaders); rec.Code != http.StatusOK {
		t.Fatalf("no version header: %d %s", rec.Code, rec.Body)
	}
	if rec := gheGet(p, "/ghes/api/v3/", "user", tok, map[string]string{"Accept": "application/vnd.github+json"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing User-Agent: %d", rec.Code)
	}
	if rec := gheGet(p, "/github/api/", "user", tok, gheHeaders); rec.Code != http.StatusBadRequest {
		t.Fatalf("github.com route without version: %d", rec.Code)
	}
}
