package acul

import (
	"encoding/json"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

const integrity = "sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"

func hostConfig(t *testing.T, extra string) *Config {
	t.Helper()
	c, err := Parse("login-id", "login-id", json.RawMessage(`{"rendering_mode":"advanced","head_tags":[
		{"tag":"script","attributes":{"src":"https://cdn.example.test/app.js","integrity":"`+integrity+`","defer":true}},
		{"tag":"link","attributes":{"rel":"stylesheet","href":"https://styles.example.test/app.css","integrity":"`+integrity+`"}},
		{"tag":"meta","attributes":{"name":"theme-color","content":"#000"}}]`+extra+`}`))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestACULHostPage: operator head tags in order with crossorigin, the
// context as an inert JSON data element, one nonce'd bootstrap that sets
// window.universal_login_context, and the default head tags unless disabled.
func TestACULHostPage(t *testing.T) {
	ctx := map[string]any{"screen": map[string]any{"name": "login-id"}, "client": map[string]any{"name": "</script><script>alert(1)</script> "}}
	rec := httptest.NewRecorder()
	if err := RenderHost(rec, 200, hostConfig(t, ""), ctx, nil, "n0nce", []string{"https://app.example.test/cb"}, "en", "Acme"); err != nil {
		t.Fatal(err)
	}
	body := rec.Body.String()
	script := strings.Index(body, `<script src="https://cdn.example.test/app.js" integrity="`+integrity+`" defer crossorigin="anonymous"></script>`)
	link := strings.Index(body, `<link rel="stylesheet" href="https://styles.example.test/app.css" integrity="`+integrity+`" crossorigin="anonymous">`)
	meta := strings.Index(body, `<meta name="theme-color" content="#000">`)
	if script < 0 || link < script || meta < link {
		t.Fatalf("head tags missing or out of order:\n%s", body)
	}
	if !strings.Contains(body, `<title>Acme</title>`) || !strings.Contains(body, `<html lang="en">`) {
		t.Fatalf("default head tags: %s", body)
	}
	data := regexp.MustCompile(`<script type="application/json" id="universal-login-context">([^<]*)</script>`).FindStringSubmatch(body)
	if data == nil {
		t.Fatalf("no context element: %s", body)
	}
	if strings.Contains(data[1], "</script") || strings.Contains(data[1], " ") || strings.Contains(data[1], "<") {
		t.Fatalf("context not inert: %s", data[1])
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(data[1]), &decoded); err != nil || decoded["client"].(map[string]any)["name"] != ctx["client"].(map[string]any)["name"] {
		t.Fatalf("context did not round-trip: %v %v", err, decoded)
	}
	if n := strings.Count(body, `nonce="n0nce"`); n != 1 || !strings.Contains(body, "window.universal_login_context") {
		t.Fatalf("bootstrap: %d nonce'd scripts in %s", n, body)
	}
	if !strings.Contains(body, `<div id="root"></div>`) {
		t.Fatal("no mount point")
	}
	for k, want := range map[string]string{"Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Content-Type": "text/html; charset=utf-8"} {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}

	rec = httptest.NewRecorder()
	if err := RenderHost(rec, 200, hostConfig(t, `,"default_head_tags_disabled":true`), ctx, nil, "n0nce", nil, "en", "Acme"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rec.Body.String(), "<title>") {
		t.Fatal("default head tags rendered although disabled")
	}
}

// TestACULCSP (Review Focus 2): origins come from the head tags, form-action
// lists the transaction's callback origin, nothing unsafe.
func TestACULCSP(t *testing.T) {
	rec := httptest.NewRecorder()
	if err := RenderHost(rec, 200, hostConfig(t, ""), map[string]any{}, nil, "n0nce", []string{"https://app.example.test/cb?x=1"}, "en", "Acme"); err != nil {
		t.Fatal(err)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'nonce-n0nce' https://cdn.example.test", "style-src https://styles.example.test 'nonce-n0nce'", "form-action 'self' https://app.example.test", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP lacks %q: %s", want, csp)
		}
	}
	if strings.Contains(csp, "unsafe") {
		t.Fatalf("unsafe source in CSP: %s", csp)
	}
}

// TestACULPageTemplate: use_page_template wraps the host fragments in the
// tenant's Plan 22 page template.
func TestACULPageTemplate(t *testing.T) {
	var gotHead, gotBody string
	page := func(head, widget string) (string, error) {
		gotHead, gotBody = head, widget
		return "<!DOCTYPE html><html><head>" + head + "</head><body><main>" + widget + "</main></body></html>", nil
	}
	rec := httptest.NewRecorder()
	if err := RenderHost(rec, 200, hostConfig(t, `,"use_page_template":true`), map[string]any{}, page, "n0nce", nil, "en", "Acme"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotHead, "cdn.example.test/app.js") || !strings.Contains(gotBody, `<div id="root"></div>`) || !strings.Contains(rec.Body.String(), "<main><div id=\"root\"></div>") {
		t.Fatalf("page template not applied: head=%q body=%q", gotHead, gotBody)
	}
}
