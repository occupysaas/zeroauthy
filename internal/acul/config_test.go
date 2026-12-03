package acul

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func sri() string { return "sha256-" + base64.StdEncoding.EncodeToString(make([]byte, 32)) }
func script() map[string]any {
	return map[string]any{"tag": "script", "attributes": map[string]any{"src": "https://cdn.example.test/app.js", "integrity": sri()}}
}
func configRaw(tags []any, extra map[string]any) json.RawMessage {
	m := map[string]any{"rendering_mode": "advanced", "head_tags": tags}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return b
}
func TestRenderingRules(t *testing.T) {
	good := func(tag string, a map[string]any) any { return map[string]any{"tag": tag, "attributes": a} }
	cases := []struct {
		name  string
		raw   json.RawMessage
		valid bool
	}{
		{"script", configRaw([]any{script()}, nil), true},
		{"all script attributes", configRaw([]any{good("script", map[string]any{"src": "https://cdn.test/m.js", "integrity": sri(), "defer": true, "async": false, "type": "module", "crossorigin": "anonymous"})}, nil), true},
		{"stylesheet", configRaw([]any{script(), good("link", map[string]any{"rel": "stylesheet", "href": "https://css.test/a.css", "integrity": sri()})}, nil), true},
		{"font preload", configRaw([]any{script(), good("link", map[string]any{"rel": "preload", "as": "font", "href": "https://font.test/a.woff", "crossorigin": "anonymous"})}, nil), true},
		{"module preload", configRaw([]any{script(), good("link", map[string]any{"rel": "modulepreload", "href": "https://cdn.test/m.js"})}, nil), true},
		{"icon and meta", configRaw([]any{script(), good("link", map[string]any{"rel": "icon", "href": "https://img.test/a.ico"}), good("meta", map[string]any{"name": "description", "content": "<safe text>"})}, nil), true},
		{"standard preserves", json.RawMessage(`{"rendering_mode":"standard","head_tags":[]}`), true},
		{"defaults", json.RawMessage(`{}`), true},
		{"http", configRaw([]any{good("script", map[string]any{"src": "http://cdn.test/a", "integrity": sri()})}, nil), false},
		{"relative", configRaw([]any{good("script", map[string]any{"src": "/a", "integrity": sri()})}, nil), false},
		{"credentials", configRaw([]any{good("script", map[string]any{"src": "https://user:pass@cdn.test/a", "integrity": sri()})}, nil), false},
		{"missing SRI", configRaw([]any{good("script", map[string]any{"src": "https://cdn.test/a"})}, nil), false},
		{"bad SRI", configRaw([]any{good("script", map[string]any{"src": "https://cdn.test/a", "integrity": "sha256-abc"})}, nil), false},
		{"style missing SRI", configRaw([]any{script(), good("link", map[string]any{"rel": "stylesheet", "href": "https://cdn.test/a"})}, nil), false},
		{"inline", configRaw([]any{map[string]any{"tag": "script", "attributes": script()["attributes"], "content": "alert(1)"}}, nil), false},
		{"style tag", configRaw([]any{script(), good("style", nil)}, nil), false},
		{"base tag", configRaw([]any{script(), good("base", map[string]any{"href": "https://evil.test"})}, nil), false},
		{"event", configRaw([]any{good("script", map[string]any{"src": "https://cdn.test/a", "integrity": sri(), "onload": "alert(1)"})}, nil), false},
		{"http equiv", configRaw([]any{script(), good("meta", map[string]any{"http-equiv": "refresh", "content": "0;url=https://evil.test"})}, nil), false},
		{"use credentials", configRaw([]any{good("script", map[string]any{"src": "https://cdn.test/a", "integrity": sri(), "crossorigin": "use-credentials"})}, nil), false},
		{"bad type", configRaw([]any{good("script", map[string]any{"src": "https://cdn.test/a", "integrity": sri(), "type": "text/evil"})}, nil), false},
		{"boolean type", configRaw([]any{good("script", map[string]any{"src": "https://cdn.test/a", "integrity": sri(), "async": "true"})}, nil), false},
		{"no script", configRaw([]any{}, nil), false},
		{"bad context", configRaw([]any{script()}, map[string]any{"context_configuration": []string{"user.password"}}), false},
		{"dynamic contexts", configRaw([]any{script()}, map[string]any{"context_configuration": []string{"client.metadata.foo", "organization.metadata.foo", "transaction.custom_domain.domain_metadata.foo", "user.user_metadata.foo", "user.app_metadata.foo", "untrusted_data.authorization_params.ext-foo"}}), true},
		{"nested dynamic", configRaw([]any{script()}, map[string]any{"context_configuration": []string{"user.user_metadata.foo.bar"}}), false},
		{"unknown filters", configRaw([]any{script()}, map[string]any{"filters": map[string]any{"wat": true}}), false},
		{"filter ids metadata", configRaw([]any{script()}, map[string]any{"filters": map[string]any{"match_type": "includes_any", "clients": []any{map[string]any{"id": "c"}, map[string]any{"metadata": map[string]any{"brand": "a"}}}}}), true},
		{"both id metadata", configRaw([]any{script()}, map[string]any{"filters": map[string]any{"clients": []any{map[string]any{"id": "c", "metadata": map[string]any{"a": "b"}}}}}), false},
		{"empty filter", configRaw([]any{script()}, map[string]any{"filters": map[string]any{"clients": []any{map[string]any{}}}}), false},
		{"multi metadata", configRaw([]any{script()}, map[string]any{"filters": map[string]any{"domains": []any{map[string]any{"metadata": map[string]any{"a": "b", "c": "d"}}}}}), false},
		{"unknown top level", json.RawMessage(`{"rendering_mode":"standard","wat":true}`), false},
		{"null", json.RawMessage(`null`), false},
		{"trailing JSON", json.RawMessage(`{} {}`), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, e := Parse("login", "login", tc.raw)
			if (e == nil) != tc.valid {
				t.Fatalf("valid=%v config=%+v err=%v", tc.valid, c, e)
			}
			if e == nil && c.Mode == "advanced" {
				if c.HeadTags[0].Attributes["crossorigin"] != "anonymous" {
					t.Fatal("crossorigin not normalized")
				}
			}
		})
	}
	if _, err := Parse("signup", "login", json.RawMessage(`{}`)); err == nil {
		t.Fatal("invalid pair accepted")
	}
	for _, tc := range []struct {
		name  string
		n     int
		extra func(int) map[string]any
		tags  bool
	}{
		{"tags", 25, nil, true}, {"context", 50, func(n int) map[string]any { return map[string]any{"context_configuration": repeat(n, "screen.texts")} }, false},
		{"filters", 100, func(n int) map[string]any {
			a := make([]any, n)
			for i := range a {
				a[i] = map[string]any{"id": "c"}
			}
			return map[string]any{"filters": map[string]any{"clients": a}}
		}, false},
		{"attribute bytes", 2048, func(n int) map[string]any { return nil }, false},
	} {
		t.Run(tc.name+" bounds", func(t *testing.T) {
			for _, n := range []int{tc.n, tc.n + 1} {
				tags := []any{script()}
				var extra map[string]any
				if tc.tags {
					tags = make([]any, n)
					for i := range tags {
						tags[i] = script()
					}
				} else {
					extra = tc.extra(n)
				}
				if tc.name == "attribute bytes" {
					tags = append(tags, good("meta", map[string]any{"name": "description", "content": strings.Repeat("a", n)}))
				}
				_, err := Parse("login", "login", configRaw(tags, extra))
				if (err == nil) != (n == tc.n) {
					t.Fatalf("n=%d err=%v", n, err)
				}
			}
		})
	}
}
func repeat(n int, s string) []string {
	a := make([]string, n)
	for i := range a {
		a[i] = s
	}
	return a
}
func TestRenderingCSP(t *testing.T) {
	raw := configRaw([]any{script(), map[string]any{"tag": "link", "attributes": map[string]any{"rel": "stylesheet", "href": "https://styles.test/a", "integrity": sri()}}, map[string]any{"tag": "link", "attributes": map[string]any{"rel": "preload", "as": "font", "href": "https://fonts.test/a"}}}, nil)
	c, err := Parse("login", "login", raw)
	if err != nil {
		t.Fatal(err)
	}
	got := c.CSP("abc123", []string{"https://client.test/callback", "https://evil.test/; script-src 'unsafe-eval'"})
	want := "default-src 'none'; script-src 'nonce-abc123' https://cdn.example.test; style-src https://styles.test 'nonce-abc123'; img-src 'self' https: data:; font-src https://fonts.test; connect-src 'self' https://cdn.example.test; form-action 'self' https://client.test; frame-ancestors 'none'; base-uri 'none'"
	if got != want {
		t.Fatalf("CSP:\n%s\nwant:\n%s", got, want)
	}
	if strings.Contains(c.CSP("x'; script-src 'unsafe-inline", nil), "unsafe-") {
		t.Fatal("nonce injection")
	}
}

func TestRenderingStrictFilterShape(t *testing.T) {
	for _, entry := range []string{`{"id":"","metadata":{"brand":"a"}}`, `{"id":null,"metadata":{"brand":"a"}}`, `{"metadata":null}`} {
		raw := json.RawMessage(`{"filters":{"clients":[` + entry + `]}}`)
		if _, err := Parse("login", "login", raw); err == nil {
			t.Fatalf("invalid filter accepted: %s", entry)
		}
	}
}
func TestRenderingURLBounds(t *testing.T) {
	for _, n := range []int{2048, 2049} {
		src := "https://cdn.test/" + strings.Repeat("a", n-len("https://cdn.test/"))
		raw := configRaw([]any{map[string]any{"tag": "script", "attributes": map[string]any{"src": src, "integrity": sri()}}}, nil)
		_, err := Parse("login", "login", raw)
		if (err == nil) != (n == 2048) {
			t.Fatalf("URL %d: %v", n, err)
		}
	}
}
