package login

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

const testSRI = "sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"

func putRendering(t *testing.T, e *env, tenantName, prompt, screen, extra string) {
	t.Helper()
	repo, err := store.RenderingStore(context.Background(), e.st)
	if err != nil {
		t.Fatal(err)
	}
	cfg := `{"rendering_mode":"advanced","head_tags":[{"tag":"script","attributes":{"src":"https://cdn.example.test/login.js","integrity":"` + testSRI + `","defer":true}}]` + extra + `}`
	if err := repo.Put(context.Background(), &store.PromptRendering{TenantID: mustTenant(t, e, tenantName).ID, Prompt: prompt, Screen: screen, Config: json.RawMessage(cfg)}); err != nil {
		t.Fatal(err)
	}
}

// TestACULHostServed: a screen stored advanced is served as the ACUL host
// page, with the operator's script, the context and the transaction marked
// so the SDK's post is accepted (LR44-6).
func TestACULHostServed(t *testing.T) {
	e := newEnv(t)
	putRendering(t, e, "acme", "login", "login", "")
	b := e.browser("acme.example.test")
	rec := b.do(t, "GET", "/authorize?client_id=spa&redirect_uri=https%3A%2F%2Fapp.acme.test%2Fcb&response_type=code&scope=openid&state=s&code_challenge="+challenge+"&code_challenge_method=S256&login_hint=alice%40acme.test", nil)
	page := b.do(t, "GET", rec.Header().Get("Location"), nil)
	body := page.Body.String()
	if page.Code != 200 || !strings.Contains(body, `id="universal-login-context"`) || !strings.Contains(body, "https://cdn.example.test/login.js") || strings.Contains(body, `name="csrf"`) {
		t.Fatalf("ACUL page = %d %s", page.Code, body)
	}
	if csp := page.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'nonce-") || !strings.Contains(csp, "https://cdn.example.test") || !strings.Contains(csp, "form-action 'self' https://app.acme.test") || strings.Contains(csp, "unsafe") {
		t.Fatalf("CSP %s", csp)
	}
	if !strings.Contains(body, `"name":"login"`) || !strings.Contains(body, `"state":"`) {
		t.Fatalf("context lacks screen or state: %s", body)
	}
}

// TestStandardPagesUnchanged (Review Focus 5): an advanced rendering stored
// for another screen leaves this screen's standard page byte for byte.
func TestStandardPagesUnchanged(t *testing.T) {
	first := func(withOther bool) string {
		e := newEnv(t)
		if withOther {
			putRendering(t, e, "acme", "signup", "signup", "")
		}
		page, _, _ := e.browser("acme.example.test").begin(t, "login_hint", "alice@acme.test")
		// Nonces and the transaction differ per request; compare the shape.
		return normalizePage(page.Body.String())
	}
	if a, b := first(false), first(true); a != b {
		t.Fatalf("standard page changed:\n%s\n---\n%s", a, b)
	}
}

// TestACULOnlyWhenFilterApplies: a filter that excludes this client keeps
// the standard page.
func TestACULOnlyWhenFilterApplies(t *testing.T) {
	e := newEnv(t)
	putRendering(t, e, "acme", "login", "login", `,"filters":{"match_type":"excludes_any","clients":[{"id":"spa"}]}`)
	page, _, _ := e.browser("acme.example.test").begin(t, "login_hint", "alice@acme.test")
	if strings.Contains(page.Body.String(), "universal-login-context") {
		t.Fatal("ACUL served to an excluded client")
	}
}

var volatile = []*regexp.Regexp{
	regexp.MustCompile(`nonce="[^"]+"`), regexp.MustCompile(`nonce-[A-Za-z0-9_-]+`),
	regexp.MustCompile(`state=[A-Za-z0-9_-]+`), regexp.MustCompile(`name="state" value="[^"]+"`),
	regexp.MustCompile(`name="csrf" value="[^"]+"`), regexp.MustCompile(`name="hosted_revision" value="[^"]+"`),
}

// normalizePage blanks the per-request values of a hosted page.
func normalizePage(s string) string {
	for _, re := range volatile {
		s = re.ReplaceAllString(s, "X")
	}
	return s
}
