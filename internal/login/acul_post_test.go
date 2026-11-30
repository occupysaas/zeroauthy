package login

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/authz"
)

// markACUL records that the transaction's current screen was served by an
// advanced (ACUL) rendering, as the host page does (Plan 44 Task 5).
func markACUL(t *testing.T, e *env, tenantName, state, screen string) {
	t.Helper()
	tid := mustTenant(t, e, tenantName).ID
	txn, err := e.st.AuthTransactions().Get(context.Background(), tid, state)
	if err != nil {
		t.Fatal(err)
	}
	next := txn.HostedState.Clone()
	next.ACULScreen = screen
	if err := e.st.AuthTransactions().CompareAndSwapHosted(context.Background(), tid, state, txn.HostedState.Revision, next, fixedNow()); err != nil {
		t.Fatal(err)
	}
}

// TestACULPostCSRF (Plan 44 Review Focus 3, LR44-6): an ACUL page's form has
// no CSRF field; the transaction cookie plus a same-origin Origin header
// replace it, and only for a transaction whose screen ACUL served.
func TestACULPostCSRF(t *testing.T) {
	sdkPost := func(state string) url.Values {
		return url.Values{"state": {state}, "username": {"alice@acme.test"}, "password": {"alice password 1"}, "acul-sdk": {"@auth0/auth0-acul-js@1.11.0"}}
	}
	signedIn := func(rec interface{ Result() *http.Response }) bool {
		res := rec.Result()
		loc, _ := url.Parse(res.Header.Get("Location"))
		return res.StatusCode == http.StatusFound && loc.Host == "app.acme.test" && loc.Query().Get("code") != ""
	}

	t.Run("same-origin SDK post on an ACUL transaction signs in", func(t *testing.T) {
		e := newEnv(t)
		b := e.browser("acme.example.test")
		_, state, _ := b.begin(t, "login_hint", "alice@acme.test")
		markACUL(t, e, "acme", state, "login")
		b.headers = map[string]string{"Origin": "https://acme.example.test"}
		b.formRevisions = nil // the SDK's form has no hidden revision
		if rec := b.do(t, "POST", "/u/login", sdkPost(state)); !signedIn(rec) {
			t.Fatalf("ACUL post = %d %s", rec.Code, rec.Header().Get("Location"))
		}
	})
	for _, tc := range []struct {
		name    string
		headers map[string]string
		acul    bool
		cookie  bool
		marker  bool
	}{
		{name: "foreign Origin", headers: map[string]string{"Origin": "https://evil.test"}, acul: true, cookie: true, marker: true},
		{name: "missing Origin with a foreign Referer", headers: map[string]string{"Referer": "https://evil.test/x"}, acul: true, cookie: true, marker: true},
		{name: "missing Origin", acul: true, cookie: true, marker: true},
		{name: "missing transaction cookie", headers: map[string]string{"Origin": "https://acme.example.test"}, acul: true, marker: true},
		{name: "standard page (no ACUL screen)", headers: map[string]string{"Origin": "https://acme.example.test"}, cookie: true, marker: true},
		{name: "no SDK marker", headers: map[string]string{"Origin": "https://acme.example.test"}, acul: true, cookie: true},
	} {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			e := newEnv(t)
			b := e.browser("acme.example.test")
			_, state, _ := b.begin(t, "login_hint", "alice@acme.test")
			if tc.acul {
				markACUL(t, e, "acme", state, "login")
			}
			if !tc.cookie {
				delete(b.cookies, authz.TxnCookiePrefix+state)
			}
			b.headers = tc.headers
			b.formRevisions = nil
			form := sdkPost(state)
			if !tc.marker {
				form.Del("acul-sdk")
			}
			if rec := b.do(t, "POST", "/u/login", form); signedIn(rec) {
				t.Fatal("signed in without the CSRF field")
			}
		})
	}
}

// TestACULActionMapping (design §7): the SDK's action values for a screen
// are rewritten to the values the standard page's handler reads, only on an
// authentic ACUL post; anything else is left alone.
func TestACULActionMapping(t *testing.T) {
	for _, tc := range []struct{ screen, sdk, want string }{
		{"consent", "deny", "decline"},
		{"consent", "accept", "accept"},
		{"mfa-sms-challenge", "resend-code", "resend"},
		{"mfa-email-challenge", "resend-code", "resend"},
		{"mfa-sms-challenge", "switch-to-voice", "switch"},
		{"mfa-voice-challenge", "switch-to-sms", "switch"},
		{"login-passwordless-email-code", "resend", "resend"},
		{"login-id", "google-one-tap", "google-one-tap"}, // unsupported: unchanged
		{"login-password", "", ""},
	} {
		if got := aculAction(tc.screen, tc.sdk); got != tc.want {
			t.Errorf("aculAction(%q, %q) = %q, want %q", tc.screen, tc.sdk, got, tc.want)
		}
	}
}
