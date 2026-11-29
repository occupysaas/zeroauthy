package mgmt_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

type revokeFixture struct {
	*usersEnv
	alice, bob string
}

// newRevokeFixture: alice has sessions s1, s2 with a refresh token each;
// bob has session s3 with token t3.
func newRevokeFixture(t *testing.T) *revokeFixture {
	e := &revokeFixture{usersEnv: newUsersEnv(t)}
	e.alice = e.mustCreate(t, map[string]any{"email": "alice@x.test"})["user_id"].(string)
	e.bob = e.mustCreate(t, map[string]any{"email": "bob@x.test"})["user_id"].(string)
	for _, s := range []struct{ id, user, token string }{{"s1", e.alice, "t1"}, {"s2", e.alice, "t2"}, {"s3", e.bob, "t3"}} {
		e.addSession(t, s.id, s.user, now)
		e.addToken(t, s.token, s.user, now, func(tk *store.RefreshToken) { tk.SessionID = s.id })
	}
	return e
}

func (e *revokeFixture) revoke(t *testing.T, uid string, body any, scopes ...string) int {
	t.Helper()
	if scopes == nil {
		scopes = []string{"delete:sessions", "delete:refresh_tokens"}
	}
	rec, _ := e.do(t, m2mCaller(scopes...), "POST", "/api/v2/users/"+url.PathEscape(uid)+"/revoke-access", body, func(w http.ResponseWriter, r *http.Request) {
		e.h.PostUserRevokeAccess(w, r, uid)
	})
	return rec.Code
}

func (e *revokeFixture) state(t *testing.T) (sessions map[string]bool, revoked map[string]bool) {
	t.Helper()
	ctx := context.Background()
	sessions, revoked = map[string]bool{}, map[string]bool{}
	for _, id := range []string{"s1", "s2", "s3"} {
		_, err := e.st.Sessions().Get(ctx, e.tn.ID, id)
		sessions[id] = err == nil
	}
	for _, id := range []string{"t1", "t2", "t3"} {
		tk, err := e.st.RefreshTokens().Get(ctx, e.tn.ID, id)
		revoked[id] = err == nil && tk.RevokedAt != nil
	}
	return
}

func TestRevokeAccessAll(t *testing.T) {
	e := newRevokeFixture(t)
	if code := e.revoke(t, e.alice, map[string]any{}); code != 202 {
		t.Fatalf("revoke: %d", code)
	}
	s, r := e.state(t)
	if s["s1"] || s["s2"] || !s["s3"] || !r["t1"] || !r["t2"] || r["t3"] {
		t.Fatalf("sessions %v revoked %v", s, r)
	}
}

func TestRevokeAccessOneSession(t *testing.T) {
	e := newRevokeFixture(t)
	if code := e.revoke(t, e.alice, map[string]any{"session_id": "s1"}); code != 202 {
		t.Fatalf("revoke: %d", code)
	}
	s, r := e.state(t)
	if s["s1"] || !s["s2"] || !r["t1"] || r["t2"] {
		t.Fatalf("sessions %v revoked %v", s, r)
	}
}

func TestRevokeAccessPreserveRefreshTokens(t *testing.T) {
	e := newRevokeFixture(t)
	if code := e.revoke(t, e.alice, map[string]any{"preserve_refresh_tokens": true}); code != 202 {
		t.Fatalf("revoke: %d", code)
	}
	s, r := e.state(t)
	if s["s1"] || s["s2"] || r["t1"] || r["t2"] {
		t.Fatalf("sessions %v revoked %v", s, r)
	}
}

// TestRevokeAccessForeignSession (Review Focus 1): another user's session
// ID changes nothing (G3).
func TestRevokeAccessForeignSession(t *testing.T) {
	e := newRevokeFixture(t)
	if code := e.revoke(t, e.alice, map[string]any{"session_id": "s3"}); code != 404 {
		t.Fatalf("foreign session: %d", code)
	}
	s, r := e.state(t)
	if !s["s1"] || !s["s2"] || !s["s3"] || r["t1"] || r["t2"] || r["t3"] {
		t.Fatalf("sessions %v revoked %v", s, r)
	}
}

func TestRevokeAccessValidation(t *testing.T) {
	e := newRevokeFixture(t)
	for name, body := range map[string]any{
		"unknown field":   `{"everything":true}`,
		"long session id": map[string]any{"session_id": "s" + string(make([]byte, 50))},
		"wrong type":      `{"preserve_refresh_tokens":"yes"}`,
		"not json":        `{`,
	} {
		if code := e.revoke(t, e.alice, body); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code := e.revoke(t, "auth0|000000000000000000000000", map[string]any{}); code != 404 {
		t.Fatalf("unknown user: %d", code)
	}
	s, _ := e.state(t)
	if !s["s1"] {
		t.Fatal("a refused request changed sessions")
	}
	_ = time.Second
}
