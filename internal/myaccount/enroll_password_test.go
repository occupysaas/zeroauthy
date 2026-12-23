package myaccount

import (
	"context"
	"slices"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/authmethods"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

const oldHash = "$argon2id$v=19$m=65536,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo"

// linkIdentity adds a linked database identity on conn to the env's user.
func (e *env) linkIdentity(t *testing.T, conn, id string) {
	t.Helper()
	ctx := context.Background()
	u, err := e.st.Users().Get(ctx, e.tn.ID, e.user.UserID)
	if err != nil {
		t.Fatal(err)
	}
	u.Identities = append(u.Identities, store.Identity{Connection: conn, Provider: store.StrategyDatabase, UserID: id, PasswordHash: oldHash,
		ProfileData: map[string]any{"email": id + "@acme.test"}})
	if err := e.st.Users().Update(ctx, u); err != nil {
		t.Fatal(err)
	}
}

func (e *env) updateConn(t *testing.T, change func(*store.Connection)) {
	t.Helper()
	change(e.conn)
	if err := e.st.Connections().Update(context.Background(), e.conn); err != nil {
		t.Fatal(err)
	}
}

func excludeApp(c *store.Connection) { c.EnabledClients = []string{"other"} }

func passwordOff(c *store.Connection) {
	c.Extra = map[string]any{"authentication_methods": map[string]any{"password": map[string]any{"enabled": false}}}
}

func legacyDatabase(c *store.Connection) { c.EnabledDatabaseCustomization, c.ImportMode = true, false }

// wantOldPasswords checks that every identity still has its old password.
func (e *env) wantOldPasswords(t *testing.T) {
	t.Helper()
	u, err := e.st.Users().Get(context.Background(), e.tn.ID, e.user.UserID)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range u.Identities {
		if id.PasswordHash != oldHash {
			t.Errorf("the password of %s changed", id.UserID)
		}
	}
}

func TestPasswordChangeRefusesLinkedIdentity(t *testing.T) {
	e := newEnv(t)
	e.withMFA(t)
	e.linkIdentity(t, e.conn.Name, "linked1")
	rec, out := e.start(t, map[string]any{"type": "password", "identity_user_id": "linked1"})
	if rec.Code != 400 || out["type"] != errPasswordUnsupported.Type {
		t.Errorf("start = %d %s", rec.Code, rec.Body)
	}
	if session, ok := out["auth_session"]; ok {
		e.verify(t, "password|new", map[string]any{"auth_session": session, "new_password": "Fresh-Battery-Staple-9"})
	}
	e.wantOldPasswords(t)
	// Without a choice, the user's own identity is changed.
	if rec, _ := e.start(t, map[string]any{"type": "password"}); rec.Code != 202 {
		t.Errorf("own identity = %d %s", rec.Code, rec.Body)
	}
}

func TestPasswordChangeStartFollowsConnection(t *testing.T) {
	for name, change := range map[string]func(*store.Connection){"application excluded": excludeApp, "password sign-in off": passwordOff} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.withMFA(t)
			e.updateConn(t, change)
			rec, out := e.start(t, map[string]any{"type": "password"})
			if rec.Code != 400 || out["type"] != errPasswordUnsupported.Type {
				t.Errorf("start = %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// The connection or the identity may change between start and verify.
func TestPasswordChangeVerifyChecksAgain(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *env){
		"application excluded": func(t *testing.T, e *env) { e.updateConn(t, excludeApp) },
		"password sign-in off": func(t *testing.T, e *env) { e.updateConn(t, passwordOff) },
		"identity now linked": func(t *testing.T, e *env) {
			ctx := context.Background()
			u, _ := e.st.Users().Get(ctx, e.tn.ID, e.user.UserID)
			u.Identities[0].ProfileData = map[string]any{"email": "alice@acme.test"}
			u.Identities = append([]store.Identity{{Connection: e.conn.Name, Provider: store.StrategyDatabase, UserID: "other1", PasswordHash: oldHash}}, u.Identities...)
			if err := e.st.Users().Update(ctx, u); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.withMFA(t)
			rec, out := e.start(t, map[string]any{"type": "password"})
			if rec.Code != 202 {
				t.Fatalf("start = %d %s", rec.Code, rec.Body)
			}
			change(t, e)
			rec, p := e.verify(t, "password|new", map[string]any{"auth_session": out["auth_session"], "new_password": "Fresh-Battery-Staple-9"})
			if rec.Code != 400 || p["type"] != errPasswordUnsupported.Type {
				t.Errorf("verify = %d %s", rec.Code, rec.Body)
			}
			e.wantOldPasswords(t)
		})
	}
}

// GET /factors offers password only when a change would start.
func TestFactorsPasswordFollowsConnection(t *testing.T) {
	for name, change := range map[string]func(*store.Connection){"application excluded": excludeApp, "password sign-in off": passwordOff, "custom database": legacyDatabase} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.updateConn(t, change)
			rec, out := e.do(t, e.token(t), "GET", "/factors", nil)
			if rec.Code != 200 || slices.Contains(factorTypes(out), "password") {
				t.Errorf("factors = %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// A password that cannot sign in does not make the only passkey deletable.
func TestDeleteLastPasskeyPasswordOff(t *testing.T) {
	e := newEnv(t)
	e.updateConn(t, passwordOff)
	e.addAuthenticator(t, passkeyAuthenticator("passkey|dev_a", 1))
	if code := e.del(t, "passkey|dev_a"); code != 409 {
		t.Fatalf("only passkey = %d", code)
	}
	// Nor is the password removed on the strength of itself.
	if code := e.del(t, authmethods.PasswordID("alice1")); code != 409 {
		t.Fatalf("password with one passkey = %d", code)
	}
	e.addAuthenticator(t, passkeyAuthenticator("passkey|dev_b", 2))
	if code := e.del(t, "passkey|dev_a"); code != 204 {
		t.Fatalf("one of two passkeys = %d", code)
	}
}
