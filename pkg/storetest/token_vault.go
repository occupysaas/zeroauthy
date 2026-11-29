package storetest

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// testTokenVault covers Plan 43's connected accounts and connect sessions:
// unique upstream subjects, the other-user conflict, the one-per-user rule
// for a missing subject, version compare-and-swap, newest-first listing,
// session state transitions, and the user, connection and tenant cascades.
func testTokenVault(t *testing.T, factory Factory) {
	s := open(t, factory)
	ctx := context.Background()
	for _, tid := range []string{"a", "b"} {
		mustNoErr(t, s.Tenants().Create(ctx, newTenant(tid)))
	}
	mustNoErr(t, s.Connections().Create(ctx, newConnection("ten_a", "con_db", "Database")))
	google := newConnection("ten_a", "con_google", "google")
	google.Strategy = "google-oauth2"
	mustNoErr(t, s.Connections().Create(ctx, google))
	other := newConnection("ten_a", "con_other", "other")
	other.Strategy = "oidc"
	mustNoErr(t, s.Connections().Create(ctx, other))
	for _, u := range []string{"u1", "u2", "u3"} {
		mustNoErr(t, s.Users().Create(ctx, newUser("ten_a", u, u+"@example.test", u)))
	}
	repo, err := store.TokenVault(ctx, s)
	if err != nil {
		t.Fatalf("store.TokenVault: %v", err)
	}

	acct := func(id, user, conn, subject string, at time.Duration) *store.ConnectedAccount {
		return &store.ConnectedAccount{TenantID: "ten_a", ID: id, UserID: "auth0|" + user, ConnectionID: conn, Subject: subject, Email: subject + "@up.test",
			Scopes: []string{"openid", "email"}, SealedTokens: []byte("sealed-" + id), Status: store.ConnectedAccountActive, CreatedAt: ts(at), UpdatedAt: ts(at)}
	}
	a1, err := repo.SaveConnectedAccount(ctx, acct("cac_1", "u1", "con_google", "g-1", 0))
	mustNoErr(t, err)
	if a1.Version != 1 || a1.ID != "cac_1" {
		t.Fatalf("created %+v", a1)
	}
	got, err := repo.GetConnectedAccount(ctx, "ten_a", "cac_1")
	mustNoErr(t, err)
	mustEqual(t, got, a1)
	_, err = repo.GetConnectedAccount(ctx, "ten_b", "cac_1")
	mustErrIs(t, err, store.ErrNotFound)

	// Reconnecting the same upstream account replaces it in place.
	again := acct("cac_new", "u1", "con_google", "g-1", time.Hour)
	again.Scopes = []string{"openid", "email", "calendar"}
	again.SealedTokens = []byte("sealed-again")
	a1b, err := repo.SaveConnectedAccount(ctx, again)
	mustNoErr(t, err)
	if a1b.ID != "cac_1" || !a1b.CreatedAt.Equal(ts(0)) || a1b.Version != 2 || string(a1b.SealedTokens) != "sealed-again" || len(a1b.Scopes) != 3 || !a1b.UpdatedAt.Equal(ts(time.Hour)) {
		t.Fatalf("replaced %+v", a1b)
	}
	if _, err := repo.GetConnectedAccount(ctx, "ten_a", "cac_new"); err == nil {
		t.Fatal("a replaced account got a second ID")
	}
	// The same upstream account for another user conflicts and changes nothing.
	_, err = repo.SaveConnectedAccount(ctx, acct("cac_x", "u2", "con_google", "g-1", 2*time.Hour))
	mustErrIs(t, err, store.ErrConflict)
	got, _ = repo.GetConnectedAccount(ctx, "ten_a", "cac_1")
	mustEqual(t, got, a1b)
	// The same subject on another connection is another account.
	_, err = repo.SaveConnectedAccount(ctx, acct("cac_2", "u2", "con_other", "g-1", 2*time.Hour))
	mustNoErr(t, err)

	// Upstream subjects have no length limit; a long one is still unique.
	long := strings.Repeat("s", 2000)
	l1, err := repo.SaveConnectedAccount(ctx, acct("cac_l1", "u1", "con_other", long, 2*time.Hour))
	mustNoErr(t, err)
	l2, err := repo.SaveConnectedAccount(ctx, acct("cac_l2", "u1", "con_other", long, 3*time.Hour))
	mustNoErr(t, err)
	if l2.ID != l1.ID || l1.Subject != long {
		t.Fatalf("long subject: %s %s %d", l1.ID, l2.ID, len(l1.Subject))
	}
	_, err = repo.SaveConnectedAccount(ctx, acct("cac_l3", "u2", "con_other", long, 4*time.Hour))
	mustErrIs(t, err, store.ErrConflict)
	_, err = repo.DeleteConnectedAccount(ctx, "ten_a", l1.ID)
	mustNoErr(t, err)

	// A missing subject is unique per user and connection.
	m1, err := repo.SaveConnectedAccount(ctx, acct("cac_m1", "u1", "con_other", "", 3*time.Hour))
	mustNoErr(t, err)
	m1b, err := repo.SaveConnectedAccount(ctx, acct("cac_m2", "u1", "con_other", "", 4*time.Hour))
	mustNoErr(t, err)
	if m1b.ID != m1.ID {
		t.Fatalf("a second missing-subject account for the same user: %s", m1b.ID)
	}
	_, err = repo.SaveConnectedAccount(ctx, acct("cac_m3", "u2", "con_other", "", 4*time.Hour))
	mustNoErr(t, err)

	// Newest first, by connection, with a cursor.
	list, err := repo.ListConnectedAccounts(ctx, "ten_a", store.ConnectedAccountFilter{UserID: "auth0|u1"})
	mustNoErr(t, err)
	if len(list) != 2 || list[0].ID != "cac_m1" || list[1].ID != "cac_1" {
		t.Fatalf("list %v", accountIDs(list))
	}
	list, err = repo.ListConnectedAccounts(ctx, "ten_a", store.ConnectedAccountFilter{UserID: "auth0|u1", ConnectionIDs: []string{"con_google"}})
	mustNoErr(t, err)
	if len(list) != 1 || list[0].ID != "cac_1" {
		t.Fatalf("by connection %v", accountIDs(list))
	}
	list, err = repo.ListConnectedAccounts(ctx, "ten_a", store.ConnectedAccountFilter{UserID: "auth0|u1", Limit: 1})
	mustNoErr(t, err)
	if len(list) != 1 || list[0].ID != "cac_m1" {
		t.Fatalf("limit %v", accountIDs(list))
	}
	list, err = repo.ListConnectedAccounts(ctx, "ten_a", store.ConnectedAccountFilter{UserID: "auth0|u1", After: &store.ConnectedAccountCursor{CreatedAt: list[0].CreatedAt, ID: list[0].ID}})
	mustNoErr(t, err)
	if len(list) != 1 || list[0].ID != "cac_1" {
		t.Fatalf("after cursor %v", accountIDs(list))
	}
	byConn, err := repo.ListConnectedAccountsByConnection(ctx, "ten_a", "con_other")
	mustNoErr(t, err)
	if len(byConn) != 3 {
		t.Fatalf("by connection %v", accountIDs(byConn))
	}

	// Token writes are compare-and-swap on Version: concurrent writers
	// holding the same version, exactly one wins.
	var wins int
	var mu sync.Mutex
	errs := parallel(8, func(i int) error {
		_, err := repo.UpdateConnectedAccountTokens(ctx, "ten_a", "cac_1", 2, []byte{byte('a' + i)}, store.ConnectedAccountActive, ts(5*time.Hour))
		if err == nil {
			mu.Lock()
			wins++
			mu.Unlock()
			return nil
		}
		if err == store.ErrConflict {
			return nil
		}
		return err
	})
	for _, e := range errs {
		mustNoErr(t, e)
	}
	if wins != 1 {
		t.Fatalf("%d concurrent token writes won", wins)
	}
	got, _ = repo.GetConnectedAccount(ctx, "ten_a", "cac_1")
	if got.Version != 3 || !got.UpdatedAt.Equal(ts(5*time.Hour)) {
		t.Fatalf("after CAS %+v", got)
	}
	got, err = repo.UpdateConnectedAccountTokens(ctx, "ten_a", "cac_1", 3, []byte("dead"), store.ConnectedAccountUnavailable, ts(6*time.Hour))
	mustNoErr(t, err)
	if got.Status != store.ConnectedAccountUnavailable || got.Version != 4 {
		t.Fatalf("unavailable %+v", got)
	}
	_, err = repo.UpdateConnectedAccountTokens(ctx, "ten_a", "cac_missing", 1, nil, store.ConnectedAccountActive, ts(0))
	mustErrIs(t, err, store.ErrNotFound)

	// Delete returns the account.
	del, err := repo.DeleteConnectedAccount(ctx, "ten_a", "cac_2")
	mustNoErr(t, err)
	if del.ID != "cac_2" {
		t.Fatalf("deleted %+v", del)
	}
	_, err = repo.DeleteConnectedAccount(ctx, "ten_a", "cac_2")
	mustErrIs(t, err, store.ErrNotFound)

	// Connect sessions: unique hashes and status transitions.
	sess := &store.ConnectSession{TenantID: "ten_a", SessionHash: "sh1", TicketHash: "th1", UserID: "auth0|u1", ClientID: "app", ConnectionID: "con_google",
		Revision: 3, Origin: "https://a.example.test", RedirectURI: "https://app.test/cb", AppState: "xyz", CodeChallenge: "chal",
		Scopes: []string{"calendar"}, AuthorizationParams: []byte(`{"prompt":"consent"}`), Status: store.ConnectPending, ExpiresAt: ts(10 * time.Minute), CreatedAt: ts(0)}
	mustNoErr(t, repo.CreateConnectSession(ctx, sess))
	dup := sess.Clone()
	dup.SessionHash = "sh2"
	mustErrIs(t, repo.CreateConnectSession(ctx, dup), store.ErrConflict)
	gs, err := repo.GetConnectSession(ctx, "ten_a", "sh1")
	mustNoErr(t, err)
	mustEqual(t, gs, sess)
	gs, err = repo.GetConnectSessionBy(ctx, "ten_a", "ticket", "th1")
	mustNoErr(t, err)
	mustEqual(t, gs, sess)
	started := sess.Clone()
	started.Status, started.StateHash, started.CookieHash, started.SealedProof = store.ConnectStarted, "st1", "ck1", []byte("proof")
	// Resolving the connection at start may pin its issuer, bumping the revision.
	started.Revision = sess.Revision + 1
	var advanced int
	errs = parallel(4, func(int) error {
		err := repo.AdvanceConnectSession(ctx, store.ConnectPending, started)
		if err == nil {
			mu.Lock()
			advanced++
			mu.Unlock()
			return nil
		}
		if err == store.ErrAlreadyUsed {
			return nil
		}
		return err
	})
	for _, e := range errs {
		mustNoErr(t, e)
	}
	if advanced != 1 {
		t.Fatalf("%d concurrent advances won", advanced)
	}
	gs, err = repo.GetConnectSessionBy(ctx, "ten_a", "state", "st1")
	mustNoErr(t, err)
	mustEqual(t, gs, started)
	returned := started.Clone()
	returned.Status, returned.CodeHash, returned.SealedResult = store.ConnectReturned, "code1", []byte("result")
	mustNoErr(t, repo.AdvanceConnectSession(ctx, store.ConnectStarted, returned))
	gs, err = repo.GetConnectSessionBy(ctx, "ten_a", "code", "code1")
	mustNoErr(t, err)
	mustEqual(t, gs, returned)
	mustErrIs(t, repo.AdvanceConnectSession(ctx, store.ConnectStarted, returned), store.ErrAlreadyUsed)
	_, err = repo.GetConnectSessionBy(ctx, "ten_b", "code", "code1")
	mustErrIs(t, err, store.ErrNotFound)
	expired := &store.ConnectSession{TenantID: "ten_b", SessionHash: "old", TicketHash: "oldt", UserID: "u", ClientID: "app", ConnectionID: "c", Status: store.ConnectPending, ExpiresAt: ts(-time.Minute), CreatedAt: ts(-time.Hour)}
	mustNoErr(t, repo.CreateConnectSession(ctx, expired))
	n, err := repo.DeleteExpiredConnectSessions(ctx, ts(0))
	mustNoErr(t, err)
	if n != 1 {
		t.Fatalf("swept %d sessions", n)
	}
	if _, err := repo.GetConnectSession(ctx, "ten_a", "sh1"); err != nil {
		t.Fatalf("unexpired session swept: %v", err)
	}

	// Deleting a user deletes their accounts and sessions.
	mustNoErr(t, s.Users().Delete(ctx, "ten_a", "auth0|u1"))
	list, err = repo.ListConnectedAccounts(ctx, "ten_a", store.ConnectedAccountFilter{UserID: "auth0|u1"})
	mustNoErr(t, err)
	if len(list) != 0 {
		t.Fatalf("user deletion kept %v", accountIDs(list))
	}
	_, err = repo.GetConnectSession(ctx, "ten_a", "sh1")
	mustErrIs(t, err, store.ErrNotFound)
	// Deleting a connection deletes its accounts (owned by users of other
	// connections).
	mustNoErr(t, s.Connections().Delete(ctx, "ten_a", "con_other"))
	byConn, err = repo.ListConnectedAccountsByConnection(ctx, "ten_a", "con_other")
	mustNoErr(t, err)
	if len(byConn) != 0 {
		t.Fatalf("connection deletion kept %v", accountIDs(byConn))
	}
	if _, err := repo.SaveConnectedAccount(ctx, acct("cac_t", "u3", "con_google", "g-3", 0)); err != nil {
		t.Fatal(err)
	}
	mustNoErr(t, s.Tenants().Delete(ctx, "ten_a"))
	_, err = repo.GetConnectedAccount(ctx, "ten_a", "cac_t")
	mustErrIs(t, err, store.ErrNotFound)
}

func accountIDs(list []*store.ConnectedAccount) []string {
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = a.ID
	}
	return out
}
