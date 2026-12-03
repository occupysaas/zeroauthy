package app

import (
	"context"
	"errors"
	"fmt"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/logout"
	"github.com/zeroauthy/zeroauthy/internal/logout/logouttest"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/events"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

func TestSweepRemovesExpiredRecords(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "t"}))
	must(st.AuthTransactions().Create(ctx, &store.AuthTransaction{TenantID: "t", ID: "old", ExpiresAt: now.Add(-time.Minute)}))
	must(st.AuthTransactions().Create(ctx, &store.AuthTransaction{TenantID: "t", ID: "new", ExpiresAt: now.Add(time.Minute)}))
	must(st.Sessions().Create(ctx, &store.LoginSession{TenantID: "t", ID: "old", TokenHash: "h1", ExpiresAt: now.Add(time.Hour), IdleExpiresAt: now.Add(-time.Second)}))
	must(st.Sessions().Create(ctx, &store.LoginSession{TenantID: "t", ID: "new", TokenHash: "h2", ExpiresAt: now.Add(time.Hour), IdleExpiresAt: now.Add(time.Hour)}))
	// Codes are kept for codeRetention after expiry so late replays are
	// still recognized.
	must(st.AuthCodes().Create(ctx, &store.AuthCode{TenantID: "t", CodeHash: "recent", ExpiresAt: now.Add(-time.Hour)}))
	must(st.AuthCodes().Create(ctx, &store.AuthCode{TenantID: "t", CodeHash: "ancient", ExpiresAt: now.Add(-codeRetention - time.Minute)}))
	must(st.RefreshTokens().Create(ctx, &store.RefreshToken{TenantID: "t", ID: "old", TokenHash: "r1", ExpiresAt: now.Add(-time.Second)}))
	must(st.RefreshTokens().Create(ctx, &store.RefreshToken{TenantID: "t", ID: "forever", TokenHash: "r2"}))
	must(st.PasswordResetTickets().Create(ctx, &store.PasswordResetTicket{TenantID: "t", ID: "old", TokenHash: "p1", ExpiresAt: now.Add(-time.Second)}))
	must(st.PasswordResetTickets().Create(ctx, &store.PasswordResetTicket{TenantID: "t", ID: "new", TokenHash: "p2", ExpiresAt: now.Add(time.Hour)}))
	must(st.EmailVerificationTickets().Create(ctx, &store.EmailVerificationTicket{TenantID: "t", ID: "old", TokenHash: "v1", ExpiresAt: now.Add(-time.Second)}))
	must(st.EmailVerificationTickets().Create(ctx, &store.EmailVerificationTicket{TenantID: "t", ID: "new", TokenHash: "v2", ExpiresAt: now.Add(time.Hour)}))
	must(st.PushedAuthRequests().Create(ctx, &store.PushedAuthRequest{TenantID: "t", IDHash: "old", ExpiresAt: now.Add(-time.Second)}))
	must(st.PushedAuthRequests().Create(ctx, &store.PushedAuthRequest{TenantID: "t", IDHash: "new", ExpiresAt: now.Add(30 * time.Second)}))
	// Device codes are kept for deviceCodeRetention after expiry so the
	// device's next poll gets expired_token.
	must(st.DeviceCodes().Create(ctx, &store.DeviceCode{TenantID: "t", DeviceCodeHash: "recent", UserCodeHash: "ur", ExpiresAt: now.Add(-time.Hour)}))
	must(st.DeviceCodes().Create(ctx, &store.DeviceCode{TenantID: "t", DeviceCodeHash: "ancient", UserCodeHash: "ua", ExpiresAt: now.Add(-25 * time.Hour)}))
	must(st.Jobs().Create(ctx, &store.Job{TenantID: "t", ID: "old", Type: store.JobUsersExport, Status: store.JobCompleted, ExpiresAt: now.Add(-time.Second)}))
	must(st.Jobs().Create(ctx, &store.Job{TenantID: "t", ID: "new", Type: store.JobUsersExport, Status: store.JobCompleted, ExpiresAt: now.Add(time.Hour)}))
	mustClaim, err := st.EmailNotifications().Claim(ctx, "t", "u", "blocked_account", "expired", now.Add(-time.Hour), now.Add(-time.Minute), 1)
	if err != nil || !mustClaim {
		t.Fatalf("claim=%v,%v", mustClaim, err)
	}
	mustClaim, err = st.EmailNotifications().Claim(ctx, "t", "u", "welcome", "permanent", now.Add(-time.Hour), time.Time{}, 1)
	if err != nil || !mustClaim {
		t.Fatalf("permanent claim=%v,%v", mustClaim, err)
	}

	n, err := sweep(ctx, st, now)
	if err != nil || n != 10 {
		t.Fatalf("sweep = %d, %v; want 10, nil", n, err)
	}
	if _, err := st.Jobs().Get(ctx, "t", "old"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expired job kept: %v", err)
	}
	if _, err := st.Jobs().Get(ctx, "t", "new"); err != nil {
		t.Errorf("live job removed: %v", err)
	}
	if _, err := st.AuthTransactions().Get(ctx, "t", "new"); err != nil {
		t.Errorf("live transaction removed: %v", err)
	}
	if _, err := st.Sessions().GetByTokenHash(ctx, "t", "h2"); err != nil {
		t.Errorf("live session removed: %v", err)
	}
	if _, err := st.AuthCodes().Consume(ctx, "t", "recent", now); err != nil {
		t.Errorf("recently expired code removed: %v", err)
	}
	if _, err := st.AuthCodes().Consume(ctx, "t", "ancient", now); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("ancient code kept: %v", err)
	}
	if _, err := st.EmailVerificationTickets().GetByTokenHash(ctx, "t", "v1"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expired verification ticket kept: %v", err)
	}
	if _, err := st.EmailVerificationTickets().GetByTokenHash(ctx, "t", "v2"); err != nil {
		t.Errorf("live verification ticket removed: %v", err)
	}
	if _, err := st.RefreshTokens().GetByTokenHash(ctx, "t", "r2"); err != nil {
		t.Errorf("non-expiring refresh token removed: %v", err)
	}
	if _, err := st.PasswordResetTickets().GetByTokenHash(ctx, "t", "p2"); err != nil {
		t.Errorf("live reset ticket removed: %v", err)
	}
	if _, err := st.PushedAuthRequests().Get(ctx, "t", "new"); err != nil {
		t.Errorf("live pushed request removed: %v", err)
	}
	if _, err := st.DeviceCodes().Get(ctx, "t", "recent"); err != nil {
		t.Errorf("recently expired device code removed: %v", err)
	}
	if _, err := st.DeviceCodes().Get(ctx, "t", "ancient"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("ancient device code kept: %v", err)
	}
	if _, err := st.PasswordResetTickets().GetByTokenHash(ctx, "t", "p1"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expired reset ticket kept: %v", err)
	}
	if ok, err := st.EmailNotifications().Claim(ctx, "t", "u", "blocked_account", "expired", now, now.Add(time.Hour), 1); err != nil || !ok {
		t.Errorf("expired claim kept: %v,%v", ok, err)
	}
	if ok, err := st.EmailNotifications().Claim(ctx, "t", "u", "welcome", "permanent", now, time.Time{}, 1); err != nil || ok {
		t.Errorf("permanent claim swept: %v,%v", ok, err)
	}
}

// Actions retention must run even when the separate Management job pool is off.
func TestSweepActionsJobs(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	clock := now.Add(-11 * 24 * time.Hour)
	st := memory.NewWithClock(func() time.Time { return clock })
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "t"}))
	must(st.Actions().CreateExecution(ctx, &store.Execution{TenantID: "t", ID: "old", Trigger: "post-user-registration", Status: "final", CreatedAt: clock}))
	must(st.Actions().EnqueueJob(ctx, &store.ActionJob{TenantID: "t", ID: "done", Trigger: "post-user-registration", NextAt: clock}))
	jobs, err := st.Actions().ClaimJobs(ctx, clock, time.Minute, 1)
	must(err)
	if len(jobs) != 1 {
		t.Fatal(jobs)
	}
	j := jobs[0]
	j.Status = "done"
	j.ExecutionIDs = []string{"old"}
	must(st.Actions().FinishJob(ctx, &j, j.LeaseUntil))
	must(st.Actions().EnqueueJob(ctx, &store.ActionJob{TenantID: "t", ID: "pending", Trigger: "post-user-registration", NextAt: clock}))
	count, err := sweep(ctx, st, now)
	if err != nil || count != 1 {
		t.Fatalf("Actions job sweep: %d %v", count, err)
	}
	if _, err := st.Actions().GetExecution(ctx, "t", "old"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("execution retained: %v", err)
	}
	jobs, err = st.Actions().ClaimJobs(ctx, now, time.Minute, 10)
	must(err)
	if len(jobs) != 1 || jobs[0].ID != "pending" {
		t.Fatalf("pending job removed: %v", jobs)
	}
}

// Review I1: expired MFA tokens, challenges, tickets and browser rows are
// purged by the general sweep; unexpired rows remain.
func TestSweepPurgesExpiredMFARecords(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "t"}))
	must(st.Users().Create(ctx, &store.User{TenantID: "t", UserID: "u"}))
	must(st.Clients().Create(ctx, &store.Client{TenantID: "t", ClientID: "c", Name: "c"}))
	for _, at := range []struct {
		id  string
		exp time.Time
	}{{"old", now.Add(-time.Second)}, {"new", now.Add(time.Hour)}} {
		must(st.MFA().CreateMFAToken(ctx, &store.MFAToken{TenantID: "t", Hash: at.id, ClientID: "c", UserID: "u", ExpiresAt: at.exp}))
		must(st.MFA().CreateChallenge(ctx, &store.MFAChallenge{TenantID: "t", ID: at.id, UserID: "u", Kind: "totp", ExpiresAt: at.exp}))
		must(st.MFA().CreateTicket(ctx, &store.EnrollmentTicket{TenantID: "t", Hash: at.id, UserID: "u", ExpiresAt: at.exp}))
		must(st.MFA().PutBrowser(ctx, &store.MFABrowser{TenantID: "t", Hash: at.id, UserID: "u", Kind: "device", ExpiresAt: at.exp}))
	}
	n, err := sweep(ctx, st, now)
	if err != nil || n != 4 {
		t.Fatalf("sweep = %d, %v; want 4, nil", n, err)
	}
	if _, err := st.MFA().GetBrowser(ctx, "t", "new", now); err != nil {
		t.Fatalf("unexpired browser purged: %v", err)
	}
	if _, err := st.MFA().PeekMFAToken(ctx, "t", "new", now); err != nil {
		t.Fatalf("unexpired MFA token purged: %v", err)
	}
	if _, err := st.MFA().GetBrowser(ctx, "t", "old", now.Add(-time.Hour)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired browser kept: %v", err)
	}
}

// Expired passwordless codes and links are purged by the general sweep in
// bounded batches; unexpired rows remain.
func TestSweepPurgesExpiredPhoneRecords(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "t"}))
	put := func(ident, kind, hash string, exp time.Time) {
		must(st.Phone().PutPasswordlessCode(ctx, &store.PasswordlessCode{TenantID: "t", ConnectionID: "c", Identifier: ident, Kind: kind, CodeHash: hash, ExpiresAt: exp}))
	}
	put("+14155550100", "code", "old-code", now.Add(-time.Second))
	put("a@example.test", "link", "old-link", now.Add(-time.Second))
	put("+14155550100", "link", "new-link", now.Add(time.Hour))
	n, err := sweep(ctx, st, now)
	if err != nil || n != 2 {
		t.Fatalf("sweep = %d, %v; want 2, nil", n, err)
	}
	if _, err := st.Phone().PeekPasswordlessLink(ctx, "t", "new-link", now); err != nil {
		t.Fatalf("unexpired link purged: %v", err)
	}
	if _, err := st.Phone().PeekPasswordlessLink(ctx, "t", "old-link", now.Add(-time.Hour)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired link kept: %v", err)
	}
	// A backlog beyond one sweep's bound drains over several sweeps.
	for i := range mfaPurgeBatch*mfaPurgeBatches + 1 {
		put(fmt.Sprintf("+1415556%05d", i), "code", "h", now.Add(-time.Second))
	}
	n, err = purgePhone(ctx, st, now)
	if err != nil || n != mfaPurgeBatch*mfaPurgeBatches {
		t.Fatalf("bounded purge = %d, %v", n, err)
	}
	n, err = purgePhone(ctx, st, now)
	if err != nil || n != 1 {
		t.Fatalf("remaining purge = %d, %v", n, err)
	}
}

func TestSweepPurgesWebAuthn(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	if err := st.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "t"}); err != nil {
		t.Fatal(err)
	}
	for scope, until := range map[string]time.Time{"old": now.Add(-time.Second), "new": now.Add(time.Hour)} {
		if err := st.WebAuthn().PutSnooze(ctx, &store.WebAuthnSnooze{TenantID: "t", UserID: "u", Kind: "passkey-progressive", ScopeKey: scope, Until: until}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := purgeWebAuthn(ctx, st, now)
	if err != nil || n != 1 {
		t.Fatalf("purge = %d, %v; want 1", n, err)
	}
	if _, err := st.WebAuthn().GetSnooze(ctx, "t", "u", "passkey-progressive", "new", now); err != nil {
		t.Fatalf("unexpired snooze purged: %v", err)
	}
}

func TestSweepPurgesJTIs(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	st := memory.NewWithClock(func() time.Time { return now.Add(-time.Hour) })
	for jti, exp := range map[string]time.Time{"old": now.Add(-time.Second), "new": now.Add(time.Hour)} {
		if err := st.ClientCredentials().UseJTI(ctx, "t", "c", jti, exp); err != nil {
			t.Fatal(err)
		}
	}
	n, err := purgeJTIs(ctx, st, now)
	if err != nil || n != 1 {
		t.Fatalf("purge = %d, %v; want 1", n, err)
	}
	if err := st.ClientCredentials().UseJTI(ctx, "t", "c", "new", now.Add(2*time.Hour)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("unexpired jti purged: %v", err)
	}
	if err := st.ClientCredentials().UseJTI(ctx, "t", "c", "old", now.Add(time.Hour)); err != nil {
		t.Fatalf("expired jti kept: %v", err)
	}
}

func TestSweepSkipsJTIsWithoutCapability(t *testing.T) {
	n, err := purgeJTIs(context.Background(), noCredentialsStore{memory.New()}, time.Now())
	if err != nil || n != 0 {
		t.Fatalf("purge = %d, %v; want 0, nil", n, err)
	}
}

type noCredentialsStore struct{ store.Store }

func (noCredentialsStore) ClientCredentials() store.ClientCredentials {
	return store.UnimplementedClientCredentials{}
}

func TestPurgeAbandonedPending(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	st := memory.New()
	if err := st.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "t"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Users().Create(ctx, &store.User{TenantID: "t", UserID: "u"}); err != nil {
		t.Fatal(err)
	}
	for i := range mfaPurgeBatch + 1 {
		a := &store.Authenticator{TenantID: "t", UserID: "u", ID: fmt.Sprintf("pending-%d", i), Type: "totp", CreatedAt: now.Add(-25 * time.Hour)}
		if err := st.MFA().CreateAuthenticator(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	n, err := sweep(ctx, st, now)
	if err != nil || n != mfaPurgeBatch+1 {
		t.Fatalf("sweep removed %d pending authenticators: %v", n, err)
	}
	methods, err := st.MFA().ListAuthenticators(ctx, "t", "u")
	if err != nil || len(methods) != 0 {
		t.Fatalf("%d pending authenticators remain: %v", len(methods), err)
	}
}

func TestSweepRefreshII(t *testing.T) {
	st := memory.New()
	ctx := context.Background()
	now := time.Now().UTC()
	if err := st.DPoP().UseProof(ctx, "t", "origin", "key", "id", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.TokenQuotas().Consume(ctx, "t", []store.QuotaSubject{{Kind: "client", ID: "c", Quota: store.TokenQuota{PerHour: 4}}}, now); err != nil {
		t.Fatal(err)
	}
	n, err := sweep(ctx, st, now.Add(2*time.Hour))
	if n != 2 || err != nil {
		t.Fatalf("removed %d, error %v", n, err)
	}
}

func TestSweepSessionLogout(t *testing.T) {
	st := memory.New()
	defer st.Close()
	ctx := t.Context()
	at := time.Now().UTC()
	if err := st.Tenants().Create(ctx, &store.Tenant{ID: "expiry", Name: "expiry", CanonicalHost: "tenant.example", Domains: []string{"tenant.example"}}); err != nil {
		t.Fatal(err)
	}
	wrapper, _ := keys.NewLocalWrapper([]byte(secrets.RandomString(32)))
	service := &logout.Service{Store: st, Wrapper: wrapper, Now: func() time.Time { return at }}
	if err := st.Clients().Create(ctx, &store.Client{TenantID: "expiry", ClientID: "rp", OIDCLogout: &store.OIDCLogout{BackchannelURLs: []string{"https://rp.example/logout"}, InitiatorsMode: "all"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.Sessions().Create(ctx, &store.LoginSession{TenantID: "expiry", ID: "expired", TokenHash: "expired", UserID: "u", ClientIDs: []string{"rp"}, ExpiresAt: at, IdleExpiresAt: at}); err != nil {
		t.Fatal(err)
	}
	if n, err := sweep(ctx, st, at, service); err != nil || n != 1 {
		t.Fatalf("expiry sweep count=%d err=%v", n, err)
	}
	jobs, err := st.Actions().ClaimJobs(ctx, at, time.Minute, 10)
	if err != nil {
		t.Fatal(err)
	}
	logouttest.RequireInitiator(t, wrapper, jobs, 1, logout.SessionExpired)
}

func TestSweepGlobalRevocationReplayState(t *testing.T) {
	st := memory.New()
	defer st.Close()
	now := time.Now().UTC()
	if err := st.UseGlobalRevocationJTI(t.Context(), "t", "conn", "one", now.Add(time.Minute), now); err != nil {
		t.Fatal(err)
	}
	if _, err := sweep(t.Context(), st, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := st.UseGlobalRevocationJTI(t.Context(), "t", "conn", "one", now.Add(time.Minute), now); err != nil {
		t.Fatal("expired replay state was not purged", err)
	}
}

func TestSessionExpiryDrainsMultipleBatches(t *testing.T) {
	st := memory.New()
	defer st.Close()
	now := time.Now().UTC()
	if err := st.Tenants().Create(t.Context(), &store.Tenant{ID: "t", Name: "t", CanonicalHost: "tenant.example", Domains: []string{"tenant.example"}}); err != nil {
		t.Fatal(err)
	}
	wrapper, err := keys.NewLocalWrapper([]byte(secrets.RandomString(32)))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 205 {
		id := fmt.Sprint(i)
		if err := st.Sessions().Create(t.Context(), &store.LoginSession{TenantID: "t", ID: id, UserID: "u", TokenHash: id, ExpiresAt: now, IdleExpiresAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	svc := &logout.Service{Store: st, Wrapper: wrapper, Now: func() time.Time { return now }}
	if n, err := sweep(t.Context(), st, now, svc); err != nil || n != 205 {
		t.Fatalf("expiry backlog not drained: n=%d err=%v", n, err)
	}
}

func TestSweepSAMLReplayState(t *testing.T) {
	st := memory.New()
	defer st.Close()
	now := time.Now().UTC()
	if err := st.UseSAMLAssertion(t.Context(), "t", "conn", "_a", now.Add(time.Minute), now); err != nil {
		t.Fatal(err)
	}
	if _, err := sweep(t.Context(), st, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// The sweep already purged the expired entry: nothing is left to purge.
	if n, err := st.PurgeSAMLAssertions(t.Context(), now.Add(time.Hour), 10); err != nil || n != 0 {
		t.Fatalf("expired SAML replay state was not purged: %d left (%v)", n, err)
	}
}

// CIBA requests are removed 24 hours after they expire (Plan 41c): the
// pending limit counts them until then.
func TestSweepCIBARequests(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	repo := store.CIBAStore(st)
	for id, exp := range map[string]time.Time{"gone": now.Add(-25 * time.Hour), "counted": now.Add(-23 * time.Hour), "live": now.Add(time.Hour)} {
		if err := repo.CreateCIBARequest(ctx, &store.CIBARequest{TenantID: "t", IDHash: id, TicketHash: "t" + id, ClientID: "c", Status: store.CIBAPending, ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sweep(ctx, st, now); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"gone": false, "counted": true, "live": true} {
		_, err := repo.GetCIBARequest(ctx, "t", id)
		if (err == nil) != want {
			t.Errorf("%s kept = %v, want %v", id, err == nil, want)
		}
	}
}

// TestSweepFlowExecutions: executions are retained 7 days (LR38b-6).
func TestSweepFlowExecutions(t *testing.T) {
	st := memory.New()
	ctx := context.Background()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	repo, err := store.FormsFlows(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	for id, age := range map[string]time.Duration{"afe_old": 8 * 24 * time.Hour, "afe_new": 6 * 24 * time.Hour} {
		if err := repo.CreateFlowExecution(ctx, &store.FlowExecution{TenantID: "t", ID: id, FlowID: "af_1", TraceID: "x", Status: "success", CreatedAt: now.Add(-age), UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sweep(ctx, st, now); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GetFlowExecution(ctx, "t", "af_1", "afe_old"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("old execution: %v", err)
	}
	if _, err := repo.GetFlowExecution(ctx, "t", "af_1", "afe_new"); err != nil {
		t.Fatalf("recent execution: %v", err)
	}
}

// TestSweepOrphanTokens (Plan 45c item 5): sealed upstream tokens without
// an identity are removed in batches, through the events wrapper; owned
// ones stay.
func TestSweepOrphanTokens(t *testing.T) {
	ctx := context.Background()
	st := events.Wrap(memory.New(), events.Config{})
	if err := st.Tenants().Create(ctx, &store.Tenant{ID: "ten_a", Name: "a", Domains: []string{"a.example.test"}, CanonicalHost: "a.example.test"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Users().Create(ctx, &store.User{TenantID: "ten_a", UserID: "auth0|u", Email: "u@x.test"}); err != nil {
		t.Fatal(err)
	}
	owned := store.FederatedIdentityKey{TenantID: "ten_a", ConnectionID: "con", Subject: "owned"}
	if err := st.Federation().PutIdentity(ctx, owned, "auth0|u"); err != nil {
		t.Fatal(err)
	}
	keys := []store.FederatedIdentityKey{owned}
	for i := range orphanBatch + 3 {
		keys = append(keys, store.FederatedIdentityKey{TenantID: "ten_a", ConnectionID: "con", Subject: fmt.Sprintf("gone-%d", i)})
	}
	for _, k := range keys {
		if err := st.Federation().PutTokens(ctx, k, []byte("sealed")); err != nil {
			t.Fatal(err)
		}
	}
	n, err := purgeOrphanTokens(ctx, st, time.Now())
	if err != nil || n != orphanBatch+3 {
		t.Fatalf("purge = %d, %v; want %d", n, err, orphanBatch+3)
	}
	if _, err := st.Federation().GetTokens(ctx, owned); err != nil {
		t.Fatalf("owned token removed: %v", err)
	}
}

func TestSweepConnectionIcon(t *testing.T) {
	st := memory.New()
	now := time.Now().UTC()
	tn := &store.Tenant{ID: "icons", Name: "icons", CanonicalHost: "icons.example"}
	if err := st.Tenants().Create(t.Context(), tn); err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("%064x", 1)
	if err := st.ConnectionIcons().Put(t.Context(), &store.ConnectionIcon{TenantID: tn.ID, ID: id, ContentType: "image/png", Data: []byte{1}, CreatedAt: now.Add(-25 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	n, err := sweep(t.Context(), st, now)
	if err != nil || n != 1 {
		t.Fatalf("sweep=%d %v", n, err)
	}
	if _, err := st.ConnectionIcons().Get(t.Context(), tn.ID, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("icon retained: %v", err)
	}
}
