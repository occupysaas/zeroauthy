package storetest

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// MFA runs the storage contract against a fresh driver for each case.
func MFA(t *testing.T, factory Factory) {
	ctx := context.Background()
	now := ts(0)
	setup := func(t *testing.T) store.Store {
		s := open(t, factory)
		for _, tid := range []string{"a", "b"} {
			tenant := newTenant(tid)
			tenant.ID = tid
			mustNoErr(t, s.Tenants().Create(ctx, tenant))
			mustNoErr(t, s.Users().Create(ctx, &store.User{TenantID: tid, UserID: "u"}))
		}
		mustNoErr(t, s.Users().Create(ctx, &store.User{TenantID: "a", UserID: "auth0|u1"}))
		mustNoErr(t, s.Clients().Create(ctx, newClient("a", "c")))
		return s
	}
	t.Run("KnownDevicesClear", func(t *testing.T) {
		s := setup(t)
		for _, b := range []*store.MFABrowser{{TenantID: "a", Hash: "target", UserID: "u", Kind: "device", Connection: "db"}, {TenantID: "a", Hash: "legacy", UserID: "u", Kind: "device"}, {TenantID: "a", Hash: "other", UserID: "u", Kind: "device", Connection: "social"}, {TenantID: "a", Hash: "remember", UserID: "u", Kind: "remember", Connection: "db"}, {TenantID: "b", Hash: "target", UserID: "u", Kind: "device", Connection: "db"}} {
			b.ExpiresAt = now.Add(time.Hour)
			mustNoErr(t, s.MFA().PutBrowser(ctx, b))
		}
		err := s.WithTx(ctx, func(tx store.Store) error {
			if err := tx.MFA().ClearKnownDevices(ctx, "a", "u", "db"); err != nil {
				return err
			}
			return store.ErrInvalid
		})
		mustErrIs(t, err, store.ErrInvalid)
		b, err := s.MFA().GetBrowser(ctx, "a", "target", now)
		mustNoErr(t, err)
		mustEqual(t, b.Connection, "db")
		mustNoErr(t, s.MFA().ClearKnownDevices(ctx, "a", "u", "db"))
		for _, hash := range []string{"target", "legacy"} {
			_, err := s.MFA().GetBrowser(ctx, "a", hash, now)
			mustErrIs(t, err, store.ErrNotFound)
		}
		for _, hash := range []string{"other", "remember"} {
			_, err := s.MFA().GetBrowser(ctx, "a", hash, now)
			mustNoErr(t, err)
		}
		_, err = s.MFA().GetBrowser(ctx, "b", "target", now)
		mustNoErr(t, err)
	})
	t.Run("MFAPhoneMethod", func(t *testing.T) {
		s := setup(t)
		a := &store.Authenticator{TenantID: "a", UserID: "u", ID: "phone", Type: "phone", Preferred: true, LastStep: 17, SignCount: 8, PublicData: []byte(`{"transports":["usb"]}`)}
		field := reflect.ValueOf(a).Elem().FieldByName("PhoneMethod")
		if !field.IsValid() {
			t.Fatal("missing independently stored phone method")
		}
		field.SetString("sms")
		mustNoErr(t, s.MFA().CreateAuthenticator(ctx, a))
		got, e := s.MFA().GetAuthenticator(ctx, "a", "u", "phone")
		mustNoErr(t, e)
		if string(got.PublicData) != string(a.PublicData) {
			t.Fatal("public metadata lost")
		}
		got.PublicData[0] = 'x'
		check, e := s.MFA().GetAuthenticator(ctx, "a", "u", "phone")
		mustNoErr(t, e)
		if string(check.PublicData) != string(a.PublicData) {
			t.Fatal("metadata clone leaked")
		}
		if reflect.ValueOf(got).Elem().FieldByName("PhoneMethod").String() != "sms" {
			t.Fatal("phone method lost")
		}
		reflect.ValueOf(got).Elem().FieldByName("PhoneMethod").SetString("voice")
		got.LastStep = 999
		got.SignCount = 999
		mustNoErr(t, s.MFA().UpdateAuthenticator(ctx, got))
		got, e = s.MFA().GetAuthenticator(ctx, "a", "u", "phone")
		mustNoErr(t, e)
		if reflect.ValueOf(got).Elem().FieldByName("PhoneMethod").String() != "voice" || got.LastStep != 17 || got.SignCount != 8 || !got.Preferred || string(got.PublicData) != string(a.PublicData) {
			t.Fatal("metadata update changed replay/preference state")
		}
	})
	t.Run("MFARejectCrossTenantReferences", func(t *testing.T) {
		s := setup(t)
		mustNoErr(t, s.Users().Create(ctx, &store.User{TenantID: "b", UserID: "other"}))
		mustNoErr(t, s.Clients().Create(ctx, newClient("b", "other-client")))
		mustNoErr(t, s.MFA().CreateAuthenticator(ctx, &store.Authenticator{TenantID: "b", UserID: "other", ID: "other-factor"}))
		mustErrIs(t, s.MFA().CreateAuthenticator(ctx, &store.Authenticator{TenantID: "a", UserID: "other", ID: "x"}), store.ErrNotFound)
		mustErrIs(t, s.MFA().CreateMFAToken(ctx, &store.MFAToken{TenantID: "a", UserID: "other", ClientID: "c", Hash: "x"}), store.ErrNotFound)
		mustErrIs(t, s.MFA().CreateMFAToken(ctx, &store.MFAToken{TenantID: "a", UserID: "u", ClientID: "other-client", Hash: "x"}), store.ErrNotFound)
		mustErrIs(t, s.MFA().CreateChallenge(ctx, &store.MFAChallenge{TenantID: "a", UserID: "other", ID: "x"}), store.ErrNotFound)
		mustErrIs(t, s.MFA().CreateChallenge(ctx, &store.MFAChallenge{TenantID: "a", UserID: "u", AuthenticatorID: "other-factor", ID: "x"}), store.ErrNotFound)
		mustErrIs(t, s.MFA().CreateTicket(ctx, &store.EnrollmentTicket{TenantID: "a", UserID: "other", Hash: "x"}), store.ErrNotFound)
		mustErrIs(t, s.MFA().PutBrowser(ctx, &store.MFABrowser{TenantID: "a", UserID: "other", Hash: "x"}), store.ErrNotFound)
	})
	t.Run("MFAGuardianDefaults", func(t *testing.T) {
		s := setup(t)
		g, e := s.MFA().GetGuardian(ctx, "a")
		mustNoErr(t, e)
		if !reflect.DeepEqual(g.Factors, map[string]bool{"push-notification": false, "sms": false, "email": false, "duo": false, "otp": false, "webauthn-roaming": false, "webauthn-platform": false, "recovery-code": false}) || g.Policies == nil || len(g.Policies) != 0 {
			t.Fatalf("defaults: %+v", g)
		}
		for k, v := range g.Factors {
			if v {
				t.Errorf("%s enabled", k)
			}
		}
	})
	t.Run("MFAGuardianMissingTenant", func(t *testing.T) {
		s := setup(t)
		_, err := s.MFA().GetGuardian(ctx, "missing")
		mustErrIs(t, err, store.ErrNotFound)
		mustErrIs(t, s.MFA().PutGuardian(ctx, &store.GuardianSettings{TenantID: "missing"}, 0), store.ErrNotFound)
		mustNoErr(t, s.Tenants().Delete(ctx, "a"))
		_, err = s.MFA().GetGuardian(ctx, "a")
		mustErrIs(t, err, store.ErrNotFound)
		mustErrIs(t, s.MFA().PutGuardian(ctx, &store.GuardianSettings{TenantID: "a"}, 0), store.ErrNotFound)
	})
	t.Run("MFARecoveryUnique", func(t *testing.T) {
		s := setup(t)
		a := &store.Authenticator{TenantID: "a", UserID: "u", ID: "first", Type: "recovery-code", CodeHash: "old"}
		mustNoErr(t, s.MFA().CreateAuthenticator(ctx, a))
		a.ID = "second"
		a.Confirmed = true
		mustErrIs(t, s.MFA().CreateAuthenticator(ctx, a), store.ErrConflict)
		a.TenantID = "b"
		mustNoErr(t, s.MFA().CreateAuthenticator(ctx, a))
		mustNoErr(t, s.MFA().ReplaceRecoveryCode(ctx, "a", "u", "old", "new", now))
		mustErrIs(t, s.MFA().ReplaceRecoveryCode(ctx, "a", "u", "old", "again", now), store.ErrPrecondition)
		mustErrIs(t, s.MFA().ReplaceRecoveryCode(ctx, "a", "u", "new", "", now), store.ErrInvalid)
	})
	t.Run("MFARecoveryInitializeRace", func(t *testing.T) {
		s := setup(t)
		mustErrIs(t, s.MFA().ReplaceRecoveryCode(ctx, "a", "missing", "", "new", now), store.ErrNotFound)
		mustErrIs(t, s.MFA().ReplaceRecoveryCode(ctx, "a", "u", "old", "new", now), store.ErrPrecondition)
		mustErrIs(t, s.MFA().ReplaceRecoveryCode(ctx, "a", "u", "", "", now), store.ErrInvalid)
		hashes := []string{"first", "second"}
		errs := parallel(2, func(i int) error { return s.MFA().ReplaceRecoveryCode(ctx, "a", "u", "", hashes[i], now) })
		oneSuccess(t, errs)
		list, err := s.MFA().ListAuthenticators(ctx, "a", "u")
		mustNoErr(t, err)
		if len(list) != 1 {
			t.Fatalf("authenticators=%+v", list)
		}
		a := list[0]
		if a.Type != "recovery-code" || !a.Confirmed || !a.CreatedAt.Equal(now) || !regexp.MustCompile(`^recovery-code\|dev_[A-Za-z0-9]{20}$`).MatchString(a.ID) || (a.CodeHash != "first" && a.CodeHash != "second") {
			t.Fatalf("initial record=%+v", a)
		}
	})
	t.Run("MFAGuardianVersionConflict", func(t *testing.T) {
		s := setup(t)
		g, e := s.MFA().GetGuardian(ctx, "a")
		mustNoErr(t, e)
		g.Factors["otp"] = true
		mustNoErr(t, s.MFA().PutGuardian(ctx, g, 0))
		mustErrIs(t, s.MFA().PutGuardian(ctx, g, 0), store.ErrConflict)
		g.Factors["otp"] = false
		got, e := s.MFA().GetGuardian(ctx, "a")
		mustNoErr(t, e)
		if !got.Factors["otp"] || got.Version != 1 {
			t.Fatal(got)
		}
	})
	t.Run("MFAAuthenticatorCRUDTenantIsolation", func(t *testing.T) {
		s := setup(t)
		a := &store.Authenticator{TenantID: "a", UserID: "u", ID: "id", Type: "totp", SealedSecret: []byte("secret")}
		mustNoErr(t, s.MFA().CreateAuthenticator(ctx, a))
		a.SealedSecret[0] = 'x'
		g, e := s.MFA().GetAuthenticator(ctx, "a", "u", "id")
		mustNoErr(t, e)
		if string(g.SealedSecret) != "secret" {
			t.Fatal(g)
		}
		_, e = s.MFA().GetAuthenticator(ctx, "b", "u", "id")
		mustErrIs(t, e, store.ErrNotFound)
		_, e = s.MFA().GetAuthenticator(ctx, "a", "other", "id")
		mustErrIs(t, e, store.ErrNotFound)
		g.Name = "name"
		mustNoErr(t, s.MFA().UpdateAuthenticator(ctx, g))
		list, e := s.MFA().ListAuthenticators(ctx, "a", "u")
		mustNoErr(t, e)
		if len(list) != 1 || list[0].Name != "name" {
			t.Fatal(list)
		}
		mustNoErr(t, s.MFA().DeleteAuthenticator(ctx, "a", "u", "id"))
		_, e = s.MFA().GetAuthenticator(ctx, "a", "u", "id")
		mustErrIs(t, e, store.ErrNotFound)
	})
	t.Run("MFAAuthenticatorByEnrollmentID", func(t *testing.T) {
		s := setup(t)
		mustNoErr(t, s.MFA().CreateAuthenticator(ctx, &store.Authenticator{TenantID: "a", UserID: "auth0|u1", ID: "email|dev_shared", Type: "email", Email: "u1@example.test", Confirmed: true}))
		mustNoErr(t, s.MFA().CreateAuthenticator(ctx, &store.Authenticator{TenantID: "b", UserID: "u", ID: "totp|dev_shared", Type: "totp"}))
		mustNoErr(t, s.MFA().CreateAuthenticator(ctx, &store.Authenticator{TenantID: "a", UserID: "u", ID: "totp|dev_other", Type: "totp"}))
		got, e := s.MFA().GetAuthenticatorByEnrollmentID(ctx, "a", "dev_shared")
		mustNoErr(t, e)
		if got.TenantID != "a" || got.UserID != "auth0|u1" || got.ID != "email|dev_shared" || got.Email != "u1@example.test" || !got.Confirmed {
			t.Fatal(got)
		}
		got, e = s.MFA().GetAuthenticatorByEnrollmentID(ctx, "b", "dev_shared")
		mustNoErr(t, e)
		if got.TenantID != "b" || got.ID != "totp|dev_shared" {
			t.Fatal(got)
		}
		for _, id := range []string{"dev_missing", "", "totp|dev_other", "other"} {
			_, e = s.MFA().GetAuthenticatorByEnrollmentID(ctx, "a", id)
			mustErrIs(t, e, store.ErrNotFound)
		}
		mustNoErr(t, s.MFA().DeleteAuthenticator(ctx, "a", "auth0|u1", "email|dev_shared"))
		_, e = s.MFA().GetAuthenticatorByEnrollmentID(ctx, "a", "dev_shared")
		mustErrIs(t, e, store.ErrNotFound)
	})
	t.Run("MFAWebAuthnCredentialUnique", func(t *testing.T) {
		s := setup(t)
		a := &store.Authenticator{TenantID: "a", UserID: "u", ID: "1", CredentialID: []byte("cred")}
		mustNoErr(t, s.MFA().CreateAuthenticator(ctx, a))
		a.ID = "2"
		mustErrIs(t, s.MFA().CreateAuthenticator(ctx, a), store.ErrConflict)
		a.TenantID = "b"
		mustNoErr(t, s.MFA().CreateAuthenticator(ctx, a))
	})
	t.Run("MFATOTPStepReplay", func(t *testing.T) {
		s := setup(t)
		mustNoErr(t, s.MFA().CreateAuthenticator(ctx, &store.Authenticator{TenantID: "a", UserID: "u", ID: "id", Type: "totp"}))
		errs := parallel(2, func(int) error { return s.MFA().AcceptTOTPStep(ctx, "a", "u", "id", 10, now) })
		oneSuccess(t, errs)
	})
	t.Run("MFARecoveryReplaceRace", func(t *testing.T) {
		s := setup(t)
		mustNoErr(t, s.MFA().CreateAuthenticator(ctx, &store.Authenticator{TenantID: "a", UserID: "u", ID: "id", Type: "recovery-code", CodeHash: "old"}))
		errs := parallel(2, func(int) error { return s.MFA().ReplaceRecoveryCode(ctx, "a", "u", "old", "new", now) })
		oneSuccess(t, errs)
	})
	t.Run("MFASignCountMonotonic", func(t *testing.T) {
		s := setup(t)
		mustNoErr(t, s.MFA().CreateAuthenticator(ctx, &store.Authenticator{TenantID: "a", UserID: "u", ID: "id"}))
		mustNoErr(t, s.MFA().AcceptSignCount(ctx, "a", "u", "id", 0, now))
		mustNoErr(t, s.MFA().AcceptSignCount(ctx, "a", "u", "id", 3, now))
		mustErrIs(t, s.MFA().AcceptSignCount(ctx, "a", "u", "id", 3, now), store.ErrPrecondition)
	})
	t.Run("MFATokenClientDeletion", func(t *testing.T) {
		s := setup(t)
		mustNoErr(t, s.Clients().Create(ctx, newClient("a", "other")))
		mustNoErr(t, s.Clients().Create(ctx, newClient("b", "c")))
		for _, v := range []*store.MFAToken{
			{TenantID: "a", UserID: "u", ClientID: "c", Hash: "bound", ExpiresAt: now.Add(time.Hour)},
			{TenantID: "a", UserID: "u", ClientID: "other", Hash: "other", ExpiresAt: now.Add(time.Hour)},
			{TenantID: "a", UserID: "u", Hash: "unbound", ExpiresAt: now.Add(time.Hour)},
			{TenantID: "b", UserID: "u", ClientID: "c", Hash: "other-tenant", ExpiresAt: now.Add(time.Hour)},
		} {
			mustNoErr(t, s.MFA().CreateMFAToken(ctx, v))
		}
		mustNoErr(t, s.Clients().Delete(ctx, "a", "c"))
		mustNoErr(t, s.Clients().Create(ctx, newClient("a", "c")))
		_, err := s.MFA().PeekMFAToken(ctx, "a", "bound", now)
		mustErrIs(t, err, store.ErrNotFound)
		_, err = s.MFA().ConsumeMFAToken(ctx, "a", "bound", "c", now)
		mustErrIs(t, err, store.ErrNotFound)
		_, err = s.MFA().PeekMFAToken(ctx, "a", "other", now)
		mustNoErr(t, err)
		_, err = s.MFA().PeekMFAToken(ctx, "a", "unbound", now)
		mustNoErr(t, err)
		_, err = s.MFA().PeekMFAToken(ctx, "b", "other-tenant", now)
		mustNoErr(t, err)
	})
	t.Run("MFATokenConsumeOnce", func(t *testing.T) {
		s := setup(t)
		v := &store.MFAToken{TenantID: "a", Hash: "h", ClientID: "c", UserID: "u", ExpiresAt: now.Add(time.Minute)}
		mustNoErr(t, s.MFA().CreateMFAToken(ctx, v))
		_, e := s.MFA().ConsumeMFAToken(ctx, "a", "h", "other", now)
		mustErrIs(t, e, store.ErrNotFound)
		_, e = s.MFA().ConsumeMFAToken(ctx, "a", "h", "c", now)
		mustNoErr(t, e)
		_, e = s.MFA().ConsumeMFAToken(ctx, "a", "h", "c", now)
		mustErrIs(t, e, store.ErrNotFound)
		v.Hash = "expired"
		v.ExpiresAt = now
		mustNoErr(t, s.MFA().CreateMFAToken(ctx, v))
		_, e = s.MFA().ConsumeMFAToken(ctx, "a", "expired", "c", now)
		mustErrIs(t, e, store.ErrNotFound)
	})
	t.Run("MFAChallengeAttemptsAndExpiry", func(t *testing.T) {
		s := setup(t)
		v := &store.MFAChallenge{TenantID: "a", ID: "id", UserID: "u", ExpiresAt: now.Add(time.Minute)}
		mustNoErr(t, s.MFA().CreateChallenge(ctx, v))
		n, e := s.MFA().FailChallenge(ctx, "a", "id")
		mustNoErr(t, e)
		if n != 1 {
			t.Fatal(n)
		}
		_, e = s.MFA().GetChallenge(ctx, "a", "id", v.ExpiresAt)
		mustErrIs(t, e, store.ErrNotFound)
		mustErrIs(t, s.MFA().ConsumeChallenge(ctx, "a", "id", v.ExpiresAt), store.ErrPrecondition)
		mustNoErr(t, s.MFA().ConsumeChallenge(ctx, "a", "id", now))
		mustErrIs(t, s.MFA().ConsumeChallenge(ctx, "a", "id", now), store.ErrPrecondition)
	})
	t.Run("MFAChallengeAttemptBudget", func(t *testing.T) {
		for _, kind := range []string{"email", "oob"} {
			t.Run(kind, func(t *testing.T) {
				s := setup(t)
				mustNoErr(t, s.MFA().CreateChallenge(ctx, &store.MFAChallenge{TenantID: "a", ID: "id", UserID: "u", Kind: kind, ExpiresAt: now.Add(time.Minute)}))
				for want := 1; want <= 5; want++ {
					n, err := s.MFA().FailChallenge(ctx, "a", "id")
					mustNoErr(t, err)
					mustEqual(t, n, want)
				}
				_, err := s.MFA().FailChallenge(ctx, "a", "id")
				mustErrIs(t, err, store.ErrPrecondition)
				mustErrIs(t, s.MFA().ConsumeChallenge(ctx, "a", "id", now), store.ErrPrecondition)
				got, err := s.MFA().GetChallenge(ctx, "a", "id", now)
				mustNoErr(t, err)
				mustEqual(t, got.Attempts, 5)
			})
		}
	})
	t.Run("MFAChallengeConsumedRejectsFailure", func(t *testing.T) {
		s := setup(t)
		mustNoErr(t, s.MFA().CreateChallenge(ctx, &store.MFAChallenge{TenantID: "a", ID: "id", UserID: "u", Kind: "email", ExpiresAt: now.Add(time.Minute)}))
		mustNoErr(t, s.MFA().ConsumeChallenge(ctx, "a", "id", now))
		_, err := s.MFA().FailChallenge(ctx, "a", "id")
		mustErrIs(t, err, store.ErrNotFound)
		_, err = s.MFA().GetChallenge(ctx, "a", "id", now)
		mustErrIs(t, err, store.ErrNotFound)
	})
	t.Run("MFAChallengeExhaustedRejectsConsumption", func(t *testing.T) {
		for _, kind := range []string{"email", "oob"} {
			t.Run(kind, func(t *testing.T) {
				s := setup(t)
				mustNoErr(t, s.MFA().CreateChallenge(ctx, &store.MFAChallenge{TenantID: "a", ID: "id", UserID: "u", Kind: kind, Attempts: 5, ExpiresAt: now.Add(time.Minute)}))
				mustErrIs(t, s.MFA().ConsumeChallenge(ctx, "a", "id", now), store.ErrPrecondition)
				got, err := s.MFA().GetChallenge(ctx, "a", "id", now)
				mustNoErr(t, err)
				mustEqual(t, got.Attempts, 5)
			})
		}
	})
	t.Run("MFAChallengeNonCodeConsumption", func(t *testing.T) {
		s := setup(t)
		mustNoErr(t, s.MFA().CreateChallenge(ctx, &store.MFAChallenge{TenantID: "a", ID: "id", UserID: "u", Kind: "webauthn", Attempts: 5, ExpiresAt: now.Add(time.Minute)}))
		mustNoErr(t, s.MFA().ConsumeChallenge(ctx, "a", "id", now))
	})
	t.Run("MFAChallengeAttemptBoundaryConcurrent", func(t *testing.T) {
		for _, kind := range []string{"email", "oob"} {
			t.Run(kind, func(t *testing.T) {
				s := setup(t)
				for trial := range 12 {
					id := fmt.Sprintf("boundary-%d", trial)
					mustNoErr(t, s.MFA().CreateChallenge(ctx, &store.MFAChallenge{TenantID: "a", ID: id, UserID: "u", Kind: kind, Attempts: 4, ExpiresAt: now.Add(time.Minute)}))
					var attempts int
					errs := parallel(2, func(i int) error {
						if i == 0 {
							return s.MFA().ConsumeChallenge(ctx, "a", id, now)
						}
						var err error
						attempts, err = s.MFA().FailChallenge(ctx, "a", id)
						return err
					})
					if errs[0] == nil {
						mustErrIs(t, errs[1], store.ErrNotFound)
						_, err := s.MFA().GetChallenge(ctx, "a", id, now)
						mustErrIs(t, err, store.ErrNotFound)
					} else {
						mustErrIs(t, errs[0], store.ErrPrecondition)
						mustNoErr(t, errs[1])
						mustEqual(t, attempts, 5)
						// Once failure wins the last attempt, neither a correct nor
						// another incorrect proof may change the exhausted record.
						errs = parallel(2, func(i int) error {
							if i == 0 {
								return s.MFA().ConsumeChallenge(ctx, "a", id, now)
							}
							_, err := s.MFA().FailChallenge(ctx, "a", id)
							return err
						})
						for _, err := range errs {
							mustErrIs(t, err, store.ErrPrecondition)
						}
						got, err := s.MFA().GetChallenge(ctx, "a", id, now)
						mustNoErr(t, err)
						mustEqual(t, got.Attempts, 5)
					}
				}
			})
		}
	})
	t.Run("MFATicketSingleUse", func(t *testing.T) {
		s := setup(t)
		mustNoErr(t, s.MFA().CreateTicket(ctx, &store.EnrollmentTicket{TenantID: "a", Hash: "h", UserID: "u", ExpiresAt: now.Add(time.Minute)}))
		_, e := s.MFA().ConsumeTicket(ctx, "a", "h", now)
		mustNoErr(t, e)
		_, e = s.MFA().ConsumeTicket(ctx, "a", "h", now)
		mustErrIs(t, e, store.ErrNotFound)
	})
	t.Run("MFATicketPeekDoesNotConsume", func(t *testing.T) {
		s := setup(t)
		mustNoErr(t, s.MFA().CreateTicket(ctx, &store.EnrollmentTicket{TenantID: "a", Hash: "h", UserID: "u", Factor: "otp", AllowMultiple: true, ExpiresAt: now.Add(time.Minute)}))
		for range 2 {
			got, e := s.MFA().PeekTicket(ctx, "a", "h", now)
			mustNoErr(t, e)
			if got.UserID != "u" || got.Factor != "otp" || !got.AllowMultiple || got.Hash != "h" {
				t.Fatal(got)
			}
		}
		_, e := s.MFA().PeekTicket(ctx, "b", "h", now)
		mustErrIs(t, e, store.ErrNotFound)
		_, e = s.MFA().PeekTicket(ctx, "a", "h", now.Add(time.Minute))
		mustErrIs(t, e, store.ErrNotFound)
		_, e = s.MFA().ConsumeTicket(ctx, "a", "h", now)
		mustNoErr(t, e)
		_, e = s.MFA().PeekTicket(ctx, "a", "h", now)
		mustErrIs(t, e, store.ErrNotFound)
	})
	t.Run("MFARememberEpoch", func(t *testing.T) {
		s := setup(t)
		u := newUser("a", "u", "u@example.com", "u")
		mustNoErr(t, s.Users().Create(ctx, u))
		mustNoErr(t, s.MFA().BumpRememberEpoch(ctx, "a", u.UserID))
		g, e := s.Users().Get(ctx, "a", u.UserID)
		mustNoErr(t, e)
		if g.RememberBrowserEpoch != 1 {
			t.Fatal(g.RememberBrowserEpoch)
		}
		mustErrIs(t, s.MFA().BumpRememberEpoch(ctx, "b", u.UserID), store.ErrNotFound)
	})
	t.Run("GuardianUsers", func(t *testing.T) {
		s := setup(t)
		for _, a := range []store.Authenticator{
			{TenantID: "a", UserID: "auth0|u1", ID: "email", Type: "email", Confirmed: true},
			{TenantID: "a", UserID: "auth0|u1", ID: "totp", Type: "totp", Confirmed: true},
			{TenantID: "a", UserID: "u", ID: "pending", Type: "totp"},
			{TenantID: "a", UserID: "u", ID: "passkey", Type: "passkey", Confirmed: true},
			{TenantID: "a", UserID: "u", ID: "recovery", Type: "recovery-code", Confirmed: true},
			{TenantID: "b", UserID: "u", ID: "email", Type: "email", Confirmed: true},
		} {
			mustNoErr(t, s.MFA().CreateAuthenticator(ctx, &a))
		}
		ids, err := s.MFA().GuardianUsers(ctx, "a", []string{"auth0|u1", "u", "auth0|u1"})
		mustNoErr(t, err)
		mustEqual(t, ids, []string{"auth0|u1"})
		ids, err = s.MFA().GuardianUsers(ctx, "a", []string{"u"})
		mustNoErr(t, err)
		mustEqual(t, len(ids), 0)
		_, err = s.MFA().GuardianUsers(ctx, "a", make([]string, 101))
		mustErrIs(t, err, store.ErrInvalid)
	})
	t.Run("TestPurgeAbandonedPending", func(t *testing.T) {
		s := setup(t)
		cutoff := now.Add(-24 * time.Hour)
		for _, row := range []struct {
			id        string
			confirmed bool
			created   time.Time
		}{
			{"old1", false, cutoff.Add(-time.Second)}, {"old2", false, cutoff.Add(-time.Microsecond)},
			{"boundary", false, cutoff}, {"new", false, now}, {"active", true, cutoff.Add(-time.Hour)},
		} {
			mustNoErr(t, s.MFA().CreateAuthenticator(ctx, &store.Authenticator{TenantID: "a", UserID: "u", ID: row.id, Type: "totp", Confirmed: row.confirmed, CreatedAt: row.created}))
		}
		for _, want := range []int{1, 1, 0} {
			n, err := s.MFA().PurgeMFA(ctx, now, 1)
			mustNoErr(t, err)
			mustEqual(t, n, want)
		}
		for _, id := range []string{"boundary", "new", "active"} {
			_, err := s.MFA().GetAuthenticator(ctx, "a", "u", id)
			mustNoErr(t, err)
		}
	})
	t.Run("MFAPurge", func(t *testing.T) {
		s := setup(t)
		mustNoErr(t, s.MFA().PutBrowser(ctx, &store.MFABrowser{TenantID: "a", Hash: "h", UserID: "u", ExpiresAt: now.Add(-time.Second)}))
		n, e := s.MFA().PurgeMFA(ctx, now, 1)
		mustNoErr(t, e)
		if n != 1 {
			t.Fatal(n)
		}
		_, e = s.MFA().GetBrowser(ctx, "a", "h", now)
		mustErrIs(t, e, store.ErrNotFound)
	})
	t.Run("MFADeleteUserAndTenant", func(t *testing.T) {
		s := setup(t)
		seed := func(tid, uid string) {
			mustNoErr(t, s.MFA().CreateAuthenticator(ctx, &store.Authenticator{TenantID: tid, UserID: uid, ID: "id", Type: "totp"}))
			mustNoErr(t, s.MFA().CreateMFAToken(ctx, &store.MFAToken{TenantID: tid, UserID: uid, Hash: "token", ExpiresAt: now.Add(time.Hour)}))
			mustNoErr(t, s.MFA().CreateChallenge(ctx, &store.MFAChallenge{TenantID: tid, UserID: uid, ID: "challenge", AuthenticatorID: "id", ExpiresAt: now.Add(time.Hour)}))
			mustNoErr(t, s.MFA().CreateTicket(ctx, &store.EnrollmentTicket{TenantID: tid, UserID: uid, Hash: "ticket", ExpiresAt: now.Add(time.Hour)}))
			mustNoErr(t, s.MFA().PutBrowser(ctx, &store.MFABrowser{TenantID: tid, UserID: uid, Hash: "browser", ExpiresAt: now.Add(time.Hour)}))
		}
		probe := func(tid, uid string, exists bool) {
			want := error(nil)
			if !exists {
				want = store.ErrNotFound
			}
			_, err := s.MFA().GetAuthenticator(ctx, tid, uid, "id")
			mustErrIs(t, err, want)
			_, err = s.MFA().PeekMFAToken(ctx, tid, "token", now)
			mustErrIs(t, err, want)
			_, err = s.MFA().GetChallenge(ctx, tid, "challenge", now)
			mustErrIs(t, err, want)
			_, err = s.MFA().ConsumeTicket(ctx, tid, "ticket", now)
			mustErrIs(t, err, want)
			_, err = s.MFA().GetBrowser(ctx, tid, "browser", now)
			mustErrIs(t, err, want)
		}
		for _, tid := range []string{"a", "b"} {
			g, err := s.MFA().GetGuardian(ctx, tid)
			mustNoErr(t, err)
			g.Factors["otp"] = true
			mustNoErr(t, s.MFA().PutGuardian(ctx, g, 0))
		}
		mustNoErr(t, s.Users().Create(ctx, &store.User{TenantID: "a", UserID: "gone"}))
		seed("a", "gone")
		seed("b", "u")
		mustNoErr(t, s.Users().Delete(ctx, "a", "gone"))
		probe("a", "gone", false)
		g, err := s.MFA().GetGuardian(ctx, "a")
		mustNoErr(t, err)
		if !g.Factors["otp"] {
			t.Fatal("user deletion removed guardian")
		}
		seed("a", "u")
		mustNoErr(t, s.Tenants().Delete(ctx, "a"))
		probe("a", "u", false)
		_, err = s.MFA().GetGuardian(ctx, "a")
		mustErrIs(t, err, store.ErrNotFound)
		probe("b", "u", true)
		g, err = s.MFA().GetGuardian(ctx, "b")
		mustNoErr(t, err)
		if !g.Factors["otp"] {
			t.Fatal("other tenant changed")
		}
	})
	t.Run("SessionMarkMFA", func(t *testing.T) {
		s := setup(t)
		v := newSession("a", "id", "hash")
		mustNoErr(t, s.Sessions().Create(ctx, v))
		mustNoErr(t, s.Sessions().MarkMFA(ctx, "a", "id", now))
		g, e := s.Sessions().Get(ctx, "a", "id")
		mustNoErr(t, e)
		if !g.MFAAt.Equal(now) {
			t.Fatal(g.MFAAt)
		}
		mustErrIs(t, s.Sessions().MarkMFA(ctx, "b", "id", now), store.ErrNotFound)
	})
}
func oneSuccess(t *testing.T, errs []error) {
	t.Helper()
	n := 0
	for _, e := range errs {
		if e == nil {
			n++
		} else if !errors.Is(e, store.ErrPrecondition) {
			t.Fatal(e)
		}
	}
	if n != 1 {
		t.Fatalf("successes=%d errors=%v", n, errs)
	}
}
