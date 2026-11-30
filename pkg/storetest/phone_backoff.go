package storetest

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

func phoneBackoff(t *testing.T, factory Factory) {
	ctx := context.Background()
	s := open(t, factory)
	for _, tid := range []string{"backoff-a", "backoff-b"} {
		mustNoErr(t, s.Tenants().Create(ctx, &store.Tenant{ID: tid, Name: tid}))
	}
	now := time.Now().UTC().Truncate(time.Second)
	rollback := errors.New("rollback schedule")
	err := s.WithTx(ctx, func(tx store.Store) error {
		for i := 0; i < 3; i++ {
			if _, err := tx.Phone().ReservePhoneBackoff(ctx, "backoff-a", "rolled-back", now); err != nil {
				return err
			}
		}
		return rollback
	})
	mustErrIs(t, err, rollback)
	a, err := s.Phone().ReservePhoneBackoff(ctx, "backoff-a", "rolled-back", now)
	mustNoErr(t, err)
	if !a.Allowed || !a.RetryAt.Equal(now) {
		t.Fatal("schedule survived rollback")
	}
	if _, err := s.Phone().ReservePhoneBackoff(ctx, "missing", "user", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing tenant: %v", err)
	}
	if _, err := s.Phone().ReservePhoneBackoff(ctx, "backoff-a", "", now); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("empty key: %v", err)
	}

	var next time.Time
	for i := 0; i < 3; i++ {
		a, err = s.Phone().ReservePhoneBackoff(ctx, "backoff-a", "user", now)
		mustNoErr(t, err)
		if !a.Allowed {
			t.Fatal("initial burst denied")
		}
		next = a.RetryAt
	}
	a, err = s.Phone().ReservePhoneBackoff(ctx, "backoff-a", "user", now)
	mustNoErr(t, err)
	if a.Allowed || !a.RetryAt.Equal(next) {
		t.Fatalf("fourth send=%+v", a)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, err := s.Phone().ReservePhoneBackoff(ctx, "backoff-a", "user", next)
			if err != nil {
				t.Error(err)
			} else if a.Allowed {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("allowed %d concurrent sends", wins.Load())
	}
	for _, pair := range [][2]string{{"backoff-b", "user"}, {"backoff-a", "other"}} {
		a, err := s.Phone().ReservePhoneBackoff(ctx, pair[0], pair[1], now)
		mustNoErr(t, err)
		if !a.Allowed {
			t.Fatal("cross-key interference")
		}
	}
	a, err = s.Phone().ReservePhoneBackoff(ctx, "backoff-a", "user", now.Add(24*time.Hour))
	mustNoErr(t, err)
	if !a.Allowed {
		t.Fatal("did not reset")
	}
	mustNoErr(t, s.Phone().DeleteTenantPhone(ctx, "backoff-a"))
	a, err = s.Phone().ReservePhoneBackoff(ctx, "backoff-a", "user", now)
	mustNoErr(t, err)
	if !a.Allowed {
		t.Fatal("tenant phone purge retained schedule")
	}
}
