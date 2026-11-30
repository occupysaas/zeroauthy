package store

import (
	"testing"
	"time"
)

func TestPhoneBackoffSchedule(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	b := PhoneBackoff{}
	for i, want := range []time.Duration{0, 0, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, 32 * time.Minute} {
		a := b.AdmitPhone(now)
		if !a.Allowed {
			t.Fatalf("send %d refused", i+1)
		}
		wait := a.RetryAt.Sub(now)
		if wait < want*9/10 || wait > min(want*11/10, 32*time.Minute) {
			t.Fatalf("send %d wait=%s nominal=%s", i+1, wait, want)
		}
		if want > 0 {
			old := b
			if b.AdmitPhone(now).Allowed || b != old {
				t.Fatal("denial modified the schedule")
			}
		}
		now = a.RetryAt
	}
	t.Run("idle step down", func(t *testing.T) {
		b := PhoneBackoff{Level: 5, LastSendAt: now, NextAllowedAt: now.Add(4 * time.Minute)}
		a := b.AdmitPhone(now.Add(8 * time.Minute))
		if !a.Allowed || b.Level != 5 {
			t.Fatalf("one full idle period: %+v", b)
		}
	})
	t.Run("reset", func(t *testing.T) {
		b := PhoneBackoff{Level: 8, LastSendAt: now, NextAllowedAt: now.Add(32 * time.Minute)}
		a := b.AdmitPhone(now.Add(24 * time.Hour))
		if !a.Allowed || b.Level != 1 || !a.RetryAt.Equal(now.Add(24*time.Hour)) {
			t.Fatalf("reset=%+v", b)
		}
	})
}
