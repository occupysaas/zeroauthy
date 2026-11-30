package store

import (
	"math/rand/v2"
	"time"
)

// PhoneBackoff is a tenant and identifier's durable MFA send schedule.
// Level counts the initial burst and is capped once the wait reaches 32 minutes.
type PhoneBackoff struct {
	Level                     int
	NextAllowedAt, LastSendAt time.Time
}

func phoneWait(level int) time.Duration {
	if level < 3 {
		return 0
	}
	return time.Minute * time.Duration(1<<min(level-3, 5))
}

// AdmitPhone advances only admitted sends. Decay starts after the scheduled
// slot: the required wait itself is not inactivity beyond that slot.
func (b *PhoneBackoff) AdmitPhone(now time.Time) ProtectionAdmission {
	now = now.Truncate(time.Microsecond)
	if !b.LastSendAt.IsZero() && now.Sub(b.LastSendAt) >= 24*time.Hour {
		*b = PhoneBackoff{}
	}
	if now.Before(b.NextAllowedAt) {
		return ProtectionAdmission{RetryAt: b.NextAllowedAt}
	}
	cursor := b.NextAllowedAt
	for b.Level >= 3 && !cursor.IsZero() {
		wait := phoneWait(b.Level)
		if now.Sub(cursor) < wait {
			break
		}
		cursor = cursor.Add(wait)
		b.Level--
	}
	b.Level = min(b.Level+1, 8)
	b.LastSendAt = now
	wait := phoneWait(b.Level)
	if wait > 0 {
		wait = min(time.Duration(float64(wait)*(0.9+rand.Float64()*0.2)), 32*time.Minute)
	}
	b.NextAllowedAt = now.Add(wait.Truncate(time.Microsecond))
	return ProtectionAdmission{Allowed: true, RetryAt: b.NextAllowedAt}
}
