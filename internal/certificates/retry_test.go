package certificates

import (
	"golang.org/x/crypto/acme"
	"net/http"
	"testing"
	"time"
)

func TestCertificateRetrySchedule(t *testing.T) {
	for attempt := 1; attempt <= 30; attempt++ {
		base := min(time.Minute<<min(attempt-1, 10), maxBackoff)
		for range 50 {
			got := backoff(attempt, nil)
			if got < base*9/10 || got > min(base*11/10, maxBackoff) {
				t.Fatalf("attempt %d: %s outside jitter bounds for %s", attempt, got, base)
			}
		}
	}
	cause := &acme.Error{StatusCode: 429, ProblemType: "urn:ietf:params:acme:error:rateLimited", Header: http.Header{"Retry-After": []string{"43200"}}}
	if got := backoff(1, cause); got < 12*time.Hour {
		t.Fatalf("Retry-After shortened to %s", got)
	}
	seen := map[time.Duration]bool{}
	for range 20 {
		seen[backoff(1, nil)] = true
	}
	if len(seen) < 2 {
		t.Fatal("retry has no jitter")
	}
}
