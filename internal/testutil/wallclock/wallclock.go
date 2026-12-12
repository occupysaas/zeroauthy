// Package wallclock marks the tests' wall-clock checks: assertions that
// something finished within a real-time limit. Those limits depend on the
// machine, and a slow or busy CI runner can miss them when nothing is wrong.
//
// Every such check goes through Max, so the checks are easy to find and can
// be bypassed:
//
//	ZA_WALLCLOCK=enforce (default)  a missed limit fails the test
//	ZA_WALLCLOCK=report             a missed limit is only logged
//
// The required CI test jobs run with report; the advisory "timing" job runs
// the tests that use this package with enforce, so a missed limit shows up
// there under its own name. Missed limits are always written with the
// "WALLCLOCK:" prefix so they are easy to search for in a log.
//
// Only upper limits belong here. A slow machine cannot make something finish
// early, so lower limits ("the timeout did not fire before 4s") and the
// behaviour around the timing (which error came back) stay ordinary
// assertions.
package wallclock

import (
	"os"
	"testing"
	"time"
)

// Env is the environment variable that selects the mode.
const Env = "ZA_WALLCLOCK"

// Enforced reports whether a missed limit fails the test. An unknown value of
// ZA_WALLCLOCK fails the test, so a typo can't change the mode unnoticed.
func Enforced(t testing.TB) bool {
	t.Helper()
	switch v := os.Getenv(Env); v {
	case "", "enforce":
		return true
	case "report":
		return false
	default:
		t.Fatalf("%s=%q: want enforce or report", Env, v)
		return true
	}
}

// Max checks that elapsed is at most limit; what names the measured
// operation. It reports whether the limit was met. A missed limit fails the
// test (without stopping it) when enforced, and is only logged otherwise.
func Max(t testing.TB, what string, elapsed, limit time.Duration) bool {
	t.Helper()
	if elapsed <= limit {
		return true
	}
	if Enforced(t) {
		t.Errorf("WALLCLOCK: %s took %v, limit %v (bypass with %s=report)", what, elapsed, limit, Env)
	} else {
		t.Logf("WALLCLOCK: %s took %v, limit %v (not enforced: %s=report)", what, elapsed, limit, Env)
	}
	return false
}

// Since is Max(t, what, time.Since(start), limit).
func Since(t testing.TB, what string, start time.Time, limit time.Duration) bool {
	t.Helper()
	return Max(t, what, time.Since(start), limit)
}
