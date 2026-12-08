package wallclock

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// recorder captures what Max does to a test.
type recorder struct {
	testing.TB
	errors, logs []string
	fatal        bool
}

func (r *recorder) Helper()                   {}
func (r *recorder) Errorf(f string, a ...any) { r.errors = append(r.errors, fmt.Sprintf(f, a...)) }
func (r *recorder) Logf(f string, a ...any)   { r.logs = append(r.logs, fmt.Sprintf(f, a...)) }
func (r *recorder) Fatalf(f string, a ...any) {
	r.fatal = true
	r.errors = append(r.errors, fmt.Sprintf(f, a...))
}
func newRecorder(t *testing.T) *recorder { return &recorder{TB: t} }
func (r *recorder) failed() bool         { return len(r.errors) > 0 }
func (r *recorder) said() string         { return strings.Join(append(r.errors, r.logs...), "\n") }

func TestMax(t *testing.T) {
	for _, tc := range []struct {
		mode          string
		elapsed       time.Duration
		ok, fail, log bool
	}{
		{"", time.Second, true, false, false},
		{"", 3 * time.Second, false, true, false},
		{"enforce", 3 * time.Second, false, true, false},
		{"report", 3 * time.Second, false, false, true},
		{"report", time.Second, true, false, false},
		{"enforce", 2 * time.Second, true, false, false},
	} {
		t.Run(fmt.Sprintf("%q/%v", tc.mode, tc.elapsed), func(t *testing.T) {
			t.Setenv(Env, tc.mode)
			r := newRecorder(t)
			if ok := Max(r, "op", tc.elapsed, 2*time.Second); ok != tc.ok {
				t.Fatalf("Max = %v, want %v", ok, tc.ok)
			}
			if r.failed() != tc.fail || (len(r.logs) > 0) != tc.log {
				t.Fatalf("errors %q, logs %q", r.errors, r.logs)
			}
			if !tc.ok && !strings.HasPrefix(r.said(), "WALLCLOCK: op took 3s, limit 2s") {
				t.Fatalf("message %q", r.said())
			}
		})
	}
}

func TestUnknownModeFails(t *testing.T) {
	t.Setenv(Env, "off")
	r := newRecorder(t)
	Max(r, "op", 3*time.Second, time.Second)
	if !r.fatal {
		t.Fatal("unknown mode accepted")
	}
}
