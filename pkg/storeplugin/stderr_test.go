package storeplugin

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestStderrSinkScrubs(t *testing.T) {
	var out bytes.Buffer
	s := newStderrSink(&out, time.Now)
	// hclog writes whole lines, but a plugin's raw output may arrive split.
	_, _ = s.Write([]byte("[WARN]  storage-plugin: dial failed: password=pw-fixture-"))
	_, _ = s.Write([]byte("123 host=db\n" + `{"@message":"x","client_secret":"cs-fixture"}` + "\n"))
	got := out.String()
	for _, leak := range []string{"pw-fixture-123", "cs-fixture"} {
		if strings.Contains(got, leak) {
			t.Fatalf("leaked %q: %q", leak, got)
		}
	}
	if !strings.Contains(got, "host=db") || strings.Count(got, "\n") != 2 {
		t.Fatalf("output = %q", got)
	}
}

func TestStderrSinkCapsLines(t *testing.T) {
	var out bytes.Buffer
	s := newStderrSink(&out, time.Now)
	long := strings.Repeat("a", 20<<10)
	_, _ = s.Write([]byte(long[:10<<10]))
	_, _ = s.Write([]byte(long[10<<10:] + "\nnext\n"))
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 2 || lines[1] != "next" {
		t.Fatalf("lines = %d, last %q", len(lines), lines[len(lines)-1])
	}
	if len(lines[0]) > stderrLineCap+len(truncatedSuffix) || !strings.HasSuffix(lines[0], truncatedSuffix) {
		t.Fatalf("first line is %d bytes, suffix %q", len(lines[0]), lines[0][len(lines[0])-20:])
	}
}

func TestStderrSinkRateLimits(t *testing.T) {
	var out bytes.Buffer
	now := time.Unix(1_700_000_000, 0)
	s := newStderrSink(&out, func() time.Time { return now })
	for i := 0; i < stderrBurst+50; i++ {
		_, _ = s.Write([]byte("line\n"))
	}
	if n := strings.Count(out.String(), "line\n"); n != stderrBurst {
		t.Fatalf("passed %d lines in one window, want %d", n, stderrBurst)
	}
	now = now.Add(stderrWindow)
	_, _ = s.Write([]byte("later\n"))
	if !strings.Contains(out.String(), "50 stderr lines suppressed") || !strings.HasSuffix(out.String(), "later\n") {
		t.Fatalf("after window: %q", out.String()[out.Len()-120:])
	}
}
