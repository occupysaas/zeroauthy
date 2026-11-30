package logscrub

import (
	"strings"
	"testing"
)

func TestScrubLine(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLWZpeHR1cmU"
	cases := []struct {
		in       string
		hidden   []string
		retained []string
	}{
		{in: "[WARN] connect failed password=hunter2-fixture host=db", hidden: []string{"hunter2-fixture"}, retained: []string{"password=", "host=db"}},
		{in: `{"@level":"warn","@message":"retry","client_secret":"cs-fixture","attempt":2}`, hidden: []string{"cs-fixture"}, retained: []string{`"attempt":2`, "retry"}},
		{in: "dsn user:pw@host api_key: ak-fixture-1 next", hidden: []string{"ak-fixture-1"}, retained: []string{"next"}},
		{in: `token="quoted fixture value" after`, hidden: []string{"quoted fixture value"}, retained: []string{"after"}},
		{in: "Authorization: Bearer abc.def-fixture tail", hidden: []string{"abc.def-fixture"}, retained: []string{"tail"}},
		{in: "got " + jwt + " from upstream", hidden: []string{jwt, "c2lnbmF0dXJlLWZpeHR1cmU"}, retained: []string{"from upstream"}},
		{in: `{"@message":"login password=pw-in-message-fixture","ok":true}`, hidden: []string{"pw-in-message-fixture"}, retained: []string{`"ok":true`}},
		{in: "dial failed: password=nested-fixture host=db", hidden: []string{"nested-fixture"}, retained: []string{"host=db"}},
		{in: "plain line, nothing hidden: count=3", retained: []string{"plain line, nothing hidden: count=3"}},
	}
	for _, tc := range cases {
		got := ScrubLine(tc.in)
		for _, h := range tc.hidden {
			if strings.Contains(got, h) {
				t.Errorf("ScrubLine(%q) = %q, still contains %q", tc.in, got, h)
			}
		}
		for _, r := range tc.retained {
			if !strings.Contains(got, r) {
				t.Errorf("ScrubLine(%q) = %q, lost %q", tc.in, got, r)
			}
		}
		if len(tc.hidden) > 0 && !strings.Contains(got, Marker) {
			t.Errorf("ScrubLine(%q) = %q, no marker", tc.in, got)
		}
	}
}

func FuzzScrubLine(f *testing.F) {
	f.Add("password=x")
	f.Add(`{"secret":"y"}`)
	f.Fuzz(func(t *testing.T, line string) {
		out := ScrubLine(line)
		if ScrubLine(out) != out {
			t.Fatalf("not idempotent: %q -> %q", line, out)
		}
	})
}
