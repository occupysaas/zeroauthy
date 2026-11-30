package acul

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzContextEmbed (Review Focus 1): whatever a tenant or user puts in a
// context string, the embedded JSON cannot end its element or open a
// comment, and still decodes to the same value.
func FuzzContextEmbed(f *testing.F) {
	for _, s := range []string{"</script><script>alert(1)</script>", "<!--", "  ", "</SCRIPT", "&amp;"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out, err := embedJSON(map[string]any{"v": s})
		if err != nil {
			return
		}
		if strings.ContainsAny(out, "<>&  ") {
			t.Fatalf("unsafe byte in %q", out)
		}
		var back map[string]string
		if err := json.Unmarshal([]byte(out), &back); err != nil {
			t.Fatalf("decode: %v", err)
		}
		// Invalid UTF-8 becomes U+FFFD per byte; valid strings round-trip.
		if utf8.ValidString(s) && back["v"] != s {
			t.Fatalf("round trip: %q", back["v"])
		}
	})
}
