package logscrub

import (
	"strings"
	"testing"
)

func TestEncryptionKeyMaterialScrubbed(t *testing.T) {
	for _, name := range []string{"wrapped_key", "wrapping_private", "master_key", "previous_master_keys"} {
		out, err := Scrub([]byte(`{"` + name + `":"key-material"}`))
		if err != nil || strings.Contains(string(out), "key-material") {
			t.Fatalf("unscrubbed %s", name)
		}
	}
}
