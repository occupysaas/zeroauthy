package acul

import (
	"encoding/json"
	"github.com/zeroauthy/zeroauthy/internal/ui"
	"strings"
	"testing"
)

func FuzzBuildContext(f *testing.F) {
	for _, s := range []string{"</script><script>alert(1)</script>", "<!--", "\u2028\u2029", "&<>\"", "normal"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 16384 {
			t.Skip()
		}
		v := ui.NewScreenView("login", ui.Tenant{}, ui.LoginData{})
		v.Client = map[string]any{"id": "client", "name": s}
		ctx, err := BuildContext(v, &Config{})
		if err != nil {
			t.Fatal(err)
		}
		b, err := MarshalContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"<", ">", "&", "\u2028", "\u2029"} {
			if strings.Contains(string(b), bad) {
				t.Fatalf("unsafe JSON: %q", b)
			}
		}
		var round map[string]any
		if err := json.Unmarshal(b, &round); err != nil {
			t.Fatal(err)
		} // encoding/json replaces invalid UTF-8, as required for valid JSON.
		want, _ := json.Marshal(s)
		got, _ := json.Marshal(round["client"].(map[string]any)["name"])
		if string(got) != string(want) {
			t.Fatal("value changed")
		}
	})
}
