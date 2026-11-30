package hostedlogin

import (
	"strings"
	"testing"
)

func TestSecondaryActionControlRules(t *testing.T) {
	for _, slot := range []string{"secondary-actions-start", "secondary-actions-end"} {
		out, err := RenderPartials(t.Context(), map[string]string{slot: `<p>{{transaction.custom_domain.domain}}</p>`}, map[string]any{"transaction": map[string]any{"custom_domain": map[string]any{"domain": "<custom.test>", "secret": "hidden"}}}, nil, "")
		if err != nil || !strings.Contains(out.Slots[slot], "&lt;custom.test&gt;") || len(out.Fields) != 0 {
			t.Fatalf("slot %s: %+v %v", slot, out, err)
		}
		for _, bad := range []string{`<input name="ulp-extra" aria-label="Extra">`, `<select name="ulp-extra" aria-label="Extra"></select>`, `<textarea name="ulp-extra" aria-label="Extra"></textarea>`, `<button type="submit">Submit</button>`, `<form></form>`} {
			if _, err := RenderPartials(t.Context(), map[string]string{slot: bad}, nil, nil, ""); err == nil {
				t.Errorf("accepted %s in %s", bad, slot)
			}
		}
	}
}
