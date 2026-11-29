package tenantrules

import (
	"encoding/json"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// RiskSettings are the tenant's local adaptive MFA controls (D-0240).
type RiskSettings struct {
	Enabled     bool
	RememberFor int
}

func RiskAssessments(t *store.Tenant) RiskSettings {
	out := RiskSettings{RememberFor: 30}
	if t == nil {
		return out
	}
	raw, _ := t.SettingsExtra["risk_assessments"].(map[string]any)
	out.Enabled, _ = raw["enabled"].(bool)
	nd, _ := raw["new-device"].(map[string]any)
	var days int
	switch v := nd["remember_for"].(type) {
	case int:
		days = v
	case float64:
		if v == float64(int(v)) {
			days = int(v)
		}
	case json.Number:
		n, err := v.Int64()
		if err == nil && n >= 1 && n <= 365 {
			days = int(n)
		}
	}
	if days >= 1 && days <= 365 {
		out.RememberFor = days
	}
	return out
}
