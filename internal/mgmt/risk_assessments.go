package mgmt

import (
	"errors"
	"net/http"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenantrules"
)

func (h *Handlers) getRisk(w http.ResponseWriter, r *http.Request, newDevice bool) {
	t, err := h.Store.Tenants().Get(r.Context(), resolved(r).ID)
	if err != nil {
		h.failTx(w, r, "get risk settings", err)
		return
	}
	settings := tenantrules.RiskAssessments(t)
	if newDevice {
		writeJSON(w, 200, map[string]any{"remember_for": settings.RememberFor})
	} else {
		writeJSON(w, 200, map[string]any{"enabled": settings.Enabled})
	}
}
func (h *Handlers) GetRiskAssessmentsSettings(w http.ResponseWriter, r *http.Request) {
	h.getRisk(w, r, false)
}
func (h *Handlers) GetRiskAssessmentsNewDevice(w http.ResponseWriter, r *http.Request) {
	h.getRisk(w, r, true)
}
func (h *Handlers) PatchRiskAssessmentsSettings(w http.ResponseWriter, r *http.Request) {
	h.patchRisk(w, r, false)
}
func (h *Handlers) PatchRiskAssessmentsNewDevice(w http.ResponseWriter, r *http.Request) {
	h.patchRisk(w, r, true)
}
func (h *Handlers) patchRisk(w http.ResponseWriter, r *http.Request, newDevice bool) {
	raw, err := readBodyRaw(r)
	if err != nil {
		Fail(w, err)
		return
	}
	var b struct {
		Enabled *bool `json:"enabled"`
	}
	var nd struct {
		RememberFor *int `json:"remember_for"`
	}
	if newDevice {
		err = decodeStrict(raw, &nd)
		if err != nil || nd.RememberFor == nil || *nd.RememberFor < 1 || *nd.RememberFor > 365 {
			Fail(w, badBody("remember_for must be an integer from 1 to 365"))
			return
		}
	} else {
		err = decodeStrict(raw, &b)
		if err != nil || b.Enabled == nil {
			Fail(w, badBody("enabled is required and must be boolean"))
			return
		}
	}
	var settings tenantrules.RiskSettings
	err = h.Store.WithTx(r.Context(), func(tx store.Store) error {
		t, err := tx.Tenants().Get(r.Context(), resolved(r).ID)
		if err != nil {
			return err
		}
		if t.Reserved {
			return errSystemTenant
		}
		settings = tenantrules.RiskAssessments(t)
		if newDevice {
			settings.RememberFor = *nd.RememberFor
		} else {
			settings.Enabled = *b.Enabled
		}
		if t.SettingsExtra == nil {
			t.SettingsExtra = map[string]any{}
		}
		t.SettingsExtra["risk_assessments"] = map[string]any{"enabled": settings.Enabled, "new-device": map[string]any{"remember_for": settings.RememberFor}}
		return tx.Tenants().Update(r.Context(), t)
	})
	if err != nil {
		h.failTx(w, r, "update risk settings", err)
		return
	}
	logDetails(r, "update risk assessment settings")
	if newDevice {
		writeJSON(w, 200, map[string]any{"remember_for": settings.RememberFor})
	} else {
		writeJSON(w, 200, map[string]any{"enabled": settings.Enabled})
	}
}
func (h *Handlers) PostUserRiskAssessmentsClear(w http.ResponseWriter, r *http.Request, id string) {
	raw, err := readBodyRaw(r)
	if err != nil {
		Fail(w, err)
		return
	}
	var b struct {
		Connection string   `json:"connection"`
		Assessors  []string `json:"assessors"`
	}
	if err = decodeStrict(raw, &b); err != nil || b.Connection == "" || len(b.Connection) > 128 || len(b.Assessors) == 0 {
		Fail(w, badBody("connection and assessors are required"))
		return
	}
	for _, a := range b.Assessors {
		if a != "new-device" {
			Fail(w, badBody("unsupported risk assessor"))
			return
		}
	}
	err = h.Store.WithTx(r.Context(), func(tx store.Store) error {
		if _, err := tx.Users().Get(r.Context(), resolved(r).ID, id); err != nil {
			return err
		}
		return tx.MFA().ClearKnownDevices(r.Context(), resolved(r).ID, id, b.Connection)
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			Fail(w, errUserNotFound)
			return
		}
		if errors.Is(err, store.ErrMFAUnavailable) {
			Fail(w, &Error{Status: 501, Code: "not_implemented", Message: "The storage backend does not support clearing risk assessments"})
			return
		}
		h.failTx(w, r, "clear risk assessments", err)
		return
	}
	logDetails(r, "clear risk assessments", "user_id", id)
	w.WriteHeader(204)
}
