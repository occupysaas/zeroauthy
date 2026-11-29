package mgmt_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

func TestRiskAssessmentSettings(t *testing.T) {
	e := newUsersEnv(t)
	rec, out := e.do(t, m2mCaller("read:attack_protection"), "GET", "/api/v2/risk-assessments/settings", nil, e.h.GetRiskAssessmentsSettings)
	if rec.Code != 200 || out.(map[string]any)["enabled"] != false {
		t.Fatalf("%d %v", rec.Code, out)
	}
	rec, out = e.do(t, m2mCaller("read:attack_protection"), "GET", "/api/v2/risk-assessments/settings/new-device", nil, e.h.GetRiskAssessmentsNewDevice)
	if rec.Code != 200 || out.(map[string]any)["remember_for"] != float64(30) {
		t.Fatalf("%d %v", rec.Code, out)
	}
	rec, out = e.do(t, m2mCaller("update:attack_protection"), "PATCH", "/api/v2/risk-assessments/settings", map[string]any{"enabled": true}, e.h.PatchRiskAssessmentsSettings)
	if rec.Code != 200 || out.(map[string]any)["enabled"] != true {
		t.Fatalf("%d %v", rec.Code, out)
	}
	for _, days := range []any{0, 366, 1.5, nil, "30"} {
		rec, _ = e.do(t, m2mCaller("update:attack_protection"), "PATCH", "/api/v2/risk-assessments/settings/new-device", map[string]any{"remember_for": days}, e.h.PatchRiskAssessmentsNewDevice)
		if rec.Code != 400 {
			t.Fatalf("days %v: %d", days, rec.Code)
		}
	}
	rec, out = e.do(t, m2mCaller("update:attack_protection"), "PATCH", "/api/v2/risk-assessments/settings/new-device", map[string]any{"remember_for": 2}, e.h.PatchRiskAssessmentsNewDevice)
	if rec.Code != 200 || out.(map[string]any)["remember_for"] != float64(2) {
		t.Fatal(rec.Code, out)
	}
	rec, out = e.do(t, m2mCaller("read:attack_protection"), "GET", "/x", nil, e.h.GetRiskAssessmentsSettings)
	if rec.Code != 200 || out.(map[string]any)["enabled"] != true {
		t.Fatal(rec.Code, out)
	}
	u := e.mustCreate(t, map[string]any{"email": "risk@example.test"})["user_id"].(string)
	rec, _ = e.do(t, m2mCaller("update:users"), "POST", "/x", map[string]any{"connection": dbConn, "assessors": []string{"unknown"}}, func(w http.ResponseWriter, r *http.Request) { e.h.PostUserRiskAssessmentsClear(w, r, u) })
	if rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func TestRiskAssessmentsClearConnection(t *testing.T) {
	e := newUsersEnv(t)
	u := e.mustCreate(t, map[string]any{"email": "clear@example.test"})["user_id"].(string)
	other := e.mustCreate(t, map[string]any{"email": "other-clear@example.test"})["user_id"].(string)
	for _, b := range []*store.MFABrowser{{Hash: "target", UserID: u, Kind: "device", Connection: dbConn}, {Hash: "legacy", UserID: u, Kind: "device"}, {Hash: "other-connection", UserID: u, Kind: "device", Connection: "another"}, {Hash: "remember", UserID: u, Kind: "remember", Connection: dbConn}, {Hash: "other-user", UserID: other, Kind: "device", Connection: dbConn}} {
		b.TenantID = e.tn.ID
		b.ExpiresAt = now.Add(time.Hour)
		if err := e.st.MFA().PutBrowser(t.Context(), b); err != nil {
			t.Fatal(err)
		}
	}
	clear := func(id string) (int, any) {
		rec, out := e.do(t, m2mCaller("update:users"), "POST", "/x", map[string]any{"connection": dbConn, "assessors": []string{"new-device"}}, func(w http.ResponseWriter, r *http.Request) { e.h.PostUserRiskAssessmentsClear(w, r, id) })
		return rec.Code, out
	}
	if code, out := clear(u); code != 204 {
		t.Fatal(code, out)
	}
	for _, hash := range []string{"target", "legacy"} {
		if _, err := e.st.MFA().GetBrowser(t.Context(), e.tn.ID, hash, now); !errors.Is(err, store.ErrNotFound) {
			t.Fatal(hash, err)
		}
	}
	for _, hash := range []string{"other-connection", "remember", "other-user"} {
		if _, err := e.st.MFA().GetBrowser(t.Context(), e.tn.ID, hash, now); err != nil {
			t.Fatal(hash, err)
		}
	}
	if code, out := clear("auth0|missing"); code != 404 {
		t.Fatal(code, out)
	}
}

func TestRiskSettingsIsolationAndStrictBody(t *testing.T) {
	e := newUsersEnv(t)
	other := &store.Tenant{ID: "risk-other", Name: "risk-other"}
	if err := e.st.Tenants().Create(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	rec, _ := e.do(t, m2mCaller("update:attack_protection"), "PATCH", "/x", map[string]any{"enabled": true}, e.h.PatchRiskAssessmentsSettings)
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	rec, out := e.call(t, other, m2mCaller("read:attack_protection"), "GET", "/x", nil, e.h.GetRiskAssessmentsSettings)
	if rec.Code != 200 || out.(map[string]any)["enabled"] != false {
		t.Fatal(rec.Code, out)
	}
	for _, body := range []any{map[string]any{}, map[string]any{"enabled": nil}, map[string]any{"enabled": true, "unknown": true}, map[string]any{"enabled": "true"}, "null"} {
		rec, out = e.do(t, m2mCaller("update:attack_protection"), "PATCH", "/x", body, e.h.PatchRiskAssessmentsSettings)
		if rec.Code != 400 {
			t.Fatal(rec.Code, out)
		}
	}
}
