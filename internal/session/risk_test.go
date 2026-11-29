package session

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

func TestKnownDeviceRememberFor(t *testing.T) {
	m, clock, tn := setup()
	tn.SettingsExtra = map[string]any{"risk_assessments": map[string]any{"enabled": true, "new-device": map[string]any{"remember_for": 2}}}
	if err := m.Store.Tenants().Create(t.Context(), tn); err != nil {
		t.Fatal(err)
	}
	u := &store.User{TenantID: tn.ID, UserID: "u", Identities: []store.Identity{{Connection: "db"}}}
	if err := m.Store.Users().Create(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if err := m.SetMFABrowser(t.Context(), w, u, "device"); err != nil {
		t.Fatal(err)
	}
	r := requestWith(w.Result().Cookies())
	clock.t = clock.t.Add(2*24*time.Hour - time.Second)
	if valid, err := m.MFABrowserValid(t.Context(), r, u, "device"); !valid || err != nil {
		t.Fatal(valid, err)
	}
	clock.t = clock.t.Add(time.Second)
	if valid, err := m.MFABrowserValid(t.Context(), r, u, "device"); valid || err != nil {
		t.Fatalf("known device did not expire after 2 days: %v %v", valid, err)
	}
}

func TestKnownDeviceConnectionBinding(t *testing.T) {
	m, _, tn := setup()
	if err := m.Store.Tenants().Create(t.Context(), tn); err != nil {
		t.Fatal(err)
	}
	u := &store.User{TenantID: tn.ID, UserID: "u"}
	if err := m.Store.Users().Create(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if err := m.SetKnownDevice(t.Context(), w, u, "social"); err != nil {
		t.Fatal(err)
	}
	r := requestWith(w.Result().Cookies())
	for _, connection := range []string{"social", "db"} {
		valid, err := m.KnownDeviceValid(t.Context(), r, u, connection)
		if err != nil || valid != (connection == "social") {
			t.Fatal(connection, valid, err)
		}
	}
}
