package session

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenantrules"
)

const MFARememberCookie = "za_mfa_rb"
const MFADeviceCookie = "za_mfa_dev"
const MFABrowserLifetime = 30 * 24 * time.Hour

// MarkMFA is called only after the MFA service accepts a proof. Mutating a
// caller's session is insufficient: the durable, current session is authoritative.
func (m *Manager) MarkMFA(ctx context.Context, s *store.LoginSession) error {
	if s == nil {
		return store.ErrNotFound
	}
	at := m.now()
	if err := m.Store.Sessions().MarkMFA(ctx, s.TenantID, s.ID, at); err != nil {
		return err
	}
	s.MFAAt = at
	return nil
}
func browserCookie(kind string) string {
	switch kind {
	case "remember":
		return MFARememberCookie
	case "device":
		return MFADeviceCookie
	}
	return ""
}

// MFABrowserValid binds both browser cookies to tenant, user, kind, current
// invalidation epoch and expiry. The raw cookie is never stored.
func (m *Manager) MFABrowserValid(ctx context.Context, r *http.Request, u *store.User, kind string) (bool, error) {
	return m.mfaBrowserValid(ctx, r, u, kind, "")
}

// KnownDeviceValid binds the device to the connection that authenticated the user.
func (m *Manager) KnownDeviceValid(ctx context.Context, r *http.Request, u *store.User, connection string) (bool, error) {
	return m.mfaBrowserValid(ctx, r, u, "device", connection)
}

func (m *Manager) mfaBrowserValid(ctx context.Context, r *http.Request, u *store.User, kind, connection string) (bool, error) {
	name := browserCookie(kind)
	if name == "" || u == nil {
		return false, store.ErrInvalid
	}
	c, err := r.Cookie(name)
	if err != nil || c.Value == "" {
		return false, nil
	}
	b, err := m.Store.MFA().GetBrowser(ctx, u.TenantID, secrets.HashToken(c.Value), m.now())
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return (connection == "" || b.Connection == connection) && b.TenantID == u.TenantID && b.UserID == u.UserID && b.Kind == kind && b.Epoch == u.RememberBrowserEpoch && m.now().Before(b.ExpiresAt), nil
}

// SetMFABrowser creates a host-only cookie after a successful login or
// MFA proof. Callers set remember only when the sealed requirement allows it.
func (m *Manager) SetMFABrowser(ctx context.Context, w http.ResponseWriter, u *store.User, kind string) error {
	connection := ""
	if u != nil && len(u.Identities) > 0 {
		connection = u.Identities[0].Connection
	}
	return m.setMFABrowser(ctx, w, u, kind, connection)
}

// SetKnownDevice records the actual login connection, including linked identities.
func (m *Manager) SetKnownDevice(ctx context.Context, w http.ResponseWriter, u *store.User, connection string) error {
	return m.setMFABrowser(ctx, w, u, "device", connection)
}

func (m *Manager) setMFABrowser(ctx context.Context, w http.ResponseWriter, u *store.User, kind, connection string) error {
	name := browserCookie(kind)
	if name == "" || u == nil {
		return store.ErrInvalid
	}
	token := secrets.RandomString(43)
	lifetime := MFABrowserLifetime
	if kind == "device" {
		t, err := m.Store.Tenants().Get(ctx, u.TenantID)
		if err != nil {
			return err
		}
		lifetime = time.Duration(tenantrules.RiskAssessments(t).RememberFor) * 24 * time.Hour
	}
	expires := m.now().Add(lifetime)
	if err := m.Store.MFA().PutBrowser(ctx, &store.MFABrowser{Connection: connection, TenantID: u.TenantID, UserID: u.UserID, Kind: kind, Hash: secrets.HashToken(token), Epoch: u.RememberBrowserEpoch, ExpiresAt: expires}); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: token, Path: "/", Expires: expires, MaxAge: int(lifetime / time.Second), HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	return nil
}
