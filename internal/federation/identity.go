package federation

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/federation/rules"
	"github.com/zeroauthy/zeroauthy/internal/identity"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

var (
	// ErrUserBlocked: the identity's owner is blocked locally.
	ErrUserBlocked = errors.New("federation: user is blocked")
	// ErrIdentityConflict: the identity's local public ID is taken by a user
	// that does not own it (another connection of the same provider, say).
	// Nothing is merged.
	ErrIdentityConflict = errors.New("federation: identity conflicts with an existing user")
	// ErrEmailRequired: a GitHub connection with email on received no
	// verified primary address (scope not granted, no primary, or primary
	// unverified). The login is refused and nothing is stored (D-0181).
	ErrEmailRequired = errors.New("federation: provider returned no verified primary email")
)

// Service coordinates federated login. ResolveIdentity is its transactional
// identity half; Start and Complete (Task 9) drive the browser flow.
type Service struct {
	Wrapper keys.Wrapper
	Now     func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// ResolveIdentity runs inside the caller's transaction tx. It finds the
// identity's owner through the identity index (never by email), provisions a
// user on first login, synchronizes provider-owned profile fields under the
// connection's policy, and replaces the sealed token record. It creates no
// session. A concurrent first login returns store.ErrConflict; the caller may
// retry its transaction once.
func (s *Service) ResolveIdentity(ctx context.Context, tx store.Store, conn *store.Connection, res ProviderResult) (*store.User, error) {
	user, _, err := s.resolveIdentity(ctx, tx, conn, res, nil)
	return user, err
}

// resolveIdentity reports provisioning only from the identity-index miss that
// actually creates the user. Its callback runs in the same transaction before
// provisioning, never from a browser hint or an earlier unprotected lookup.
func (s *Service) resolveIdentity(ctx context.Context, tx store.Store, conn *store.Connection, res ProviderResult, beforeProvision func() error) (*store.User, bool, error) {
	if conn.Strategy == rules.WindowsLive || conn.Strategy == rules.WAAD {
		if err := RequireMicrosoftFederation(ctx, tx); err != nil {
			return nil, false, err
		}
	}
	if conn.Strategy == rules.GitHub {
		if err := RequireGitHubFederation(ctx, tx); err != nil {
			return nil, false, err
		}
	}
	if err := RequireSocialConnection(ctx, tx, conn); err != nil {
		return nil, false, err
	}
	created := false
	p := res.Profile
	if err := ValidateSubject(p.Subject); err != nil {
		return nil, false, err
	}
	key := store.FederatedIdentityKey{TenantID: conn.TenantID, ConnectionID: conn.ID, Subject: p.Subject}
	u, err := tx.Users().FindByIdentity(ctx, conn.TenantID, conn.ID, p.Subject)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if beforeProvision != nil {
			if err := beforeProvision(); err != nil {
				return nil, false, err
			}
		}
		if u, err = s.provision(ctx, tx, conn, p); err != nil {
			return nil, false, err
		}
		created = true
	case err != nil:
		return nil, false, err
	default:
		if u.Blocked {
			return nil, false, ErrUserBlocked
		}
		if err := s.synchronize(ctx, tx, conn, u, p); err != nil {
			return nil, false, err
		}
	}
	// GitHub omits refresh_token exactly when the access token does not
	// expire, and a refresh rotates it: never keep a stale one beside a new
	// access token.
	if err := s.storeTokens(ctx, tx, key, res.Tokens, conn.Strategy != rules.GitHub); err != nil {
		return nil, false, err
	}
	user, err := tx.Users().Get(ctx, conn.TenantID, u.UserID)
	return user, created, err
}

// identityUserID is the identity's user_id: Apple, GitHub, Google and Microsoft
// personal and Google Workspace use the raw subject; OAuth2, OIDC and Entra use "<connection>|<subject>".
func identityUserID(conn *store.Connection, sub string) string {
	if conn.Strategy == rules.Google || conn.Strategy == rules.GoogleApps || conn.Strategy == rules.WindowsLive || conn.Strategy == rules.Apple || conn.Strategy == rules.GitHub || rules.IsDescriptorSocial(conn.Strategy) {
		return sub
	}
	return conn.Name + "|" + sub
}

func (s *Service) provision(ctx context.Context, tx store.Store, conn *store.Connection, p Profile) (*store.User, error) {
	now := s.now()
	id := store.FederatedPublicID(conn.Strategy, conn.Name, p.Subject)
	if _, err := tx.Users().Get(ctx, conn.TenantID, id); err == nil {
		return nil, ErrIdentityConflict
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	u := &store.User{TenantID: conn.TenantID, UserID: id, CreatedAt: now, UpdatedAt: now,
		Identities: []store.Identity{{Connection: conn.Name, Provider: conn.Strategy, UserID: identityUserID(conn, p.Subject), ProviderData: maps.Clone(p.ProviderData)}}}
	applyRoot(u, p)
	u.Name, u.Nickname = identity.DefaultNames(u.Name, u.Nickname, u.Email, "")
	if p.UserMetadata != nil {
		u.UserMetadata = maps.Clone(p.UserMetadata)
	}
	if err := tx.Users().Create(ctx, u); err != nil {
		return nil, err // ErrConflict: a concurrent first login won
	}
	return u, nil
}

// applyRoot copies the profile's present root fields onto u. A changed email
// without an explicit verification is unverified.
func applyRoot(u *store.User, p Profile) {
	if p.Username != nil {
		u.Username = strings.ToLower(*p.Username)
	}
	if p.Email != nil {
		if *p.Email != u.Email && p.EmailVerified == nil {
			u.EmailVerified = false
		}
		u.Email = *p.Email
	}
	if p.EmailVerified != nil {
		u.EmailVerified = *p.EmailVerified
	}
	for _, f := range []struct {
		src *string
		dst *string
	}{{p.Name, &u.Name}, {p.Nickname, &u.Nickname}, {p.GivenName, &u.GivenName}, {p.FamilyName, &u.FamilyName}, {p.Picture, &u.Picture}} {
		if f.src != nil {
			*f.dst = *f.src
		}
	}
}

// synchronize applies the sync policy to an existing owner. A linked
// (secondary) identity updates only its own ProfileData; the primary's root
// profile is untouched.
func (s *Service) synchronize(ctx context.Context, tx store.Store, conn *store.Connection, u *store.User, p Profile) error {
	want := identityUserID(conn, p.Subject)
	var id *store.Identity
	for i := range u.Identities {
		if u.Identities[i].Connection == conn.Name && u.Identities[i].Provider == conn.Strategy && u.Identities[i].UserID == want {
			id = &u.Identities[i]
		}
	}
	if id == nil {
		return fmt.Errorf("%w: index owner lacks the identity", ErrIdentityConflict)
	}
	providerChanged := !reflect.DeepEqual(id.ProviderData, p.ProviderData) && p.ProviderData != nil
	if providerChanged {
		id.ProviderData = maps.Clone(p.ProviderData)
	}
	if conn.Strategy == rules.Apple {
		// Apple names are accepted only at identity creation, even on each-login sync.
		p.Name, p.GivenName, p.FamilyName = nil, nil, nil
	}
	if id.Linked() {
		pd := maps.Clone(id.ProfileData)
		email, _ := pd["email"].(string)
		if p.Email != nil {
			if *p.Email != email && p.EmailVerified == nil {
				pd["email_verified"] = false
			}
			pd["email"] = *p.Email
		}
		if p.EmailVerified != nil {
			pd["email_verified"] = *p.EmailVerified
		}
		if maps.Equal(pd, id.ProfileData) && !providerChanged {
			return nil
		}
		id.ProfileData = pd
	} else {
		if sync := conn.SetUserRootAttributes; sync != "" && sync != rules.SyncOnEachLogin {
			if !providerChanged {
				return nil
			}
			u.UpdatedAt = s.now()
			return tx.Users().Update(ctx, u)
		}
		before := *u
		applyRoot(u, p)
		if before.Username == u.Username && before.Email == u.Email && before.EmailVerified == u.EmailVerified && before.Name == u.Name && before.Nickname == u.Nickname &&
			before.GivenName == u.GivenName && before.FamilyName == u.FamilyName && before.Picture == u.Picture && !providerChanged {
			return nil
		}
	}
	u.UpdatedAt = s.now()
	return tx.Users().Update(ctx, u)
}

// storeTokens replaces the identity's sealed token record; an omitted
// refresh token keeps the previous one when keepRefresh, and clears it
// otherwise.
func (s *Service) storeTokens(ctx context.Context, tx store.Store, key store.FederatedIdentityKey, t TokenSet, keepRefresh bool) error {
	kw := keys.ForStore(s.Wrapper, tx) // seals inside the caller's transaction
	if t.AccessToken == "" {
		return nil
	}
	if kw == nil {
		return errors.New("federation: no master key wrapper to seal upstream tokens")
	}
	if t.RefreshToken == "" && keepRefresh {
		if prev, err := tx.Federation().GetTokens(ctx, key); err == nil {
			if old, err := OpenTokens(kw, key, prev); err == nil {
				t.RefreshToken = old.RefreshToken
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	sealed, err := SealTokens(kw, key, t)
	if err != nil {
		return err
	}
	return tx.Federation().PutTokens(ctx, key, sealed)
}
