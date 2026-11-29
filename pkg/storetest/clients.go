package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

func newClient(tenantID, clientID string) *store.Client {
	exp := ts(48 * time.Hour)
	return &store.Client{
		TenantID:         tenantID,
		IsFirstParty:     true,
		ClientID:         clientID,
		Name:             "App " + clientID,
		InitiateLoginURI: "https://app.example/login?keep=yes",
		AppType:          store.AppTypeNonInteractive,
		IDTokenLifetime:  600,
		Secrets: []store.ClientSecret{
			{Hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA", CreatedAt: ts(0)},
			{Hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdDI$aGFzaDI", CreatedAt: ts(time.Hour), ExpiresAt: &exp},
		},
		TokenEndpointAuthMethod: store.AuthMethodClientSecretPost,
		GrantTypes:              []string{"client_credentials"},
		Callbacks:               []string{"https://app.test/callback"},
		AllowedLogoutURLs:       []string{"https://app.test/"},
		WebOrigins:              []string{"https://app.test"},
		AllowedOrigins:          []string{"https://app.test"},
		RefreshToken:            store.RefreshTokenPolicy{Rotating: true, Leeway: 5, Expiring: true, TokenLifetime: 86400, IdleTokenLifetime: 3600},
		CreatedAt:               ts(0),
	}
}

func testClients(t *testing.T, newStore Factory) {
	ctx := context.Background()

	t.Run("CRUD", func(t *testing.T) {
		s := open(t, newStore)
		want := newClient("ten_a", "c1")
		mustNoErr(t, s.Clients().Create(ctx, want))
		mustErrIs(t, s.Clients().Create(ctx, newClient("ten_a", "c1")), store.ErrConflict)

		got, err := s.Clients().Get(ctx, "ten_a", "c1")
		mustNoErr(t, err)
		mustEqual(t, got, want)

		want.Name = "Renamed"
		want.InitiateLoginURI = "https://other.example/login"
		want.Secrets = want.Secrets[:1]
		want.Origin = store.OriginAPI
		mustNoErr(t, s.Clients().Update(ctx, want))
		got, err = s.Clients().Get(ctx, "ten_a", "c1")
		mustNoErr(t, err)
		mustEqual(t, got, want)

		mustNoErr(t, s.Clients().Delete(ctx, "ten_a", "c1"))
		_, err = s.Clients().Get(ctx, "ten_a", "c1")
		mustErrIs(t, err, store.ErrNotFound)
		mustErrIs(t, s.Clients().Delete(ctx, "ten_a", "c1"), store.ErrNotFound)
		mustErrIs(t, s.Clients().Update(ctx, want), store.ErrNotFound)
	})

	t.Run("NativeSocialLogin", func(t *testing.T) {
		s := open(t, newStore)
		c := newClient("ten_a", "native")
		c.NativeSocialLogin = map[string]bool{"apple": true, "facebook": false, "google": true}
		c.Mobile = &store.ClientMobile{IOS: &store.ClientMobileIOS{TeamID: "ABCDEFGHIJ", AppBundleIdentifier: "com.example.native"}}
		mustNoErr(t, s.Clients().Create(ctx, c))
		c.NativeSocialLogin["apple"] = false // input must have been copied
		got, err := s.Clients().Get(ctx, "ten_a", "native")
		mustNoErr(t, err)
		mustEqual(t, got.NativeSocialLogin["apple"], true)
		got.NativeSocialLogin["apple"] = false
		again, err := s.Clients().Get(ctx, "ten_a", "native")
		mustNoErr(t, err)
		mustEqual(t, again.NativeSocialLogin["apple"], true)
		mustNoErr(t, s.Clients().Update(ctx, got))
		again, err = s.Clients().Get(ctx, "ten_a", "native")
		mustNoErr(t, err)
		mustEqual(t, again, got)
		got.NativeSocialLogin = map[string]bool{}
		mustNoErr(t, s.Clients().Update(ctx, got))
		again, err = s.Clients().Get(ctx, "ten_a", "native")
		mustNoErr(t, err)
		mustEqual(t, again.NativeSocialLogin, map[string]bool{})
		got.NativeSocialLogin = nil
		mustNoErr(t, s.Clients().Update(ctx, got))
		again, err = s.Clients().Get(ctx, "ten_a", "native")
		mustNoErr(t, err)
		mustEqual(t, again.NativeSocialLogin, map[string]bool(nil))
	})

	t.Run("DeleteCascades", func(t *testing.T) {
		s := open(t, newStore)
		mustNoErr(t, s.Clients().Create(ctx, newClient("ten_a", "gone")))
		mustNoErr(t, s.Clients().Create(ctx, newClient("ten_a", "kept")))
		mustNoErr(t, s.Clients().Create(ctx, newClient("ten_b", "gone")))
		for _, tn := range []string{"ten_a", "ten_b"} {
			mustNoErr(t, s.ClientGrants().Create(ctx, newClientGrant(tn, "cg_gone", "gone", "https://api.test")))
			_, err := s.UserGrants().Upsert(ctx, newUserGrant(tn, "ug_gone", "gone", "auth0|u1", "https://api.test", "read"))
			mustNoErr(t, err)
			rt := newRefreshToken(tn, "rt_gone", "h_gone", "f_gone")
			rt.ClientID = "gone"
			mustNoErr(t, s.RefreshTokens().Create(ctx, rt))
		}
		mustNoErr(t, s.ClientGrants().Create(ctx, newClientGrant("ten_a", "cg_kept", "kept", "https://api.test")))
		_, err := s.UserGrants().Upsert(ctx, newUserGrant("ten_a", "ug_kept", "kept", "auth0|u1", "https://api.test", "read"))
		mustNoErr(t, err)
		rt := newRefreshToken("ten_a", "rt_kept", "h_kept", "f_kept")
		rt.ClientID = "kept"
		mustNoErr(t, s.RefreshTokens().Create(ctx, rt))

		mustNoErr(t, s.Clients().Delete(ctx, "ten_a", "gone"))

		_, err = s.ClientGrants().Find(ctx, "ten_a", "gone", "https://api.test", store.SubjectTypeClient)
		mustErrIs(t, err, store.ErrNotFound)
		_, err = s.UserGrants().Find(ctx, "ten_a", "gone", "auth0|u1", "https://api.test")
		mustErrIs(t, err, store.ErrNotFound)
		_, err = s.RefreshTokens().GetByTokenHash(ctx, "ten_a", "h_gone")
		mustErrIs(t, err, store.ErrNotFound)
		// Other clients and the same client ID in another tenant keep theirs.
		_, err = s.ClientGrants().Find(ctx, "ten_a", "kept", "https://api.test", store.SubjectTypeClient)
		mustNoErr(t, err)
		_, err = s.UserGrants().Find(ctx, "ten_a", "kept", "auth0|u1", "https://api.test")
		mustNoErr(t, err)
		_, err = s.RefreshTokens().GetByTokenHash(ctx, "ten_a", "h_kept")
		mustNoErr(t, err)
		_, err = s.ClientGrants().Find(ctx, "ten_b", "gone", "https://api.test", store.SubjectTypeClient)
		mustNoErr(t, err)
		_, err = s.UserGrants().Find(ctx, "ten_b", "gone", "auth0|u1", "https://api.test")
		mustNoErr(t, err)
		_, err = s.RefreshTokens().GetByTokenHash(ctx, "ten_b", "h_gone")
		mustNoErr(t, err)
	})

	t.Run("ThirdPartyFields", func(t *testing.T) {
		s := open(t, newStore)
		yes, no := true, false
		for i, skip := range []*bool{nil, &yes, &no} {
			c := newClient("ten_a", "tp"+string(rune('0'+i)))
			c.IsFirstParty = false
			c.ThirdPartySecurityMode = store.SecurityModePermissive
			c.RedirectionPolicy = store.RedirectionPolicyAllowAlways
			c.SkipNonVerifiableCallbackURIConfirmationPrompt = skip
			mustNoErr(t, s.Clients().Create(ctx, c))
			got, err := s.Clients().Get(ctx, "ten_a", c.ClientID)
			mustNoErr(t, err)
			mustEqual(t, got, c)
		}
		got, err := s.Clients().Get(ctx, "ten_a", "tp1")
		mustNoErr(t, err)
		*got.SkipNonVerifiableCallbackURIConfirmationPrompt = false // must not reach the store
		again, err := s.Clients().Get(ctx, "ten_a", "tp1")
		mustNoErr(t, err)
		mustEqual(t, *again.SkipNonVerifiableCallbackURIConfirmationPrompt, true)
	})

	t.Run("RequirePAR", func(t *testing.T) {
		s := open(t, newStore)
		c := newClient("ten_a", "par")
		c.RequirePushedAuthorizationRequests = true
		mustNoErr(t, s.Clients().Create(ctx, c))
		got, err := s.Clients().Get(ctx, "ten_a", "par")
		mustNoErr(t, err)
		mustEqual(t, got, c)

		c.RequirePushedAuthorizationRequests = false
		mustNoErr(t, s.Clients().Update(ctx, c))
		got, err = s.Clients().Get(ctx, "ten_a", "par")
		mustNoErr(t, err)
		mustEqual(t, got, c)
	})

	t.Run("OrganizationFields", func(t *testing.T) {
		s := open(t, newStore)
		c := newClient("ten_a", "orgs")
		mustNoErr(t, s.Clients().Create(ctx, c))
		got, err := s.Clients().Get(ctx, "ten_a", "orgs")
		mustNoErr(t, err)
		mustEqual(t, got, c) // unset by default

		c.OrganizationUsage = store.OrgUsageRequire
		c.OrganizationRequireBehavior = store.OrgBehaviorPreLoginPrompt
		c.OrganizationDiscoveryMethods = []string{store.OrgDiscoveryEmail, store.OrgDiscoveryName}
		mustNoErr(t, s.Clients().Update(ctx, c))
		got, err = s.Clients().Get(ctx, "ten_a", "orgs")
		mustNoErr(t, err)
		mustEqual(t, got, c)
		got.OrganizationDiscoveryMethods[0] = "changed" // must not reach the store
		again, err := s.Clients().Get(ctx, "ten_a", "orgs")
		mustNoErr(t, err)
		mustEqual(t, again.OrganizationDiscoveryMethods[0], store.OrgDiscoveryEmail)

		c.OrganizationUsage, c.OrganizationRequireBehavior, c.OrganizationDiscoveryMethods = "", "", nil
		mustNoErr(t, s.Clients().Update(ctx, c))
		got, err = s.Clients().Get(ctx, "ten_a", "orgs")
		mustNoErr(t, err)
		mustEqual(t, got, c)
	})

	t.Run("SealedSecrets", func(t *testing.T) {
		s := open(t, newStore)
		exp := ts(72 * time.Hour)
		c := newClient("ten_a", "sealed")
		c.Secrets = []store.ClientSecret{
			{Sealed: []byte{0x00, 0xff, '{', '"', 0x80, 0x7f}, CreatedAt: ts(0)},
			{Hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA", CreatedAt: ts(time.Hour), ExpiresAt: &exp},
		}
		mustNoErr(t, s.Clients().Create(ctx, c))
		got, err := s.Clients().Get(ctx, "ten_a", "sealed")
		mustNoErr(t, err)
		mustEqual(t, got, c)

		// A returned blob is a copy.
		got.Secrets[0].Sealed[0] = 0x42
		again, err := s.Clients().Get(ctx, "ten_a", "sealed")
		mustNoErr(t, err)
		mustEqual(t, again.Secrets[0].Sealed, []byte{0x00, 0xff, '{', '"', 0x80, 0x7f})

		// Converting to the sealed form drops the hash.
		c.Secrets = []store.ClientSecret{{Sealed: []byte("sealed-v2"), CreatedAt: ts(2 * time.Hour)}}
		mustNoErr(t, s.Clients().Update(ctx, c))
		got, err = s.Clients().Get(ctx, "ten_a", "sealed")
		mustNoErr(t, err)
		mustEqual(t, got, c)
		mustEqual(t, got.Secrets[0].Hash, "")
	})

	t.Run("TenantIsolation", func(t *testing.T) {
		s := open(t, newStore)
		a := newClient("ten_a", "same-id")
		b := newClient("ten_b", "same-id")
		b.Name = "Tenant B app"
		mustNoErr(t, s.Clients().Create(ctx, a))
		mustNoErr(t, s.Clients().Create(ctx, b))

		got, err := s.Clients().Get(ctx, "ten_b", "same-id")
		mustNoErr(t, err)
		mustEqual(t, got.Name, "Tenant B app")
		_, err = s.Clients().Get(ctx, "ten_c", "same-id")
		mustErrIs(t, err, store.ErrNotFound)
	})

	t.Run("ReturnsCopies", func(t *testing.T) {
		s := open(t, newStore)
		in := newClient("ten_a", "c1")
		mustNoErr(t, s.Clients().Create(ctx, in))
		*in.Secrets[1].ExpiresAt = ts(0)
		in.GrantTypes[0] = "mutated"

		got, err := s.Clients().Get(ctx, "ten_a", "c1")
		mustNoErr(t, err)
		mustEqual(t, got, newClient("ten_a", "c1"))
	})

	t.Run("ListOrderedByCreatedAtThenClientID", func(t *testing.T) {
		s := open(t, newStore)
		for _, c := range []struct {
			id      string
			created time.Duration
		}{{"zz", 0}, {"aa", time.Hour}, {"mm", 0}, {"bb", time.Hour}, {"yy", -time.Hour}} {
			x := newClient("ten_a", c.id)
			x.CreatedAt = ts(c.created)
			mustNoErr(t, s.Clients().Create(ctx, x))
		}
		mustNoErr(t, s.Clients().Create(ctx, newClient("ten_b", "other")))
		got, total, err := s.Clients().List(ctx, "ten_a", store.ClientFilter{}, store.Page{})
		mustNoErr(t, err)
		mustEqual(t, total, 5)
		mustEqual(t, clientIDs(got), []string{"yy", "mm", "zz", "aa", "bb"})
	})

	t.Run("ListFilterAndPage", func(t *testing.T) {
		s := open(t, newStore)
		yes, no := true, false
		for i, c := range []struct {
			id    string
			typ   store.AppType
			first bool
		}{
			{"c1", store.AppTypeSPA, true},
			{"c2", store.AppTypeNative, false},
			{"c3", store.AppTypeRegularWeb, true},
			{"c4", store.AppTypeSPA, false},
			{"c5", store.AppTypeNonInteractive, true},
			{"c6", store.AppTypeSPA, true},
		} {
			x := newClient("ten_a", c.id)
			x.AppType, x.IsFirstParty, x.CreatedAt = c.typ, c.first, ts(time.Duration(i)*time.Minute)
			mustNoErr(t, s.Clients().Create(ctx, x))
		}
		other := newClient("ten_b", "c7")
		other.AppType = store.AppTypeSPA
		mustNoErr(t, s.Clients().Create(ctx, other))
		check := func(name string, f store.ClientFilter, p store.Page, wantIDs []string, wantTotal int) {
			t.Helper()
			got, total, err := s.Clients().List(ctx, "ten_a", f, p)
			mustNoErr(t, err)
			if len(wantIDs) == 0 {
				mustEqual(t, len(got), 0)
			} else {
				mustEqual(t, clientIDs(got), wantIDs)
			}
			mustEqual(t, total, wantTotal)
		}
		spa, native := string(store.AppTypeSPA), string(store.AppTypeNative)
		check("Type", store.ClientFilter{AppTypes: []string{spa}}, store.Page{}, []string{"c1", "c4", "c6"}, 3)
		check("Types", store.ClientFilter{AppTypes: []string{spa, native}}, store.Page{}, []string{"c1", "c2", "c4", "c6"}, 4)
		check("Unknown type", store.ClientFilter{AppTypes: []string{"nope"}}, store.Page{}, nil, 0)
		check("First party", store.ClientFilter{IsFirstParty: &yes}, store.Page{}, []string{"c1", "c3", "c5", "c6"}, 4)
		check("Third party", store.ClientFilter{IsFirstParty: &no}, store.Page{}, []string{"c2", "c4"}, 2)
		check("Both", store.ClientFilter{AppTypes: []string{spa}, IsFirstParty: &yes}, store.Page{}, []string{"c1", "c6"}, 2)
		check("Page", store.ClientFilter{}, store.Page{Offset: 2, Limit: 2}, []string{"c3", "c4"}, 6)
		check("Last page", store.ClientFilter{}, store.Page{Offset: 5, Limit: 2}, []string{"c6"}, 6)
		check("Past the end", store.ClientFilter{}, store.Page{Offset: 9, Limit: 2}, nil, 6)
		check("Filter and page", store.ClientFilter{AppTypes: []string{spa}}, store.Page{Offset: 1, Limit: 1}, []string{"c4"}, 3)
		check("Checkpoint", store.ClientFilter{After: &store.ClientCursor{CreatedAt: ts(time.Minute), ClientID: "c2"}}, store.Page{Limit: 2}, []string{"c3", "c4"}, 4)
		check("Query exact", store.ClientFilter{Query: `name:"App c4"`}, store.Page{}, []string{"c4"}, 1)
		check("Query prefix", store.ClientFilter{Query: `client_id:c* AND is_first_party:false`}, store.Page{Offset: 1, Limit: 1}, []string{"c4"}, 2)
		check("Query OR", store.ClientFilter{Query: `client_id:c2 OR client_id:c5 AND is_first_party:true`}, store.Page{}, []string{"c2", "c5"}, 2)
		check("Query case sensitive", store.ClientFilter{Query: `name:app*`}, store.Page{}, nil, 0)
		check("Query SQL metacharacters", store.ClientFilter{Query: `name:"App c%"`}, store.Page{}, nil, 0)
		_, _, err := s.Clients().List(ctx, "ten_a", store.ClientFilter{Query: `unknown:x`}, store.Page{})
		mustErrIs(t, err, store.ErrInvalid)

		check("Offset only", store.ClientFilter{}, store.Page{Offset: 4}, []string{"c5", "c6"}, 6)
	})
}

func clientIDs(cs []*store.Client) []string {
	var ids []string
	for _, c := range cs {
		ids = append(ids, c.ClientID)
	}
	return ids
}

func testOIDCClientSettings(t *testing.T, newStore Factory) {
	ctx := t.Context()
	s := open(t, newStore)
	yes, no := true, false
	want := newClient("ten_a", "oidc-controls")
	want.OIDCSupport = &store.OIDCSupport{IsAllowed: true, AllowAllScopes: &no, AllowedScopes: []string{"email", "phone"}}
	want.OIDCLogout = &store.OIDCLogout{BackchannelURLs: []string{"https://rp.example.test/logout"}, InitiatorsMode: "custom", Initiators: []string{"rp-logout", "idp-logout"}, IncludeSessionMetadata: &yes}
	want.IDTokenAlg = "PS256"
	mustNoErr(t, s.Clients().Create(ctx, want))
	got, err := s.Clients().Get(ctx, "ten_a", want.ClientID)
	mustNoErr(t, err)
	mustEqual(t, got, want)
	got.OIDCSupport.AllowedScopes[0] = "profile"
	*got.OIDCSupport.AllowAllScopes = true
	got.OIDCLogout.BackchannelURLs[0] = "https://mutated.example.test/logout"
	*got.OIDCLogout.IncludeSessionMetadata = false
	again, err := s.Clients().Get(ctx, "ten_a", want.ClientID)
	mustNoErr(t, err)
	mustEqual(t, again, want)
	want.IDTokenAlg = "HS256"
	want.OIDCSupport = &store.OIDCSupport{IsAllowed: false}
	want.OIDCLogout = nil
	mustNoErr(t, s.Clients().Update(ctx, want))
	got, err = s.Clients().Get(ctx, "ten_a", want.ClientID)
	mustNoErr(t, err)
	mustEqual(t, got, want)
	mustErrIs(t, func() error { _, err := s.Clients().Get(ctx, "ten_b", want.ClientID); return err }(), store.ErrNotFound)
}

// testClientAddons is Plan 37a: the samlp add-on round trips, is copied on
// read and can be removed.
func testClientAddons(t *testing.T, newStore Factory) {
	ctx := t.Context()
	s := open(t, newStore)
	yes, no := true, false
	lifetime := 600
	want := newClient("ten_a", "saml-app")
	want.Addons = &store.ClientAddons{SAMLP: &store.SAMLAddon{
		Audience: "urn:sp", Recipient: "https://sp.example.test/acs", SignResponse: &yes, CreateUpnClaim: &no,
		LifetimeInSeconds: &lifetime, NameIdentifierProbes: []string{"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"},
		Mappings: map[string][]string{"email": {"mail"}, "groups": {"memberOf", "groups"}},
		Logout:   &store.SAMLAddonLogout{Callback: "https://sp.example.test/slo", SLOEnabled: &yes},
	}}
	mustNoErr(t, s.Clients().Create(ctx, want))
	got, err := s.Clients().Get(ctx, "ten_a", want.ClientID)
	mustNoErr(t, err)
	mustEqual(t, got, want)
	got.Addons.SAMLP.Mappings["email"][0] = "mutated"
	got.Addons.SAMLP.NameIdentifierProbes[0] = "mutated"
	*got.Addons.SAMLP.SignResponse = false
	again, err := s.Clients().Get(ctx, "ten_a", want.ClientID)
	mustNoErr(t, err)
	mustEqual(t, again, want)
	want.Addons = nil
	mustNoErr(t, s.Clients().Update(ctx, want))
	got, err = s.Clients().Get(ctx, "ten_a", want.ClientID)
	mustNoErr(t, err)
	mustEqual(t, got, want)
}

// testClientAliases is Plan 37b: the wsfed add-on, client_aliases and
// form_template round trip; an alias is unique within a tenant (LR37b-3),
// freed when its client drops it or is deleted, and found by
// ClientFilter.Alias.
func testClientAliases(t *testing.T, newStore Factory) {
	ctx := t.Context()
	s := open(t, newStore)
	a := newClient("ten_a", "wsfed-a")
	a.Addons = &store.ClientAddons{WSFed: []byte(`{"note":"kept"}`)}
	a.ClientAliases = []string{"urn:sharepoint:portal", "https://rp.example.test/"}
	a.FormTemplate = "<form>{{wresult}}</form>"
	mustNoErr(t, s.Clients().Create(ctx, a))
	got, err := s.Clients().Get(ctx, "ten_a", a.ClientID)
	mustNoErr(t, err)
	mustEqual(t, got, a)
	got.ClientAliases[0] = "mutated"
	again, err := s.Clients().Get(ctx, "ten_a", a.ClientID)
	mustNoErr(t, err)
	mustEqual(t, again, a)

	byAlias := func(tenantID, alias string) []string {
		t.Helper()
		cs, total, err := s.Clients().List(ctx, tenantID, store.ClientFilter{Alias: alias}, store.Page{})
		mustNoErr(t, err)
		ids := []string{}
		for _, c := range cs {
			ids = append(ids, c.ClientID)
		}
		if total != len(ids) {
			t.Fatalf("total %d for %v", total, ids)
		}
		return ids
	}
	mustEqual(t, byAlias("ten_a", "urn:sharepoint:portal"), []string{"wsfed-a"})
	mustEqual(t, byAlias("ten_a", "https://rp.example.test/"), []string{"wsfed-a"})
	mustEqual(t, byAlias("ten_a", "urn:other"), []string{})
	mustEqual(t, byAlias("ten_b", "urn:sharepoint:portal"), []string{})

	// Another client in the tenant cannot take an alias; another tenant can.
	b := newClient("ten_a", "wsfed-b")
	b.ClientAliases = []string{"urn:sharepoint:portal"}
	mustErrIs(t, s.Clients().Create(ctx, b), store.ErrConflict)
	_, err = s.Clients().Get(ctx, "ten_a", "wsfed-b")
	mustErrIs(t, err, store.ErrNotFound)
	b.ClientAliases = []string{"urn:b"}
	mustNoErr(t, s.Clients().Create(ctx, b))
	b.ClientAliases = []string{"urn:b", "https://rp.example.test/"}
	mustErrIs(t, s.Clients().Update(ctx, b), store.ErrConflict)
	got, err = s.Clients().Get(ctx, "ten_a", "wsfed-b")
	mustNoErr(t, err)
	mustEqual(t, got.ClientAliases, []string{"urn:b"})
	other := newClient("ten_b", "wsfed-a")
	other.ClientAliases = []string{"urn:sharepoint:portal"}
	mustNoErr(t, s.Clients().Create(ctx, other))

	// Dropping an alias frees it; an update that keeps it is no conflict.
	a.ClientAliases = []string{"https://rp.example.test/"}
	mustNoErr(t, s.Clients().Update(ctx, a))
	mustNoErr(t, s.Clients().Update(ctx, a))
	mustEqual(t, byAlias("ten_a", "urn:sharepoint:portal"), []string{})
	b.ClientAliases = []string{"urn:b", "urn:sharepoint:portal"}
	mustNoErr(t, s.Clients().Update(ctx, b))
	mustEqual(t, byAlias("ten_a", "urn:sharepoint:portal"), []string{"wsfed-b"})

	// Deleting a client frees its aliases.
	mustNoErr(t, s.Clients().Delete(ctx, "ten_a", "wsfed-a"))
	mustEqual(t, byAlias("ten_a", "https://rp.example.test/"), []string{})
	c := newClient("ten_a", "wsfed-c")
	c.ClientAliases = []string{"https://rp.example.test/"}
	mustNoErr(t, s.Clients().Create(ctx, c))

	// Clearing everything round trips as empty.
	c.ClientAliases, c.FormTemplate, c.Addons = nil, "", nil
	mustNoErr(t, s.Clients().Update(ctx, c))
	got, err = s.Clients().Get(ctx, "ten_a", "wsfed-c")
	mustNoErr(t, err)
	mustEqual(t, got, c)
}
