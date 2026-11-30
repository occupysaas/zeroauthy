package seed

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/zeroauthy/zeroauthy/internal/myorgrules"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/adhub"
	"github.com/zeroauthy/zeroauthy/internal/apirules"
	"github.com/zeroauthy/zeroauthy/internal/brandingrules"
	"github.com/zeroauthy/zeroauthy/internal/clientrules"
	"github.com/zeroauthy/zeroauthy/internal/connrules"
	"github.com/zeroauthy/zeroauthy/internal/customdomain"
	"github.com/zeroauthy/zeroauthy/internal/events"
	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/federation/rules"
	"github.com/zeroauthy/zeroauthy/internal/hostedlogin"
	"github.com/zeroauthy/zeroauthy/internal/hostname"
	"github.com/zeroauthy/zeroauthy/internal/identity"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/rpid"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/tenantsetup"
)

// Options carries deployment limits shared with the Management API.
type Options struct {
	EventsMaxStreams int
	RPIDPolicy       rpid.Policy
}

// Apply upserts everything in f. It never deletes. With f.Mode set to
// ModeCreateOnly it only creates what does not exist yet and leaves every
// existing entity as it is, so edits made in the console survive a restart.
//
// A transaction that fails with store.ErrConflict is retried once: two
// replicas seeding a fresh shared database both see a tenant (or client, or
// user) as missing, and the loser's insert conflicts. On the retry the
// winner's rows exist and are updated instead.
func Apply(ctx context.Context, st store.Store, f *File, now func() time.Time, w keys.Wrapper, options ...Options) error {
	if hasActions(f) || hasProfiles(f) {
		return errors.New("seed: Actions and token exchange profiles require ApplyWithActions")
	}
	return applyOrdinary(ctx, st, f, now, w, options...)
}

func applyOrdinary(ctx context.Context, st store.Store, f *File, now func() time.Time, w keys.Wrapper, options ...Options) error {
	err := apply(ctx, st, f, now, w, options...)
	if errors.Is(err, store.ErrConflict) {
		err = apply(ctx, st, f, now, w, options...)
	}
	return err
}

func apply(ctx context.Context, st store.Store, f *File, now func() time.Time, w keys.Wrapper, options ...Options) error {
	ctx = events.WithContext(ctx, events.Context{})
	if now == nil {
		now = time.Now
	}
	if !f.mgmtChecked {
		for _, t := range f.Tenants {
			if len(t.mgmtAudiences) > 0 {
				return fmt.Errorf("seed: tenant %q: client grants for the Management API need the server's base domain (File.CheckManagementAPI)", t.Name)
			}
		}
	}
	for _, t := range f.Tenants {
		for _, c := range t.Connections {
			if c.Options["token_endpoint_auth_method"] == "private_key_jwt" || c.Options["id_token_encrypted_response_alg"] != nil {
				if supporter, ok := st.(store.ConnectionKeysSupporter); ok && !supporter.ConnectionKeysSupported() {
					return store.ErrConnectionKeysUnavailable
				}
			}
		}
	}
	if err := checkOIDCStorage(ctx, st, f); err != nil {
		return err
	}
	if err := checkWebAuthnStorage(ctx, st, f); err != nil {
		return err
	}
	if err := checkClientCredentialsStorage(ctx, st, f); err != nil {
		return err
	}
	if e := checkDPoPStorage(ctx, st, f); e != nil {
		return e
	}
	return st.WithTx(ctx, func(tx store.Store) error {
		w := keys.ForStore(w, tx)
		validateRPIDs := []string{}
		for _, t := range f.Tenants {
			old, err := tx.Tenants().GetByName(ctx, t.Name)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			_, supplied := t.supplied["domains"]
			if (old == nil || old.Origin != store.OriginAPI && f.Mode != ModeCreateOnly) && (supplied || t.supplied == nil || old == nil) {
				validateRPIDs = append(validateRPIDs, t.Name)
			}
			if err := applyTenant(ctx, tx, f, t, now().UTC(), w, options...); err != nil {
				return fmt.Errorf("seed: tenant %q: %w", t.Name, err)
			}
		}
		policy := rpid.Policy{BaseDomain: f.baseDomain}
		if len(options) > 0 {
			policy = options[0].RPIDPolicy
		}
		policy.Store = tx
		// Validate after every alias has been reconciled: later seed entries
		// must participate in the shared-host restriction too.
		for _, name := range validateRPIDs {
			tn, err := tx.Tenants().GetByName(ctx, name)
			if err != nil {
				return err
			}
			for host, rp := range tn.DomainRPIDs {
				if err := policy.Validate(ctx, tn.ID, host, rp); err != nil {
					return fmt.Errorf("seed: tenant %q alias %q: %w", name, host, err)
				}
			}
		}
		return nil
	})
}

func applyTenant(ctx context.Context, st store.Store, f *File, in Tenant, now time.Time, w keys.Wrapper, options ...Options) error {
	createOnly := f.Mode == ModeCreateOnly
	existing, err := st.Tenants().GetByName(ctx, in.Name)
	if err == nil && existing.Origin == store.OriginAPI {
		// Created through the system API: the seed never touches it.
		return nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	exists := err == nil
	domains := make([]string, len(in.Domains))
	for i, d := range in.Domains {
		var err error
		domains[i], err = hostname.NormalizeOperatorHost(d)
		if err != nil {
			return fmt.Errorf("operator alias %q: %w", d, store.ErrInvalid)
		}
	}
	// Validate the old identity before applying configuration can hide drift.
	if exists {
		if err := tenantsetup.InitializeCanonical(existing, f.baseDomain); err != nil {
			return err
		}
		if err := tenantsetup.ValidateManagementAPIIdentity(ctx, st, existing, f.baseDomain); err != nil {
			return err
		}
	}
	var tn *store.Tenant
	if createOnly && exists {
		tn = existing
		if tn.Seeded {
			// The seed no longer overwrites this tenant, so the console must
			// not warn that it does. Only the marker changes.
			tn.Seeded = false
			if err := st.Tenants().Update(ctx, tn); err != nil {
				return err
			}
		}
	} else {
		tn, err = tenantsetup.UpsertTenant(ctx, st, in.Name, now, func(tn *store.Tenant) error {
			before := tn.Clone()
			tn.FriendlyName, tn.Domains, tn.DefaultAudience = in.FriendlyName, domains, in.DefaultAudience
			tn.DomainRPIDs = maps.Clone(in.DomainRPIDs)
			tn.AllowedLogoutURLs = slices.Clone(in.AllowedLogoutURLs)
			tn.EnabledLocales = slices.Clone(in.EnabledLocales)
			tn.CustomText = in.CustomText.Clone()
			tn.SessionLifetime, tn.IdleSessionLifetime = in.SessionLifetime, in.IdleSessionLifetime
			tn.Branding = store.Branding{LogoURL: in.Branding.LogoURL, PrimaryColor: strings.ToLower(in.Branding.PrimaryColor)}
			tn.DefaultDirectory = in.DefaultDirectory
			tn.SkipNonVerifiableCallbackURIConfirmationPrompt = in.SkipNonVerifiableCallbackURIConfirmationPrompt
			tn.UseScopeDescriptionsForConsent = in.UseScopeDescriptionsForConsent
			tn.PushedAuthorizationRequestsSupported = in.PushedAuthorizationRequestsSupported
			tn.DeviceFlowCharset, tn.DeviceFlowMask = in.DeviceFlow.Charset, in.DeviceFlow.Mask
			if exists {
				preserveOmittedTenant(tn, before, in.supplied)
				if _, supplied := in.supplied["domains"]; in.supplied != nil && !supplied {
					tn.DomainRPIDs = maps.Clone(before.DomainRPIDs)
				}
			}
			if exists {
				tn.CanonicalHost = existing.CanonicalHost
			}
			if err := tenantsetup.InitializeCanonical(tn, f.baseDomain); err != nil {
				return err
			}
			// A base-domain canonical is an implicit identity, not a required
			// entry in existing operator configuration.
			if f.baseDomain == "" && tn.CanonicalHost != "" && !slices.Contains(tn.Domains, tn.CanonicalHost) {
				return fmt.Errorf("cannot remove canonical host %q: %w", tn.CanonicalHost, store.ErrConflict)
			}
			if err := applyTenantSettings(tn, in, w); err != nil {
				return err
			}
			// In create-only mode nothing is overwritten later, so there is
			// nothing to warn about.
			tn.Seeded = !createOnly
			return nil
		})
		if err != nil {
			return err
		}
		if _, supplied := in.supplied["domains"]; supplied || in.supplied == nil || !exists {
			aliases := slices.Clone(tn.Domains)
			if f.baseDomain != "" && !slices.Contains(aliases, tn.CanonicalHost) {
				aliases = append(aliases, tn.CanonicalHost)
			}
			if err := customdomain.ReconcileOperatorAliases(ctx, st, tn.ID, aliases); err != nil {
				return err
			}
		}
		tn, err = st.Tenants().Get(ctx, tn.ID)
		if err != nil {
			return err
		}
	}
	if !(createOnly && exists) {
		if err := applyPhone(ctx, st, tn.ID, &in, now, w); err != nil {
			return fmt.Errorf("phone: %w", err)
		}
		if err := applyGuardian(ctx, st, tn.ID, &in); err != nil {
			return fmt.Errorf("guardian: %w", err)
		}
		if err := applyHostedLogin(ctx, st, tn, in); err != nil {
			return fmt.Errorf("hosted login: %w", err)
		}
	}

	if f.mgmtChecked && tenant.ManagementAPIIdentifier(tn, f.baseDomain) != "" {
		if _, err := tenantsetup.ManagementAPI(ctx, st, tn, f.baseDomain, now); err != nil {
			return fmt.Errorf("management API: %w", err)
		}
	}
	if err := applyMyAccountAPI(ctx, st, tn, in, now, createOnly); err != nil {
		return fmt.Errorf("my_account_api: %w", err)
	}
	if err := applyMyOrgAPI(ctx, st, tn, in, now, createOnly); err != nil {
		return fmt.Errorf("my_organization_api: %w", err)
	}
	for _, rs := range in.ResourceServers {
		if err := applyResourceServer(ctx, st, tn.ID, rs, now, w, createOnly); err != nil {
			return fmt.Errorf("resource server %q: %w", rs.Identifier, err)
		}
	}
	for _, role := range in.Roles {
		if err := applyRole(ctx, st, tn.ID, role, createOnly); err != nil {
			return fmt.Errorf("role %q: %w", role.Name, err)
		}
	}
	for _, c := range in.Clients {
		if err := clientrules.CheckMRRTManagementAudience(c.RefreshToken.Policies, tenant.ManagementAPIIdentifier(tn, f.baseDomain)); err != nil {
			return fmt.Errorf("client %q: %w", c.ClientID, err)
		}
		if err := applyClient(ctx, st, tn.ID, c, now, w, createOnly); err != nil {
			return fmt.Errorf("client %q: %w", c.ClientID, err)
		}
	}
	if err := applyMyOrgClientConfigs(ctx, st, tn.ID, in, createOnly); err != nil {
		return err
	}
	for _, g := range in.ClientGrants {
		if err := applyClientGrant(ctx, st, tn.ID, g, now, createOnly); err != nil {
			return fmt.Errorf("client grant %q → %q: %w", g.ClientID, g.Audience, err)
		}
	}
	for _, c := range in.Connections {
		if err := applyConnection(ctx, st, tn.ID, c, now, w, createOnly); err != nil {
			return fmt.Errorf("connection %q: %w", c.Name, err)
		}
	}
	if _, supplied := in.Settings["default_audience"]; supplied && !(createOnly && exists) && tn.DefaultAudience != "" {
		if _, err := st.ResourceServers().GetByIdentifier(ctx, tn.ID, tn.DefaultAudience); err != nil {
			return fmt.Errorf("settings.default_audience must resolve within the tenant: %w", err)
		}
	}
	if _, supplied := in.Settings["default_directory"]; supplied && !(createOnly && exists) && tn.DefaultDirectory != "" {
		c, err := st.Connections().GetByName(ctx, tn.ID, tn.DefaultDirectory)
		if err != nil {
			return fmt.Errorf("settings.default_directory must resolve within the tenant: %w", err)
		}
		if c.Strategy != store.StrategyDatabase {
			return fmt.Errorf("settings.default_directory must be a supported database connection")
		}
	}
	for _, u := range in.Users {
		if err := applyUser(ctx, st, tn.ID, u, now, createOnly); err != nil {
			return fmt.Errorf("user %q: %w", u.Email, err)
		}
	}
	if len(in.Actions) == 0 {
		if err := applyEventStreams(ctx, st, tn.ID, in.EventStreams, now, w, options...); err != nil {
			return err
		}
	}
	if err := applyFormsFlows(ctx, st, tn.ID, &in, now, w); err != nil {
		return err
	}
	if err := applyLogStreams(ctx, st, tn.ID, in.LogStreams, now, w); err != nil {
		return err
	}
	if err := applyNetworkACLs(ctx, st, tn.ID, in.NetworkACLs, now); err != nil {
		return err
	}
	for _, org := range in.Organizations {
		if err := applyOrganization(ctx, st, tn.ID, org, now); err != nil {
			return fmt.Errorf("organization %q: %w", org.Name, err)
		}
	}
	return nil
}

func applyHostedLogin(ctx context.Context, st store.Store, tn *store.Tenant, in Tenant) error {
	current, err := (hostedlogin.Service{Store: st}).Load(ctx, tn.ID)
	if err != nil {
		return err
	}
	next := current.Clone()
	branding, hasBranding := in.supplied["branding"].(map[string]any)
	if in.supplied == nil {
		hasBranding = true
		branding = map[string]any{"logo_url": in.Branding.LogoURL, "primary_color": in.Branding.PrimaryColor}
	}
	if hasBranding {
		if next.Branding == nil {
			next.Branding = map[string]any{}
		}
		if _, ok := branding["logo_url"]; ok {
			if in.Branding.LogoURL == "" {
				delete(next.Branding, "logo_url")
			} else {
				next.Branding["logo_url"] = in.Branding.LogoURL
			}
		}
		if _, ok := branding["primary_color"]; ok {
			colors, _ := next.Branding["colors"].(map[string]any)
			colors = store.CloneSettings(colors)
			if colors == nil {
				colors = map[string]any{}
			}
			if in.Branding.PrimaryColor == "" {
				delete(colors, "primary")
			} else {
				colors["primary"] = strings.ToLower(in.Branding.PrimaryColor)
			}
			if len(colors) == 0 {
				delete(next.Branding, "colors")
			} else {
				next.Branding["colors"] = colors
			}
		}
	}
	if _, ok := in.supplied["custom_text"]; ok || in.supplied == nil {
		next.CustomText = in.CustomText.Clone()
	}
	if reflect.DeepEqual(current, next) {
		return nil
	}
	if err := brandingrules.ValidateUpdate(current, next); err != nil {
		return err
	}
	return st.HostedLogins().Put(ctx, next, current.Revision)
}

func applyResourceServer(ctx context.Context, st store.Store, tenantID string, in ResourceServer, now time.Time, w keys.Wrapper, createOnly bool) error {
	if rs, err := st.ResourceServers().GetByIdentifier(ctx, tenantID, in.Identifier); err == nil && (createOnly || rs.Origin == store.OriginAPI) {
		// Created through the Management API, or create-only mode: the seed
		// never touches it.
		return nil
	}
	spec := in.normalized
	if spec == nil {
		return errors.New("the resource server was not validated")
	}
	return tenantsetup.UpsertResourceServer(ctx, st, tenantID, in.Identifier, now, func(rs *store.ResourceServer) error {
		apirules.Apply(rs, spec)
		if spec.SigningAlg == apirules.SigningAlgHS256 {
			return setSigningSecret(w, rs, in.SigningSecret)
		}
		return nil
	})
}

func applyClient(ctx context.Context, st store.Store, tenantID string, in Client, now time.Time, w keys.Wrapper, createOnly bool) error {
	c, err := st.Clients().Get(ctx, tenantID, in.ClientID)
	if err == nil && (createOnly || c.Origin == store.OriginAPI) {
		// Created through the Management API, or create-only mode: the seed
		// never touches it.
		return nil
	}
	if in.OrganizationUsage != "" && in.OrganizationUsage != store.OrgUsageDeny && !store.OrganizationsSupported(st) {
		return store.ErrOrganizationsUnavailable
	}
	if in.RefreshToken.Policies != nil || in.TokenQuota != nil {
		if err := store.CheckRefreshTokensIISupport(ctx, st); err != nil {
			return err
		}
	}
	if store.ClientNeedsOIDCLogout(c) {
		if err := store.CheckOIDCLogoutSupport(ctx, st); err != nil {
			return err
		}
	}
	capable := store.ClientCredentialsAvailable(ctx, st)
	if err := tenantsetup.UpsertClient(ctx, st, tenantID, in.ClientID, now, func(c *store.Client, create bool) error {
		if err := setClient(c, create, in, now, w); err != nil {
			return err
		}
		if capable {
			setClientCredentialSettings(c, in)
		}
		return nil
	}); err != nil {
		return err
	}
	if !capable {
		return nil
	}
	return applyClientCredentials(ctx, st, tenantID, in, now)
}

func setClient(c *store.Client, create bool, in Client, now time.Time, w keys.Wrapper) error {
	spec := in.normalized
	if spec == nil {
		return errors.New("the client was not validated")
	}
	if !create {
		if err := clientrules.CheckImmutable(c, spec); err != nil {
			return fmt.Errorf("%w; use a new client_id", err)
		}
	}
	clientrules.Apply(c, spec)

	public := c.TokenEndpointAuthMethod == store.AuthMethodNone
	switch {
	case in.usesPrivateKeyJWT():
		// A private_key_jwt client authenticates with its keys; a stored
		// secret stays as it is.
	case public:
		c.Secrets = nil
	case in.ClientSecret == "":
		// Keep whatever is stored: a seed without client_secret must not
		// wipe a secret set earlier or through the Management API.
		// A client with no stored secret (new, or public until now) needs one.
		if len(c.Secrets) == 0 {
			return fmt.Errorf("client_secret is required for %s when the client has no stored secret", c.TokenEndpointAuthMethod)
		}
	case !sealedSecretMatches(w, c, in.ClientSecret):
		// A matching legacy hash is replaced too: the seed carries the
		// plaintext, so the client moves to the sealed form (D-0038).
		sealed, err := keys.SealClientSecret(w, c.TenantID, c.ClientID, in.ClientSecret)
		if err != nil {
			return err
		}
		c.Secrets = []store.ClientSecret{{Sealed: sealed, CreatedAt: now}}
	}
	if c.IDTokenAlg == "HS256" {
		if in.usesPrivateKeyJWT() {
			return errors.New("HS256 requires client-secret authentication")
		}
		raw, err := keys.ClientSigningSecret(w, c, now)
		if err != nil {
			return err
		}
		clear(raw)
	}
	return nil
}

// sealedSecretMatches reports whether one of the client's sealed secrets
// opens to plaintext, so an unchanged seed does not re-seal on every apply.
// Expiry is ignored: a secret named in the seed is the client's secret.
func sealedSecretMatches(w keys.Wrapper, c *store.Client, plaintext string) bool {
	for _, s := range c.Secrets {
		if s.Sealed == nil {
			continue
		}
		got, err := keys.OpenClientSecret(w, c.TenantID, c.ClientID, s.Sealed)
		if err == nil && subtle.ConstantTimeCompare([]byte(got), []byte(plaintext)) == 1 {
			return true
		}
	}
	return false
}

func applyClientGrant(ctx context.Context, st store.Store, tenantID string, in ClientGrant, now time.Time, createOnly bool) error {
	if in.OrganizationUsage != "" && in.OrganizationUsage != "deny" || in.AllowAnyOrganization {
		if c, ok := st.(store.OrganizationsIISupporter); ok {
			if e := c.CheckOrganizationsIISupport(ctx); e != nil {
				return e
			}
		}
		if !store.OrganizationsIISupported(st) {
			return store.ErrOrganizationsIIUnavailable
		}
		c, e := st.Clients().Get(ctx, tenantID, in.ClientID)
		if e != nil {
			return e
		}
		if !c.IsFirstParty && in.AllowAnyOrganization {
			return store.ErrInvalid
		}
	}

	g, err := st.ClientGrants().Find(ctx, tenantID, in.ClientID, in.Audience, in.SubjectType)
	switch {
	case err == nil && (createOnly || g.Origin == store.OriginAPI):
		// Created through the Management API, or create-only mode: the seed
		// never touches it.
		return nil
	case errors.Is(err, store.ErrNotFound):
		// "cgr_" and 16 letters and digits, the shape of Auth0's grant IDs.
		return st.ClientGrants().Create(ctx, &store.ClientGrant{
			TenantID: tenantID, ID: "cgr_" + secrets.RandomString(16),
			ClientID: in.ClientID, Audience: in.Audience, Scopes: slices.Clone(in.Scopes),
			SubjectType: in.SubjectType, CreatedAt: now, OrganizationUsage: in.OrganizationUsage, AllowAnyOrganization: in.AllowAnyOrganization,
		})
	case err != nil:
		return err
	default:
		g.Scopes = slices.Clone(in.Scopes)
		return st.ClientGrants().Update(ctx, g)
	}
}

func applyConnection(ctx context.Context, st store.Store, tenantID string, in Connection, now time.Time, w keys.Wrapper, createOnly bool) error {
	if in.Options["token_endpoint_auth_method"] == "private_key_jwt" || in.Options["id_token_encrypted_response_alg"] != nil {
		if supporter, ok := st.(store.ConnectionKeysSupporter); ok && !supporter.ConnectionKeysSupported() {
			return store.ErrConnectionKeysUnavailable
		}
	}

	if c, err := st.Connections().GetByName(ctx, tenantID, in.Name); err == nil && (createOnly || c.Origin == store.OriginAPI) {
		// Created through the Management API, or create-only mode: the seed
		// never touches it.
		return nil
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if in.normalized != nil {
		if err := federation.RequireMicrosoftConnection(ctx, st, &store.Connection{Strategy: in.normalized.Strategy}); err != nil {
			return err
		}
	}
	err := tenantsetup.UpsertConnection(ctx, st, tenantID, in.Name, now, func(c *store.Connection) error {
		before := store.PhoneIdentifierActive(c)
		if err := setConnection(c, in, w); err != nil {
			return err
		}
		if !before && store.PhoneIdentifierActive(c) {
			conflicts, err := connrules.PhonePrecheck(ctx, st, tenantID, in.Name)
			if err != nil {
				return err
			}
			if len(conflicts) > 0 {
				return fmt.Errorf("phone identifier pre-check found %d conflicting groups: %w", len(conflicts), store.ErrConflict)
			}
		}
		return nil
	})
	if err != nil || in.normalized == nil || in.normalized.Strategy != rules.AD {
		return err
	}
	return provisionAD(ctx, st, tenantID, in.Name, now, w)
}

// provisionAD gives a seeded ad connection its provisioning ticket and
// signing key once (Plan 38a): tickets are created where the connection
// lives, never copied from a seed.
func provisionAD(ctx context.Context, st store.Store, tenantID, name string, now time.Time, w keys.Wrapper) error {
	repo, err := store.ADHub(ctx, st)
	if err != nil {
		return err
	}
	c, err := st.Connections().GetByName(ctx, tenantID, name)
	if err != nil {
		return err
	}
	if _, err := repo.GetADProvisioning(ctx, tenantID, c.ID); err == nil || !errors.Is(err, store.ErrNotFound) {
		return err
	}
	svc := &adhub.Service{Store: st, Wrapper: w, Now: func() time.Time { return now }}
	return svc.Provision(ctx, st, c)
}

func setConnection(c *store.Connection, in Connection, w keys.Wrapper) error {
	spec := in.normalized
	if spec == nil {
		return errors.New("the connection was not validated")
	}
	var prev *store.Connection
	if c.FederationRevision > 0 || len(c.FederationSecretsSealed) > 0 {
		p := *c
		prev = &p
	}
	if spec.Passwordless() {
		copySpec := in.spec()
		spec = &copySpec
		if spec.Strategy == connrules.StrategySMS {
			extra := spec.Options.Extra
			if value, ok := in.Options["twilio_token"]; ok {
				secret, err := streamEnvValue(value, true, false)
				if err != nil {
					return errors.New("passwordless credential environment reference missing or invalid")
				}
				extra["twilio_token"] = secret
			}
			if ga, ok := extra["gateway_authentication"].(map[string]any); ok {
				original, _ := in.Options["gateway_authentication"].(map[string]any)
				if value, ok := original["secret"]; ok {
					secret, err := streamEnvValue(value, true, false)
					if err != nil {
						return errors.New("passwordless credential environment reference missing or invalid")
					}
					ga["secret"] = secret
				}
			}
		}
		if errs := connrules.Normalize(spec); len(errs) > 0 {
			return errors.Join(errs...)
		}
		current := map[string]string{}
		if len(c.ConfigurationSealed) > 0 {
			var err error
			current, err = keys.OpenConnectionConfig(w, c.TenantID, c.ID, c.ConfigurationSealed)
			if err != nil {
				return err
			}
		}
		creds := connrules.MergePasswordlessSecrets(spec, current)
		c.ConfigurationSealed = nil
		if len(creds) > 0 {
			var err error
			c.ConfigurationSealed, err = keys.SealConnectionConfig(w, c.TenantID, c.ID, creds)
			if err != nil {
				return err
			}
		}
		connrules.Apply(spec, c)
		return nil
	}
	if spec.Strategy == rules.AD {
		// The connector's registration owns these options (LR38a-6).
		copySpec := *spec
		copySpec.Options.Extra = maps.Clone(spec.Options.Extra)
		if copySpec.Options.Extra == nil {
			copySpec.Options.Extra = map[string]any{}
		}
		for _, k := range rules.ADManaged {
			delete(copySpec.Options.Extra, k)
			if v, ok := c.Extra[k]; ok {
				copySpec.Options.Extra[k] = v
			}
		}
		spec = &copySpec
	}
	// The seed owns the complexity half of the password options unless it
	// names password_options; fields it does not name are left alone.
	connrules.Apply(spec, c)
	// Federated: seal the provider secret (re-using the stored blob when it
	// is unchanged), keep the immutable bindings and move the revision.
	if err := federation.ApplyConnection(w, prev, spec, c); err != nil {
		return err
	}
	// The ID is final here (generated or existing), so the AAD stays valid
	// across re-applies. Configuration is always re-sealed: sealing is
	// randomized, so there is nothing to compare, and removing it clears it.
	c.ConfigurationSealed = nil
	if len(in.Configuration) > 0 {
		if w == nil {
			return errors.New("a master key wrapper is required to seal configuration")
		}
		sealed, err := keys.SealConnectionConfig(w, c.TenantID, c.ID, in.Configuration)
		if err != nil {
			return err
		}
		c.ConfigurationSealed = sealed
	}
	return nil
}

func applyUser(ctx context.Context, st store.Store, tenantID string, in User, now time.Time, createOnly bool) error {
	u, err := st.Users().FindByLogin(ctx, tenantID, in.Connection, in.Email)
	if err == nil && createOnly {
		return nil
	}
	create := errors.Is(err, store.ErrNotFound)
	if err != nil && !create {
		return err
	}
	if !create {
		// A seeded user that was since linked into another user (D-0043)
		// is found through its linked identity; the entry must not
		// rewrite the primary's profile or password.
		if id := u.IdentityByLogin(in.Connection, in.Email); id != nil && id.Linked() {
			slog.WarnContext(ctx, "seed: user skipped: it is now linked into another user",
				"tenant", tenantID, "connection", in.Connection, "identity", id.Provider+"|"+id.UserID, "primary", u.UserID)
			return nil
		}
	}
	if create {
		id := secrets.RandomHex(12)
		u = &store.User{
			TenantID: tenantID, UserID: store.StrategyDatabase + "|" + id, CreatedAt: now,
			Identities: []store.Identity{{Connection: in.Connection, Provider: store.StrategyDatabase, UserID: id}},
		}
	}
	if err := federation.RequireMicrosoftUser(ctx, st, u); err != nil {
		return err
	}
	u.Email, u.EmailVerified, u.Username = in.Email, in.EmailVerified, in.Username
	u.Name, u.Nickname, u.Picture, u.Blocked = in.Name, in.Nickname, in.Picture, in.Blocked
	u.GivenName, u.FamilyName = in.GivenName, in.FamilyName
	if u.Name == "" {
		u.Name = in.Email
	}
	if u.Nickname == "" {
		u.Nickname = strings.SplitN(in.Email, "@", 2)[0]
	}
	u.UpdatedAt = now
	conn, err := st.Connections().GetByName(ctx, tenantID, in.Connection)
	if err != nil {
		return err
	}
	password := identity.EffectivePassword(conn, in.Password)
	var newHash string
	for i := range u.Identities {
		// Only the user's own identity: a linked one keeps its password.
		if u.Identities[i].Connection != in.Connection || u.Identities[i].Linked() {
			continue
		}
		if ok, err := secrets.Verify(u.Identities[i].PasswordHash, password); err == nil && ok {
			continue
		}
		h, err := secrets.Hash(password)
		if err != nil {
			return err
		}
		u.Identities[i].PasswordHash = h
		u.Identities[i].ImportedHash = "" // at most one of the two is set
		newHash = h
	}
	if create {
		err = st.Users().Create(ctx, u)
	} else {
		err = st.Users().Update(ctx, u)
	}
	if err != nil || newHash == "" {
		return err
	}
	// A password the seed sets counts as the user's newest.
	return identity.RecordPassword(ctx, st, conn, u.UserID, newHash)
}

// applyMyAccountAPI activates or removes the My Account API (LR42a-7) and
// checks that grants to it name the canonical host's audience.
func applyMyAccountAPI(ctx context.Context, st store.Store, tn *store.Tenant, in Tenant, now time.Time, createOnly bool) error {
	id := tenant.MyAccountIdentifier(tn)
	for _, g := range in.ClientGrants {
		if isMyAccountAudience(g.Audience) && g.Audience != id {
			return fmt.Errorf("client grant audience %q is not the tenant's My Account API %q", g.Audience, id)
		}
	}
	if in.MyAccountAPI == nil {
		return nil
	}
	if in.MyAccountAPI.Active {
		if createOnly {
			if _, err := st.ResourceServers().GetByIdentifier(ctx, tn.ID, id); err == nil {
				return nil
			}
		}
		_, err := tenantsetup.MyAccountAPI(ctx, st, tn, now)
		return err
	}
	if createOnly {
		return nil
	}
	rs, err := st.ResourceServers().GetByIdentifier(ctx, tn.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !rs.IsSystem {
		return nil
	}
	return st.ResourceServers().Delete(ctx, tn.ID, rs.ID)
}

// applyMyOrgAPI activates or removes the My Organization API (Plan 42b)
// and checks that grants and role permissions name the canonical host's
// audience.
func applyMyOrgAPI(ctx context.Context, st store.Store, tn *store.Tenant, in Tenant, now time.Time, createOnly bool) error {
	id := tenant.MyOrgIdentifier(tn)
	for _, g := range in.ClientGrants {
		if isMyOrgAudience(g.Audience) && g.Audience != id {
			return fmt.Errorf("client grant audience %q is not the tenant's My Organization API %q", g.Audience, id)
		}
	}
	for _, r := range in.Roles {
		for _, p := range r.Permissions {
			if isMyOrgAudience(p.ResourceServerIdentifier) && p.ResourceServerIdentifier != id {
				return fmt.Errorf("role %q: %q is not the tenant's My Organization API %q", r.Name, p.ResourceServerIdentifier, id)
			}
		}
	}
	if in.MyOrganizationAPI == nil {
		return nil
	}
	if in.MyOrganizationAPI.Active {
		if createOnly {
			if _, err := st.ResourceServers().GetByIdentifier(ctx, tn.ID, id); err == nil {
				return nil
			}
		}
		_, err := tenantsetup.MyOrgAPI(ctx, st, tn, now)
		return err
	}
	if createOnly {
		return nil
	}
	rs, err := st.ResourceServers().GetByIdentifier(ctx, tn.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil || !rs.IsSystem {
		return err
	}
	return st.ResourceServers().Delete(ctx, tn.ID, rs.ID)
}

// applyMyOrgClientConfigs stores the clients' my_organization_configuration.
func applyMyOrgClientConfigs(ctx context.Context, st store.Store, tid string, in Tenant, createOnly bool) error {
	for _, c := range in.Clients {
		if c.MyOrganizationConfiguration == nil {
			continue
		}
		raw, err := json.Marshal(c.MyOrganizationConfiguration)
		if err != nil {
			return fmt.Errorf("client %q: %w", c.ClientID, err)
		}
		cfg, err := myorgrules.Parse(raw)
		if err != nil {
			return fmt.Errorf("client %q: %w", c.ClientID, err)
		}
		if id := cfg.InvitationLandingClientID; id != "" {
			if _, err := st.Clients().Get(ctx, tid, id); err != nil {
				return fmt.Errorf("client %q: invitation_landing_client_id %q: %w", c.ClientID, id, err)
			}
		}
		repo, err := store.MyOrg(ctx, st)
		if err != nil {
			return fmt.Errorf("client %q: %w", c.ClientID, err)
		}
		if createOnly {
			if _, err := repo.GetMyOrgClientConfig(ctx, tid, c.ClientID); err == nil {
				continue
			}
		}
		doc, _ := json.Marshal(cfg)
		if err := repo.PutMyOrgClientConfig(ctx, &store.MyOrgClientConfig{TenantID: tid, ClientID: c.ClientID, Doc: doc}); err != nil {
			return fmt.Errorf("client %q: %w", c.ClientID, err)
		}
	}
	return nil
}
