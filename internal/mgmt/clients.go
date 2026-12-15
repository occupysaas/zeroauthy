package mgmt

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/zeroauthy/zeroauthy/internal/customdomain"
	"github.com/zeroauthy/zeroauthy/internal/myorgrules"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zeroauthy/zeroauthy/internal/actions"
	"github.com/zeroauthy/zeroauthy/internal/cimd"
	"github.com/zeroauthy/zeroauthy/internal/clientrules"
	"github.com/zeroauthy/zeroauthy/internal/customdb"
	"github.com/zeroauthy/zeroauthy/internal/email"
	"github.com/zeroauthy/zeroauthy/internal/events"
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/logout"
	"github.com/zeroauthy/zeroauthy/internal/logs"
	"github.com/zeroauthy/zeroauthy/internal/logscrub"
	"github.com/zeroauthy/zeroauthy/internal/orglogin"
	"github.com/zeroauthy/zeroauthy/internal/passwordless"
	"github.com/zeroauthy/zeroauthy/internal/phone"
	"github.com/zeroauthy/zeroauthy/internal/protection"
	"github.com/zeroauthy/zeroauthy/internal/quotarules"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/system"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/tenantrules"
	"github.com/zeroauthy/zeroauthy/internal/tokenvault"
)

// Client secret lengths (M3, M4): generated secrets have 64 characters,
// supplied ones at least 48.
const (
	generatedSecretLength = 64
	minSecretLength       = 48
	maxSecretLength       = 1024
	clientIDLength        = 32
	maxNameLength         = 255
	maxBodyBytes          = 1 << 20
)

// Handlers serves the Management API and the system API.
type Handlers struct {
	// Updates reports a newer zeroauthy release for GET /api/system/version;
	// nil when the update check is off.
	Updates UpdateSource
	Logout  *logout.Service
	// NetworkACLsChanged is called with the tenant ID after every successful
	// network ACL write, so this replica's enforcement reloads at once
	// (Plan 38c, LR38c-9); nil does nothing.
	NetworkACLsChanged func(tenantID string)
	// TokenVault revokes connected accounts' provider tokens when their user
	// or connection is deleted (Plan 43); nil skips revocation.
	TokenVault *tokenvault.Service
	// CIMD fetches and registers Client ID Metadata Document clients (Plan
	// 41b); nil leaves the CIMD routes unavailable.
	CIMD *cimd.Registrar
	// AD serves ad connections (Plan 38a); nil refuses creating them.
	AD ADConnections
	// LogsConfig carries deployment-wide stream transport policy.
	LogsConfig     logs.Config
	EventsConfig   events.Config
	EventDeliverer EventDeliverer

	Recorder logs.Recorder
	// Actions runs draft tests and queues and recovers dependency builds.
	Actions    *actions.Engine
	Protection *protection.Service
	// Domains serves the custom-domain operations; nil answers 503.
	Domains *customdomain.Service
	// DomainChecker probes tenant domains for the console's status; nil
	// answers 503.
	DomainChecker DomainChecker
	// RestrictSharedRPIDs enforces the shared-hosting RP ID restriction (R1).
	RestrictSharedRPIDs bool
	// HostingTokenHash is the SHA-256 of hosting.domains_token; nil turns
	// GET /api/system/hosting/domains off.
	HostingTokenHash []byte
	// HostingManaged: the hosting provider attaches tenant domains.
	HostingManaged bool
	// CNAMETarget overrides the CNAME target the domain status reports.
	CNAMETarget string
	// BreachCheckerAvailable reports an actually constructed server-side checker.
	BreachCheckerAvailable bool

	Store store.Store
	// Wrapper seals and opens client secrets (D-0038).
	Wrapper keys.Wrapper
	// BaseDomain is server.base_domain, and SystemHost the system tenant's
	// canonical host, which no other tenant may claim.
	BaseDomain string
	SystemHost string
	Log        *slog.Logger
	Now        func() time.Time
	// Scripts runs custom database scripts for the system API's script
	// try; nil answers 503.
	Scripts *customdb.Client
	// Verification sends verification emails for /users; nil logs and
	// sends nothing.
	Verification VerificationSender
	EmailService *email.Service
	Passwordless *passwordless.Service
	// PhoneDispatcher sends identifier verification texts for user updates.
	PhoneDispatcher *phone.Dispatcher
	// PhoneHTTP is the HTTP client of the phone provider try routes; nil uses
	// phone.NewHTTPClient (SSRF-guarded).
	PhoneHTTP *http.Client
	// SAMLMetadata fetches samlp metadataUrl documents through the federation
	// outbound policy (Plan 37a); nil refuses metadataUrl.
	SAMLMetadata func(ctx context.Context, url string) ([]byte, error)
	// PhoneActions runs the custom phone provider's Action for try; nil
	// uses Actions.
	PhoneActions phone.ActionRunner
	// Notify wakes the job workers after a job is stored; nil does
	// nothing (the workers poll).
	Notify func()
	// Export signs and checks export download links; nil gives completed
	// exports no location and refuses every download.
	Export *ExportLink
	// TrustProxyHeaders makes the download log read the client address from
	// the proxy headers.
	TrustProxyHeaders bool
	// Keys verifies link_with ID tokens (POST /users/{id}/identities).
	Keys *keys.Manager

	// rt is the mutable runtime state (Try throttle, SSE connection
	// counts). It is a pointer so that copies such as withKeyStore's share
	// it; use h.runtime(), never the field.
	rt *handlerRuntime
	// Tests inject ticks alongside Now; production uses one second ticks.
	sseTicks func() (<-chan time.Time, func())
}

func (h *Handlers) now() time.Time {
	if h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

func (h *Handlers) log() *slog.Logger {
	if h.Log != nil {
		return slog.New(logscrub.Handler(h.Log.Handler()))
	}
	return slog.New(logscrub.Handler(slog.Default().Handler()))
}

func badBody(format string, args ...any) *Error {
	return &Error{Status: http.StatusBadRequest, Code: "invalid_body", Message: "Payload validation error: " + fmt.Sprintf(format, args...)}
}

func internalError(h *Handlers, r *http.Request, what string, err error) *Error {
	h.log().ErrorContext(r.Context(), "management API: "+what, "err", err)
	return &Error{Status: http.StatusInternalServerError, Code: "internal_error", Message: "Internal error"}
}

var errClientNotFound = &Error{Status: http.StatusNotFound, Code: "inexistent_client", Message: "The client does not exist"}

// protectedClient refuses changes to the console's own client, without
// which no operator could sign in.
func protectedClient(t *store.Tenant, clientID string) error {
	if t.Reserved && clientID == system.ConsoleClientID {
		return &Error{Status: http.StatusForbidden, Code: "operation_not_supported", Message: "The console's client is managed by zeroauthy"}
	}
	return nil
}

func resolved(r *http.Request) *store.Tenant {
	res, _ := tenant.FromContext(r.Context())
	return res.Tenant
}

// GetClients lists the tenant's applications in creation order (M6).
func (h *Handlers) GetClients(w http.ResponseWriter, r *http.Request, _ mgmtapi.GetClientsParams) {
	page, perPage, totals, err := Page(r)
	if err != nil {
		Fail(w, err)
		return
	}
	fields, include, err := Fields(r)
	if err != nil {
		Fail(w, err)
		return
	}
	q := r.URL.Query()
	for _, name := range []string{"q", "is_global", "external_client_id", "from", "take", "app_type", "is_first_party"} {
		if len(q[name]) > 1 {
			Fail(w, badQuery("Repeated parameter %s", name))
			return
		}
	}
	if q.Get("q") != "" {
		if !q.Has("from") && !q.Has("take") {
			Fail(w, badQuery("Client queries require checkpoint pagination"))
			return
		}
		for _, name := range []string{"app_type", "is_first_party", "is_global", "external_client_id"} {
			if q.Has(name) {
				Fail(w, badQuery("Client queries cannot be combined with other filters"))
				return
			}
		}
	}

	var types []string
	for _, t := range strings.Split(q.Get("app_type"), ",") {
		if t = strings.TrimSpace(t); t == "" {
			continue
		}
		if !slices.Contains(clientrules.AppTypes, t) {
			Fail(w, badQuery("Query validation error: app_type %q must be one of %v", t, clientrules.AppTypes))
			return
		}
		types = append(types, t)
	}
	var firstParty *bool
	if q.Get("is_first_party") != "" {
		v, err := boolParam(r, "is_first_party", true)
		if err != nil {
			Fail(w, err)
			return
		}
		firstParty = &v
	}
	tn := resolved(r)
	global, err := boolParam(r, "is_global", false)
	if err != nil {
		Fail(w, err)
		return
	}
	external := q.Get("external_client_id")
	if q.Has("external_client_id") && (len(external) < 1 || utf8.RuneCountInString(external) > 200 || !utf8.ValidString(external) || strings.ContainsRune(external, 0)) {
		Fail(w, badQuery("Invalid external_client_id"))
		return
	}
	if _, err := store.ParseClientQuery(q.Get("q")); err != nil {
		Fail(w, badQuery("Invalid client query"))
		return
	}
	checkpoint := q.Has("from") || q.Has("take")
	filter := store.ClientFilter{AppTypes: types, IsFirstParty: firstParty, ExternalClientID: external, Query: q.Get("q")}
	paging := store.Page{Offset: page * perPage, Limit: perPage}
	if checkpoint {
		take, _ := checkpointTake(r)
		paging = store.Page{Limit: take + 1}
		if _, _, err := ascendingClientCheckpoint(r, nil); err != nil {
			Fail(w, err)
			return
		}
		if from := q.Get("from"); from != "" {
			c := decodeTimeCursor(from)
			filter.After = &store.ClientCursor{CreatedAt: time.Unix(0, c.T), ClientID: c.ID}
		}
	}
	// The store filters before offset paging.
	got, total, err := h.Store.Clients().List(r.Context(), tn.ID,
		filter, paging)
	if err != nil {
		Fail(w, internalError(h, r, "list clients", err))
		return
	}
	if global {
		got = nil
		total = 0
	}
	next := ""
	if checkpoint {
		got, next, err = ascendingClientCheckpoint(r, got)
		if err != nil {
			Fail(w, err)
			return
		}
	}
	reveal := callerHas(r, "read:client_keys")
	out := make([]map[string]any, 0, len(got))
	for _, c := range got {
		out = append(out, Project(h.clientView(r.Context(), tn, c, reveal), fields, include))
	}
	if checkpoint {
		result := map[string]any{"clients": out}
		if next != "" {
			result["next"] = next
		}
		writeJSON(w, 200, result)
		return
	}
	WritePage(w, "clients", out, page, perPage, total, totals)
}

// GetClient returns one application.
func (h *Handlers) GetClient(w http.ResponseWriter, r *http.Request, id string, _ mgmtapi.GetClientParams) {
	fields, include, err := Fields(r)
	if err != nil {
		Fail(w, err)
		return
	}
	tn := resolved(r)
	c, err := h.Store.Clients().Get(r.Context(), tn.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		Fail(w, errClientNotFound)
		return
	}
	if err != nil {
		Fail(w, internalError(h, r, "get client", err))
		return
	}
	writeJSON(w, http.StatusOK, Project(h.clientView(r.Context(), tn, c, callerHas(r, "read:client_keys")), fields, include))
}

// CreateClient creates an application. The API applies its own defaults;
// the console sends per-type defaults (D-0039).
func (h *Handlers) CreateClient(w http.ResponseWriter, r *http.Request) {
	body, err := decodeObject(r)
	if err != nil {
		Fail(w, err)
		return
	}
	if _, ok := body["client_id"]; ok {
		// Auth0 refuses a caller-supplied client ID (M10).
		Fail(w, &Error{Status: http.StatusForbidden, Code: "operation_not_supported", Message: "client_id cannot be set; it is generated"})
		return
	}
	if _, ok := body["name"]; !ok {
		Fail(w, badBody("Missing required property: name"))
		return
	}
	spec := clientrules.Spec{AppType: string(store.AppTypeRegularWeb)}
	if err := h.filterMobile(r.Context(), body); err != nil {
		Fail(w, internalError(h, r, "negotiate client mobile support", err))
		return
	}
	in, err := readClientBody(body, &spec)
	if err != nil {
		Fail(w, err)
		return
	}
	if in.cred.needsSupport() && !h.supportsClientCredentials(r.Context()) {
		Fail(w, errClientCredentialsUnavailable)
		return
	}
	pkj, err := in.cred.authenticationState(&spec, false)
	if err != nil {
		Fail(w, err)
		return
	}
	if !in.grantTypesSet {
		method := spec.TokenEndpointAuthMethod
		if method == "" {
			method = clientrules.DefaultAuthMethod(spec.AppType)
		}
		spec.GrantTypes = clientrules.DefaultGrantTypes(method)
	}
	tn := resolved(r)
	if err := h.normalize(&spec, tn); err != nil {
		Fail(w, err)
		return
	}
	if in.orgUsageSet && !store.OrganizationsSupported(h.Store) {
		Fail(w, errOrganizationsUnavailable)
		return
	}
	if err := in.cred.checkParty(&spec); err != nil {
		Fail(w, err)
		return
	}
	now := h.now()
	c := &store.Client{TenantID: tn.ID, ClientID: secrets.RandomString(clientIDLength), CreatedAt: now, Origin: store.OriginAPI}
	clientrules.Apply(c, &spec)
	if err := h.setSecret(c, in.secret, in.secretSet, now); err != nil {
		Fail(w, err)
		return
	}
	if pkj {
		c.TokenEndpointAuthMethod = ""
	}
	if err := h.checkIDTokenSigning(c); err != nil {
		Fail(w, err)
		return
	}
	err = h.Store.WithTx(r.Context(), func(tx store.Store) error {
		h := h.withKeyStore(tx)
		_ = h
		if body["oidc_support"] != nil || body["oidc_logout"] != nil || store.ClientNeedsOIDCLogout(c) {
			if err := checkOIDCSupportWrite(r.Context(), tx); err != nil {
				return err
			}
		}
		if body["addons"] != nil || store.ClientNeedsSAML(c) {
			if err := checkSAMLWrite(r.Context(), tx); err != nil {
				return err
			}
		}
		if body["client_aliases"] != nil || body["form_template"] != nil || store.ClientNeedsWSFed(c) {
			if err := checkWSFedWrite(r.Context(), tx); err != nil {
				return err
			}
		}
		if in.policiesSet || c.RequireProofOfPossession || c.TokenQuota != nil {
			if err := checkMRRTSupport(r.Context(), tx); err != nil {
				return err
			}
		}
		if err := tx.Clients().Create(r.Context(), c); err != nil {
			return aliasConflict(err)
		}
		if err := writeMyOrgConfig(r.Context(), tx, c, in); err != nil {
			return err
		}
		if err := enableAllConnections(r.Context(), tx, tn, c); err != nil {
			return err
		}
		if !in.cred.any() {
			return nil
		}
		// The credentials need the client row; the client then names them.
		if err := h.writeCredentialSettings(r.Context(), tx, c, &in.cred); err != nil {
			return err
		}
		return tx.Clients().Update(r.Context(), c)
	})
	if err != nil {
		h.failTx(w, r, "create client", err)
		return
	}
	logDetails(r, "create client", "client_id", c.ClientID)
	writeJSON(w, http.StatusCreated, h.clientView(r.Context(), tn, c, callerHas(r, "read:client_keys")))
}

// enableAllConnections enables every connection of the tenant for a new
// first-party client when flags.enable_client_connections is on (Auth0's
// default, issue #154). Third-party clients only use domain connections, and
// the reserved system tenant keeps its Operators connection to the console.
func enableAllConnections(ctx context.Context, tx store.Store, tn *store.Tenant, c *store.Client) error {
	if tn.Reserved || !c.IsFirstParty || !tenantrules.ClientConnections(tn) {
		return nil
	}
	conns, _, err := tx.Connections().List(ctx, tn.ID, store.ConnectionFilter{}, store.Page{})
	if err != nil {
		return err
	}
	for _, conn := range conns {
		if slices.Contains(conn.EnabledClients, c.ClientID) {
			continue
		}
		conn.EnabledClients = append(conn.EnabledClients, c.ClientID)
		if err := tx.Connections().Update(ctx, conn); err != nil {
			return err
		}
	}
	return nil
}

// UpdateClient changes the fields the body names.
func (h *Handlers) UpdateClient(w http.ResponseWriter, r *http.Request, id string) {
	body, err := decodeObject(r)
	if err != nil {
		Fail(w, err)
		return
	}
	// update:clients for settings, update:client_keys for the secret (M3).
	_, hasSecret := body["client_secret"]
	if hasSecret && !callerHas(r, "update:client_keys") {
		Fail(w, &Error{Status: http.StatusForbidden, Code: "insufficient_scope", Message: "Insufficient scope, expected: update:client_keys"})
		return
	}
	if (len(body) > 1 || !hasSecret) && !callerHas(r, "update:clients") {
		Fail(w, &Error{Status: http.StatusForbidden, Code: "insufficient_scope", Message: "Insufficient scope, expected: update:clients"})
		return
	}
	if raw, ok := body["client_id"]; ok {
		var v string
		if json.Unmarshal(raw, &v) != nil || v != id {
			Fail(w, badBody("client_id cannot change"))
			return
		}
		delete(body, "client_id")
	}
	tn := resolved(r)
	if err := h.filterMobile(r.Context(), body); err != nil {
		Fail(w, internalError(h, r, "negotiate client mobile support", err))
		return
	}
	if err := protectedClient(tn, id); err != nil {
		Fail(w, err)
		return
	}
	var out *store.Client
	err = h.Store.WithTx(r.Context(), func(tx store.Store) error {
		h := h.withKeyStore(tx)
		_ = h
		c, err := tx.Clients().Get(r.Context(), tn.ID, id)
		if errors.Is(err, store.ErrNotFound) {
			return errClientNotFound
		}
		if err != nil {
			return err
		}
		spec := clientrules.FromClient(c)
		in, err := readClientBody(body, &spec)
		if err != nil {
			return err
		}
		if body["token_quota"] != nil || spec.TokenQuota != nil || in.policiesSet || spec.RefreshToken.Policies != nil || spec.RequireProofOfPossession || body["require_proof_of_possession"] != nil {
			if err := checkMRRTSupport(r.Context(), tx); err != nil {
				return err
			}
		}
		if body["oidc_support"] != nil || body["oidc_logout"] != nil || spec.OIDCSupport != nil || spec.OIDCLogout != nil || spec.IDTokenAlg != "" && spec.IDTokenAlg != "RS256" {
			if err := checkOIDCSupportWrite(r.Context(), tx); err != nil {
				return err
			}
		}
		if body["addons"] != nil || spec.Addons != nil {
			if err := checkSAMLWrite(r.Context(), tx); err != nil {
				return err
			}
		}
		if body["client_aliases"] != nil || body["form_template"] != nil || len(spec.ClientAliases) > 0 || spec.FormTemplate != "" {
			if err := checkWSFedWrite(r.Context(), tx); err != nil {
				return err
			}
		}
		pkj, err := in.cred.authenticationState(&spec, c.PrivateKeyJWTCredentials != nil)
		if err != nil {
			return err
		}
		// M8: party and security mode are fixed at creation.
		if in.firstPartySet && *spec.IsFirstParty != c.IsFirstParty {
			return badBody("is_first_party cannot change after creation")
		}
		if in.securityModeSet && spec.ThirdPartySecurityMode != c.ThirdPartySecurityMode {
			return badBody("third_party_security_mode cannot change after creation")
		}
		if err := h.normalize(&spec, tn); err != nil {
			return err
		}
		if in.orgUsageSet && !store.OrganizationsSupported(h.Store) {
			return errOrganizationsUnavailable
		}
		if err := clientrules.CheckImmutable(c, &spec); err != nil {
			return badBody("%v", err)
		}
		if err := in.cred.checkParty(&spec); err != nil {
			return err
		}
		clientrules.Apply(c, &spec)
		if pkj {
			c.TokenEndpointAuthMethod = ""
		}
		if err := h.writeCredentialSettings(r.Context(), tx, c, &in.cred); err != nil {
			return err
		}
		if err := h.setSecret(c, in.secret, in.secretSet, h.now()); err != nil {
			return err
		}
		if err := h.checkIDTokenSigning(c); err != nil {
			return err
		}
		out = c
		if err := aliasConflict(tx.Clients().Update(r.Context(), c)); err != nil {
			return err
		}
		return writeMyOrgConfig(r.Context(), tx, c, in)
	})
	if err != nil {
		h.failTx(w, r, "update client", err)
		return
	}
	logDetails(r, "update client", "client_id", id)
	writeJSON(w, http.StatusOK, h.clientView(r.Context(), tn, out, callerHas(r, "read:client_keys")))
}

// DeleteClient deletes an application with its grants and refresh tokens,
// and removes it from every connection. An unknown ID is 204 too (M9).
func (h *Handlers) DeleteClient(w http.ResponseWriter, r *http.Request, id string) {
	tn := resolved(r)
	if err := protectedClient(tn, id); err != nil {
		Fail(w, err)
		return
	}
	deleted := false
	err := h.Store.WithTx(r.Context(), func(tx store.Store) error {
		h := h.withKeyStore(tx)
		_ = h
		err := tx.Clients().Delete(r.Context(), tn.ID, id)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		deleted = true
		conns, _, err := tx.Connections().List(r.Context(), tn.ID, store.ConnectionFilter{}, store.Page{})
		if err != nil {
			return err
		}
		for _, c := range conns {
			if !slices.Contains(c.EnabledClients, id) {
				continue
			}
			c.EnabledClients = slices.DeleteFunc(c.EnabledClients, func(s string) bool { return s == id })
			if err := tx.Connections().Update(r.Context(), c); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		Fail(w, internalError(h, r, "delete client", err))
		return
	}
	if deleted {
		logDetails(r, "delete client", "client_id", id)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// RotateClientSecret replaces the secret; the old one stops working at
// once (M4). The response carries the new secret.
func (h *Handlers) RotateClientSecret(w http.ResponseWriter, r *http.Request, id string) {
	tn := resolved(r)
	if err := protectedClient(tn, id); err != nil {
		Fail(w, err)
		return
	}
	var out *store.Client
	err := h.Store.WithTx(r.Context(), func(tx store.Store) error {
		h := h.withKeyStore(tx)
		_ = h
		c, err := tx.Clients().Get(r.Context(), tn.ID, id)
		if errors.Is(err, store.ErrNotFound) {
			return errClientNotFound
		}
		if err != nil {
			return err
		}
		if c.TokenEndpointAuthMethod == store.AuthMethodNone {
			return badBody("public applications (token_endpoint_auth_method none) have no secret")
		}
		c.Secrets = nil
		if err := h.setSecret(c, "", false, h.now()); err != nil {
			return err
		}
		out = c
		return tx.Clients().Update(r.Context(), c)
	})
	if err != nil {
		h.failTx(w, r, "rotate client secret", err)
		return
	}
	logDetails(r, "rotate client secret", "client_id", id)
	writeJSON(w, http.StatusOK, h.clientView(r.Context(), tn, out, true))
}

// setSecret makes c's secrets match its auth method: none for a public
// client; for a confidential one the supplied secret, or a generated one
// when it has none.
func (h *Handlers) setSecret(c *store.Client, secret string, supplied bool, now time.Time) error {
	if c.TokenEndpointAuthMethod == store.AuthMethodNone {
		if supplied && secret != "" {
			return badBody("public applications (token_endpoint_auth_method none) cannot have a client_secret")
		}
		c.Secrets = nil
		return nil
	}
	if !supplied {
		if len(c.Secrets) > 0 {
			return nil
		}
		secret = secrets.RandomString(generatedSecretLength)
	}
	sealed, err := keys.SealClientSecret(h.Wrapper, c.TenantID, c.ClientID, secret)
	if err != nil {
		return err
	}
	c.Secrets = []store.ClientSecret{{Sealed: sealed, CreatedAt: now}}
	return nil
}

// normalize applies clientrules.Normalize. Its problems are 400
// invalid_body, except that a request whose only problems are organization
// setting conflicts gets the observed 400 without errorCode (D-0055).
func (h *Handlers) normalize(s *clientrules.Spec, tn *store.Tenant) error {
	if err := clientrules.CheckMRRTManagementAudience(s.RefreshToken.Policies, tenant.ManagementAPIIdentifier(tn, h.BaseDomain)); err != nil {
		return badBody("%v", err)
	}
	if errs := clientrules.Normalize(s, tn.PushedAuthorizationRequestsSupported); len(errs) > 0 {
		msgs := make([]string, len(errs))
		onlyRules := true
		for i, e := range errs {
			msgs[i] = e.Error()
			onlyRules = onlyRules && errors.Is(e, clientrules.ErrOrganizationRule)
		}
		if onlyRules {
			return plainBadRequest("%s", strings.Join(msgs, "; "))
		}
		return badBody("%s", strings.Join(msgs, "; "))
	}
	return nil
}

func callerHas(r *http.Request, scope string) bool {
	c, ok := CallerFrom(r.Context())
	return ok && c.Has(scope)
}

// clientView is c in Auth0's shape; the secret only with reveal and when it
// can be opened (a legacy hash cannot, D-0038).
func (h *Handlers) clientView(ctx context.Context, tn *store.Tenant, c *store.Client, reveal bool) mgmtapi.Client {
	nonNil := func(s []string) []string {
		if s == nil {
			return []string{}
		}
		return slices.Clone(s)
	}
	idTTL := c.IDTokenLifetime
	if idTTL == 0 {
		idTTL = clientrules.DefaultIDTTL
	}
	alg := mgmtapi.JwtConfigurationAlg(cmp.Or(c.IDTokenAlg, "RS256"))
	secretEncoded := false
	spec := clientrules.FromClient(c)
	rotation := mgmtapi.RefreshTokenSettingsRotationType(spec.RefreshToken.RotationType)
	expiration := mgmtapi.RefreshTokenSettingsExpirationType(spec.RefreshToken.ExpirationType)
	lifetime := cmp.Or(c.RefreshToken.TokenLifetime, defaultRefreshLifetime)
	idle := cmp.Or(c.RefreshToken.IdleTokenLifetime, defaultRefreshIdleLifetime)
	infinite := !c.RefreshToken.Expiring
	leeway := c.RefreshToken.Leeway
	created := c.CreatedAt.UTC()
	authMethod := mgmtapi.TokenEndpointAuthMethod(c.TokenEndpointAuthMethod)
	metadata := c.Metadata
	if metadata == nil {
		metadata = map[string]string{} // Auth0 answers {} rather than null
	}
	v := mgmtapi.Client{ClientMetadata: &metadata,
		Tenant: tn.Name, ClientId: c.ClientID, Name: c.Name,
		AppType: mgmtapi.AppType(c.AppType), IsFirstParty: c.IsFirstParty,
		OidcConformant: true,
		Callbacks:      nonNil(c.Callbacks), AllowedLogoutUrls: nonNil(c.AllowedLogoutURLs),
		WebOrigins: nonNil(c.WebOrigins), AllowedOrigins: nonNil(c.AllowedOrigins),
		GrantTypes:              nonNil(c.GrantTypes),
		TokenEndpointAuthMethod: &authMethod,
		JwtConfiguration:        mgmtapi.JwtConfiguration{Alg: &alg, LifetimeInSeconds: &idTTL, SecretEncoded: &secretEncoded},
		RefreshToken: mgmtapi.RefreshTokenSettings{
			RotationType: &rotation, ExpirationType: &expiration, Leeway: &leeway,
			TokenLifetime: &lifetime, IdleTokenLifetime: &idle,
			InfiniteTokenLifetime: &infinite, InfiniteIdleTokenLifetime: &infinite,
		},
		RequirePushedAuthorizationRequests: c.RequirePushedAuthorizationRequests, RequireProofOfPossession: &c.RequireProofOfPossession,
		CreatedAt: &created,
	}
	if len(c.ClientAliases) > 0 {
		aliases := slices.Clone(c.ClientAliases)
		v.ClientAliases = &aliases
	}
	if c.FormTemplate != "" {
		v.FormTemplate = &c.FormTemplate
	}
	if ext := c.External; ext != nil {
		typ, by := mgmtapi.ClientExternalMetadataType(ext.Type), mgmtapi.ClientExternalMetadataCreatedBy(ext.CreatedBy)
		v.ExternalMetadataType, v.ExternalMetadataCreatedBy = &typ, &by
		if ext.ClientID != "" {
			id := ext.ClientID
			v.ExternalClientId = &id
			// LR41b-1: always available for clients an administrator registered.
			status := mgmtapi.Available
			if ext.CreatedBy == store.ExternalCreatedByClient && ext.Status == store.ExternalStatusUnavailable {
				status = mgmtapi.Unavailable
			}
			v.ExternalMetadataStatus = &status
		}
	}
	if c.AsyncApprovalNotificationChannels != nil {
		channels := make([]mgmtapi.ClientAsyncApprovalNotificationChannels, len(c.AsyncApprovalNotificationChannels))
		for i, ch := range c.AsyncApprovalNotificationChannels {
			channels[i] = mgmtapi.ClientAsyncApprovalNotificationChannels(ch)
		}
		v.AsyncApprovalNotificationChannels = &channels
	}
	if c.Addons != nil {
		raw, _ := json.Marshal(clientrules.PublicAddons(c.Addons))
		var addons mgmtapi.ClientAddons
		_ = json.Unmarshal(raw, &addons)
		v.Addons = &addons
	}
	if c.OIDCLogout != nil {
		raw, _ := json.Marshal(clientrules.PublicOIDCLogout(c.OIDCLogout))
		var logout mgmtapi.ClientOIDCLogout
		_ = json.Unmarshal(raw, &logout)
		v.OidcLogout = &logout
	}
	if c.OIDCSupport != nil {
		raw, _ := json.Marshal(c.OIDCSupport)
		var support mgmtapi.ClientOIDCSupport
		_ = json.Unmarshal(raw, &support)
		v.OidcSupport = &support
	}
	if c.TokenQuota != nil {
		raw, _ := json.Marshal(quotarules.PublicTokenQuota(c.TokenQuota))
		var quota mgmtapi.IITokenQuota
		_ = json.Unmarshal(raw, &quota)
		v.TokenQuota = &quota
	}
	if c.RefreshToken.Policies != nil {
		policies := make([]mgmtapi.RefreshTokenPolicy, len(c.RefreshToken.Policies))
		for i, p := range c.RefreshToken.Policies {
			policies[i] = mgmtapi.RefreshTokenPolicy(p)
		}
		v.RefreshToken.Policies = &policies
	}
	if c.ThirdPartySecurityMode != "" {
		m := mgmtapi.ClientThirdPartySecurityMode(c.ThirdPartySecurityMode)
		v.ThirdPartySecurityMode = &m
	}
	if c.RedirectionPolicy != "" {
		p := mgmtapi.ClientRedirectionPolicy(c.RedirectionPolicy)
		v.RedirectionPolicy = &p
	}
	// Unset organization settings are left out (observed).
	if c.InitiateLoginURI != "" {
		v.InitiateLoginUri = &c.InitiateLoginURI
	}
	if c.OrganizationUsage != "" {
		u := mgmtapi.ClientOrganizationUsage(c.OrganizationUsage)
		v.OrganizationUsage = &u
	}
	if c.OrganizationRequireBehavior != "" {
		b := mgmtapi.ClientOrganizationRequireBehavior(c.OrganizationRequireBehavior)
		v.OrganizationRequireBehavior = &b
	}
	if c.OrganizationDiscoveryMethods != nil {
		ms := make([]mgmtapi.ClientOrganizationDiscoveryMethods, len(c.OrganizationDiscoveryMethods))
		for i, m := range c.OrganizationDiscoveryMethods {
			ms[i] = mgmtapi.ClientOrganizationDiscoveryMethods(m)
		}
		v.OrganizationDiscoveryMethods = &ms
	}
	if p := c.SkipNonVerifiableCallbackURIConfirmationPrompt; p != nil {
		b := *p
		v.SkipNonVerifiableCallbackUriConfirmationPrompt = &b
	}
	if c.NativeSocialLogin != nil {
		v.NativeSocialLogin = &mgmtapi.NativeSocialLogin{}
		for name, enabled := range c.NativeSocialLogin {
			switch name {
			case "apple":
				v.NativeSocialLogin.Apple = &mgmtapi.NativeSocialLoginApple{Enabled: &enabled}
			case "facebook":
				v.NativeSocialLogin.Facebook = &mgmtapi.NativeSocialLoginFacebook{Enabled: &enabled}
			case "google":
				v.NativeSocialLogin.Google = &mgmtapi.NativeSocialLoginGoogle{Enabled: &enabled}
			}
		}
	}
	if c.Mobile != nil {
		v.Mobile = &mgmtapi.ClientMobile{}
		if ios := c.Mobile.IOS; ios != nil {
			v.Mobile.Ios = &mgmtapi.ClientMobileIOS{TeamId: &ios.TeamID, AppBundleIdentifier: &ios.AppBundleIdentifier}
		}
		if android := c.Mobile.Android; android != nil {
			v.Mobile.Android = &mgmtapi.ClientMobileAndroid{AppPackageName: &android.AppPackageName}
			if android.SHA256CertFingerprints != nil {
				v.Mobile.Android.Sha256CertFingerprints = &android.SHA256CertFingerprints
			}
		}
	}
	credentialSettingsView(&v, c)
	if reveal {
		if s := h.openSecret(ctx, c); s != "" {
			v.ClientSecret = &s
		}
	}
	v.MyOrganizationConfiguration = myOrgConfigView(ctx, h.Store, c)
	return v
}

// The refresh-token lifetimes zeroauthy applies when a client sets none.
const (
	defaultRefreshLifetime     = 31557600
	defaultRefreshIdleLifetime = 2592000
)

// openSecret returns the newest unexpired sealed secret, or "".
func (h *Handlers) openSecret(ctx context.Context, c *store.Client) string {
	now := h.now()
	for i := len(c.Secrets) - 1; i >= 0; i-- {
		s := c.Secrets[i]
		if s.Sealed == nil || (s.ExpiresAt != nil && !s.ExpiresAt.After(now)) {
			continue
		}
		plain, err := keys.OpenClientSecret(h.Wrapper, c.TenantID, c.ClientID, s.Sealed)
		if err != nil {
			h.log().ErrorContext(ctx, "management API: open client secret", "client_id", c.ClientID, "err", err)
			return ""
		}
		return plain
	}
	return ""
}

// decodeObject reads a JSON object body.
func decodeObject(r *http.Request) (map[string]json.RawMessage, error) {
	data, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxBodyBytes))
	if err != nil {
		return nil, badBody("the body is too large or unreadable")
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(data, &body); err != nil || body == nil {
		return nil, badBody("the body must be a JSON object")
	}
	// The public decoder owns its original limits and validation. Register
	// credentials from its validated result before scripts or other business work,
	// including valid bodies larger than the logging capture budget.
	ctx := r.Context()
	for key, raw := range body {
		if value, ok := decodeManagementCapture(raw); ok {
			ctx = registerManagementCredentials(ctx, value, key == "sink" || key == "options" || logscrub.SensitiveKey(key) || strings.Contains(strings.ToLower(key), "hash"))
		}
	}
	*r = *r.WithContext(ctx)
	return body, nil
}

// ignoredClientFields are fields Auth0's tools send that zeroauthy accepts
// and ignores (D-0039).
var ignoredClientFields = []string{
	"description", "logo_uri", "sso", "sso_disabled",
	"cross_origin_authentication", "cross_origin_auth", "cross_origin_loc",
	"custom_login_page_on", "custom_login_page",
	"is_token_endpoint_ip_header_trusted", "allowed_clients", "created_at", "updated_at",
}

// clientBody is what readClientBody learned beyond the Spec.
type clientBody struct {
	policiesSet     bool
	secret          string
	secretSet       bool
	grantTypesSet   bool
	firstPartySet   bool
	securityModeSet bool
	// orgUsageSet is true when the body sets organization_usage to a
	// value other than deny, which a storage plugin without Organizations
	// cannot keep (501).
	orgUsageSet bool
	// cred holds the private_key_jwt, JAR and token exchange settings.
	cred credentialSettings
	// myOrg is my_organization_configuration when myOrgSet (nil: remove).
	myOrg    json.RawMessage
	myOrgSet bool
}

// readClientBody applies body's fields to s, in name order so that the
// first error reported is stable.
func readClientBody(body map[string]json.RawMessage, s *clientrules.Spec) (clientBody, error) {
	var out clientBody
	for _, k := range slices.Sorted(maps.Keys(body)) {
		raw := body[k]
		var err error
		switch k {
		case "client_metadata":
			if len(raw) > 32768 {
				return out, badBody("client_metadata is too large")
			}
			err = json.Unmarshal(raw, &s.Metadata)
		case "initiate_login_uri":
			err = decodeString(raw, &s.InitiateLoginURI)
			if err == nil {
				_, err = orglogin.BuildInvitationURL(s.InitiateLoginURI, "validation", "validation", "validation")
			}
		case "native_social_login":
			s.NativeSocialLogin, err = clientrules.ParseNativeSocialLogin(raw)
		case "mobile":
			s.Mobile, err = clientrules.ParseMobile(raw)
		case "name":
			err = decodeString(raw, &s.Name)
			if err == nil && (s.Name == "" || len(s.Name) > maxNameLength) {
				err = fmt.Errorf("must be 1 to %d characters", maxNameLength)
			}
		case "app_type":
			err = decodeString(raw, &s.AppType)
		case "token_endpoint_auth_method":
			// null selects the default for the type.
			s.TokenEndpointAuthMethod = ""
			out.cred.authMethodSet, out.cred.authMethodNull = true, isNull(raw)
			if !isNull(raw) {
				err = decodeString(raw, &s.TokenEndpointAuthMethod)
			}
		case "client_authentication_methods":
			err = out.cred.readMethods(raw)
		case "signed_request_object":
			err = out.cred.readSigned(raw)
		case "token_exchange":
			err = out.cred.readExchange(raw)
		case "grant_types":
			err, out.grantTypesSet = decodeStrings(raw, &s.GrantTypes), true
		case "callbacks":
			err = decodeStrings(raw, &s.Callbacks)
		case "allowed_logout_urls":
			err = decodeStrings(raw, &s.AllowedLogoutURLs)
		case "web_origins":
			err = decodeStrings(raw, &s.WebOrigins)
		case "allowed_origins":
			err = decodeStrings(raw, &s.AllowedOrigins)
		case "is_first_party":
			var v bool
			err = decodeStrict(raw, &v)
			s.IsFirstParty, out.firstPartySet = &v, true
		case "third_party_security_mode":
			err, out.securityModeSet = decodeString(raw, &s.ThirdPartySecurityMode), true
		case "redirection_policy":
			err = decodeString(raw, &s.RedirectionPolicy)
		case "require_proof_of_possession":
			err = decodeStrict(raw, &s.RequireProofOfPossession)
		case "require_pushed_authorization_requests":
			err = decodeStrict(raw, &s.RequirePushedAuthorizationRequests)
		case "skip_non_verifiable_callback_uri_confirmation_prompt":
			s.SkipNonVerifiableCallbackURIConfirmationPrompt = nil
			if !isNull(raw) {
				var v bool
				err = decodeStrict(raw, &v)
				s.SkipNonVerifiableCallbackURIConfirmationPrompt = &v
			}
		case "oidc_conformant":
			var v bool
			if err = decodeStrict(raw, &v); err == nil && !v {
				err = errors.New("zeroauthy applications are always OIDC-conformant")
			}
		case "client_secret":
			err = decodeString(raw, &out.secret)
			out.secretSet = true
			if err == nil && (len(out.secret) < minSecretLength || len(out.secret) > maxSecretLength) {
				err = fmt.Errorf("must be %d to %d characters", minSecretLength, maxSecretLength)
			}
		case "organization_usage":
			// null unsets: the client then behaves as deny (D-0055).
			s.OrganizationUsage = ""
			if !isNull(raw) {
				err = decodeString(raw, &s.OrganizationUsage)
			}
			out.orgUsageSet = s.OrganizationUsage != "" && s.OrganizationUsage != store.OrgUsageDeny
		case "organization_require_behavior":
			s.OrganizationRequireBehavior = ""
			if !isNull(raw) {
				err = decodeString(raw, &s.OrganizationRequireBehavior)
			}
		case "organization_discovery_methods":
			s.OrganizationDiscoveryMethods = nil
			if !isNull(raw) {
				s.OrganizationDiscoveryMethods = []string{}
				err = decodeStrict(raw, &s.OrganizationDiscoveryMethods)
			}
		case "oidc_logout":
			s.OIDCLogout, err = clientrules.ParseOIDCLogout(raw)
		case "addons":
			s.Addons, err = clientrules.ParseAddons(raw)
		case "my_organization_configuration":
			out.myOrgSet = true
			if !isNull(raw) {
				_, err = myorgrules.Parse(raw)
				out.myOrg = raw
			}
		case "client_aliases":
			s.ClientAliases, err = clientrules.ParseClientAliases(raw)
		case "async_approval_notification_channels":
			// Null clears the channels (Auth0's PATCH schema allows it).
			s.AsyncApprovalNotificationChannels = nil
			if !isNull(raw) {
				var channels []string
				if err = decodeStrings(raw, &channels); err == nil && channels == nil {
					channels = []string{}
				}
				s.AsyncApprovalNotificationChannels = channels
			}
		case "form_template":
			s.FormTemplate, err = clientrules.ParseFormTemplate(raw)
		case "oidc_support":
			s.OIDCSupport, err = clientrules.ParseOIDCSupport(raw)
		case "jwt_configuration":
			err = readJWTConfiguration(raw, s)
		case "token_quota":
			var value any
			if err = json.Unmarshal(raw, &value); err == nil {
				s.TokenQuota, err = quotarules.PatchTokenQuota(s.TokenQuota, value, "token_quota")
			}
		case "refresh_token":
			out.policiesSet, err = readRefreshToken(raw, &s.RefreshToken)
		default:
			if slices.Contains(ignoredClientFields, k) {
				continue
			}
			return out, badBody("unknown property %q", k)
		}
		if err != nil {
			return out, badBody("%s: %v", k, err)
		}
	}
	return out, nil
}

func readJWTConfiguration(raw json.RawMessage, s *clientrules.Spec) error {
	var v struct {
		Alg               *string `json:"alg"`
		LifetimeInSeconds *int    `json:"lifetime_in_seconds"`
		SecretEncoded     *bool   `json:"secret_encoded"`
	}
	if err := decodeStrict(raw, &v); err != nil {
		return err
	}
	if v.Alg != nil {
		if !slices.Contains([]string{"RS256", "HS256", "PS256"}, *v.Alg) {
			return fmt.Errorf("unsupported ID token algorithm %q", *v.Alg)
		}
		s.IDTokenAlg = *v.Alg
	}
	if v.LifetimeInSeconds != nil {
		s.IDTokenLifetime = *v.LifetimeInSeconds
	}
	return nil
}

// readRefreshToken merges the given members into rt. infinite_token_lifetime
// sets the expiration type when expiration_type is absent.
func readRefreshToken(raw json.RawMessage, rt *clientrules.RefreshToken) (bool, error) {
	var v struct {
		Policies                  json.RawMessage `json:"policies"`
		RotationType              *string         `json:"rotation_type"`
		ExpirationType            *string         `json:"expiration_type"`
		Leeway                    *int            `json:"leeway"`
		TokenLifetime             *int            `json:"token_lifetime"`
		IdleTokenLifetime         *int            `json:"idle_token_lifetime"`
		InfiniteTokenLifetime     *bool           `json:"infinite_token_lifetime"`
		InfiniteIdleTokenLifetime *bool           `json:"infinite_idle_token_lifetime"`
	}
	if err := decodeStrict(raw, &v); err != nil {
		return false, err
	}
	if v.Policies != nil {
		var policies []store.MRRTPolicy
		if !isNull(v.Policies) {
			if err := decodeStrict(v.Policies, &policies); err != nil {
				return false, err
			}
		}
		rt.Policies = policies
	}
	if v.RotationType != nil {
		rt.RotationType = *v.RotationType
	}
	switch {
	case v.ExpirationType != nil:
		rt.ExpirationType = *v.ExpirationType
	case v.InfiniteTokenLifetime != nil && *v.InfiniteTokenLifetime:
		rt.ExpirationType = clientrules.NonExpiring
	case v.InfiniteTokenLifetime != nil:
		rt.ExpirationType = clientrules.Expiring
	}
	if v.Leeway != nil {
		rt.Leeway = *v.Leeway
	}
	if v.TokenLifetime != nil {
		rt.TokenLifetime = *v.TokenLifetime
	}
	if v.IdleTokenLifetime != nil {
		rt.IdleTokenLifetime = *v.IdleTokenLifetime
	}
	return v.Policies != nil, nil
}

func isNull(raw json.RawMessage) bool { return string(bytes.TrimSpace(raw)) == "null" }

func decodeString(raw json.RawMessage, dst *string) error {
	if isNull(raw) {
		return errors.New("must be a string")
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return errors.New("must be a string")
	}
	return nil
}

// decodeStrings reads a list of strings; null is the empty list.
func decodeStrings(raw json.RawMessage, dst *[]string) error {
	var v []string
	if err := json.Unmarshal(raw, &v); err != nil {
		return errors.New("must be a list of strings")
	}
	*dst = v
	return nil
}

// decodeStrict reads raw into dst, refusing null and unknown members.
func decodeStrict(raw json.RawMessage, dst any) error {
	if isNull(raw) {
		return errors.New("must not be null")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var unknown string
		if _, after, ok := strings.Cut(err.Error(), "unknown field "); ok {
			unknown = after
		}
		if unknown != "" {
			return fmt.Errorf("unknown property %s", unknown)
		}
		return errors.New("has the wrong type")
	}
	return nil
}

// filterMobile preserves the old plugin behavior before parsing new fields.
func (h *Handlers) filterMobile(ctx context.Context, body map[string]json.RawMessage) error {
	if _, ok := body["mobile"]; !ok {
		return nil
	}
	available, err := webAuthnAvailable(ctx, h.Store)
	if err != nil {
		return err
	}
	if !available {
		delete(body, "mobile")
	}
	return nil
}

func checkMRRTSupport(ctx context.Context, st store.Store) error {
	err := store.CheckRefreshTokensIISupport(ctx, st)
	if errors.Is(err, store.ErrRefreshTokensIIUnavailable) && !errors.Is(err, store.ErrRefreshTokensIISupportLost) {
		return badBody("refresh token policies require storage support")
	}
	return err
}

// checkWSFedWrite refuses client_aliases and form_template writes (and
// clears) on a plugin without wsfed.v1 (Plan 37b).
func checkWSFedWrite(ctx context.Context, st store.Store) error {
	err := store.CheckWSFedSupport(ctx, st)
	if errors.Is(err, store.ErrWSFedUnavailable) {
		return badBody("storage plugin lacks wsfed.v1")
	}
	return err
}

// errAliasTaken answers a client write whose client_aliases another
// application of the tenant uses (LR37b-3).
var errAliasTaken = &Error{Status: http.StatusConflict, Code: "conflict", Message: "client_aliases: an alias is already used by another application"}

// aliasConflict maps a store conflict on a client write to errAliasTaken:
// client IDs are random, so the alias index is the only unique key left.
func aliasConflict(err error) error {
	if errors.Is(err, store.ErrConflict) {
		return errAliasTaken
	}
	return err
}

// checkSAMLWrite refuses add-on writes (and clears) on a plugin without saml.v1.
func checkSAMLWrite(ctx context.Context, st store.Store) error {
	err := store.CheckSAMLSupport(ctx, st)
	if errors.Is(err, store.ErrSAMLUnavailable) {
		return badBody("storage plugin lacks saml.v1")
	}
	return err
}

func checkOIDCSupportWrite(ctx context.Context, st store.Store) error {
	err := store.CheckOIDCLogoutSupport(ctx, st)
	if errors.Is(err, store.ErrOIDCLogoutUnavailable) {
		return badBody("storage plugin lacks oidc_logout.v1")
	}
	return err
}

func (h *Handlers) checkIDTokenSigning(c *store.Client) error {
	if c.IDTokenAlg != "HS256" {
		return nil
	}
	secret, err := keys.ClientSigningSecret(h.Wrapper, c, h.now())
	clear(secret)
	if err != nil {
		return badBody("HS256 requires a confidential client with a usable client secret")
	}
	return nil
}
