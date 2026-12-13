package authz

import (
	"context"
	"encoding/base64"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/access"
	"github.com/zeroauthy/zeroauthy/internal/claims"
	"github.com/zeroauthy/zeroauthy/internal/mfa"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenantrules"
)

var (
	responseModes = []string{"query", "fragment", "form_post", "web_message"}
	knownPrompts  = []string{"none", "login", "consent", "select_account"}
	// RFC 7636 §4.2: S256 challenges are 43 base64url characters.
	s256Challenge = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// ValidateRequest checks an authorization request in the order of spec §6.2.
// /oauth/par uses it too.
// Errors with redirectable=false must be shown on an error page: the
// client or redirect URI cannot be trusted.
func ValidateRequest(ctx context.Context, st store.Store, t *store.Tenant, req *Request) (*store.Client, *Error, bool) {
	return validateRequest(ctx, st, t, req, false, false)
}

// ValidateRequestOn is ValidateRequest for a request served on res's host:
// the host's My Account audience names the tenant's My Account API, and the
// canonical one is unknown on other hosts (LR42a-10).
func ValidateRequestOn(ctx context.Context, st store.Store, res tenant.Resolved, req *Request) (*store.Client, *Error, bool) {
	return validateRequestOn(ctx, st, res, req, false)
}

func validateRequestOn(ctx context.Context, st store.Store, res tenant.Resolved, req *Request, replica bool) (*store.Client, *Error, bool) {
	if req.Audience == "" {
		req.Audience = res.Tenant.DefaultAudience
	}
	id, ok := tenant.APIIdentifier(res, req.Audience)
	if ok {
		req.Audience = id
	}
	return validateRequest(ctx, st, res.Tenant, req, !ok, replica)
}

// readRequestConfig opts only the browser's initial configuration lookups in.
// PAR and later authorization checks share validation but require fresh data.
func readRequestConfig[T any](ctx context.Context, replica bool, read func(context.Context, string, string) (*T, error), tenantID, key string) (*T, error) {
	if replica {
		return read(store.WithReplicaReads(ctx), tenantID, key)
	}
	return read(ctx, tenantID, key)
}

func validateRequest(ctx context.Context, st store.Store, t *store.Tenant, req *Request, wrongHostAudience, replica bool) (*store.Client, *Error, bool) {
	if req.ClientID == "" {
		return nil, errInvalidRequest("client_id is required"), false
	}
	client, err := readRequestConfig(ctx, replica, st.Clients().Get, t.ID, req.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errInvalidRequest("unknown client"), false
	}
	if err != nil {
		return nil, errServer(), false
	}
	// A request object that failed verification is reported on the error
	// page too when the query's redirect_uri cannot be trusted.
	pageErr := func(e *Error) *Error {
		if req.objectErr != nil {
			return req.objectErr
		}
		return e
	}
	if req.RedirectURI == "" && req.OptionalRedirectURI && len(client.Callbacks) == 1 && !strings.ContainsAny(client.Callbacks[0], "*{}") {
		req.RedirectURI = client.Callbacks[0]
	}
	if req.RedirectURI == "" {
		return client, pageErr(errInvalidRequest("redirect_uri is required")), false
	}
	if IsWSFedBinding(req.SAML) {
		// A WS-Fed sign-in (Plan 37b): the reply must be a callback. As for
		// SAML, no code is issued and the OAuth rules below do not apply.
		if client.Addons == nil || client.Addons.WSFed == nil {
			return client, pageErr(errInvalidRequest("the WS-Fed Web App add-on is not enabled for this application")), false
		}
		if !WSFedReplyAllowed(client, req.RedirectURI) {
			return client, pageErr(errInvalidRequest("the wreply URL is not registered for this application")), false
		}
	} else if req.SAML != "" {
		// A SAML IdP request (Plan 37a): the ACS URL must exactly equal a
		// callback or the add-on recipient. No code is issued, so the OAuth
		// response_type, grant, PKCE, PAR and request-object rules below do
		// not apply.
		if client.Addons == nil || client.Addons.SAMLP == nil {
			return client, pageErr(errInvalidRequest("the SAML2 Web App add-on is not enabled for this application")), false
		}
		if !SAMLACSAllowed(client, req.RedirectURI) {
			return client, pageErr(errInvalidRequest("the ACS URL is not registered for this application")), false
		}
	} else if !callbackAllowed(client.Callbacks, req.RedirectURI) {
		return client, pageErr(errInvalidRequest("redirect_uri is not registered for this application")), false
	}

	// A request parameter still present was not merged (ApplyRequestObject):
	// its verification failed (objectErr, delivered with the query's state
	// and response_mode), or it is unsigned or JAR is unavailable. The last
	// two keep D-0035's request_not_supported, delivered with the object's
	// state and response_mode (OpenID Connect Core §6.1). Strict third-party
	// clients keep D-0025's invalid_request, checked below.
	requestObject := slices.Contains(req.Present, "request") && !access.Strict(client)
	if requestObject && req.objectErr == nil {
		state, mode := unsignedObjectDelivery(req.RequestObject)
		if state != "" {
			req.State = state
		}
		if mode != "" {
			req.ResponseMode = mode
		}
	}
	if req.ResponseMode == "" {
		req.ResponseMode = "query"
	}
	if !slices.Contains(responseModes, req.ResponseMode) {
		req.ResponseMode = "query"
		return client, errInvalidRequest("unsupported response_mode"), true
	}
	if req.ResponseMode == "web_message" && !slices.Contains(client.WebOrigins, originOf(req.RedirectURI)) {
		return client, errInvalidRequest("web_message requires the redirect_uri origin to be an allowed web origin"), false
	}
	if req.ResponseMode == "form_post" && !strings.HasPrefix(req.RedirectURI, "https://") && !strings.HasPrefix(req.RedirectURI, "http://") {
		// A browser form cannot post to a native app's private-use scheme.
		req.ResponseMode = "query"
		return client, errInvalidRequest("response_mode=form_post requires an http or https redirect_uri"), true
	}

	if requestObject {
		if req.objectErr != nil {
			return client, req.objectErr, true
		}
		return client, errRequestNotSupported(), true
	}
	// signed_request_object.required: a verified object at /authorize, or a
	// signed push (spec §4).
	if sro := client.SignedRequestObject; req.SAML == "" && sro != nil && sro.Required && !req.Signed {
		return client, errInvalidRequest("this application requires a signed request object"), true
	}

	if req.SAML == "" && client.RequirePushedAuthorizationRequests && !req.Pushed {
		return client, errInvalidRequest("this application must use pushed authorization requests"), true // P5
	}

	switch {
	case req.SAML != "":
	case req.ResponseType == "":
		return client, errInvalidRequest("response_type is required"), true
	case req.ResponseType != "code":
		return client, errUnsupportedResponseType("only response_type=code is supported"), true
	}
	if req.SAML == "" && !slices.Contains(client.GrantTypes, "authorization_code") {
		return client, errUnauthorizedClient("the application may not use the authorization code grant"), true
	}
	// The organization is resolved and bound before any login check, so
	// prompt=none reports a missing organization first (D-0055).
	if e := bindOrganization(ctx, st, t, client, req); e != nil {
		return client, e, true
	}

	switch {
	case req.SAML != "":
	case req.CodeChallenge != "" && req.CodeChallengeMethod != "S256":
		return client, errInvalidRequest("code_challenge_method must be S256"), true
	case req.CodeChallenge != "" && !s256Challenge.MatchString(req.CodeChallenge):
		return client, errInvalidRequest("code_challenge is malformed"), true
	case req.CodeChallenge == "" && req.CodeChallengeMethod != "":
		return client, errInvalidRequest("code_challenge is required with code_challenge_method"), true
	case req.CodeChallenge == "" && client.TokenEndpointAuthMethod == store.AuthMethodNone:
		return client, errInvalidRequest("public applications must use PKCE (code_challenge)"), true
	}
	if req.SAML == "" && access.Strict(client) {
		if len(req.Present) > 0 {
			return client, errInvalidRequest(req.Present[0] + " is not supported for this application"), true
		}
		if req.CodeChallenge == "" {
			return client, errInvalidRequest("this application must use PKCE (code_challenge)"), true
		}
	}

	if slices.Contains(strings.Fields(req.Scope), "online_access") && slices.Contains(strings.Fields(req.Scope), "offline_access") {
		return client, errInvalidRequest("online_access and offline_access cannot be combined"), true
	}
	if req.DPoPJKT != "" {
		b, e := base64.RawURLEncoding.DecodeString(req.DPoPJKT)
		if e != nil || len(b) != 32 || len(req.DPoPJKT) != 43 {
			return client, errInvalidRequest("dpop_jkt is malformed"), true
		}
		if e := store.CheckRefreshTokensIISupport(ctx, st); e != nil {
			return client, errServer(), true
		}
	}
	audience, resourceError := tenantrules.ResourceAudience(t, req.Audience, req.Resources)
	if resourceError != "" {
		return client, &Error{Code: resourceError, Description: "invalid resource parameters"}, true
	}
	req.Audience = audience
	if tenantrules.ResourceParameterProfile(t) == "audience" {
		req.Resources = nil
	}
	if req.IgnoreClaimsParameter {
		req.Claims = ""
	} else if _, err := claims.ParseRequest(req.Claims); err != nil {
		return client, errInvalidRequest("malformed claims parameter"), true
	}
	if requestedACR(*req, t) != "" {
		if err := store.CheckOIDCLogoutSupport(ctx, st); err != nil {
			return client, errServer(), true
		}
	}
	if req.MaxAge != "" {
		if n, err := strconv.Atoi(req.MaxAge); err != nil || n < 0 {
			return client, errInvalidRequest("max_age must be a non-negative integer"), true
		}
	}
	prompts := req.Prompts()
	for _, p := range prompts {
		if !slices.Contains(knownPrompts, p) {
			return client, errInvalidRequest("unsupported prompt value " + strconv.Quote(p)), true
		}
	}
	if slices.Contains(prompts, "none") && len(prompts) > 1 {
		return client, errInvalidRequest("prompt=none cannot be combined with other values"), true
	}

	if req.Audience == "" {
		req.Audience = t.DefaultAudience
	}
	if wrongHostAudience {
		return client, errAccessDenied("unknown audience"), true
	}
	if req.Audience != "" && !mfa.APIAudience(ctx, st, t.ID, req.Audience) {
		if _, err := readRequestConfig(ctx, replica, st.ResourceServers().GetByIdentifier, t.ID, req.Audience); errors.Is(err, store.ErrNotFound) {
			return client, errAccessDenied("unknown audience"), true
		} else if err != nil {
			return client, errServer(), true
		}
	}

	if req.Connection != "" {
		conn, err := readRequestConfig(ctx, replica, st.Connections().GetByName, t.ID, req.Connection)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !access.ConnectionUsable(client, conn)) {
			return client, errInvalidRequest("connection is not enabled for this application"), true
		} else if err != nil {
			return client, errServer(), true
		}
	}
	if e := bindInvitation(ctx, st, t, client, req); e != nil {
		return client, e, true
	}
	return client, nil, true
}

// dnsLabel matches one RFC 1123 DNS label.
var dnsLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// AllowedURL reports whether uri matches one of registered under the
// callback rules: an exact match, or the https single-label wildcard host.
// Logout uses it for return URLs.
func AllowedURL(registered []string, uri string) bool { return callbackAllowed(registered, uri) }

// callbackAllowed reports whether uri exactly matches a registered
// callback, or matches a callback of the form https://*.domain/path where
// "*" stands for exactly one DNS label. Only a callback whose authority
// begins with "*." is a wildcard pattern.
func callbackAllowed(callbacks []string, uri string) bool {
	if strings.Contains(uri, "#") {
		return false
	}
	// An exact match is always allowed, including RFC 8252 private-use
	// schemes (com.example.app:/callback) that have no host.
	if slices.Contains(callbacks, uri) {
		_, err := url.Parse(uri) // writeResponse parses it again
		return err == nil
	}
	u, err := url.Parse(uri)
	if err != nil || u.User != nil || u.Host == "" {
		return false
	}
	for _, cb := range callbacks {
		if !strings.HasPrefix(cb, "https://*.") {
			continue
		}
		pattern, err := url.Parse("https://wildcard." + strings.TrimPrefix(cb, "https://*."))
		if err != nil || !strings.HasPrefix(pattern.Host, "wildcard.") {
			continue
		}
		suffix := strings.TrimPrefix(pattern.Host, "wildcard")
		label, ok := strings.CutSuffix(u.Host, suffix)
		if !ok || !dnsLabel.MatchString(label) {
			continue
		}
		if u.Scheme == "https" && u.EscapedPath() == pattern.EscapedPath() && u.RawQuery == pattern.RawQuery {
			return true
		}
	}
	return false
}

// originOf returns scheme://host[:port] of an absolute URL, or "".
func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// SAMLACSAllowed reports whether acs exactly equals one of the client's
// callbacks or its samlp add-on recipient (Plan 37a). Wildcards and
// placeholders do not apply to SAML assertion consumer services.
func SAMLACSAllowed(client *store.Client, acs string) bool {
	if acs == "" || client == nil || client.Addons == nil || client.Addons.SAMLP == nil {
		return false
	}
	if acs == client.Addons.SAMLP.Recipient {
		return true
	}
	return slices.Contains(client.Callbacks, acs)
}
