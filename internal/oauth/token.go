// internal/oauth/token.go
package oauth

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/zeroauthy/zeroauthy/internal/clientrules"
	"github.com/zeroauthy/zeroauthy/internal/events"
	"github.com/zeroauthy/zeroauthy/internal/gen/authapi"
	"github.com/zeroauthy/zeroauthy/internal/httpx"
	"github.com/zeroauthy/zeroauthy/internal/logs"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/tenantrules"
)

type grantHandler func(h *Handlers, ctx context.Context, res tenant.Resolved, c *store.Client, form url.Values) (*authapi.TokenResponse, *Error)

// grantHandlers maps grant_type to its implementation.
var grantHandlers = map[string]grantHandler{
	clientrules.GrantPasskey:             (*Handlers).passkeyGrant,
	"authorization_code":                 (*Handlers).authorizationCode,
	"client_credentials":                 (*Handlers).clientCredentials,
	"refresh_token":                      (*Handlers).refreshToken,
	"password":                           (*Handlers).passwordGrant,
	GrantPasswordRealm:                   (*Handlers).passwordRealmGrant,
	GrantDeviceCode:                      (*Handlers).deviceCodeGrant,
	clientrules.GrantMFAOTP:              (*Handlers).mfaOTPGrant,
	clientrules.GrantMFAOOB:              (*Handlers).mfaOOBGrant,
	clientrules.GrantMFARecoveryCode:     (*Handlers).mfaRecoveryGrant,
	clientrules.GrantPasswordlessOTP:     (*Handlers).passwordlessOTPGrant,
	GrantTokenExchange:                   (*Handlers).tokenExchange,
	clientrules.GrantCIBA:                (*Handlers).cibaGrant,
	clientrules.GrantFederatedConnection: (*Handlers).federatedConnectionAccess,
}

// orgLessGrants never carry an organization: they ignore the organization
// parameter, and a client that requires one may not use them (D-0055), except
// a trusted organization-bound passkey MFA continuation.
var orgLessGrants = []string{"password", GrantPasswordRealm, GrantDeviceCode, clientrules.GrantCIBA, clientrules.GrantMFAOTP, clientrules.GrantMFAOOB, clientrules.GrantMFARecoveryCode, clientrules.GrantPasswordlessOTP}

// OauthToken implements POST /oauth/token.
func (h *Handlers) OauthToken(w http.ResponseWriter, r *http.Request) {
	res, ok := tenant.FromContext(r.Context())
	if !ok {
		writeError(w, serverError())
		return
	}
	resp, oerr := h.token(w, r, res)
	if oerr != nil {
		writeError(w, oerr)
		return
	}
	noStore(w)
	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handlers) token(w http.ResponseWriter, r *http.Request, res tenant.Resolved) (*authapi.TokenResponse, *Error) {
	form, oerr := parseTokenRequest(w, r, "user_profile")
	if oerr != nil {
		return nil, oerr
	}
	*r = *r.WithContext(logs.WithRecorder(r.Context(), h.Recorder))
	grantType := form.Get("grant_type")
	if grantType == "" {
		return nil, invalidRequest("grant_type is required")
	}
	grant, ok := grantHandlers[grantType]
	// Custom exchange requires client_credentials.v1 profiles. Reserved native
	// types use the shared federation capability and their own client settings.
	if grantType == GrantTokenExchange && !isNativeSubjectType(form.Get("subject_token_type")) && !store.ClientCredentialsAvailable(r.Context(), h.Store) {
		ok = false
	}
	if !ok {
		return nil, unsupportedGrantType(fmt.Sprintf("grant type %q is not supported", grantType))
	}
	client, oerr := h.authenticateClient(r.Context(), r, form, res.Tenant.ID)
	if oerr != nil {
		return nil, oerr
	}
	audience, resourceError := tenantrules.ResourceAudience(res.Tenant, form.Get("audience"), form["resource"])
	if resourceError != "" {
		return nil, &Error{Status: 400, Code: resourceError, Description: "invalid resource parameters"}
	}
	if audience != "" {
		form.Set("audience", audience)
	}
	// Exchange is allowed by the client's token_exchange or native_social_login
	// setting, which the selected path checks, rather than grant_types.
	if grantType != GrantTokenExchange && !slices.Contains(client.GrantTypes, grantType) {
		return nil, unauthorizedClient(fmt.Sprintf("grant type %q is not allowed for this client", grantType))
	}
	if e := h.verifyDPoP(w, r, res, client, form); e != nil {
		return nil, e
	}
	// A require client cannot hold these grants (D-0055); this guards
	// clients stored before that rule.
	if client.OrganizationUsage == store.OrgUsageRequire && slices.Contains(orgLessGrants, grantType) {
		pending, _ := r.Context().Value(pendingMFARequestKey{}).(*pendingMFARequest)
		if pending == nil || pending.failure != nil || (!pending.request.Passkey && pending.request.Native == nil) ||
			pending.request.OrganizationID == "" || pending.request.ConnectionID != pending.token.Connection {
			return nil, unauthorizedClient(fmt.Sprintf("grant type %q is not allowed for an application that requires an organization", grantType))
		}
	}
	// Grants that throttle by end user see the IP through the context.
	ip := h.endUserIP(r, client)
	ctx := events.Enrich(events.WithContext(r.Context(), events.FromRequest(r)), client, nil)
	ctx = withClientIP(ctx, ip)
	ctx = withRequestInfo(ctx, r, ip, form)
	e := logs.FromRequest(r)
	e.ClientID = client.ClientID
	e.ClientName = client.Name
	e.Audience = form.Get("audience")
	e.Scope = form.Get("scope")
	ctx = logs.WithEvent(ctx, e)
	quota := &quotaResponse{}
	ctx = context.WithValue(ctx, quotaResponseKey{}, quota)
	response, failure := grant(h, ctx, res, client, form)
	quota.apply(w)
	return response, failure
}
