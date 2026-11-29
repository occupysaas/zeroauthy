package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/tenantrules"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/access"
	"github.com/zeroauthy/zeroauthy/internal/actions"
	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/gen/authapi"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/logs"
	"github.com/zeroauthy/zeroauthy/internal/logscrub"
	"github.com/zeroauthy/zeroauthy/internal/mfa"
	"github.com/zeroauthy/zeroauthy/internal/orglogin"
	"github.com/zeroauthy/zeroauthy/internal/passkey"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

// The entire request is sealed: Action custom claims and their values may
// contain credentials. No raw token or unsealed Action material is persisted.
type mfaRequest struct {
	PendingMembership            bool
	LoginPending                 bool
	Native                       *federation.NativeBinding
	Passkey                      bool
	PasskeyBinding               *passkey.Binding
	OrganizationID, ConnectionID string
	Audience, Origin             string
	Scopes, Ceiling              []string
	Effects                      *actions.Effects
	Requirement                  mfa.Requirement
	AuthTime                     time.Time
	UserVersion                  int64
}

// pendingMFARequest is valid only within the authenticated token request. It
// conveys no proof and never replaces the final transaction's live policy checks.
type pendingMFARequestKey struct{}
type pendingMFARequest struct {
	token   *store.MFAToken
	request *mfaRequest
	failure *Error
}

type mfaEnvelope struct {
	Sealed []byte `json:"sealed"`
}

// mfaTokenLifetime bounds an mfa_token and its MFA API associations.
const mfaTokenLifetime = 10 * time.Minute

func mfaBinding(t *store.MFAToken) []string {
	return []string{t.TenantID, t.Hash, t.ClientID, t.UserID, t.Connection}
}
func (h *Handlers) passwordMFA(ctx context.Context, res tenant.Resolved, c *store.Client, u *store.User, conn *store.Connection, aud string, scopes, ceiling []string, eff *actions.Effects, now time.Time, flows ...firstFactorTokens) *Error {
	flow := firstFactorTokens{}
	if len(flows) > 0 {
		flow = flows[0]
	}
	orgID := ""
	if flow.Organization != nil {
		orgID = flow.Organization.ID
	}
	g, err := h.Store.MFA().GetGuardian(ctx, res.Tenant.ID)
	var effect *actions.MFAEffects
	if eff != nil {
		effect = eff.MFA
	}
	if errors.Is(err, store.ErrMFAUnavailable) {
		if effect == nil || effect.Provider == "none" {
			return nil
		}
		return mfaUnavailableError()
	}
	if err != nil {
		return serverError()
	}
	list, err := h.Store.MFA().ListAuthenticators(ctx, res.Tenant.ID, u.UserID)
	if err != nil {
		return mfaError(err)
	}
	customize, _ := res.Tenant.SettingsExtra["customize_mfa_in_postlogin_action"].(bool)
	phoneEnroll := false
	if h.MFA != nil {
		methods, e := h.MFA.WithStore(h.Store).PhoneMethods(ctx, res.Tenant.ID)
		if e != nil {
			return mfaError(e)
		}
		phoneEnroll = len(methods) > 0
	}
	// Native cannot offer WebAuthn MFA, but an enrolled key at its valid RP
	// still requires another existing proof. Availability must not erase ownership.
	req, err := mfa.Decide(mfa.DecideInput{RiskAssessmentEnabled: tenantrules.RiskAssessments(res.Tenant).Enabled, WebAuthn: mfa.WebAuthnCapabilities{RPID: flow.RPID}, PhoneEnroll: phoneEnroll, Settings: g, Effects: effect, User: u, Authenticators: list, CustomizeInActions: customize, MFAAPI: aud != "" && h.isMFAAudience(ctx, res.Tenant.ID, aud)})
	if err != nil {
		return accessDenied("multifactor authentication is unavailable")
	}
	if !req.Required {
		return nil
	}
	if h.MFA == nil {
		return mfaUnavailableError()
	}
	raw := secrets.RandomString(48)
	t := &store.MFAToken{TenantID: res.Tenant.ID, Hash: secrets.HashToken(raw), ClientID: c.ClientID, UserID: u.UserID, Connection: conn.ID, ExpiresAt: now.Add(mfaTokenLifetime)}
	p, err := json.Marshal(mfaRequest{PasskeyBinding: flow.PasskeyBinding, LoginPending: true, PendingMembership: flow.PendingMembership, Native: flow.Native, Passkey: flow.Passkey, OrganizationID: orgID, ConnectionID: flow.ConnectionID, Audience: aud, Origin: res.Origin(), Scopes: scopes, Ceiling: ceiling, Effects: eff, Requirement: req, AuthTime: now, UserVersion: u.Version})
	if err != nil {
		return serverError()
	}
	sealed, err := keys.SealBound(h.Wrapper, "oauth-mfa-request/v1", mfaBinding(t), p)
	if err != nil {
		return serverError()
	}
	t.Request, err = json.Marshal(mfaEnvelope{Sealed: sealed})
	if err != nil {
		return serverError()
	}
	create := func(tx store.Store) error {
		if flow.Native != nil {
			if h.Federation == nil {
				return errUserChanged
			}
			if _, err := h.Federation.CheckNative(ctx, tx, flow.Native); err != nil {
				return err
			}
			if err := checkPendingOrganization(ctx, tx, res.Tenant.ID, u.UserID, orgID, flow.ConnectionID, c.ClientID, flow.PendingMembership, false); err != nil {
				return err
			}
			current, err := tx.Users().GetForUpdate(ctx, res.Tenant.ID, u.UserID)
			if err != nil {
				return err
			}
			if current.Blocked || current.Version != u.Version {
				return errUserChanged
			}
		}
		return tx.MFA().CreateMFAToken(ctx, t)
	}
	if flow.Native != nil {
		err = h.Store.WithTx(ctx, create)
		if errors.Is(err, federation.ErrAttemptStale) || errors.Is(err, federation.ErrConnectionUnusable) || errors.Is(err, errOrganizationGrant) {
			return invalidGrant("the native login is no longer eligible")
		}
	} else {
		err = create(h.Store)
	}
	if err != nil {
		return mfaError(err)
	}
	logs.AddCredentials(ctx, raw)
	h.event(ctx, res, c, "mfar", conn, u.UserID)
	return &Error{Status: http.StatusForbidden, Code: "mfa_required", Description: "Multifactor authentication required", MFAToken: raw}
}
func (h *Handlers) pendingMFAToken(ctx context.Context, res tenant.Resolved, raw, clientID string) (*store.MFAToken, *mfaRequest, *Error) {
	if raw == "" {
		return nil, nil, invalidGrant("invalid MFA token")
	}
	t, err := h.Store.MFA().PeekMFAToken(ctx, res.Tenant.ID, secrets.HashToken(raw), h.now())
	if err != nil {
		if errors.Is(err, store.ErrMFAUnavailable) {
			return nil, nil, mfaUnavailableError()
		}
		return nil, nil, invalidGrant("invalid MFA token")
	}
	if clientID != "" && t.ClientID != clientID {
		return nil, nil, invalidGrant("invalid MFA token")
	}
	var env mfaEnvelope
	if json.Unmarshal(t.Request, &env) != nil {
		return nil, nil, invalidGrant("invalid MFA token")
	}
	plain, err := keys.OpenBound(h.Wrapper, "oauth-mfa-request/v1", mfaBinding(t), env.Sealed)
	if err != nil {
		return nil, nil, invalidGrant("invalid MFA token")
	}
	var p mfaRequest
	if json.Unmarshal(plain, &p) != nil || res.CheckOrigin(p.Origin) != nil {
		return nil, nil, invalidGrant("invalid MFA token")
	}
	u, e := h.activeUser(ctx, t.TenantID, t.UserID)
	if e != nil {
		return nil, nil, e
	}
	if u.Version != p.UserVersion {
		return nil, nil, invalidGrant("invalid MFA token")
	}
	conn, err := h.Store.Connections().Get(ctx, t.TenantID, t.Connection)
	if err != nil || !slices.Contains(conn.EnabledClients, t.ClientID) {
		return nil, nil, invalidGrant("invalid MFA token")
	}
	return t, &p, nil
}
func mfaUnavailableError() *Error {
	return &Error{Status: 501, Code: "mfa_unavailable", Description: "Multifactor authentication is unavailable"}
}
func mfaError(err error) *Error {
	var backoff *mfa.PhoneBackoffError
	if errors.As(err, &backoff) {
		return &Error{Status: 429, Code: "too_many_requests", Description: "Wait before requesting another phone code", RetryAfter: backoff.Seconds()}
	}

	switch {
	case errors.Is(err, store.ErrPhoneUnavailable):
		return &Error{Status: 501, Code: "phone_unavailable", Description: "Phone service unavailable"}
	case errors.Is(err, mfa.ErrInvalidPhone), errors.Is(err, mfa.ErrCountryNotAllowed):
		return invalidRequest("Invalid phone number or country")
	case errors.Is(err, mfa.ErrPhoneDelivery):
		return &Error{Status: 503, Code: "temporarily_unavailable", Description: "Unable to deliver verification code"}
	case errors.Is(err, store.ErrMFAUnavailable):
		return mfaUnavailableError()
	case errors.Is(err, mfa.ErrThrottled):
		return &Error{Status: 429, Code: "too_many_attempts", Description: "Too many failed attempts"}
	case errors.Is(err, mfa.ErrEmailDelivery):
		return &Error{Status: 503, Code: "temporarily_unavailable", Description: "Unable to deliver verification email"}
	case errors.Is(err, mfa.ErrInvalidCode), errors.Is(err, mfa.ErrExpired), errors.Is(err, mfa.ErrNoFactor), errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrPrecondition), errors.Is(err, errUserChanged):
		return invalidGrant("invalid MFA verification")
	default:
		return serverError()
	}
}
func (h *Handlers) mfaOTPGrant(ctx context.Context, res tenant.Resolved, c *store.Client, form url.Values) (*authapi.TokenResponse, *Error) {
	return h.mfaGrant(ctx, res, c, form, "otp", "feotpft")
}
func (h *Handlers) mfaOOBGrant(ctx context.Context, res tenant.Resolved, c *store.Client, form url.Values) (*authapi.TokenResponse, *Error) {
	return h.mfaGrant(ctx, res, c, form, "email", "feoobft")
}
func (h *Handlers) mfaRecoveryGrant(ctx context.Context, res tenant.Resolved, c *store.Client, form url.Values) (*authapi.TokenResponse, *Error) {
	return h.mfaGrant(ctx, res, c, form, "recovery-code", "fercft")
}
func (h *Handlers) mfaGrant(ctx context.Context, res tenant.Resolved, c *store.Client, form url.Values, factor, failureCode string) (response *authapi.TokenResponse, failure *Error) {
	ctx = logscrub.WithCredentials(ctx, form.Get("mfa_token"), form.Get("otp"), form.Get("oob_code"), form.Get("binding_code"), form.Get("recovery_code"))
	var uid string
	defer func() {
		if failure != nil {
			h.event(ctx, res, c, failureCode, nil, uid)
		}
	}()
	if h.MFA == nil {
		return nil, mfaUnavailableError()
	}
	pending, _ := ctx.Value(pendingMFARequestKey{}).(*pendingMFARequest)
	if pending == nil {
		t, p, e := h.pendingMFAToken(ctx, res, form.Get("mfa_token"), c.ClientID)
		if e != nil {
			return nil, e
		}
		pending = &pendingMFARequest{token: t, request: p}
	}
	if pending.failure != nil {
		return nil, pending.failure
	}
	t, p := pending.token, pending.request
	uid = t.UserID
	if factor == "email" {
		saved, x := h.Store.MFA().GetChallenge(ctx, t.TenantID, secrets.HashToken(form.Get("oob_code")), h.now())
		if x != nil || saved.UserID != uid || saved.Kind != "email" && saved.Kind != "phone" {
			return nil, invalidGrant("invalid MFA verification")
		}
		factor = saved.Kind
	}
	if !slices.Contains(p.Requirement.Factors, factor) {
		return nil, invalidGrant("invalid MFA verification")
	}
	u, e := h.activeUser(ctx, t.TenantID, uid)
	if e != nil {
		return nil, e
	}
	rs, lifetime, e := h.audienceFor(ctx, t.TenantID, p.Audience)
	if e != nil {
		return nil, e
	}
	d, e := h.decide(ctx, t.TenantID, access.Password, c, rs, p.Scopes)
	if e != nil {
		return nil, e
	}
	org, err := pendingOrganization(ctx, h.Store, t.TenantID, uid, p.OrganizationID, p.ConnectionID, c, p.PendingMembership)
	if err != nil {
		return nil, invalidGrant("the organization grant is no longer eligible")
	}
	resp, write, e := h.preparePasswordTokens(ctx, res, c, u, rs, lifetime, p.Audience, d.Scopes, p.Ceiling, p.Effects, p.AuthTime, h.now(), firstFactorTokens{LoginAlreadyRecorded: !p.LoginPending && p.Native == nil, PendingMembership: p.PendingMembership, Native: p.Native, Passkey: p.Passkey, Organization: org, ConnectionID: p.ConnectionID})
	if e != nil {
		return nil, e
	}
	ctx, flushMembership := orglogin.StageMembershipEvents(ctx)
	svc := h.MFA.WithProofCommit(func(tx store.Store) error {
		if p.Passkey {
			if err := h.checkPasskeyCompletion(ctx, tx, res, c.ClientID, p.ConnectionID, p.PasskeyBinding); err != nil {
				return err
			}
		}
		if p.Native != nil {
			if h.Federation == nil {
				return errUserChanged
			}
			if _, err := h.Federation.CheckNative(ctx, tx, p.Native); err != nil {
				return errUserChanged
			}
		}
		if err := checkPendingOrganization(ctx, tx, t.TenantID, uid, p.OrganizationID, p.ConnectionID, c.ClientID, p.PendingMembership, true); err != nil {
			return err
		}
		current, err := tx.Users().GetForUpdate(ctx, t.TenantID, uid)
		if err != nil {
			return err
		}
		if current.Blocked || current.Version != p.UserVersion {
			return errUserChanged
		}
		if err := checkProofMint(ctx, tx, t.TenantID); err != nil {
			return err
		}
		// Resolve the initial refresh binding before consuming the continuation.
		// The factor, token, and credential writes share this transaction.
		if err := write(tx); err != nil {
			return err
		}
		_, err = tx.MFA().ConsumeMFAToken(ctx, t.TenantID, t.Hash, c.ClientID, h.now())
		return err
	})
	var next string
	switch factor {
	case "recovery-code":
		next, err = svc.Recover(ctx, t.TenantID, uid, form.Get("recovery_code"))
	default:
		var challenge *mfa.Challenge
		var a *store.Authenticator
		if factor == "email" || factor == "phone" {
			saved, x := h.Store.MFA().GetChallenge(ctx, t.TenantID, secrets.HashToken(form.Get("oob_code")), h.now())
			if x != nil || saved.UserID != uid || saved.Kind != factor {
				return nil, invalidGrant("invalid MFA verification")
			}
			a, err = h.Store.MFA().GetAuthenticator(ctx, t.TenantID, uid, saved.AuthenticatorID)
			challenge = &mfa.Challenge{ID: form.Get("oob_code"), AuthenticatorID: saved.AuthenticatorID}
		} else {
			challenge, err = h.MFA.BeginOTPChallenge(ctx, t.TenantID, uid, form.Get("otp"), p.Requirement.Enroll)
			if err == nil {
				a, err = h.Store.MFA().GetAuthenticator(ctx, t.TenantID, uid, challenge.AuthenticatorID)
			}
		}
		if err == nil && a.Confirmed == p.Requirement.Enroll {
			return nil, invalidGrant("invalid MFA verification")
		}
		if err == nil {
			code := form.Get("otp")
			if factor == "email" || factor == "phone" {
				code = form.Get("binding_code")
			}
			if p.Requirement.Enroll {
				var confirmed *mfa.Confirmed
				enrollment := &mfa.Enrollment{AuthenticatorID: a.ID, ChallengeID: challenge.ID}
				// A primary-password enrollment continuation cannot survive
				// another flow establishing the user's first factor. Only an
				// explicit Action enroll request authorizes an additional one.
				explicitEnroll := p.Effects != nil && p.Effects.MFA != nil && p.Effects.MFA.Mode == "enroll"
				if explicitEnroll {
					confirmed, err = svc.WithNewFactorEnrollment().ConfirmEnroll(ctx, t.TenantID, uid, enrollment, mfa.Proof{Code: code})
				} else {
					confirmed, err = svc.ConfirmFirstEnroll(ctx, t.TenantID, uid, enrollment, mfa.Proof{Code: code})
				}
				if err == nil {
					next = confirmed.RecoveryCode
				}
			} else {
				err = svc.Verify(ctx, t.TenantID, uid, challenge, mfa.Proof{Code: code})
			}
		}
	}
	flushMembership(err)
	if err != nil {
		return nil, mfaError(err)
	}

	if next != "" {
		resp.RecoveryCode = &next
		logs.AddCredentials(ctx, next)
	}
	code := "seotpft"
	if factor == "email" || factor == "phone" {
		code = "seoobft"
	}
	if factor == "recovery-code" {
		code = "sercft"
	}
	if p.Passkey {
		switch code {
		case "seotpft":
			code = "sepkotpft"
		case "seoobft":
			code = "sepkoobft"
		case "sercft":
			code = "sepkrcft"
		}
	}
	h.event(ctx, res, c, code, nil, uid)
	return resp, nil
}
