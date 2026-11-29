package myaccount

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/tokenvault"
)

// Connected Accounts (Plan 43, D-0110): the Token Vault's My Account
// routes. Provider tokens never appear in a response.

type connectBody struct {
	Connection          string         `json:"connection"`
	RedirectURI         string         `json:"redirect_uri"`
	State               string         `json:"state"`
	CodeChallenge       string         `json:"code_challenge"`
	CodeChallengeMethod string         `json:"code_challenge_method"`
	Scopes              []string       `json:"scopes"`
	AuthorizationParams map[string]any `json:"authorization_params"`
}

var authorizationParamKeys = map[string]int{"acr_values": 1024, "audience": 512, "resource": 512, "display": 0, "id_token_hint": 4096, "login_hint": 255, "max_age": -1, "prompt": 0, "ui_locales": 100}

func (b *connectBody) check() *Problem {
	bad := func(field, detail string) *Problem {
		return badRequest("invalid_body", detail, ValidationError{Detail: detail, Field: field, Source: "body"})
	}
	switch {
	case b.Connection == "" || len(b.Connection) > 128:
		return bad("connection", "connection is required (1 to 128 characters).")
	case b.RedirectURI == "" || len(b.RedirectURI) > 2048:
		return bad("redirect_uri", "redirect_uri is required (at most 2048 characters).")
	case len(b.State) > 4096:
		return bad("state", "state is at most 4096 characters.")
	case b.CodeChallenge != "" && (len(b.CodeChallenge) < 43 || len(b.CodeChallenge) > 128):
		return bad("code_challenge", "code_challenge is 43 to 128 characters.")
	case b.CodeChallenge != "" && b.CodeChallengeMethod != "S256" || b.CodeChallengeMethod != "" && b.CodeChallengeMethod != "S256":
		return bad("code_challenge_method", "code_challenge_method must be S256 when code_challenge is sent.")
	case b.Scopes != nil && (len(b.Scopes) == 0 || len(b.Scopes) > 100):
		return bad("scopes", "scopes has 1 to 100 items.")
	}
	seen := map[string]bool{}
	for _, s := range b.Scopes {
		if s == "" || len(s) > 255 || seen[s] {
			return bad("scopes", "scopes are unique, 1 to 255 characters each.")
		}
		seen[s] = true
	}
	for k, v := range b.AuthorizationParams {
		max, ok := authorizationParamKeys[k]
		if !ok {
			return bad("authorization_params", "authorization_params."+k+" is not supported.")
		}
		switch k {
		case "max_age":
			n, isNum := v.(float64)
			if !isNum || n < 0 || n > 2147483647 || n != float64(int64(n)) {
				return bad("authorization_params", "authorization_params.max_age must be a non-negative integer.")
			}
		case "display":
			if s, _ := v.(string); s != "page" && s != "popup" && s != "touch" && s != "wap" {
				return bad("authorization_params", "authorization_params.display is not a display value.")
			}
		case "prompt":
			if s, _ := v.(string); s != "none" && s != "login" && s != "consent" && s != "select_account" {
				return bad("authorization_params", "authorization_params.prompt is not a prompt value.")
			}
		default:
			if s, isStr := v.(string); !isStr || s == "" || len(s) > max {
				return bad("authorization_params", "authorization_params."+k+" must be a string of at most "+strconv.Itoa(max)+" characters.")
			}
		}
	}
	return nil
}

func (h *Handlers) vault(w http.ResponseWriter, r *http.Request) bool {
	if h.TokenVault == nil {
		writeProblem(w, r, notFound("Not found."))
		return false
	}
	return true
}

func (h *Handlers) connectAccount(w http.ResponseWriter, r *http.Request, c *Caller) {
	if !h.vault(w, r) {
		return
	}
	var b connectBody
	if p := decode(r, &b); p != nil {
		writeProblem(w, r, p)
		return
	}
	if p := b.check(); p != nil {
		writeProblem(w, r, p)
		return
	}
	res, _ := tenant.FromContext(r.Context())
	client, err := h.Store.Clients().Get(r.Context(), c.TenantID, c.ClientID)
	if err != nil {
		h.fail(w, r, "connect an account", err)
		return
	}
	out, err := h.TokenVault.Connect(r.Context(), tokenvault.ConnectRequest{Tenant: c.Tenant, Origin: res.Origin(), UserID: c.UserID, Client: client,
		Connection: b.Connection, RedirectURI: b.RedirectURI, State: b.State, CodeChallenge: b.CodeChallenge, CodeChallengeMethod: b.CodeChallengeMethod,
		Scopes: b.Scopes, AuthorizationParams: b.AuthorizationParams})
	if err != nil {
		h.vaultFail(w, r, "connect an account", err)
		return
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{"connect_uri": out.ConnectURI, "auth_session": out.AuthSession,
		"connect_params": map[string]string{"ticket": out.Ticket}, "expires_in": out.ExpiresIn})
}

type completeBody struct {
	AuthSession  string `json:"auth_session"`
	ConnectCode  string `json:"connect_code"`
	RedirectURI  string `json:"redirect_uri"`
	CodeVerifier string `json:"code_verifier"`
}

func (h *Handlers) completeAccount(w http.ResponseWriter, r *http.Request, c *Caller) {
	if !h.vault(w, r) {
		return
	}
	var b completeBody
	if p := decode(r, &b); p != nil {
		writeProblem(w, r, p)
		return
	}
	switch {
	case b.AuthSession == "" || len(b.AuthSession) > 64, b.ConnectCode == "" || len(b.ConnectCode) > 46, b.RedirectURI == "" || len(b.RedirectURI) > 2048,
		b.CodeVerifier != "" && (len(b.CodeVerifier) < 43 || len(b.CodeVerifier) > 128):
		writeProblem(w, r, badRequest("invalid_body", "auth_session, connect_code and redirect_uri are required; code_verifier is 43 to 128 characters."))
		return
	}
	a, err := h.TokenVault.Complete(r.Context(), tokenvault.CompleteRequest{TenantID: c.TenantID, UserID: c.UserID, ClientID: c.ClientID,
		AuthSession: b.AuthSession, ConnectCode: b.ConnectCode, RedirectURI: b.RedirectURI, CodeVerifier: b.CodeVerifier})
	if err != nil {
		h.vaultFail(w, r, "complete a connected account", err)
		return
	}
	conn, err := h.Store.Connections().Get(r.Context(), c.TenantID, a.ConnectionID)
	if err != nil {
		h.fail(w, r, "complete a connected account", err)
		return
	}
	writeJSON(w, r, http.StatusCreated, accountView(tokenvault.Account{ConnectedAccount: a, Connection: conn}))
}

func accountView(a tokenvault.Account) map[string]any {
	scopes := a.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	return map[string]any{"id": a.ID, "connection": a.Connection.Name, "access_type": "offline", "scopes": scopes, "created_at": a.CreatedAt.UTC().Format(time.RFC3339Nano)}
}

// take reads the 1–20 page size (10 by default).
func take(w http.ResponseWriter, r *http.Request) (int, bool) {
	v := r.URL.Query().Get("take")
	if v == "" {
		return 10, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 20 {
		writeProblem(w, r, badRequest("invalid_query", "take is 1 to 20.", ValidationError{Detail: "take is 1 to 20", Field: "take", Source: "query"}))
		return 0, false
	}
	return n, true
}

func (h *Handlers) listAccounts(w http.ResponseWriter, r *http.Request, c *Caller) {
	if !h.vault(w, r) {
		return
	}
	n, ok := take(w, r)
	if !ok {
		return
	}
	names := r.URL.Query()["connection"]
	if len(names) > 20 {
		writeProblem(w, r, badRequest("invalid_query", "connection names at most 20 connections."))
		return
	}
	page, err := h.TokenVault.List(r.Context(), c.TenantID, c.UserID, names, r.URL.Query().Get("from"), n)
	if err != nil {
		h.vaultFail(w, r, "list connected accounts", err)
		return
	}
	out := []any{}
	for _, a := range page.Accounts {
		out = append(out, accountView(a))
	}
	body := map[string]any{"accounts": out}
	if page.Next != "" {
		body["next"] = page.Next
	}
	writeJSON(w, r, http.StatusOK, body)
}

func (h *Handlers) listConnections(w http.ResponseWriter, r *http.Request, c *Caller) {
	if !h.vault(w, r) {
		return
	}
	n, ok := take(w, r)
	if !ok {
		return
	}
	all, err := h.TokenVault.Connections(r.Context(), c.TenantID, c.ClientID)
	if err != nil {
		h.vaultFail(w, r, "list connected account connections", err)
		return
	}
	start := 0
	if from := r.URL.Query().Get("from"); from != "" {
		i, err := strconv.Atoi(from)
		if err != nil || i < 0 || i > len(all) {
			writeProblem(w, r, badRequest("invalid_query", "from is not a cursor of this listing."))
			return
		}
		start = i
	}
	end := min(start+n, len(all))
	out := []any{}
	for _, ch := range all[start:end] {
		v := map[string]any{"name": ch.Name, "strategy": ch.Strategy}
		if len(ch.Scopes) > 0 {
			v["scopes"] = ch.Scopes
		}
		out = append(out, v)
	}
	body := map[string]any{"connections": out}
	if end < len(all) {
		body["next"] = strconv.Itoa(end)
	}
	writeJSON(w, r, http.StatusOK, body)
}

func (h *Handlers) deleteAccount(w http.ResponseWriter, r *http.Request, c *Caller) {
	if !h.vault(w, r) {
		return
	}
	if err := h.TokenVault.Delete(r.Context(), c.TenantID, c.UserID, chi.URLParam(r, "id")); err != nil {
		h.vaultFail(w, r, "delete a connected account", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handlers) vaultFail(w http.ResponseWriter, r *http.Request, what string, err error) {
	var inv *tokenvault.InvalidError
	switch {
	case errors.As(err, &inv):
		writeProblem(w, r, badRequest("invalid_request", inv.Error()))
	case errors.Is(err, tokenvault.ErrSession):
		writeProblem(w, r, badRequest("invalid_auth_session", "The auth_session or connect_code is invalid, expired or already used."))
	case errors.Is(err, tokenvault.ErrCursor):
		writeProblem(w, r, badRequest("invalid_query", "from is not a cursor of this listing."))
	case errors.Is(err, tokenvault.ErrOwnedElsewhere):
		writeProblem(w, r, conflict("connected_account_conflict", "This account is already connected to another user."))
	case errors.Is(err, tokenvault.ErrNotFound):
		writeProblem(w, r, notFound("The connected account does not exist."))
	default:
		h.fail(w, r, what, err)
	}
}
