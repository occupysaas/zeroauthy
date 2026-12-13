package mgmt

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zeroauthy/zeroauthy/internal/actions"
	"github.com/zeroauthy/zeroauthy/internal/connrules"
	"github.com/zeroauthy/zeroauthy/internal/customdb"
	"github.com/zeroauthy/zeroauthy/internal/customdomain"
	"github.com/zeroauthy/zeroauthy/internal/events"
	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/httpx"
	"github.com/zeroauthy/zeroauthy/internal/identifiercode"
	"github.com/zeroauthy/zeroauthy/internal/identity"
	"github.com/zeroauthy/zeroauthy/internal/loginid"
	"github.com/zeroauthy/zeroauthy/internal/logout"
	"github.com/zeroauthy/zeroauthy/internal/logs"
	"github.com/zeroauthy/zeroauthy/internal/logscrub"
	"github.com/zeroauthy/zeroauthy/internal/phone"
	"github.com/zeroauthy/zeroauthy/internal/protection"
	"github.com/zeroauthy/zeroauthy/internal/resourceview"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/userrules"
	"github.com/zeroauthy/zeroauthy/internal/usersearch"
)

// VerificationSender sends a user the email that verifies their address.
// clientID is the application the email is for, or empty. Task 10's mailer
// implements it.
type VerificationSender interface {
	SendVerification(ctx context.Context, tenantID string, u *store.User, clientID, host string) error
}

// maxSearchResults is how deep offset paging reaches into a user search
// (U4).
const maxSearchResults = 1000

var (
	errUserNotFound = &Error{Status: http.StatusNotFound, Code: "inexistent_user", Message: "The user does not exist."}
	// errUserExists is Auth0's answer for a duplicate user (U2): its own
	// database reports it as an identity provider error.
	errUserExists         = &Error{Status: http.StatusConflict, Code: "auth0_idp_error", Message: "The user already exists."}
	errUserConnection     = &Error{Status: http.StatusBadRequest, Code: "inexistent_connection", Message: "The connection does not exist."}
	errSearchEngineV1     = &Error{Status: http.StatusBadRequest, Code: "operation_not_supported", Message: "You are not allowed to use search_engine=v1."}
	errPagingDepth        = &Error{Status: http.StatusBadRequest, Code: "invalid_paging", Message: "You can only page through the first 1000 records. See https://auth0.com/docs/users/search/v3/view-search-results-by-page#limitation"}
	errNoDatabaseIdentity = &Error{Status: http.StatusBadRequest, Code: "operation_not_supported", Message: "The user has no database identity"}
	errWeakPassword       = &Error{Status: http.StatusBadRequest, Message: "PasswordStrengthError: Password is too weak"}
	errPasswordInHistory  = &Error{Status: http.StatusBadRequest, Message: "PasswordHistoryError: Password has previously been used"}
)

func badUserID(id string) *Error {
	return &Error{Status: http.StatusBadRequest, Code: "invalid_uri", Message: "Object didn't pass validation for format user-id: " + id}
}

// validUserID reports whether id has the form provider|id, in text a
// database can store.
func validUserID(id string) bool {
	provider, rest, ok := strings.Cut(id, "|")
	return ok && provider != "" && rest != "" && strings.TrimSpace(id) == id && storableText(id)
}

// storableText reports whether s is valid UTF-8 without NUL: no driver can
// store anything else (Postgres refuses both with SQLSTATE 22021).
func storableText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

var errUnstorableText = badBodyRaw("Payload validation error: strings must be valid UTF-8 without NUL characters.")

// errUnstorableQuery answers a query parameter that is not storableText.
var errUnstorableQuery = badQuery("Query validation error: strings must be valid UTF-8 without NUL characters.")

// checkQueryText refuses the request's query parameters names when one is
// not storableText: the store would refuse it with a driver error.
func checkQueryText(r *http.Request, names ...string) error {
	q := r.URL.Query()
	for _, n := range names {
		for _, v := range q[n] {
			if !storableText(v) {
				return errUnstorableQuery
			}
		}
	}
	return nil
}

// checkBodyText refuses a body with a string or object key, at any depth,
// that is not storableText. JSON decoding would silently turn invalid UTF-8
// into U+FFFD, so the raw bytes are checked too.
func checkBodyText(body map[string]json.RawMessage) error {
	var walk func(v any) bool
	walk = func(v any) bool {
		switch v := v.(type) {
		case string:
			return storableText(v)
		case []any:
			for _, x := range v {
				if !walk(x) {
					return false
				}
			}
		case map[string]any:
			for k, x := range v {
				if !storableText(k) || !walk(x) {
					return false
				}
			}
		}
		return true
	}
	for k, raw := range body {
		var v any
		if !storableText(k) || !utf8.Valid(raw) || json.Unmarshal(raw, &v) != nil || !walk(v) {
			return errUnstorableText
		}
	}
	return nil
}

func insufficientScope(scope string) *Error {
	return &Error{Status: http.StatusForbidden, Code: "insufficient_scope", Message: "Insufficient scope, expected: " + scope}
}

// UserJSON renders u in Auth0's shape (U1). Fields without a value are left
// out; blocked appears only when true and the login fields only after the
// first login. Password hashes never appear.
func UserJSON(u *store.User) map[string]any { return resourceview.User(u) }

// userTime is Auth0's timestamp: RFC 3339 in UTC with milliseconds.
func userTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func (h *Handlers) userViews(r *http.Request, us []*store.User, fields []string, include bool) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(us))
	// GetUsers returns at most one page. GetUsersByEmail can return more.
	for page := range slices.Chunk(us, store.GuardianUsersLimit) {
		ids := make([]string, len(page))
		for i, u := range page {
			ids[i] = u.UserID
		}
		enrolled, err := h.Store.MFA().GuardianUsers(r.Context(), resolved(r).ID, ids)
		if err != nil && !errors.Is(err, store.ErrMFAUnavailable) {
			return nil, internalError(h, r, "load users multifactor", err)
		}
		guardians := make(map[string]bool, len(enrolled))
		for _, uid := range enrolled {
			guardians[uid] = true
		}
		for _, u := range page {
			view := resourceview.User(u)
			methods := []string{}
			if guardians[u.UserID] {
				methods = []string{"guardian"}
			}
			view["multifactor"] = methods
			out = append(out, ProjectKeeping(view, fields, include, nil))
		}
	}
	return out, nil
}

// fieldError maps a userrules problem to Auth0's error.
func fieldError(err error) error {
	var fe *userrules.FieldError
	if errors.As(err, &fe) {
		return &Error{Status: http.StatusBadRequest, Code: fe.Code, Message: fe.Message}
	}
	return err
}

// GetUsers lists or searches the tenant's users (U4).
func (h *Handlers) GetUsers(w http.ResponseWriter, r *http.Request, _ mgmtapi.GetUsersParams) {
	if _, err := boolParam(r, "primary_order", true); err != nil {
		Fail(w, err)
		return
	}
	const consoleConnection = "console_connection"
	q := r.URL.Query()
	// connection is a v1-only filter. Validate its text even for v2 and v3.
	if err := checkQueryText(r, "connection"); err != nil {
		Fail(w, err)
		return
	}
	if q.Has(consoleConnection) {
		caller, _ := CallerFrom(r.Context())
		if caller.Kind != Operator {
			WriteError(w, http.StatusForbidden, "insufficient_scope", "Only console operators may use console_connection")
			return
		}
		if err := checkQueryText(r, consoleConnection); err != nil {
			Fail(w, err)
			return
		}
	}
	switch q.Get("search_engine") {
	case "", "v2", "v3":
	case "v1":
		Fail(w, errSearchEngineV1)
		return
	default:
		Fail(w, badQuery("Query validation error: 'search_engine' must be v3"))
		return
	}
	page, perPage, totals, err := Page(r)
	if err != nil {
		Fail(w, err)
		return
	}
	if (page+1)*perPage > maxSearchResults {
		Fail(w, errPagingDepth)
		return
	}
	fields, include, err := Fields(r)
	if err != nil {
		Fail(w, err)
		return
	}
	tree, err := usersearch.Parse(q.Get("q"))
	if err != nil {
		Fail(w, searchError(err))
		return
	}
	sort, err := usersearch.ParseSort(q.Get("sort"))
	if err != nil {
		Fail(w, searchError(err))
		return
	}
	// Apply the console selector separately so it cannot change how q parses.
	if name := q.Get(consoleConnection); name != "" {
		term := &store.UserQuery{Op: store.QueryTerm, Field: "identities.connection", Kind: store.KindString, Value: name}
		if tree == nil {
			tree = term
		} else {
			tree = &store.UserQuery{Op: store.QueryAnd, Kids: []*store.UserQuery{tree, term}}
		}
	}
	// The parser only builds valid trees; anything the store would still
	// refuse is the caller's input, never a driver's text.
	if tree.Validate() != nil || sort.Validate() != nil {
		Fail(w, badQuery("invalid query"))
		return
	}
	got, total, err := h.Store.Users().List(store.WithReplicaReads(r.Context()), resolved(r).ID, tree, sort, store.Page{Offset: page * perPage, Limit: perPage, SkipTotal: !totals})
	if err != nil {
		Fail(w, internalError(h, r, "list users", err))
		return
	}
	out, err := h.userViews(r, got, fields, include)
	if err != nil {
		Fail(w, err)
		return
	}
	if !totals {
		writeJSON(w, http.StatusOK, out)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out, "start": page * perPage, "limit": perPage, "length": len(out), "total": total})
}

// searchError is a usersearch error as a 400; search errors carry no
// errorCode, sort errors invalid_query_string (U4).
func searchError(err error) error {
	var se *usersearch.Error
	if errors.As(err, &se) {
		return &Error{Status: http.StatusBadRequest, Code: se.Code, Message: se.Message}
	}
	return badQuery("invalid query")
}

// GetUsersByEmail finds users by email, case-sensitively (U5).
func (h *Handlers) GetUsersByEmail(w http.ResponseWriter, r *http.Request, _ mgmtapi.GetUsersByEmailParams) {
	email := r.URL.Query().Get("email")
	if email == "" {
		Fail(w, badQuery("Query validation error: 'Missing required property: email' on property email (Email address to search for (case-sensitive))."))
		return
	}
	if !storableText(email) {
		Fail(w, errUnstorableQuery)
		return
	}
	if identity.CheckEmail(email) != nil {
		Fail(w, badQuery("Query validation error: 'Object didn't pass validation for format email: %s' on property email (Email address to search for (case-sensitive)).", email))
		return
	}
	fields, include, err := Fields(r)
	if err != nil {
		Fail(w, err)
		return
	}
	got, err := h.Store.Users().FindByEmail(r.Context(), resolved(r).ID, email)
	if err != nil {
		Fail(w, internalError(h, r, "find users by email", err))
		return
	}
	out, err := h.userViews(r, got, fields, include)
	if err != nil {
		Fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// GetUser returns one user.
func (h *Handlers) GetUser(w http.ResponseWriter, r *http.Request, id string, _ mgmtapi.GetUserParams) {
	if !validUserID(id) {
		Fail(w, badUserID(id))
		return
	}
	fields, include, err := Fields(r)
	if err != nil {
		Fail(w, err)
		return
	}
	u, err := h.getUser(r, id)
	if err != nil {
		Fail(w, err)
		return
	}
	view, err := h.userView(r, u)
	if err != nil {
		Fail(w, err)
		return
	}
	if caller, _ := CallerFrom(r.Context()); caller.Kind == M2M && slices.Contains(caller.Scopes, scopeIDPTokens) {
		// Upstream tokens: individual GET only, to a client granted
		// read:user_idp_tokens explicitly; never to operators (Plan 24).
		w.Header().Set("Cache-Control", "no-store")
		if err := h.addIDPTokens(r, u, view); err != nil {
			Fail(w, internalError(h, r, "read upstream tokens", err))
			return
		}
	}
	writeJSON(w, http.StatusOK, ProjectKeeping(view, fields, include, nil))
}

// scopeIDPTokens gates identities[].access_token and refresh_token.
const scopeIDPTokens = "read:user_idp_tokens"

// addIDPTokens adds each federated identity's stored upstream tokens to
// view's identities. An identity without a token record gets no fields.
func (h *Handlers) addIDPTokens(r *http.Request, u *store.User, view map[string]any) error {
	ids, _ := view["identities"].([]map[string]any)
	for i := range u.Identities {
		sub, ok, err := u.Identities[i].FederatedSubject()
		if err != nil || !ok || i >= len(ids) {
			continue
		}
		c, err := h.Store.Connections().GetByName(r.Context(), u.TenantID, u.Identities[i].Connection)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		key := store.FederatedIdentityKey{TenantID: u.TenantID, ConnectionID: c.ID, Subject: sub}
		sealed, err := h.Store.Federation().GetTokens(r.Context(), key)
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrFederationUnavailable) {
			continue
		}
		if err != nil {
			return err
		}
		t, err := federation.OpenTokens(h.Wrapper, key, sealed)
		if err != nil {
			return err
		}
		ids[i]["access_token"] = t.AccessToken
		if t.RefreshToken != "" {
			ids[i]["refresh_token"] = t.RefreshToken
		}
		if t.TokenSecret != "" {
			ids[i]["access_token_secret"] = t.TokenSecret // OAuth 1.0a (Plan 39b)
		}
	}
	return nil
}

func (h *Handlers) getUser(r *http.Request, id string) (*store.User, error) {
	u, err := h.Store.Users().Get(r.Context(), resolved(r).ID, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errUserNotFound
	}
	if err != nil {
		return nil, internalError(h, r, "get user", err)
	}
	return u, nil
}

// userBody reads a POST or PATCH body. Unknown properties and wrong types
// are 400 invalid_body.
type userBody struct {
	body map[string]json.RawMessage
}

func unknownUserProperty(k string) *Error {
	return badBodyRaw(fmt.Sprintf("Payload validation error: 'Additional properties not allowed: %s (consider storing them in app_metadata or user_metadata. See \"Users Metadata\" in https://auth0.com/docs/api/v2/changes for more details)'.", k))
}

func badBodyRaw(message string) *Error {
	return &Error{Status: http.StatusBadRequest, Code: "invalid_body", Message: message}
}

func wrongType(k, want string, raw json.RawMessage) *Error {
	return badBodyRaw(fmt.Sprintf("Payload validation error: 'Expected type %s but found type %s' on property %s.", want, jsonTypeOf(raw), k))
}

func jsonTypeOf(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return "invalid"
	}
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case []any:
		return "array"
	}
	return "object"
}

func (b userBody) str(k string) (string, error) {
	raw := b.body[k]
	var s string
	if isNull(raw) || json.Unmarshal(raw, &s) != nil {
		return "", wrongType(k, "string", raw)
	}
	return s, nil
}

func (b userBody) strPtr(k string, nullable bool) (*string, error) {
	if nullable && isNull(b.body[k]) {
		s := ""
		return &s, nil
	}
	s, err := b.str(k)
	return &s, err
}

func (b userBody) boolPtr(k string) (*bool, error) {
	raw := b.body[k]
	var v bool
	if isNull(raw) || json.Unmarshal(raw, &v) != nil {
		return nil, wrongType(k, "boolean", raw)
	}
	return &v, nil
}

func (b userBody) object(k string) (map[string]any, error) {
	raw := b.body[k]
	var v map[string]any
	if isNull(raw) || json.Unmarshal(raw, &v) != nil {
		return nil, wrongType(k, "object", raw)
	}
	return v, nil
}

func readCreateBody(body map[string]json.RawMessage) (*userrules.Create, error) {
	b := userBody{body}
	in := &userrules.Create{}
	strs := map[string]*string{
		"connection": &in.Connection, "email": &in.Email, "username": &in.Username, "password": &in.Password,
		"phone_number": &in.PhoneNumber, "user_id": &in.UserID, "name": &in.Name, "given_name": &in.GivenName,
		"family_name": &in.FamilyName, "nickname": &in.Nickname, "picture": &in.Picture,
	}
	bools := map[string]**bool{
		"email_verified": &in.EmailVerified, "phone_verified": &in.PhoneVerified, "blocked": &in.Blocked, "verify_email": &in.VerifyEmail,
	}
	var err error
	for _, k := range slices.Sorted(maps.Keys(body)) {
		switch {
		case strs[k] != nil:
			*strs[k], err = b.str(k)
		case bools[k] != nil:
			*bools[k], err = b.boolPtr(k)
		case k == "user_metadata":
			in.UserMetadata, err = b.object(k)
		case k == "app_metadata":
			in.AppMetadata, err = b.object(k)
		default:
			err = unknownUserProperty(k)
		}
		if err != nil {
			return nil, err
		}
	}
	return in, nil
}

// readPatchBody reads the fields to change. Nullable strings use null to
// remove the value. Identifiers distinguish a clear from an empty string.
func readPatchBody(body map[string]json.RawMessage) (in *userrules.Patch, clientID string, err error) {
	b := userBody{body}
	in = &userrules.Patch{}
	strs := map[string]**string{
		"email": &in.Email, "username": &in.Username, "password": &in.Password, "phone_number": &in.PhoneNumber,
		"name": &in.Name, "given_name": &in.GivenName, "family_name": &in.FamilyName, "nickname": &in.Nickname, "picture": &in.Picture,
	}
	bools := map[string]**bool{
		"email_verified": &in.EmailVerified, "phone_verified": &in.PhoneVerified, "blocked": &in.Blocked, "verify_email": &in.VerifyEmail,
		"verify_phone_number": &in.VerifyPhoneNumber,
	}
	clears := map[string]*bool{
		"email": &in.ClearEmail, "username": &in.ClearUsername, "phone_number": &in.ClearPhoneNumber,
	}
	for _, k := range slices.Sorted(maps.Keys(body)) {
		switch {
		case strs[k] != nil:
			*strs[k], err = b.strPtr(k, k != "password")
			if flag := clears[k]; flag != nil {
				*flag = isNull(body[k])
			}
		case bools[k] != nil:
			*bools[k], err = b.boolPtr(k)
		case k == "connection":
			in.Connection, err = b.str(k)
		case k == "client_id":
			clientID, err = b.str(k)
		case k == "user_metadata":
			err = json.Unmarshal(body[k], &in.UserMetadata)
		case k == "app_metadata":
			err = json.Unmarshal(body[k], &in.AppMetadata)
		default:
			err = unknownUserProperty(k)
		}
		if err != nil {
			if _, ok := err.(*Error); !ok {
				err = wrongType(k, "object", body[k])
			}
			return nil, "", err
		}
	}
	return in, clientID, nil
}

// database is the identity service over st, for the password history and
// the legacy store.
func (h *Handlers) database(st store.Store) *identity.Database {
	return &identity.Database{Store: st, Scripts: h.Scripts, Log: h.log(), Now: h.now}
}

// sendVerification sends u the verification email, if a sender is wired.
// A failure is logged; the write it follows stands.
func (h *Handlers) sendVerification(r *http.Request, u *store.User, clientID string) {
	if h.Verification == nil {
		h.log().DebugContext(r.Context(), "management API: verification email not sent: no sender is configured", "user_id", u.UserID)
		return
	}
	// Same domain choice as tickets: never the request's own Host.
	host, err := customdomain.SelectNotificationOrigin(r.Context(), h.Store, u.TenantID, r.Header.Get(CustomDomainHeader))
	if err != nil {
		h.log().WarnContext(r.Context(), "management API: verification email not sent: no usable domain", "user_id", u.UserID, "err", err)
		return
	}
	if err := h.Verification.SendVerification(r.Context(), u.TenantID, u, clientID, host); err != nil {
		h.log().ErrorContext(r.Context(), "management API: send verification email", "user_id", u.UserID, "err", err)
	}
}

// CreateUser creates a user on a database connection (U2).
func (h *Handlers) CreateUser(w http.ResponseWriter, r *http.Request) {
	body, err := decodeObject(r)
	if err != nil {
		Fail(w, err)
		return
	}
	if _, ok := body["app_metadata"]; ok && !callerHas(r, "create:users_app_metadata") && !callerHas(r, "update:users_app_metadata") {
		Fail(w, insufficientScope("create:users_app_metadata"))
		return
	}
	if err := checkBodyText(body); err != nil {
		Fail(w, err)
		return
	}
	in, err := readCreateBody(body)
	if err != nil {
		Fail(w, err)
		return
	}
	if in.Connection == "" {
		Fail(w, badBodyRaw(userrules.MissingConnectionMessage))
		return
	}
	tn := resolved(r)
	ctx := r.Context()
	conn, err := h.Store.Connections().GetByName(ctx, tn.ID, in.Connection)
	if err == nil && connrules.IsPasswordless(conn.Strategy) {
		h.createPasswordlessUser(w, r, conn, in)
		return
	}
	if errors.Is(err, store.ErrNotFound) || (err == nil && conn.Strategy != store.StrategyDatabase) {
		Fail(w, errUserConnection)
		return
	}
	if err != nil {
		Fail(w, internalError(h, r, "create user", err))
		return
	}
	ctx = events.Enrich(ctx, nil, conn)
	*r = *r.WithContext(ctx)
	if errs := userrules.CheckCreate(conn, in); len(errs) > 0 {
		Fail(w, fieldError(errs[0]))
		return
	}
	password := identity.EffectivePassword(conn, in.Password)
	if err := h.checkPassword(r, tn, "pre-user-registration", password, nil, conn); err != nil {
		Fail(w, err)
		return
	}
	now := h.now()
	deref := func(b *bool) bool { return b != nil && *b }
	u := &store.User{
		TenantID: tn.ID, Email: in.Email, EmailVerified: deref(in.EmailVerified), Username: in.Username,
		Name: in.Name, Nickname: in.Nickname, Picture: in.Picture, GivenName: in.GivenName, FamilyName: in.FamilyName,
		UserMetadata: in.UserMetadata, AppMetadata: in.AppMetadata, Blocked: deref(in.Blocked),
		PhoneNumber: in.PhoneNumber, PhoneNormalized: userrules.NormalizePhone(in.PhoneNumber), PhoneVerified: deref(in.PhoneVerified), CreatedAt: now, UpdatedAt: now,
	}
	legacy := identity.IsLegacy(conn)
	ident := store.Identity{Connection: conn.Name, Provider: store.StrategyDatabase}
	var hash string
	if legacy {
		if ident.UserID, err = h.legacyCreate(r, conn, in, password); err != nil {
			Fail(w, err)
			return
		}
		u.UserID = store.StrategyDatabase + "|" + ident.UserID
	} else {
		u.UserID, ident.UserID = in.StoredUserID(), in.UserID
		if u.UserID == "" {
			ident.UserID = secrets.RandomHex(12)
			u.UserID = store.StrategyDatabase + "|" + ident.UserID
		}
		if hash, err = secrets.Hash(password); err != nil {
			Fail(w, internalError(h, r, "create user", err))
			return
		}
		ident.PasswordHash = hash
	}
	u.Identities = []store.Identity{ident}
	err = h.Store.WithTx(ctx, func(tx store.Store) error {
		h := h.withKeyStore(tx)
		_ = h
		if err := tx.Users().Create(ctx, u); errors.Is(err, store.ErrConflict) {
			return errUserExists
		} else if err != nil {
			return err
		}
		if legacy {
			return h.database(tx).RecordLegacyPassword(ctx, conn, u.UserID, password)
		}
		return identity.RecordPassword(ctx, tx, conn, u.UserID, hash)
	})
	if err != nil {
		h.failTx(w, r, "create user", err)
		return
	}
	logDetails(r, "create user", "user_id", u.UserID, "connection", conn.Name)
	if (in.VerifyEmail != nil && *in.VerifyEmail) || (in.VerifyEmail == nil && !u.EmailVerified && u.Email != "") {
		h.sendVerification(r, u, "")
	}
	view, viewErr := h.userView(r, u)
	if viewErr != nil {
		Fail(w, viewErr)
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

// legacyCreate creates the user in a legacy store: get_user (when the
// connection has it) must not know the email, then the create script runs,
// then get_user (or login, as sign-up does) gives the legacy user_id.
func (h *Handlers) legacyCreate(r *http.Request, conn *store.Connection, in *userrules.Create, password string) (string, error) {
	ctx := r.Context()
	c := h.Scripts
	if c == nil {
		return "", h.scriptFail(r, conn, store.ScriptCreate, customdb.ErrUnavailable)
	}
	p, err := c.GetUser(ctx, conn, in.Email)
	switch {
	case errors.Is(err, customdb.ErrNoScript):
	case err != nil:
		return "", h.scriptFail(r, conn, store.ScriptGetUser, err)
	case p != nil:
		return "", errUserExists
	}
	caller, _ := CallerFrom(ctx)
	err = c.Create(ctx, conn, customdb.CreateUser{
		Tenant: resolved(r).Name, ClientID: caller.ClientID, Connection: conn.Name, Email: in.Email, Password: password,
		Username: in.Username, UserMetadata: in.UserMetadata, AppMetadata: in.AppMetadata,
	})
	if err != nil {
		return "", h.scriptFail(r, conn, store.ScriptCreate, err)
	}
	script := store.ScriptGetUser
	p, err = c.GetUser(ctx, conn, in.Email)
	if errors.Is(err, customdb.ErrNoScript) || (err == nil && p == nil) {
		script = store.ScriptLogin
		p, err = c.Login(ctx, conn, in.Email, password)
	}
	if err != nil {
		return "", h.scriptFail(r, conn, script, err)
	}
	return p.UserID, nil
}

// scriptFail logs a custom database script failure (masked) and maps it to
// Auth0's error: a user_exists ValidationError is the duplicate-user 409,
// any other error the script raised is 400 auth0_idp_error with its
// message, and a script that could not run is 503.
func (h *Handlers) scriptFail(r *http.Request, conn *store.Connection, script string, err error) error {
	var red *customdb.Redactor
	if h.Scripts != nil {
		red = h.Scripts.Redactor(conn)
	} else {
		red = &customdb.Redactor{}
	}
	var se *customdb.ScriptError
	kind, msg := "error", ""
	if errors.As(err, &se) {
		kind, msg = se.Kind, red.RedactLine(se.Message)
	}
	h.log().ErrorContext(r.Context(), "management API: custom database script failed",
		"connection", conn.Name, "script", script, "kind", kind, "err", red.RedactError(err))
	switch {
	case se != nil && se.Kind == customdb.KindValidation && se.Code == "user_exists":
		return errUserExists
	case se != nil:
		return &Error{Status: http.StatusBadRequest, Code: "auth0_idp_error", Message: cmp.Or(msg, "The custom database script failed")}
	case errors.Is(err, customdb.ErrUnavailable), errors.Is(err, customdb.ErrTimeout):
		return errScriptRuntime
	case errors.Is(err, customdb.ErrNoScript):
		return &Error{Status: http.StatusBadRequest, Code: "auth0_idp_error", Message: "The connection has no " + script + " script"}
	}
	return internalError(h, r, "run "+script+" script", red.RedactError(err))
}

// userConnection is the database connection of u's own identity on name,
// or of its first own database identity when name is empty, with that
// identity. Linked identities (D-0043) are never chosen: a connection where
// u has only a linked identity is refused as one where it has none.
func (h *Handlers) userConnection(r *http.Request, u *store.User, name string) (*store.Connection, *store.Identity, error) {
	for i := range u.Identities {
		id := &u.Identities[i]
		if id.Linked() || id.Provider != store.StrategyDatabase || (name != "" && id.Connection != name) {
			continue
		}
		conn, err := h.Store.Connections().GetByName(r.Context(), u.TenantID, id.Connection)
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, errUserConnection
		}
		if err != nil {
			return nil, nil, internalError(h, r, "load user connection", err)
		}
		return conn, id, nil
	}
	if name != "" {
		return nil, nil, errUserConnection
	}
	return nil, nil, errNoDatabaseIdentity
}

// loginTaken reports whether a user other than self has login (email or
// username) on conn.
func (h *Handlers) loginTaken(r *http.Request, conn *store.Connection, self, login string) error {
	other, err := h.Store.Users().FindByLogin(r.Context(), conn.TenantID, conn.Name, login)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil
	case err != nil:
		return internalError(h, r, "update user", err)
	case other.UserID != self:
		return errUserExists
	}
	return nil
}

// UpdateUser changes the fields the body names (U3). Every check, the
// conflict check included, runs before a custom database script or the
// store write, so a refused request changes nothing.
func (h *Handlers) UpdateUser(w http.ResponseWriter, r *http.Request, id string) {
	if !validUserID(id) {
		Fail(w, badUserID(id))
		return
	}
	body, err := decodeObject(r)
	if err != nil {
		Fail(w, err)
		return
	}
	_, hasApp := body["app_metadata"]
	if hasApp && !callerHas(r, "update:users_app_metadata") {
		Fail(w, insufficientScope("update:users_app_metadata"))
		return
	}
	if (len(body) > 1 || !hasApp) && !callerHas(r, "update:users") {
		Fail(w, insufficientScope("update:users"))
		return
	}
	if err := checkBodyText(body); err != nil {
		Fail(w, err)
		return
	}
	in, clientID, err := readPatchBody(body)
	if err != nil {
		Fail(w, err)
		return
	}
	sendPhoneCode := deref(in.VerifyPhoneNumber)
	ctx := r.Context()
	u, err := h.getUser(r, id)
	if err != nil {
		Fail(w, err)
		return
	}

	var changedEmail, changedUsername, changedPassword bool
	changedPhone := in.PhoneNumber != nil && *in.PhoneNumber != u.PhoneNumber
	if in.Email != nil {
		changedEmail = loginid.Normalize(*in.Email) != u.Email
	}
	if in.Username != nil {
		changedUsername = loginid.Normalize(*in.Username) != u.Username
	}
	changedPassword = in.Password != nil
	var eventConnection *store.Connection
	changed := false
	defer func() {
		for _, change := range []struct {
			attempted        bool
			success, failure string
		}{{changedEmail, "sce", "fce"}, {changedUsername, "scu", "fcu"}, {changedPassword, "scp", "fcp"}, {changedPhone, "scpn", "fcpn"}} {
			if change.attempted {
				typ := change.failure
				if changed {
					typ = change.success
				}
				h.domainEvent(r, typ, u, eventConnection, nil)
			}
		}
	}()
	if err := federation.RequireMicrosoftUser(ctx, h.Store, u); err != nil {
		h.failTx(w, r, "update user", err)
		return
	}
	if in.Password != nil {
		// An ad user's password lives in the directory (Plan 38a).
		if conn := h.adUserConnection(r, u, in.Connection); conn != nil {
			eventConnection = conn
			h.updateADPassword(w, r, u, conn, body, *in.Password, &changed)
			return
		}
	}
	conn, _, err := h.userConnection(r, u, in.Connection)
	if err != nil {
		Fail(w, err)
		return
	}
	ctx = events.Enrich(ctx, nil, conn)
	*r = *r.WithContext(ctx)
	eventConnection = conn
	if errs := userrules.CheckPatch(conn, u, in); len(errs) > 0 {
		Fail(w, fieldError(errs[0]))
		return
	}
	next := *u
	userrules.ApplyPatch(&next, in)
	emailChanged := next.Email != u.Email
	if emailChanged && next.Email != "" {
		if err := h.loginTaken(r, conn, u.UserID, next.Email); err != nil {
			Fail(w, err)
			return
		}
	}
	if next.Username != u.Username && next.Username != "" {
		if err := h.loginTaken(r, conn, u.UserID, next.Username); err != nil {
			Fail(w, err)
			return
		}
	}
	legacy := identity.IsLegacy(conn)
	var password, hash string
	if in.Password != nil {
		history, err := identity.LoadHistory(ctx, h.Store, conn, u.UserID)
		if err != nil {
			Fail(w, internalError(h, r, "update user", err))
			return
		}
		if err := identity.CheckPassword(conn, identity.PersonOf(&next), *in.Password, history); errors.Is(err, identity.ErrPasswordInHistory) {
			Fail(w, errPasswordInHistory)
			return
		} else if err != nil {
			Fail(w, errWeakPassword)
			return
		}
		password = identity.EffectivePassword(conn, *in.Password)
		if err := h.checkPassword(r, resolved(r), "pre-change-password", password, u, conn); err != nil {
			Fail(w, err)
			return
		}
		if !legacy {
			if hash, err = secrets.Hash(password); err != nil {
				Fail(w, internalError(h, r, "update user", err))
				return
			}
		}
	}
	now := h.now()
	var out *store.User
	err = h.Store.WithTx(ctx, func(tx store.Store) error {
		h := h.withKeyStore(tx)
		_ = h
		if err := lockSystemOperators(ctx, tx, resolved(r)); err != nil {
			return err
		}
		if h.Logout != nil {
			if _, err := tx.Tenants().Get(ctx, u.TenantID); err != nil {
				return err
			}
		}
		cur, err := tx.Users().GetForUpdate(ctx, u.TenantID, id)
		if errors.Is(err, store.ErrNotFound) {
			return errUserNotFound
		}
		if err != nil {
			return err
		}
		if err := federation.RequireMicrosoftUser(ctx, tx, cur); err != nil {
			return err
		}
		if in.VerifyPhoneNumber != nil && !sendPhoneCode && len(body) == 1 {
			out = cur
			return nil
		}
		if in.Blocked != nil && *in.Blocked {
			if last, err := lastOperator(ctx, tx, resolved(r), id); err != nil {
				return err
			} else if last {
				return errLastOperatorBlock
			}
		}
		if err := userrules.CheckIdentifierClears(conn, cur, in); err != nil {
			return fieldError(err)
		}
		previousEmail := cur.Email
		// Determine committed changes under the existing row lock, so a
		// concurrent identical update cannot manufacture another change event.
		changedPhone = in.PhoneNumber != nil && *in.PhoneNumber != cur.PhoneNumber
		changedEmail = in.Email != nil && *in.Email != cur.Email
		changedUsername = in.Username != nil && *in.Username != cur.Username
		userrules.ApplyPatch(cur, in)
		if sendPhoneCode && userrules.NormalizePhone(cur.PhoneNumber) == "" {
			return badBody("A valid phone_number is required to send a verification code")
		}
		cur.UpdatedAt = now
		if in.Password != nil {
			cur.LastPasswordReset = &now
		}
		if err := tx.Users().Update(ctx, cur); errors.Is(err, store.ErrConflict) {
			return errUserExists
		} else if err != nil {
			return err
		}
		// Links sent to the old address must not verify the new one: drop
		// the open verification tickets, and the unused reset tickets
		// (one with mark_email_as_verified would verify it).
		if changedEmail {
			if _, err := tx.EmailVerificationTickets().DeleteByUser(ctx, u.TenantID, id); err != nil {
				return err
			}
			if _, err := tx.PasswordResetTickets().DeleteByUser(ctx, u.TenantID, id); err != nil {
				return err
			}
		}
		if in.Password != nil {
			if legacy {
				if err := h.database(tx).RecordLegacyPassword(ctx, conn, id, password); err != nil {
					return err
				}
			} else {
				if err := tx.Users().SetPasswordHash(ctx, u.TenantID, id, conn.Name, hash, now); err != nil {
					return err
				}
				if err := identity.RecordPassword(ctx, tx, conn, id, hash); err != nil {
					return err
				}
			}
		}
		if out, err = tx.Users().Get(ctx, u.TenantID, id); err != nil {
			return err
		}
		if in.Password != nil {
			res, _ := tenant.FromContext(ctx)
			if err := actions.PasswordChanged(ctx, tx, h.Actions, res, out, conn, actions.RequestInfo{IP: httpx.ClientIP(r, h.TrustProxyHeaders),
				Hostname: res.Host, Origin: res.Origin(), Method: r.Method, UserAgent: r.UserAgent(), Language: r.Header.Get("Accept-Language")}); err != nil {
				return err
			}
		}
		if h.Logout != nil && (changedEmail || in.Password != nil) {
			why := logout.EmailIdentifierChanged
			if in.Password != nil {
				why = logout.PasswordChanged
			}
			if err := h.Logout.WithStore(tx).EndUserSessions(ctx, u.TenantID, id, why); err != nil {
				return err
			}
		}
		// Hold the lock through the external change so the checked phone
		// and email remain current. A failed script rolls back local writes.
		if legacy {
			return h.legacyPatch(r, conn, previousEmail, out, changedEmail, in.Password != nil, password)
		}
		return nil
	})
	if err != nil {
		h.failTx(w, r, "update user", err)
		return
	}
	changed = true
	logDetails(r, "update user", "user_id", id, "fields", strings.Join(slices.Sorted(maps.Keys(body)), ","))
	if out.Email != "" && ((in.VerifyEmail != nil && *in.VerifyEmail) || (in.VerifyEmail == nil && changedEmail && !out.EmailVerified)) {
		h.sendVerification(r, out, clientID)
	}
	if sendPhoneCode {
		if err := h.sendPhoneVerification(r, out, conn); err != nil {
			Fail(w, err)
			return
		}
	}
	view, viewErr := h.userView(r, out)
	if viewErr != nil {
		Fail(w, viewErr)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// sendPhoneVerification runs after the profile commit, using the stored
// destination. Provider diagnostics are kept out of Management responses.
func (h *Handlers) sendPhoneVerification(r *http.Request, u *store.User, conn *store.Connection) error {
	unavailable := &Error{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable", Message: "Phone verification delivery is unavailable"}
	if h.PhoneDispatcher == nil {
		return unavailable
	}
	event := logs.FromRequest(r)
	event.IP = httpx.RecordedIP(r, h.TrustProxyHeaders)
	event.UserID = u.UserID
	event.Connection, event.ConnectionID = conn.Name, conn.ID
	ctx := logs.WithEvent(r.Context(), event)
	svc := identifiercode.Service{Store: h.Store, Phone: h.PhoneDispatcher, Recorder: h.Recorder, Now: h.now}
	err := svc.Send(ctx, identifiercode.SendInput{
		TenantID: u.TenantID, ConnectionID: conn.ID, Identifier: u.PhoneNumber, Kind: identifiercode.Verify, UserID: u.UserID,
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, phone.ErrInvalidPhone):
		return badBody("A valid phone_number is required to send a verification code")
	case errors.Is(err, identifiercode.ErrCountryBlocked):
		return badBody("Phone verification is unavailable in the destination country")
	case errors.Is(err, identifiercode.ErrSendLimit):
		return errPhoneThrottled
	case errors.Is(err, store.ErrPhoneUnavailable):
		return errPhoneUnavailable
	case errors.Is(err, identifiercode.ErrDelivery):
		return unavailable
	default:
		return internalError(h, r, "send phone verification code", err)
	}
}

// legacyPatch runs change_email or change_password on a legacy connection.
// CheckPatch refuses both in one request.
func (h *Handlers) legacyPatch(r *http.Request, conn *store.Connection, previousEmail string, next *store.User, emailChanged, passwordChanged bool, password string) error {
	if !emailChanged && !passwordChanged {
		return nil
	}
	script := store.ScriptChangeEmail
	if passwordChanged {
		script = store.ScriptChangePassword
	}
	if h.Scripts == nil {
		return h.scriptFail(r, conn, script, customdb.ErrUnavailable)
	}
	var ok bool
	var err error
	if emailChanged {
		ok, err = h.Scripts.ChangeEmail(r.Context(), conn, previousEmail, next.Email, next.EmailVerified)
	} else {
		ok, err = h.Scripts.ChangePassword(r.Context(), conn, previousEmail, password)
	}
	if err != nil {
		return h.scriptFail(r, conn, script, err)
	}
	if !ok {
		h.log().WarnContext(r.Context(), "management API: custom database script made no change", "connection", conn.Name, "script", script, "user_id", next.UserID)
		return &Error{Status: http.StatusBadRequest, Code: "auth0_idp_error", Message: "The custom database script did not make the change"}
	}
	return nil
}

// DeleteUser deletes a user with everything that names it (U12). An
// unknown well-formed ID answers 204 too.
func (h *Handlers) DeleteUser(w http.ResponseWriter, r *http.Request, id string) {
	if err := h.deleteUser(r, id); err != nil {
		h.failTx(w, r, "delete user", err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// deleteUser is shared by ID and connection-email deletion. It retains the
// operator guard, legacy script, storage cascades, epoch changes and events.
func (h *Handlers) deleteUser(r *http.Request, id string) error {
	if !validUserID(id) {
		return badUserID(id)
	}
	ctx := r.Context()
	tn := resolved(r)
	u, err := h.Store.Users().Get(ctx, tn.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return internalError(h, r, "delete user", err)
	}
	removed, recordDeletion := false, true
	var eventConnection *store.Connection
	defer func() {
		if recordDeletion {
			typ := "fdu"
			if removed {
				typ = "sdu"
			}
			h.domainEvent(r, typ, u, eventConnection, nil)
		}
	}()
	if err := federation.RequireMicrosoftUser(ctx, h.Store, u); err != nil {
		return err
	}
	if last, err := lastOperator(ctx, h.Store, tn, id); err != nil {
		return internalError(h, r, "delete user", err)
	} else if last {
		return errLastOperatorRemove
	}
	conn, ident, err := h.userConnection(r, u, "")
	if err == nil {
		ctx = events.Enrich(ctx, nil, conn)
		*r = *r.WithContext(ctx)
	}
	eventConnection = conn
	switch {
	case errors.Is(err, errUserConnection), errors.Is(err, errNoDatabaseIdentity):
	case err != nil:
		return err
	case identity.IsLegacy(conn):
		if h.Scripts == nil {
			return h.scriptFail(r, conn, store.ScriptDelete, customdb.ErrUnavailable)
		}
		if err := h.Scripts.Delete(ctx, conn, ident.UserID); err != nil {
			return h.scriptFail(r, conn, store.ScriptDelete, err)
		}
	}
	vaulted := h.connectedAccounts(ctx, tn.ID, func(repo store.TokenVaultStore) ([]*store.ConnectedAccount, error) {
		return repo.ListConnectedAccounts(ctx, tn.ID, store.ConnectedAccountFilter{UserID: id})
	})
	err = h.Store.WithTx(ctx, func(tx store.Store) error {
		h := h.withKeyStore(tx)
		_ = h
		if err := lockSystemOperators(ctx, tx, tn); err != nil {
			return err
		}
		if h.Logout != nil {
			if _, err := tx.Tenants().Get(ctx, tn.ID); err != nil {
				return err
			}
		}
		cur, err := tx.Users().GetForUpdate(ctx, tn.ID, id)
		if err != nil {
			return err
		}
		if err := federation.RequireMicrosoftUser(ctx, tx, cur); err != nil {
			return err
		}
		if last, err := lastOperator(ctx, tx, tn, id); err != nil {
			return err
		} else if last {
			return errLastOperatorRemove
		}
		var ended []*store.LoginSession
		if h.Logout != nil {
			ended, err = tx.Sessions().ListByUser(ctx, tn.ID, id)
			if err != nil {
				return err
			}
		}
		if err := tx.Users().Delete(ctx, tn.ID, id); err != nil {
			return err
		}
		if h.Logout != nil {
			return h.Logout.WithStore(tx).SessionsEnded(ctx, tn.ID, ended, logout.AccountDeleted)
		}
		return nil
	})
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err == nil {
		removed = true
		h.revokeConnectedAccounts(ctx, vaulted, nil)
	} else {
		recordDeletion = false
	}
	logDetails(r, "delete user", "user_id", id)
	return nil
}

func (h *Handlers) checkPassword(r *http.Request, tenant *store.Tenant, stage, password string, subject *store.User, conn *store.Connection) error {
	svc := h.Protection
	if svc == nil {
		svc = &protection.Service{Store: h.Store, Log: h.log(), Now: h.now}
	}
	ctx := logscrub.WithCredentials(r.Context(), password)
	hit, err := svc.CheckPasswordForUserResult(ctx, tenant, stage, password, "")
	if hit && stage == "pre-change-password" {
		h.domainEvent(r.WithContext(ctx), "reset_pwd_leak", subject, conn, map[string]any{"blocked": errors.Is(err, protection.ErrPasswordLeaked)})
	}
	if errors.Is(err, protection.ErrPasswordLeaked) {
		return &Error{Status: http.StatusBadRequest, Code: "invalid_body", Message: protection.ErrPasswordLeaked.Error()}
	}
	if err != nil {
		return &Error{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable", Message: protection.ErrBreachUnavailable.Error()}
	}
	return nil
}

// ListUserOrganizations lists the organizations a user is a member of, in
// the organization list shapes.
func (h *Handlers) ListUserOrganizations(w http.ResponseWriter, r *http.Request, userID string) {
	orgs, ok := h.orgs(w)
	if !ok {
		return
	}
	p, checkpoint, err := orgQuery(r, "page", "per_page", "include_totals", "from", "take")
	if err != nil {
		Fail(w, err)
		return
	}
	res, err := orgs.UserOrganizations(r.Context(), resolved(r).ID, userID, p)
	switch {
	case errors.Is(err, store.ErrNotFound):
		err = errUserNotFound
	case errors.Is(err, store.ErrInvalid):
		err = errOrgCursor
	}
	if err != nil {
		h.orgError(w, r, err)
		return
	}
	items := make([]map[string]any, 0, len(res.Items))
	for _, o := range res.Items {
		items = append(items, orgView(o))
	}
	writeOrgList(w, "organizations", items, res.Total, res.Next, p, checkpoint, false)
}

// createPasswordlessUser creates a user on an email or sms passwordless
// connection: no password; the email (email) or E.164 phone_number (sms)
// identifies the user (D-0060 LR: Auth0 documents creating passwordless
// users through the Management API; local validation messages).
func (h *Handlers) createPasswordlessUser(w http.ResponseWriter, r *http.Request, conn *store.Connection, in *userrules.Create) {
	ctx := events.Enrich(r.Context(), nil, conn)
	*r = *r.WithContext(ctx)
	tn := resolved(r)
	switch {
	case in.Password != "":
		Fail(w, badBodyRaw("Passwordless connections do not accept a password"))
		return
	case in.Username != "":
		Fail(w, &Error{Status: http.StatusBadRequest, Code: userrules.CodeOperationNotSupported, Message: "Cannot set username for connection without requires_username"})
		return
	}
	in.Email = loginid.Normalize(in.Email)
	if in.Email != "" && identity.CheckEmail(in.Email) != nil {
		Fail(w, badBodyRaw("Object didn't pass validation for format email: "+in.Email))
		return
	}
	var e164 string
	if conn.Strategy == connrules.StrategySMS {
		if in.PhoneNumber == "" {
			Fail(w, badBodyRaw("Missing required property: phone_number"))
			return
		}
		n, err := phone.NormalizeE164(in.PhoneNumber, "")
		if err != nil {
			Fail(w, badBodyRaw("phone_number must be an E.164 phone number"))
			return
		}
		e164 = n
		existing, err := h.Store.Phone().FindUsersByPhone(ctx, tn.ID, conn.Name, e164)
		if errors.Is(err, store.ErrPhoneUnavailable) {
			Fail(w, &Error{Status: http.StatusNotImplemented, Code: "phone_unavailable", Message: "Phone features are not available with this storage plugin"})
			return
		}
		if err != nil {
			Fail(w, internalError(h, r, "find users by phone", err))
			return
		}
		if len(existing) > 0 {
			Fail(w, errUserExists)
			return
		}
	} else {
		if in.Email == "" {
			Fail(w, badBodyRaw("Missing required property: email"))
			return
		}
		if in.PhoneNumber != "" {
			Fail(w, badBodyRaw(`"phone_number" is not allowed`))
			return
		}
	}
	if err := identity.CheckProfile(in.GivenName, in.FamilyName, in.Name, in.Nickname, in.Picture); err != nil {
		Fail(w, badBodyRaw(err.Error()))
		return
	}
	deref := func(b *bool) bool { return b != nil && *b }
	now := h.now()
	id := secrets.RandomHex(12)
	u := &store.User{
		TenantID: tn.ID, UserID: conn.Strategy + "|" + id, Email: in.Email, EmailVerified: deref(in.EmailVerified),
		Name: in.Name, Nickname: in.Nickname, Picture: in.Picture, GivenName: in.GivenName, FamilyName: in.FamilyName,
		UserMetadata: in.UserMetadata, AppMetadata: in.AppMetadata, Blocked: deref(in.Blocked),
		PhoneNumber: e164, PhoneNormalized: e164, PhoneVerified: deref(in.PhoneVerified), CreatedAt: now, UpdatedAt: now,
		Identities: []store.Identity{{Connection: conn.Name, Provider: conn.Strategy, UserID: id}},
	}
	login := in.Email
	if e164 != "" {
		login = e164
	}
	u.Name, u.Nickname = identity.DefaultNames(u.Name, u.Nickname, login, "")
	if u.Picture == "" {
		u.Picture = userrules.DefaultPicture(in.Email)
	}
	if err := h.Store.Users().Create(ctx, u); errors.Is(err, store.ErrConflict) {
		Fail(w, errUserExists)
		return
	} else if err != nil {
		h.failTx(w, r, "create user", err)
		return
	}
	logDetails(r, "create user", "user_id", u.UserID, "connection", conn.Name)
	view, viewErr := h.userView(r, u)
	if viewErr != nil {
		Fail(w, viewErr)
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

// SCIMDeleteUser deletes a user for an inbound SCIM DELETE (Plan 37c) with
// the same guards, events and logout as DELETE /api/v2/users/{id}.
func (h *Handlers) SCIMDeleteUser(r *http.Request, id string) error { return h.deleteUser(r, id) }
