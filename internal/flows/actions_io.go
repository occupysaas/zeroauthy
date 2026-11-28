package flows

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/httpx"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

var (
	guardedOnce   sync.Once
	guardedClient *http.Client
)

// outbound is the HTTP client for HTTP actions: the guarded dialer refuses
// private, loopback and link-local addresses, redirects are not followed,
// and each request is bounded by the execution's deadline.
func (e *Engine) outbound() *http.Client {
	if e.HTTPClient != nil {
		return e.HTTPClient
	}
	guardedOnce.Do(func() {
		guardedClient = &http.Client{
			Transport:     &http.Transport{DialContext: httpx.GuardedDialer(false), TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	})
	return guardedClient
}

func stringMap(v any) map[string]string {
	out := map[string]string{}
	if m, ok := v.(map[string]any); ok {
		for k, x := range m {
			out[k] = toString(x)
		}
	}
	return out
}

// httpAction is HTTP SEND_REQUEST: https only, through the outbound policy;
// the vault connection's credentials are added server-side.
func (r *runner) httpAction(p map[string]any) (any, error) {
	u, err := url.Parse(toString(p["url"]))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("SEND_REQUEST url must be an https URL")
	}
	q := u.Query()
	for k, v := range stringMap(p["params"]) {
		q.Set(k, v)
	}
	method := strings.ToUpper(toString(p["method"]))
	if method == "" {
		method = http.MethodGet
	}
	if !slices.Contains([]string{"GET", "POST", "PUT", "PATCH", "DELETE"}, method) {
		return nil, errors.New("SEND_REQUEST method is not supported")
	}
	headers := stringMap(p["headers"])
	var body io.Reader
	if payload, ok := p["payload"]; ok && payload != nil && method != http.MethodGet {
		switch ct := toString(p["content_type"]); ct {
		case "", "JSON":
			b, err := json.Marshal(payload)
			if err != nil {
				return nil, err
			}
			body, headers["Content-Type"] = bytes.NewReader(b), "application/json"
		case "FORM":
			form := url.Values{}
			for k, v := range stringMap(payload) {
				form.Set(k, v)
			}
			body, headers["Content-Type"] = strings.NewReader(form.Encode()), "application/x-www-form-urlencoded"
		case "XML":
			s, err := xmlAction("SERIALIZE_XML", map[string]any{"object": payload})
			if err != nil {
				return nil, err
			}
			body, headers["Content-Type"] = strings.NewReader(s.(string)), "application/xml"
		default:
			return nil, errors.New("SEND_REQUEST content_type is not supported")
		}
	}
	if basic, ok := p["basic"].(map[string]any); ok {
		r.run.Scope.Mask(basic["password"])
		headers["Authorization"] = "Basic " + basicAuth(toString(basic["username"]), toString(basic["password"]))
	}
	if toString(p["connection_id"]) != "" {
		setup, err := r.vaultSetup(p, "HTTP")
		if err != nil {
			return nil, err
		}
		switch toString(setup["type"]) {
		case "BEARER":
			headers["Authorization"] = "Bearer " + toString(setup["token"])
		case "BASIC_AUTH":
			headers["Authorization"] = "Basic " + basicAuth(toString(setup["username"]), toString(setup["password"]))
		case "API_KEY":
			if toString(setup["in"]) == "QUERY" {
				q.Set(toString(setup["name"]), toString(setup["value"]))
			} else {
				headers[toString(setup["name"])] = toString(setup["value"])
			}
		case "OAUTH_CLIENT_CREDENTIALS":
			tok, err := r.clientCredentials(setup)
			if err != nil {
				return nil, err
			}
			headers["Authorization"] = "Bearer " + tok
		default:
			return nil, errors.New("HTTP connection setup type is not supported")
		}
	}
	if auth := headers["Authorization"]; auth != "" {
		r.run.Scope.Mask(auth)
		if _, credential, ok := strings.Cut(auth, " "); ok {
			r.run.Scope.Mask(credential)
		}
	}
	u.RawQuery = q.Encode()
	status, respHeaders, respBody, err := r.send(method, u.String(), headers, body)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"status": float64(status), "headers": respHeaders, "body": respBody}
	if status >= 400 {
		return nil, fmt.Errorf("SEND_REQUEST: the server answered %d", status)
	}
	return out, nil
}

func basicAuth(user, pass string) string {
	return base64Std(user + ":" + pass)
}

func (r *runner) send(method, target string, headers map[string]string, body io.Reader) (int, map[string]any, any, error) {
	req, err := http.NewRequestWithContext(r.ctx, method, target, body)
	if err != nil {
		return 0, nil, nil, errors.New("SEND_REQUEST: invalid request")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := r.e.outbound().Do(req)
	if err != nil {
		// The error names neither the URL's query nor any credential.
		return 0, nil, nil, errors.New("SEND_REQUEST: the request failed")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBody+1))
	if err != nil || len(raw) > maxHTTPBody {
		return 0, nil, nil, errors.New("SEND_REQUEST: the response is too large or unreadable")
	}
	hdr := map[string]any{}
	for k := range resp.Header {
		hdr[strings.ToLower(k)] = resp.Header.Get(k)
	}
	var parsed any = string(raw)
	if strings.Contains(resp.Header.Get("Content-Type"), "json") {
		var v any
		if json.Unmarshal(raw, &v) == nil {
			parsed = v
		}
	}
	return resp.StatusCode, hdr, parsed, nil
}

func (r *runner) clientCredentials(setup map[string]any) (string, error) {
	endpoint := toString(setup["token_endpoint"])
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" {
		return "", errors.New("token_endpoint must be an https URL")
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {toString(setup["client_id"])}, "client_secret": {toString(setup["client_secret"])}}
	for _, k := range []string{"audience", "resource", "scope"} {
		if v := toString(setup[k]); v != "" {
			form.Set(k, v)
		}
	}
	status, _, body, err := r.send(http.MethodPost, endpoint, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, strings.NewReader(form.Encode()))
	if err != nil || status != 200 {
		return "", errors.New("the token endpoint did not issue a token")
	}
	tok := toString(obj2(body)["access_token"])
	if tok == "" {
		return "", errors.New("the token endpoint did not issue a token")
	}
	r.run.Scope.Mask(tok)
	return tok, nil
}

func obj2(v any) map[string]any { m, _ := v.(map[string]any); return m }

// auth0Action runs the AUTH0 actions as the vault connection's client
// against the tenant's own Management API, with the scopes of its client
// grant. The connection must name one of the flow's tenant domains and the
// client's current secret.
func (r *runner) auth0Action(name string, p map[string]any) (any, error) {
	switch name {
	case "SEND_EMAIL":
		if r.e.Mailer == nil {
			return nil, errors.New("email is not configured")
		}
		from := obj2(p["from"])
		fromAddr := toString(from["email"])
		if from["name"] != nil && fromAddr != "" {
			fromAddr = toString(from["name"]) + " <" + fromAddr + ">"
		}
		return map[string]any{}, r.e.Mailer.SendFlowEmail(r.ctx, r.run.TenantID, fromAddr, toString(p["to"]), toString(p["subject"]), toString(p["body"]))
	case "SEND_SMS":
		if r.e.Texter == nil {
			return nil, errors.New("SMS is not configured")
		}
		return map[string]any{}, r.e.Texter.SendFlowSMS(r.ctx, r.run.TenantID, toString(p["from"]), toString(p["to"]), toString(p["message"]))
	}
	if r.e.Management == nil {
		return nil, errors.New("the Management API is not available to flows")
	}
	setup, err := r.vaultSetup(p, "AUTH0")
	if err != nil {
		return nil, err
	}
	clientID, scopes, err := r.auth0Client(setup)
	if err != nil {
		return nil, err
	}
	var method, path string
	var body any
	switch name {
	case "CREATE_USER":
		method, path, body = http.MethodPost, "/api/v2/users", p["payload"]
	case "GET_USER":
		method, path = http.MethodGet, "/api/v2/users/"+url.PathEscape(toString(p["user_id"]))
	case "UPDATE_USER":
		method, path, body = http.MethodPatch, "/api/v2/users/"+url.PathEscape(toString(p["user_id"])), p["changes"]
	case "SEND_REQUEST":
		method = strings.ToUpper(toString(p["method"]))
		if method == "" {
			method = http.MethodGet
		}
		path = toString(p["pathname"])
		if !strings.HasPrefix(path, "/api/v2/") || strings.Contains(path, "..") || strings.ContainsAny(path, "?#") {
			return nil, errors.New("AUTH0 SEND_REQUEST pathname must be a Management API path")
		}
		if params := stringMap(p["params"]); len(params) > 0 {
			q := url.Values{}
			for k, v := range params {
				q.Set(k, v)
			}
			path += "?" + q.Encode()
		}
		body = p["payload"]
	default:
		return nil, fmt.Errorf("unsupported AUTH0 action %s", name)
	}
	var raw []byte
	if body != nil {
		if raw, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	status, resp, err := r.e.Management(r.ctx, r.run.TenantID, clientID, scopes, method, path, raw)
	if err != nil {
		return nil, err
	}
	var out any
	if len(resp) > 0 {
		if json.Unmarshal(resp, &out) != nil {
			out = string(resp)
		}
	}
	if name == "SEND_REQUEST" {
		if status >= 400 {
			return nil, fmt.Errorf("the Management API answered %d", status)
		}
		return map[string]any{"status": float64(status), "body": out}, nil
	}
	if status >= 400 {
		msg := toString(obj2(out)["message"])
		return nil, fmt.Errorf("the Management API answered %d %s", status, msg)
	}
	return out, nil
}

// auth0Client authenticates the AUTH0 vault connection's client of this
// tenant and returns its Management API grant scopes.
func (r *runner) auth0Client(setup map[string]any) (string, []string, error) {
	ctx := r.ctx
	tn, err := r.e.Store.Tenants().Get(ctx, r.run.TenantID)
	if err != nil {
		return "", nil, err
	}
	domain := strings.ToLower(strings.TrimSuffix(toString(setup["domain"]), "."))
	if domain == "" || !(slices.Contains(tn.Domains, domain) || tn.CanonicalHost == domain) {
		return "", nil, errors.New("the AUTH0 connection names another tenant's domain")
	}
	clientID := toString(setup["client_id"])
	c, err := r.e.Store.Clients().Get(ctx, tn.ID, clientID)
	if err != nil {
		return "", nil, errors.New("the AUTH0 connection's client is not valid")
	}
	if !secretMatches(r.e.Wrapper, c, toString(setup["client_secret"]), r.e.now()) {
		return "", nil, errors.New("the AUTH0 connection's client is not valid")
	}
	grants, _, err := r.e.Store.ClientGrants().List(ctx, tn.ID, store.ClientGrantFilter{ClientID: clientID}, store.Page{Limit: 100})
	if err != nil {
		return "", nil, err
	}
	// Only a grant for this tenant's own Management API counts.
	var scopes []string
	for _, g := range grants {
		aud := strings.TrimPrefix(g.Audience, "https://")
		host, rest, _ := strings.Cut(aud, "/")
		if rest == "api/v2/" && (slices.Contains(tn.Domains, host) || tn.CanonicalHost == host) && (g.SubjectType == "" || g.SubjectType == store.SubjectTypeClient) {
			scopes = append(scopes, g.Scopes...)
		}
	}
	if len(scopes) == 0 {
		return "", nil, errors.New("the AUTH0 connection's client has no Management API grant")
	}
	slices.Sort(scopes)
	return clientID, slices.Compact(scopes), nil
}

func secretMatches(w keys.Wrapper, c *store.Client, secret string, now time.Time) bool {
	got := sha256.Sum256([]byte(secret))
	for _, s := range c.Secrets {
		if s.ExpiresAt != nil && !now.Before(*s.ExpiresAt) {
			continue
		}
		if s.Sealed != nil {
			plain, err := keys.OpenClientSecret(w, c.TenantID, c.ClientID, s.Sealed)
			if err != nil {
				continue
			}
			want := sha256.Sum256([]byte(plain))
			if subtle.ConstantTimeCompare(want[:], got[:]) == 1 {
				return true
			}
			continue
		}
		if ok, err := secrets.Verify(s.Hash, secret); err == nil && ok {
			return true
		}
	}
	return false
}

func parsePrivatePEM(s string) (crypto.Signer, error) {
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		return nil, errors.New("JWT connection private_key is not PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
		if signer, ok := k.(crypto.Signer); ok {
			return signer, nil
		}
	}
	if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	return nil, errors.New("JWT connection private_key is not supported")
}

func parsePublicPEM(s string) (any, error) {
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		return nil, errors.New("JWT connection public_key is not PEM")
	}
	if k, err := x509.ParsePKIXPublicKey(b.Bytes); err == nil {
		return k, nil
	}
	if c, err := x509.ParseCertificate(b.Bytes); err == nil {
		return c.PublicKey, nil
	}
	return nil, errors.New("JWT connection public_key is not supported")
}

func publicOf(k crypto.Signer) any {
	switch t := k.(type) {
	case *rsa.PrivateKey:
		return &t.PublicKey
	case *ecdsa.PrivateKey:
		return &t.PublicKey
	}
	return k.Public()
}

func base64Std(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
