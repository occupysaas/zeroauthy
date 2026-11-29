package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/zeroauthy/zeroauthy/internal/email"
	"github.com/zeroauthy/zeroauthy/internal/flows"
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
	"github.com/zeroauthy/zeroauthy/internal/phone"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

// Plan 38b wiring: the flow engine's AUTH0 actions call the tenant's own
// Management API in process, as the vault connection's client with exactly
// its grant scopes (the same scope checks as over HTTP, no token minted),
// and its SEND_EMAIL and SEND_SMS go through the tenant providers.

// inProcessManagement serves Management requests from flows.
func inProcessManagement(st store.Store, mh *mgmt.Handlers) flows.ManagementAPI {
	r := chi.NewRouter()
	mgmtapi.HandlerWithOptions(mgmtAPI{h: mh}, mgmtapi.ChiServerOptions{
		BaseRouter: r,
		ErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			mgmt.WriteError(w, http.StatusBadRequest, "invalid_query_string", "Query validation error: "+err.Error())
		},
	})
	r.NotFound(mgmtNotFound)
	r.MethodNotAllowed(mgmtNotFound)
	return func(ctx context.Context, tenantID, clientID string, scopes []string, method, path string, body []byte) (int, []byte, error) {
		if !strings.HasPrefix(path, "/api/v2/") {
			return 0, nil, errors.New("flows: not a Management API path")
		}
		tn, err := st.Tenants().Get(ctx, tenantID)
		if err != nil {
			return 0, nil, err
		}
		host := tn.CanonicalHost
		if host == "" && len(tn.Domains) > 0 {
			host = tn.Domains[0]
		}
		req, err := http.NewRequestWithContext(ctx, method, "https://"+host+path, bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		// Flows run inside a routed hosted-page request; drop that router's
		// route context so this router matches the Management path.
		c := context.WithValue(req.Context(), chi.RouteCtxKey, (*chi.Context)(nil))
		c = mgmt.WithCaller(c, mgmt.Caller{Kind: mgmt.M2M, ClientID: clientID, Scopes: scopes})
		c = tenant.WithResolved(c, tenant.Resolved{Tenant: tn, Host: host})
		w := &bufferWriter{header: http.Header{}, status: http.StatusOK}
		r.ServeHTTP(w, req.WithContext(c))
		return w.status, w.body.Bytes(), nil
	}
}

type bufferWriter struct {
	header http.Header
	body   bytes.Buffer
	status int
	wrote  bool
}

func (w *bufferWriter) Header() http.Header { return w.header }
func (w *bufferWriter) WriteHeader(s int) {
	if !w.wrote {
		w.status, w.wrote = s, true
	}
}
func (w *bufferWriter) Write(p []byte) (int, error) {
	w.wrote = true
	if w.body.Len()+len(p) > 1<<20 {
		return 0, errors.New("flows: Management response too large")
	}
	return w.body.Write(p)
}

// flowMailer sends SEND_EMAIL through the tenant's email provider.
type flowMailer struct{ s *email.Service }

func (m flowMailer) SendFlowEmail(ctx context.Context, tenantID, from, to, subject, body string) error {
	if m.s == nil {
		return errors.New("flows: email is not configured")
	}
	return m.s.SendMessage(ctx, tenantID, email.Message{From: from, To: to, Subject: subject, HTML: body, Type: "flows"})
}

// flowTexter sends SEND_SMS through the tenant's phone provider.
type flowTexter struct{ d *phone.Dispatcher }

func (t flowTexter) SendFlowSMS(ctx context.Context, tenantID, from, to, message string) error {
	if t.d == nil {
		return errors.New("flows: SMS is not configured")
	}
	_, err := t.d.Send(ctx, tenantID, phone.Route{Purpose: "verify"}, phone.Message{To: to, From: from, Body: message, DeliveryMethod: "text", Type: "otp_verify"})
	return err
}
