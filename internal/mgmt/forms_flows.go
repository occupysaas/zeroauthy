package mgmt

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/ffschema"
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// Forms and Flows (Plan 38b, D-0200). Bodies are validated against the
// frozen Auth0 schemas in internal/ffschema; vault setups are sealed and
// write-only.

var (
	errFormsFlowsUnavailable = &Error{Status: http.StatusNotImplemented, Code: "not_implemented", Message: "The storage backend does not support forms and flows"}
	errFormNotFound          = &Error{Status: http.StatusNotFound, Code: "inexistent_form", Message: "The form does not exist"}
	errFlowNotFound          = &Error{Status: http.StatusNotFound, Code: "inexistent_flow", Message: "The flow does not exist"}
	errFlowInUse             = &Error{Status: http.StatusConflict, Code: "flow_in_use", Message: "The flow is used by a form; remove it from the form first"}
	errVaultNotFound         = &Error{Status: http.StatusNotFound, Code: "inexistent_flows_vault_connection", Message: "The Flows Vault connection does not exist"}
	errExecutionNotFound     = &Error{Status: http.StatusNotFound, Code: "inexistent_flow_execution", Message: "The flow execution does not exist"}
)

// formMembers are the form object's members kept in store.Form.Body.
var formMembers = []string{"messages", "languages", "translations", "nodes", "start", "ending", "style"}

func (h *Handlers) formsFlows(w http.ResponseWriter, r *http.Request) (store.FormsFlowsRepo, bool) {
	repo, err := store.FormsFlows(r.Context(), h.Store)
	if errors.Is(err, store.ErrFormsFlowsUnavailable) {
		Fail(w, errFormsFlowsUnavailable)
		return nil, false
	}
	if err != nil {
		Fail(w, internalError(h, r, "forms and flows", err))
		return nil, false
	}
	return repo, true
}

func (h *Handlers) ffFail(w http.ResponseWriter, r *http.Request, notFound *Error, err error) {
	var typed *Error
	switch {
	case errors.As(err, &typed):
		Fail(w, typed)
	case errors.Is(err, store.ErrFormsFlowsUnavailable):
		Fail(w, errFormsFlowsUnavailable)
	case errors.Is(err, store.ErrNotFound):
		Fail(w, notFound)
	default:
		Fail(w, internalError(h, r, "forms and flows", err))
	}
}

// readFFBody reads a JSON object and validates it against schema. The
// error names the failing location, never a value (LR38b-5).
func readFFBody(r *http.Request, schema string) (map[string]json.RawMessage, error) {
	raw, err := readBodyRaw(r)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, badBody("the body is not valid JSON")
	}
	if err := ffschema.Validate(schema, v); err != nil {
		var ve *ffschema.ValidationError
		if errors.As(err, &ve) {
			return nil, badBody("%s", ve.Message())
		}
		return nil, err
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, badBody("the body must be a JSON object")
	}
	return body, nil
}

func ffTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func ffDate(out map[string]any, key string, t *time.Time) {
	if t != nil {
		out[key] = t.UTC().Format(time.DateOnly)
	}
}

func ffName(body map[string]json.RawMessage) string {
	var name string
	_ = json.Unmarshal(body["name"], &name)
	return name
}

// mergeMembers applies a validated create or patch body to the stored
// members: given members replace, null removes.
func mergeMembers(cur json.RawMessage, body map[string]json.RawMessage, members []string) (json.RawMessage, error) {
	doc := map[string]json.RawMessage{}
	if len(cur) > 0 {
		if err := json.Unmarshal(cur, &doc); err != nil {
			return nil, err
		}
	}
	for _, k := range members {
		v, ok := body[k]
		switch {
		case !ok:
		case string(v) == "null":
			delete(doc, k)
		default:
			doc[k] = v
		}
	}
	return json.Marshal(doc)
}

func formView(f *store.Form, full bool) map[string]any {
	out := map[string]any{}
	if full {
		_ = json.Unmarshal(f.Body, &out)
	}
	out["id"], out["name"] = f.ID, f.Name
	out["created_at"], out["updated_at"] = ffTime(f.CreatedAt), ffTime(f.UpdatedAt)
	ffDate(out, "embedded_at", f.EmbeddedAt)
	ffDate(out, "submitted_at", f.SubmittedAt)
	return out
}

// pageOf runs a paged list and writes a bare array or the totals object.
func pageOf[T any](w http.ResponseWriter, r *http.Request, h *Handlers, key string, notFound *Error,
	list func(store.Page) ([]T, int, error), view func(T) map[string]any) {
	page, perPage, totals, err := Page(r)
	if err != nil {
		Fail(w, err)
		return
	}
	items, total, err := list(store.Page{Offset: page * perPage, Limit: perPage})
	if err != nil {
		h.ffFail(w, r, notFound, err)
		return
	}
	out := make([]map[string]any, len(items))
	for i, it := range items {
		out[i] = view(it)
	}
	if totals {
		writeJSON(w, http.StatusOK, map[string]any{key: out, "start": page * perPage, "limit": perPage, "total": total})
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ListForms serves GET /forms. hydrate is accepted; the response schema
// defines no hydrated members.
func (h *Handlers) ListForms(w http.ResponseWriter, r *http.Request, _ mgmtapi.ListFormsParams) {
	repo, ok := h.formsFlows(w, r)
	if !ok {
		return
	}
	tid := resolved(r).ID
	pageOf(w, r, h, "forms", errFormNotFound, func(p store.Page) ([]*store.Form, int, error) { return repo.ListForms(r.Context(), tid, p) },
		func(f *store.Form) map[string]any { return formView(f, false) })
}

// CreateForm serves POST /forms.
func (h *Handlers) CreateForm(w http.ResponseWriter, r *http.Request) {
	repo, ok := h.formsFlows(w, r)
	if !ok {
		return
	}
	body, err := readFFBody(r, "CreateFormRequestContent")
	if err != nil {
		Fail(w, err)
		return
	}
	doc, err := mergeMembers(nil, body, formMembers)
	if err != nil {
		Fail(w, internalError(h, r, "create form", err))
		return
	}
	now := h.now()
	f := &store.Form{TenantID: resolved(r).ID, ID: "ap_" + secrets.RandomString(22), Name: ffName(body), Body: doc, CreatedAt: now, UpdatedAt: now}
	if err := repo.CreateForm(r.Context(), f); err != nil {
		h.ffFail(w, r, errFormNotFound, err)
		return
	}
	logDetails(r, "create form", "id", f.ID)
	writeJSON(w, http.StatusCreated, formView(f, true))
}

// GetForm serves GET /forms/{id}.
func (h *Handlers) GetForm(w http.ResponseWriter, r *http.Request, id string, _ mgmtapi.GetFormParams) {
	repo, ok := h.formsFlows(w, r)
	if !ok {
		return
	}
	f, err := repo.GetForm(r.Context(), resolved(r).ID, id)
	if err != nil {
		h.ffFail(w, r, errFormNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, formView(f, true))
}

// UpdateForm serves PATCH /forms/{id}: given members replace, null clears.
func (h *Handlers) UpdateForm(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := h.formsFlows(w, r); !ok {
		return
	}
	body, err := readFFBody(r, "UpdateFormRequestContent")
	if err != nil {
		Fail(w, err)
		return
	}
	var out *store.Form
	err = h.Store.WithTx(r.Context(), func(tx store.Store) error {
		h := h.withKeyStore(tx)
		_ = h
		repo, err := store.FormsFlows(r.Context(), tx)
		if err != nil {
			return err
		}
		f, err := repo.GetForm(r.Context(), resolved(r).ID, id)
		if err != nil {
			return err
		}
		if _, ok := body["name"]; ok {
			f.Name = ffName(body)
		}
		if f.Body, err = mergeMembers(f.Body, body, formMembers); err != nil {
			return err
		}
		f.UpdatedAt = h.now()
		out = f
		return repo.UpdateForm(r.Context(), f)
	})
	if err != nil {
		h.ffFail(w, r, errFormNotFound, err)
		return
	}
	logDetails(r, "update form", "id", id)
	writeJSON(w, http.StatusOK, formView(out, true))
}

// DeleteForm serves DELETE /forms/{id}; a missing form succeeds (the
// contract lists no 404).
func (h *Handlers) DeleteForm(w http.ResponseWriter, r *http.Request, id string) {
	repo, ok := h.formsFlows(w, r)
	if !ok {
		return
	}
	if err := repo.DeleteForm(r.Context(), resolved(r).ID, id); err != nil && !errors.Is(err, store.ErrNotFound) {
		h.ffFail(w, r, errFormNotFound, err)
		return
	}
	logDetails(r, "delete form", "id", id)
	w.WriteHeader(http.StatusNoContent)
}

func flowView(f *store.Flow, full bool) map[string]any {
	out := map[string]any{"id": f.ID, "name": f.Name, "created_at": ffTime(f.CreatedAt), "updated_at": ffTime(f.UpdatedAt)}
	if full {
		var actions []any
		_ = json.Unmarshal(f.Actions, &actions)
		if actions == nil {
			actions = []any{}
		}
		out["actions"] = actions
	}
	ffDate(out, "executed_at", f.ExecutedAt)
	return out
}

func flowActions(body map[string]json.RawMessage) json.RawMessage {
	if v, ok := body["actions"]; ok && string(v) != "null" {
		return v
	}
	return json.RawMessage(`[]`)
}

// ListFlows serves GET /flows (hydrate and synchronous are accepted).
func (h *Handlers) ListFlows(w http.ResponseWriter, r *http.Request, _ mgmtapi.ListFlowsParams) {
	repo, ok := h.formsFlows(w, r)
	if !ok {
		return
	}
	tid := resolved(r).ID
	pageOf(w, r, h, "flows", errFlowNotFound, func(p store.Page) ([]*store.Flow, int, error) { return repo.ListFlows(r.Context(), tid, p) },
		func(f *store.Flow) map[string]any { return flowView(f, false) })
}

// CreateFlow serves POST /flows. Vendor actions are stored (LR38b-2).
func (h *Handlers) CreateFlow(w http.ResponseWriter, r *http.Request) {
	repo, ok := h.formsFlows(w, r)
	if !ok {
		return
	}
	body, err := readFFBody(r, "CreateFlowRequestContent")
	if err != nil {
		Fail(w, err)
		return
	}
	now := h.now()
	f := &store.Flow{TenantID: resolved(r).ID, ID: "af_" + secrets.RandomString(22), Name: ffName(body), Actions: flowActions(body), CreatedAt: now, UpdatedAt: now}
	if err := repo.CreateFlow(r.Context(), f); err != nil {
		h.ffFail(w, r, errFlowNotFound, err)
		return
	}
	logDetails(r, "create flow", "id", f.ID)
	writeJSON(w, http.StatusCreated, flowView(f, true))
}

// GetFlow serves GET /flows/{id}.
func (h *Handlers) GetFlow(w http.ResponseWriter, r *http.Request, id string, _ mgmtapi.GetFlowParams) {
	repo, ok := h.formsFlows(w, r)
	if !ok {
		return
	}
	f, err := repo.GetFlow(r.Context(), resolved(r).ID, id)
	if err != nil {
		h.ffFail(w, r, errFlowNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, flowView(f, true))
}

// UpdateFlow serves PATCH /flows/{id}; actions null clears the list.
func (h *Handlers) UpdateFlow(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := h.formsFlows(w, r); !ok {
		return
	}
	body, err := readFFBody(r, "UpdateFlowRequestContent")
	if err != nil {
		Fail(w, err)
		return
	}
	var out *store.Flow
	err = h.Store.WithTx(r.Context(), func(tx store.Store) error {
		h := h.withKeyStore(tx)
		_ = h
		repo, err := store.FormsFlows(r.Context(), tx)
		if err != nil {
			return err
		}
		f, err := repo.GetFlow(r.Context(), resolved(r).ID, id)
		if err != nil {
			return err
		}
		if _, ok := body["name"]; ok {
			f.Name = ffName(body)
		}
		if _, ok := body["actions"]; ok {
			f.Actions = flowActions(body)
		}
		f.UpdatedAt = h.now()
		out = f
		return repo.UpdateFlow(r.Context(), f)
	})
	if err != nil {
		h.ffFail(w, r, errFlowNotFound, err)
		return
	}
	logDetails(r, "update flow", "id", id)
	writeJSON(w, http.StatusOK, flowView(out, true))
}

// formFlowIDs are the flow IDs a form's FLOW nodes run.
func formFlowIDs(f *store.Form) []string {
	type component struct {
		Type   string `json:"type"`
		Config struct {
			FlowID string `json:"flow_id"`
		} `json:"config"`
	}
	var doc struct {
		Nodes []struct {
			Type   string `json:"type"`
			Config struct {
				FlowID     string      `json:"flow_id"`
				Components []component `json:"components"`
			} `json:"config"`
		} `json:"nodes"`
		Ending struct {
			AfterSubmit struct {
				FlowID string `json:"flow_id"`
			} `json:"after_submit"`
		} `json:"ending"`
	}
	_ = json.Unmarshal(f.Body, &doc)
	var out []string
	add := func(id string) {
		if id != "" {
			out = append(out, id)
		}
	}
	for _, n := range doc.Nodes {
		switch n.Type {
		case "FLOW":
			add(n.Config.FlowID)
		case "STEP":
			for _, c := range n.Config.Components {
				if c.Type == "RESEND_BUTTON" {
					add(c.Config.FlowID)
				}
			}
		}
	}
	add(doc.Ending.AfterSubmit.FlowID)
	return out
}

func flowInUse(ctx context.Context, repo store.FormsFlowsRepo, tid, flowID string) (bool, error) {
	for off := 0; ; off += 100 {
		forms, total, err := repo.ListForms(ctx, tid, store.Page{Offset: off, Limit: 100})
		if err != nil {
			return false, err
		}
		for _, f := range forms {
			if slices.Contains(formFlowIDs(f), flowID) {
				return true, nil
			}
		}
		if off+100 >= total {
			return false, nil
		}
	}
}

// DeleteFlow serves DELETE /flows/{id}: 409 while a form runs it; its
// executions go with it.
func (h *Handlers) DeleteFlow(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := h.formsFlows(w, r); !ok {
		return
	}
	tid := resolved(r).ID
	err := h.Store.WithTx(r.Context(), func(tx store.Store) error {
		h := h.withKeyStore(tx)
		_ = h
		repo, err := store.FormsFlows(r.Context(), tx)
		if err != nil {
			return err
		}
		if _, err := repo.GetFlow(r.Context(), tid, id); err != nil {
			return err
		}
		if used, err := flowInUse(r.Context(), repo, tid, id); err != nil {
			return err
		} else if used {
			return errFlowInUse
		}
		return repo.DeleteFlow(r.Context(), tid, id)
	})
	if err != nil {
		h.ffFail(w, r, errFlowNotFound, err)
		return
	}
	logDetails(r, "delete flow", "id", id)
	w.WriteHeader(http.StatusNoContent)
}

func executionView(e *store.FlowExecution, debug bool) map[string]any {
	out := map[string]any{"id": e.ID, "trace_id": e.TraceID, "status": e.Status, "created_at": ffTime(e.CreatedAt), "updated_at": ffTime(e.UpdatedAt)}
	if e.JourneyID != "" {
		out["journey_id"] = e.JourneyID
	}
	if e.StartedAt != nil {
		out["started_at"] = ffTime(*e.StartedAt)
	}
	if e.EndedAt != nil {
		out["ended_at"] = ffTime(*e.EndedAt)
	}
	if debug {
		d := map[string]any{}
		_ = json.Unmarshal(e.Debug, &d)
		out["debug"] = d
	}
	return out
}

// ListFlowExecutions serves GET /flows/{flow_id}/executions: a bare array,
// the totals object, or with from/take a checkpoint page whose next is an
// opaque cursor.
func (h *Handlers) ListFlowExecutions(w http.ResponseWriter, r *http.Request, flowID string, _ mgmtapi.ListFlowExecutionsParams) {
	repo, ok := h.formsFlows(w, r)
	if !ok {
		return
	}
	tid := resolved(r).ID
	if _, err := repo.GetFlow(r.Context(), tid, flowID); err != nil {
		h.ffFail(w, r, errFlowNotFound, err)
		return
	}
	q := r.URL.Query()
	if !q.Has("from") && !q.Has("take") {
		pageOf(w, r, h, "executions", errFlowNotFound, func(p store.Page) ([]*store.FlowExecution, int, error) {
			return repo.ListFlowExecutions(r.Context(), tid, flowID, p)
		}, func(e *store.FlowExecution) map[string]any { return executionView(e, false) })
		return
	}
	take := 50
	if v := q.Get("take"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			Fail(w, badQuery("Query validation error: take must be an integer from 1 to 100"))
			return
		}
		take = n
	}
	offset := 0
	if v := q.Get("from"); v != "" {
		b, err := base64.RawURLEncoding.DecodeString(v)
		n, err2 := strconv.Atoi(string(b))
		if err != nil || err2 != nil || n < 0 {
			Fail(w, badQuery("Query validation error: from is not a valid checkpoint"))
			return
		}
		offset = n
	}
	items, total, err := repo.ListFlowExecutions(r.Context(), tid, flowID, store.Page{Offset: offset, Limit: take})
	if err != nil {
		h.ffFail(w, r, errExecutionNotFound, err)
		return
	}
	out := map[string]any{"executions": func() []map[string]any {
		v := make([]map[string]any, len(items))
		for i, e := range items {
			v[i] = executionView(e, false)
		}
		return v
	}()}
	if offset+len(items) < total {
		out["next"] = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset + len(items))))
	}
	writeJSON(w, http.StatusOK, out)
}

// GetFlowExecution serves GET /flows/{flow_id}/executions/{execution_id};
// debug only with hydrate=debug.
func (h *Handlers) GetFlowExecution(w http.ResponseWriter, r *http.Request, flowID, id string, p mgmtapi.GetFlowExecutionParams) {
	repo, ok := h.formsFlows(w, r)
	if !ok {
		return
	}
	e, err := repo.GetFlowExecution(r.Context(), resolved(r).ID, flowID, id)
	if err != nil {
		h.ffFail(w, r, errExecutionNotFound, err)
		return
	}
	debug := p.Hydrate != nil && slices.Contains(*p.Hydrate, mgmtapi.GetFlowExecutionParamsHydrate("debug"))
	writeJSON(w, http.StatusOK, executionView(e, debug))
}

// DeleteFlowExecution serves DELETE /flows/{flow_id}/executions/{execution_id}.
func (h *Handlers) DeleteFlowExecution(w http.ResponseWriter, r *http.Request, flowID, id string) {
	repo, ok := h.formsFlows(w, r)
	if !ok {
		return
	}
	if err := repo.DeleteFlowExecution(r.Context(), resolved(r).ID, flowID, id); err != nil && !errors.Is(err, store.ErrNotFound) {
		h.ffFail(w, r, errExecutionNotFound, err)
		return
	}
	logDetails(r, "delete flow execution", "flow_id", flowID, "id", id)
	w.WriteHeader(http.StatusNoContent)
}

func vaultView(v *store.FlowVaultConnection) map[string]any {
	out := map[string]any{"id": v.ID, "app_id": v.AppID, "name": v.Name, "ready": v.Ready, "fingerprint": v.Fingerprint,
		"created_at": ffTime(v.CreatedAt), "updated_at": ffTime(v.UpdatedAt)}
	if v.Environment != "" {
		out["environment"] = v.Environment
	}
	if v.AccountName != "" {
		out["account_name"] = v.AccountName
	}
	if v.RefreshedAt != nil {
		out["refreshed_at"] = ffTime(*v.RefreshedAt)
	}
	return out
}

// sealSetup seals a setup (absent or null leaves the connection
// uninitialized) and sets the fingerprint and readiness: only the core apps
// are ready (LR38b-1).
func (h *Handlers) sealSetup(v *store.FlowVaultConnection, setup json.RawMessage, present bool) error {
	if !present || string(setup) == "null" {
		if !present && v.SetupSealed != nil {
			return nil // a PATCH without setup keeps it
		}
		v.SetupSealed, v.Ready = nil, false
		v.Fingerprint = fingerprintOf(nil)
		return nil
	}
	sealed, err := keys.SealFlowVaultSetup(h.Wrapper, v.TenantID, v.ID, setup)
	if err != nil {
		return err
	}
	v.SetupSealed = sealed
	v.Fingerprint = fingerprintOf(sealed)
	v.Ready = ffschema.VaultAppSupport(v.AppID) == ffschema.Supported
	return nil
}

// fingerprintOf identifies a sealed setup without revealing it: the
// ciphertext is randomized, so equal setups sealed twice differ.
func fingerprintOf(sealed []byte) string {
	sum := sha256.Sum256(append([]byte("flows-vault-fingerprint/v1:"), sealed...))
	return hex.EncodeToString(sum[:16])
}

// ListFlowsVaultConnections serves GET /flows/vault/connections.
func (h *Handlers) ListFlowsVaultConnections(w http.ResponseWriter, r *http.Request, _ mgmtapi.ListFlowsVaultConnectionsParams) {
	repo, ok := h.formsFlows(w, r)
	if !ok {
		return
	}
	tid := resolved(r).ID
	pageOf(w, r, h, "connections", errVaultNotFound, func(p store.Page) ([]*store.FlowVaultConnection, int, error) {
		return repo.ListFlowVaultConnections(r.Context(), tid, p)
	}, vaultView)
}

// CreateFlowsVaultConnection serves POST /flows/vault/connections.
func (h *Handlers) CreateFlowsVaultConnection(w http.ResponseWriter, r *http.Request) {
	repo, ok := h.formsFlows(w, r)
	if !ok {
		return
	}
	body, err := readFFBody(r, "CreateFlowsVaultConnectionRequestContent")
	if err != nil {
		Fail(w, err)
		return
	}
	now := h.now()
	v := &store.FlowVaultConnection{TenantID: resolved(r).ID, ID: "ac_" + secrets.RandomString(22), Name: ffName(body), CreatedAt: now, UpdatedAt: now}
	_ = json.Unmarshal(body["app_id"], &v.AppID)
	_ = json.Unmarshal(body["environment"], &v.Environment)
	_ = json.Unmarshal(body["account_name"], &v.AccountName)
	setup, present := body["setup"]
	if err := h.sealSetup(v, setup, present); err != nil {
		Fail(w, internalError(h, r, "seal vault setup", err))
		return
	}
	if err := repo.CreateFlowVaultConnection(r.Context(), v); err != nil {
		h.ffFail(w, r, errVaultNotFound, err)
		return
	}
	logDetails(r, "create flows vault connection", "id", v.ID, "app_id", v.AppID)
	writeJSON(w, http.StatusCreated, vaultView(v))
}

// GetFlowsVaultConnection serves GET /flows/vault/connections/{id}.
func (h *Handlers) GetFlowsVaultConnection(w http.ResponseWriter, r *http.Request, id string) {
	repo, ok := h.formsFlows(w, r)
	if !ok {
		return
	}
	v, err := repo.GetFlowVaultConnection(r.Context(), resolved(r).ID, id)
	if err != nil {
		h.ffFail(w, r, errVaultNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, vaultView(v))
}

// UpdateFlowsVaultConnection serves PATCH /flows/vault/connections/{id}.
func (h *Handlers) UpdateFlowsVaultConnection(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := h.formsFlows(w, r); !ok {
		return
	}
	body, err := readFFBody(r, "UpdateFlowsVaultConnectionRequestContent")
	if err != nil {
		Fail(w, err)
		return
	}
	var out *store.FlowVaultConnection
	err = h.Store.WithTx(r.Context(), func(tx store.Store) error {
		h := h.withKeyStore(tx)
		_ = h
		repo, err := store.FormsFlows(r.Context(), tx)
		if err != nil {
			return err
		}
		v, err := repo.GetFlowVaultConnection(r.Context(), resolved(r).ID, id)
		if err != nil {
			return err
		}
		if _, ok := body["name"]; ok {
			v.Name = ffName(body)
		}
		if setup, present := body["setup"]; present {
			if err := h.sealSetup(v, setup, true); err != nil {
				return err
			}
		}
		v.UpdatedAt = h.now()
		out = v
		return repo.UpdateFlowVaultConnection(r.Context(), v)
	})
	if err != nil {
		h.ffFail(w, r, errVaultNotFound, err)
		return
	}
	logDetails(r, "update flows vault connection", "id", id)
	writeJSON(w, http.StatusOK, vaultView(out))
}

// DeleteFlowsVaultConnection serves DELETE /flows/vault/connections/{id};
// a missing connection succeeds (the contract lists no 404).
func (h *Handlers) DeleteFlowsVaultConnection(w http.ResponseWriter, r *http.Request, id string) {
	repo, ok := h.formsFlows(w, r)
	if !ok {
		return
	}
	if err := repo.DeleteFlowVaultConnection(r.Context(), resolved(r).ID, id); err != nil && !errors.Is(err, store.ErrNotFound) {
		h.ffFail(w, r, errVaultNotFound, err)
		return
	}
	logDetails(r, "delete flows vault connection", "id", id)
	w.WriteHeader(http.StatusNoContent)
}
