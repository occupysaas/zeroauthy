package mgmt

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/netacl"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// Tenant network ACLs (Plan 38c, D-0250).

var (
	errNetworkACLsUnavailable = &Error{Status: http.StatusNotImplemented, Code: "not_implemented", Message: "The storage backend does not support network ACLs"}
	errNetworkACLNotFound     = &Error{Status: http.StatusNotFound, Code: "inexistent_network_acl", Message: "The network ACL does not exist"}
	errNetworkACLPriority     = &Error{Status: http.StatusConflict, Code: "conflict", Message: "A network ACL with this priority already exists"}
	errNetworkACLLimit        = &Error{Status: http.StatusBadRequest, Code: "too_many_network_acls", Message: fmt.Sprintf("A tenant can have at most %d network ACLs", store.MaxNetworkACLs)}
)

func (h *Handlers) networkACLs(w http.ResponseWriter, r *http.Request) (store.NetworkACLStore, bool) {
	repo, err := store.NetworkACLs(r.Context(), h.Store)
	if errors.Is(err, store.ErrNetworkACLsUnavailable) {
		Fail(w, errNetworkACLsUnavailable)
		return nil, false
	}
	if err != nil {
		Fail(w, internalError(h, r, "network ACLs", err))
		return nil, false
	}
	return repo, true
}

func (h *Handlers) aclFail(w http.ResponseWriter, r *http.Request, err error) {
	var typed *Error
	switch {
	case errors.As(err, &typed):
		Fail(w, typed)
	case errors.Is(err, store.ErrNotFound):
		Fail(w, errNetworkACLNotFound)
	case errors.Is(err, store.ErrConflict):
		Fail(w, errNetworkACLPriority)
	case errors.Is(err, store.ErrNetworkACLLimit):
		Fail(w, errNetworkACLLimit)
	case errors.Is(err, store.ErrNetworkACLsUnavailable):
		Fail(w, errNetworkACLsUnavailable)
	default:
		Fail(w, internalError(h, r, "network ACLs", err))
	}
}

func (h *Handlers) aclChanged(tid string) {
	if h.NetworkACLsChanged != nil {
		h.NetworkACLsChanged(tid)
	}
}

// aclBody is a create, replace or update body before validation.
type aclBody struct {
	Description *string          `json:"description"`
	Active      *bool            `json:"active"`
	Priority    *float64         `json:"priority"`
	Rule        *json.RawMessage `json:"rule"`
}

// readACLBody decodes the body strictly; full (create, PUT) requires
// description, active and rule. Messages name fields, never values.
func readACLBody(r *http.Request, full bool) (aclBody, *netacl.Rule, error) {
	var b aclBody
	raw, err := readBodyRaw(r)
	if err != nil {
		return b, nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		var te *json.UnmarshalTypeError
		switch {
		case errors.As(err, &te):
			return b, nil, badBody("wrong type for %s", te.Field)
		case strings.Contains(err.Error(), "unknown field"):
			return b, nil, badBody("unknown property in the body")
		}
		return b, nil, badBody("the body is not valid JSON")
	}
	if full {
		for name, missing := range map[string]bool{"description": b.Description == nil, "active": b.Active == nil, "rule": b.Rule == nil} {
			if missing {
				return b, nil, badBody("missing required property: %s", name)
			}
		}
	}
	if b.Priority != nil && (*b.Priority != math.Trunc(*b.Priority) || *b.Priority < netacl.MinPriority || *b.Priority > netacl.MaxPriority) {
		return b, nil, badBody("priority must be an integer from %d to %d", netacl.MinPriority, netacl.MaxPriority)
	}
	if b.Description != nil && len([]rune(*b.Description)) > netacl.MaxDescription {
		return b, nil, badBody("description is longer than %d characters", netacl.MaxDescription)
	}
	var rule *netacl.Rule
	if b.Rule != nil {
		parsed, err := netacl.ParseRule(*b.Rule)
		if err != nil {
			return b, nil, badBody("%s", strings.TrimPrefix(err.Error(), netacl.ErrInvalid.Error()+": "))
		}
		rule = &parsed
	}
	return b, rule, nil
}

// storeACL turns a store row into netacl's ACL.
func toNetACL(a *store.NetworkACL) (*netacl.ACL, error) {
	var rule netacl.Rule
	if err := json.Unmarshal(a.Rule, &rule); err != nil {
		return nil, err
	}
	return &netacl.ACL{ID: a.ID, Description: a.Description, Active: a.Active, Priority: a.Priority, Rule: rule}, nil
}

// setACL validates the merged ACL, stores its rule and sets the Warning
// header for signals that never match.
func setACL(w http.ResponseWriter, a *store.NetworkACL, rule netacl.Rule) error {
	warn, err := netacl.Validate(&netacl.ACL{ID: a.ID, Description: a.Description, Active: a.Active, Priority: a.Priority, Rule: rule})
	if err != nil {
		return badBody("%s", strings.TrimPrefix(err.Error(), netacl.ErrInvalid.Error()+": "))
	}
	enc, err := json.Marshal(rule)
	if err != nil {
		return err
	}
	a.Rule = enc
	if len(warn) > 0 {
		w.Header().Set("Warning", `299 - "Stored but never matched: `+strings.Join(warn, ", ")+`"`)
	}
	return nil
}

func aclTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func aclView(a *store.NetworkACL) map[string]any {
	return map[string]any{"id": a.ID, "description": a.Description, "active": a.Active, "priority": a.Priority,
		"rule": json.RawMessage(a.Rule), "created_at": aclTime(a.CreatedAt), "updated_at": aclTime(a.UpdatedAt)}
}

// newACLID is a random version 4 UUID (LR38c-10).
func newACLID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// GetNetworkAcls serves GET /network-acls: ascending priority.
func (h *Handlers) GetNetworkAcls(w http.ResponseWriter, r *http.Request, _ mgmtapi.GetNetworkAclsParams) {
	repo, ok := h.networkACLs(w, r)
	if !ok {
		return
	}
	page, perPage, totals, err := Page(r)
	if err != nil {
		Fail(w, err)
		return
	}
	all, err := repo.ListNetworkACLs(r.Context(), resolved(r).ID)
	if err != nil {
		h.aclFail(w, r, err)
		return
	}
	start := min(page*perPage, len(all))
	items := all[start:min(start+perPage, len(all))]
	out := make([]map[string]any, len(items))
	for i, a := range items {
		out[i] = aclView(a)
	}
	if totals {
		writeJSON(w, http.StatusOK, map[string]any{"network_acls": out, "start": page * perPage, "limit": perPage, "total": len(all)})
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// PostNetworkAcls serves POST /network-acls.
func (h *Handlers) PostNetworkAcls(w http.ResponseWriter, r *http.Request) {
	repo, ok := h.networkACLs(w, r)
	if !ok {
		return
	}
	b, rule, err := readACLBody(r, true)
	if err != nil {
		Fail(w, err)
		return
	}
	now := h.now()
	a := &store.NetworkACL{TenantID: resolved(r).ID, ID: newACLID(), Description: *b.Description, Active: *b.Active, Priority: netacl.DefaultPriority, CreatedAt: now, UpdatedAt: now}
	if b.Priority != nil {
		a.Priority = int(*b.Priority)
	}
	if err := setACL(w, a, *rule); err != nil {
		Fail(w, err)
		return
	}
	if err := repo.CreateNetworkACL(r.Context(), a); err != nil {
		w.Header().Del("Warning")
		h.aclFail(w, r, err)
		return
	}
	h.aclChanged(a.TenantID)
	logDetails(r, "create network acl", "id", a.ID, "priority", a.Priority)
	writeJSON(w, http.StatusCreated, aclView(a))
}

// GetNetworkAcl serves GET /network-acls/{id}.
func (h *Handlers) GetNetworkAcl(w http.ResponseWriter, r *http.Request, id string) {
	repo, ok := h.networkACLs(w, r)
	if !ok {
		return
	}
	a, err := repo.GetNetworkACL(r.Context(), resolved(r).ID, id)
	if err != nil {
		h.aclFail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, aclView(a))
}

// PutNetworkAcl serves PUT /network-acls/{id}: every field replaced,
// priority back to 50 when left out.
func (h *Handlers) PutNetworkAcl(w http.ResponseWriter, r *http.Request, id string) {
	h.updateACL(w, r, id, true)
}

// PatchNetworkAcl serves PATCH /network-acls/{id}: the fields sent; rule
// is replaced as a whole.
func (h *Handlers) PatchNetworkAcl(w http.ResponseWriter, r *http.Request, id string) {
	h.updateACL(w, r, id, false)
}

func (h *Handlers) updateACL(w http.ResponseWriter, r *http.Request, id string, full bool) {
	repo, ok := h.networkACLs(w, r)
	if !ok {
		return
	}
	b, rule, err := readACLBody(r, full)
	if err != nil {
		Fail(w, err)
		return
	}
	tid := resolved(r).ID
	cur, err := repo.GetNetworkACL(r.Context(), tid, id)
	if err != nil {
		h.aclFail(w, r, err)
		return
	}
	next := cur.Clone()
	if full {
		next.Priority = netacl.DefaultPriority
	}
	if b.Description != nil {
		next.Description = *b.Description
	}
	if b.Active != nil {
		next.Active = *b.Active
	}
	if b.Priority != nil {
		next.Priority = int(*b.Priority)
	}
	merged := rule
	if merged == nil {
		old, err := toNetACL(cur)
		if err != nil {
			Fail(w, internalError(h, r, "decode network acl", err))
			return
		}
		merged = &old.Rule
	}
	if err := setACL(w, next, *merged); err != nil {
		Fail(w, err)
		return
	}
	next.UpdatedAt = h.now()
	if err := repo.UpdateNetworkACL(r.Context(), next); err != nil {
		w.Header().Del("Warning")
		h.aclFail(w, r, err)
		return
	}
	h.aclChanged(tid)
	logDetails(r, "update network acl", "id", id)
	writeJSON(w, http.StatusOK, aclView(next))
}

// DeleteNetworkAcl serves DELETE /network-acls/{id}.
func (h *Handlers) DeleteNetworkAcl(w http.ResponseWriter, r *http.Request, id string) {
	repo, ok := h.networkACLs(w, r)
	if !ok {
		return
	}
	tid := resolved(r).ID
	if err := repo.DeleteNetworkACL(r.Context(), tid, id); err != nil {
		h.aclFail(w, r, err)
		return
	}
	h.aclChanged(tid)
	logDetails(r, "delete network acl", "id", id)
	w.WriteHeader(http.StatusNoContent)
}
