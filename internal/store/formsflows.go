package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// ErrFormsFlowsUnavailable reports a storage plugin without the
// forms_flows.v1 capability (Plan 38b).
var ErrFormsFlowsUnavailable = errors.New("store: forms_flows.v1 unavailable")

// FlowExecutionRetention is how long flow executions are kept (LR38b-6).
const FlowExecutionRetention = 7 * 24 * time.Hour

// Form is a Forms for Actions form (Plan 38b). Body holds the Auth0 form
// object's members other than id, name and the timestamps (messages,
// languages, translations, nodes, start, ending, style), as validated JSON.
type Form struct {
	TenantID, ID, Name string
	Body               json.RawMessage
	CreatedAt          time.Time
	UpdatedAt          time.Time
	EmbeddedAt         *time.Time
	SubmittedAt        *time.Time
}

// Clone returns a deep copy.
func (f *Form) Clone() *Form {
	c := *f
	c.Body = slices.Clone(f.Body)
	c.EmbeddedAt, c.SubmittedAt = cloneTimePtr(f.EmbeddedAt), cloneTimePtr(f.SubmittedAt)
	return &c
}

// Flow is a flow: an ordered list of actions (validated JSON).
type Flow struct {
	TenantID, ID, Name string
	Actions            json.RawMessage
	CreatedAt          time.Time
	UpdatedAt          time.Time
	ExecutedAt         *time.Time
}

// Clone returns a deep copy.
func (f *Flow) Clone() *Flow {
	c := *f
	c.Actions = slices.Clone(f.Actions)
	c.ExecutedAt = cloneTimePtr(f.ExecutedAt)
	return &c
}

// FlowVaultConnection is a Flows Vault connection. SetupSealed is the
// setup object sealed with the tenant's master-key wrapper; it is
// write-only through the API. Fingerprint identifies the setup without
// revealing it.
type FlowVaultConnection struct {
	TenantID, ID, AppID, Name string
	Environment, AccountName  string
	SetupSealed               []byte
	Fingerprint               string
	Ready                     bool
	CreatedAt                 time.Time
	UpdatedAt                 time.Time
	RefreshedAt               *time.Time
}

// Clone returns a deep copy.
func (v *FlowVaultConnection) Clone() *FlowVaultConnection {
	c := *v
	c.SetupSealed = slices.Clone(v.SetupSealed)
	c.RefreshedAt = cloneTimePtr(v.RefreshedAt)
	return &c
}

// FlowExecution records one run of a flow. Debug is already scrubbed.
type FlowExecution struct {
	TenantID, ID, FlowID string
	TraceID, JourneyID   string
	Status               string
	Debug                json.RawMessage
	CreatedAt            time.Time
	UpdatedAt            time.Time
	StartedAt, EndedAt   *time.Time
}

// Clone returns a deep copy.
func (e *FlowExecution) Clone() *FlowExecution {
	c := *e
	c.Debug = slices.Clone(e.Debug)
	c.StartedAt, c.EndedAt = cloneTimePtr(e.StartedAt), cloneTimePtr(e.EndedAt)
	return &c
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	c := *t
	return &c
}

// FormsFlowsRepo stores forms, flows, vault connections and executions,
// keyed by (TenantID, ID). Create returns ErrConflict for a taken ID; Get,
// Update and Delete return ErrNotFound for an absent one. Lists are ordered
// by CreatedAt, then ID (executions newest first) and return the total.
type FormsFlowsRepo interface {
	CreateForm(ctx context.Context, f *Form) error
	GetForm(ctx context.Context, tenantID, id string) (*Form, error)
	UpdateForm(ctx context.Context, f *Form) error
	DeleteForm(ctx context.Context, tenantID, id string) error
	ListForms(ctx context.Context, tenantID string, p Page) ([]*Form, int, error)

	CreateFlow(ctx context.Context, f *Flow) error
	GetFlow(ctx context.Context, tenantID, id string) (*Flow, error)
	UpdateFlow(ctx context.Context, f *Flow) error
	// MarkFlowExecuted changes only the execution timestamp, preserving concurrent edits.
	MarkFlowExecuted(ctx context.Context, tenantID, id string, at time.Time) error
	DeleteFlow(ctx context.Context, tenantID, id string) error
	ListFlows(ctx context.Context, tenantID string, p Page) ([]*Flow, int, error)

	CreateFlowVaultConnection(ctx context.Context, v *FlowVaultConnection) error
	GetFlowVaultConnection(ctx context.Context, tenantID, id string) (*FlowVaultConnection, error)
	UpdateFlowVaultConnection(ctx context.Context, v *FlowVaultConnection) error
	DeleteFlowVaultConnection(ctx context.Context, tenantID, id string) error
	ListFlowVaultConnections(ctx context.Context, tenantID string, p Page) ([]*FlowVaultConnection, int, error)

	// CreateFlowExecution and UpdateFlowExecution write an execution;
	// executions of a deleted flow are deleted with it.
	CreateFlowExecution(ctx context.Context, e *FlowExecution) error
	UpdateFlowExecution(ctx context.Context, e *FlowExecution) error
	GetFlowExecution(ctx context.Context, tenantID, flowID, id string) (*FlowExecution, error)
	DeleteFlowExecution(ctx context.Context, tenantID, flowID, id string) error
	ListFlowExecutions(ctx context.Context, tenantID, flowID string, p Page) ([]*FlowExecution, int, error)
	// DeleteExpiredFlowExecutions removes executions created before
	// `before` in every tenant (the 7-day retention, LR38b-6).
	DeleteExpiredFlowExecutions(ctx context.Context, before time.Time) (int, error)
}

// FormsFlowsProvider is implemented by stores with forms_flows.v1.
type FormsFlowsProvider interface {
	FormsFlows() FormsFlowsRepo
}

// FormsFlowsSupporter is implemented by stores that can tell whether their
// backend stores forms and flows (the gRPC client probes its plugin).
type FormsFlowsSupporter interface {
	CheckFormsFlowsSupport(context.Context) error
}

// FormsFlows returns s's forms and flows repository after checking
// forms_flows.v1, or ErrFormsFlowsUnavailable.
func FormsFlows(ctx context.Context, s Store) (FormsFlowsRepo, error) {
	if c, ok := s.(FormsFlowsSupporter); ok {
		if err := c.CheckFormsFlowsSupport(ctx); err != nil {
			return nil, err
		}
	}
	p, ok := s.(FormsFlowsProvider)
	if !ok {
		return nil, ErrFormsFlowsUnavailable
	}
	return p.FormsFlows(), nil
}
