package grpcstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
	storev1 "github.com/zeroauthy/zeroauthy/proto/store/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Plan 38b: store.FormsFlowsRepo over the FormsFlowsCall RPC (method = Go
// method name, JSON arguments and results), available when
// FormsFlowsCapabilities answers version 1.

type ffArgs struct {
	TenantID, ID, FlowID string `json:",omitempty"`
	Form                 *store.Form
	Flow                 *store.Flow
	Vault                *store.FlowVaultConnection
	Execution            *store.FlowExecution
	Page                 store.Page
	Before               time.Time `json:",omitzero"`
}

type ffResult struct {
	Form       *store.Form                  `json:",omitempty"`
	Flow       *store.Flow                  `json:",omitempty"`
	Vault      *store.FlowVaultConnection   `json:",omitempty"`
	Execution  *store.FlowExecution         `json:",omitempty"`
	Forms      []*store.Form                `json:",omitempty"`
	Flows      []*store.Flow                `json:",omitempty"`
	Vaults     []*store.FlowVaultConnection `json:",omitempty"`
	Executions []*store.FlowExecution       `json:",omitempty"`
	Count      int
}

// CheckFormsFlowsSupport reports whether the plugin implements
// forms_flows.v1. A definite answer is cached; transient probe errors are
// retried.
func (c *Client) CheckFormsFlowsSupport(ctx context.Context) error {
	switch c.ffCap.v.Load() {
	case 1:
		return nil
	case 2:
		return store.ErrFormsFlowsUnavailable
	}
	result, err := c.rpc.FormsFlowsCapabilities(ctx, &storev1.PingRequest{})
	if err != nil {
		err = rpcErr("forms_flows.v1 capability", capabilityError(err, store.ErrFormsFlowsUnavailable))
	} else {
		err = errFromPB(result.GetError())
		if err == nil && result.GetVersion() < 1 {
			err = store.ErrFormsFlowsUnavailable
		}
	}
	if errors.Is(err, store.ErrFormsFlowsUnavailable) {
		c.ffCap.v.Store(2)
	} else if err == nil {
		c.ffCap.v.CompareAndSwap(0, 1)
	}
	if c.ffCap.v.Load() == 2 {
		return store.ErrFormsFlowsUnavailable
	}
	return err
}

// FormsFlows returns the plugin's forms and flows repository.
func (c *Client) FormsFlows() store.FormsFlowsRepo { return clientFormsFlows{c} }

type clientFormsFlows struct{ c *Client }

func (r clientFormsFlows) call(ctx context.Context, method string, a ffArgs) (ffResult, error) {
	var out ffResult
	if err := r.c.CheckFormsFlowsSupport(ctx); err != nil {
		return out, err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return out, err
	}
	res, err := r.c.rpc.FormsFlowsCall(ctx, &storev1.CIBACallRequest{TxId: r.c.txID, Method: method, Args: raw})
	if err != nil {
		return out, rpcErr("FormsFlowsCall "+method, err)
	}
	if len(res.GetResult()) > 0 {
		if err := json.Unmarshal(res.GetResult(), &out); err != nil {
			return out, fmt.Errorf("FormsFlowsCall %s: decode result: %w", method, err)
		}
	}
	return out, errFromPB(res.GetError())
}

func (r clientFormsFlows) do(ctx context.Context, method string, a ffArgs) error {
	_, err := r.call(ctx, method, a)
	return err
}

func (r clientFormsFlows) CreateForm(ctx context.Context, f *store.Form) error {
	return r.do(ctx, "CreateForm", ffArgs{Form: f})
}
func (r clientFormsFlows) GetForm(ctx context.Context, tid, id string) (*store.Form, error) {
	res, err := r.call(ctx, "GetForm", ffArgs{TenantID: tid, ID: id})
	return res.Form, err
}
func (r clientFormsFlows) UpdateForm(ctx context.Context, f *store.Form) error {
	return r.do(ctx, "UpdateForm", ffArgs{Form: f})
}
func (r clientFormsFlows) DeleteForm(ctx context.Context, tid, id string) error {
	return r.do(ctx, "DeleteForm", ffArgs{TenantID: tid, ID: id})
}
func (r clientFormsFlows) ListForms(ctx context.Context, tid string, p store.Page) ([]*store.Form, int, error) {
	res, err := r.call(ctx, "ListForms", ffArgs{TenantID: tid, Page: p})
	return res.Forms, res.Count, err
}

func (r clientFormsFlows) CreateFlow(ctx context.Context, f *store.Flow) error {
	return r.do(ctx, "CreateFlow", ffArgs{Flow: f})
}
func (r clientFormsFlows) GetFlow(ctx context.Context, tid, id string) (*store.Flow, error) {
	res, err := r.call(ctx, "GetFlow", ffArgs{TenantID: tid, ID: id})
	return res.Flow, err
}
func (r clientFormsFlows) UpdateFlow(ctx context.Context, f *store.Flow) error {
	return r.do(ctx, "UpdateFlow", ffArgs{Flow: f})
}
func (r clientFormsFlows) MarkFlowExecuted(ctx context.Context, tid, id string, at time.Time) error {
	return r.do(ctx, "MarkFlowExecuted", ffArgs{TenantID: tid, ID: id, Before: at})
}

func (r clientFormsFlows) DeleteFlow(ctx context.Context, tid, id string) error {
	return r.do(ctx, "DeleteFlow", ffArgs{TenantID: tid, ID: id})
}
func (r clientFormsFlows) ListFlows(ctx context.Context, tid string, p store.Page) ([]*store.Flow, int, error) {
	res, err := r.call(ctx, "ListFlows", ffArgs{TenantID: tid, Page: p})
	return res.Flows, res.Count, err
}

func (r clientFormsFlows) CreateFlowVaultConnection(ctx context.Context, v *store.FlowVaultConnection) error {
	return r.do(ctx, "CreateFlowVaultConnection", ffArgs{Vault: v})
}
func (r clientFormsFlows) GetFlowVaultConnection(ctx context.Context, tid, id string) (*store.FlowVaultConnection, error) {
	res, err := r.call(ctx, "GetFlowVaultConnection", ffArgs{TenantID: tid, ID: id})
	return res.Vault, err
}
func (r clientFormsFlows) UpdateFlowVaultConnection(ctx context.Context, v *store.FlowVaultConnection) error {
	return r.do(ctx, "UpdateFlowVaultConnection", ffArgs{Vault: v})
}
func (r clientFormsFlows) DeleteFlowVaultConnection(ctx context.Context, tid, id string) error {
	return r.do(ctx, "DeleteFlowVaultConnection", ffArgs{TenantID: tid, ID: id})
}
func (r clientFormsFlows) ListFlowVaultConnections(ctx context.Context, tid string, p store.Page) ([]*store.FlowVaultConnection, int, error) {
	res, err := r.call(ctx, "ListFlowVaultConnections", ffArgs{TenantID: tid, Page: p})
	return res.Vaults, res.Count, err
}

func (r clientFormsFlows) CreateFlowExecution(ctx context.Context, e *store.FlowExecution) error {
	return r.do(ctx, "CreateFlowExecution", ffArgs{Execution: e})
}
func (r clientFormsFlows) UpdateFlowExecution(ctx context.Context, e *store.FlowExecution) error {
	return r.do(ctx, "UpdateFlowExecution", ffArgs{Execution: e})
}
func (r clientFormsFlows) GetFlowExecution(ctx context.Context, tid, flowID, id string) (*store.FlowExecution, error) {
	res, err := r.call(ctx, "GetFlowExecution", ffArgs{TenantID: tid, FlowID: flowID, ID: id})
	return res.Execution, err
}
func (r clientFormsFlows) DeleteFlowExecution(ctx context.Context, tid, flowID, id string) error {
	return r.do(ctx, "DeleteFlowExecution", ffArgs{TenantID: tid, FlowID: flowID, ID: id})
}
func (r clientFormsFlows) ListFlowExecutions(ctx context.Context, tid, flowID string, p store.Page) ([]*store.FlowExecution, int, error) {
	res, err := r.call(ctx, "ListFlowExecutions", ffArgs{TenantID: tid, FlowID: flowID, Page: p})
	return res.Executions, res.Count, err
}
func (r clientFormsFlows) DeleteExpiredFlowExecutions(ctx context.Context, before time.Time) (int, error) {
	res, err := r.call(ctx, "DeleteExpiredFlowExecutions", ffArgs{Before: before})
	return res.Count, err
}

// FormsFlowsCapabilities answers forms_flows.v1 for the backing store.
func (s *Server) FormsFlowsCapabilities(ctx context.Context, _ *storev1.PingRequest) (*storev1.EventsCapabilitiesResult, error) {
	if _, err := store.FormsFlows(ctx, s.st); err != nil {
		if errors.Is(err, store.ErrFormsFlowsUnavailable) {
			return &storev1.EventsCapabilitiesResult{}, nil
		}
		return nil, status.Error(codes.Unavailable, "forms_flows.v1 backing store probe failed")
	}
	return &storev1.EventsCapabilitiesResult{Version: 1}, nil
}

// FormsFlowsCall serves the store.FormsFlowsRepo methods.
func (s *Server) FormsFlowsCall(ctx context.Context, q *storev1.CIBACallRequest) (*storev1.CIBACallResult, error) {
	var a ffArgs
	if err := json.Unmarshal(q.Args, &a); err != nil {
		return nil, status.Error(codes.InvalidArgument, "FormsFlowsCall: malformed arguments")
	}
	var r ffResult
	err := s.with(q.TxId, func(st store.Store) error {
		repo, err := store.FormsFlows(ctx, st)
		if err != nil {
			return err
		}
		need := func(ok bool) error {
			if !ok {
				return store.ErrInvalid
			}
			return nil
		}
		switch q.Method {
		case "CreateForm":
			if err = need(a.Form != nil); err == nil {
				err = repo.CreateForm(ctx, a.Form)
			}
		case "GetForm":
			r.Form, err = repo.GetForm(ctx, a.TenantID, a.ID)
		case "UpdateForm":
			if err = need(a.Form != nil); err == nil {
				err = repo.UpdateForm(ctx, a.Form)
			}
		case "DeleteForm":
			err = repo.DeleteForm(ctx, a.TenantID, a.ID)
		case "ListForms":
			r.Forms, r.Count, err = repo.ListForms(ctx, a.TenantID, a.Page)
		case "CreateFlow":
			if err = need(a.Flow != nil); err == nil {
				err = repo.CreateFlow(ctx, a.Flow)
			}
		case "GetFlow":
			r.Flow, err = repo.GetFlow(ctx, a.TenantID, a.ID)
		case "UpdateFlow":
			if err = need(a.Flow != nil); err == nil {
				err = repo.UpdateFlow(ctx, a.Flow)
			}
		case "MarkFlowExecuted":
			err = repo.MarkFlowExecuted(ctx, a.TenantID, a.ID, a.Before)
		case "DeleteFlow":
			err = repo.DeleteFlow(ctx, a.TenantID, a.ID)
		case "ListFlows":
			r.Flows, r.Count, err = repo.ListFlows(ctx, a.TenantID, a.Page)
		case "CreateFlowVaultConnection":
			if err = need(a.Vault != nil); err == nil {
				err = repo.CreateFlowVaultConnection(ctx, a.Vault)
			}
		case "GetFlowVaultConnection":
			r.Vault, err = repo.GetFlowVaultConnection(ctx, a.TenantID, a.ID)
		case "UpdateFlowVaultConnection":
			if err = need(a.Vault != nil); err == nil {
				err = repo.UpdateFlowVaultConnection(ctx, a.Vault)
			}
		case "DeleteFlowVaultConnection":
			err = repo.DeleteFlowVaultConnection(ctx, a.TenantID, a.ID)
		case "ListFlowVaultConnections":
			r.Vaults, r.Count, err = repo.ListFlowVaultConnections(ctx, a.TenantID, a.Page)
		case "CreateFlowExecution":
			if err = need(a.Execution != nil); err == nil {
				err = repo.CreateFlowExecution(ctx, a.Execution)
			}
		case "UpdateFlowExecution":
			if err = need(a.Execution != nil); err == nil {
				err = repo.UpdateFlowExecution(ctx, a.Execution)
			}
		case "GetFlowExecution":
			r.Execution, err = repo.GetFlowExecution(ctx, a.TenantID, a.FlowID, a.ID)
		case "DeleteFlowExecution":
			err = repo.DeleteFlowExecution(ctx, a.TenantID, a.FlowID, a.ID)
		case "ListFlowExecutions":
			r.Executions, r.Count, err = repo.ListFlowExecutions(ctx, a.TenantID, a.FlowID, a.Page)
		case "DeleteExpiredFlowExecutions":
			r.Count, err = repo.DeleteExpiredFlowExecutions(ctx, a.Before)
		default:
			return status.Error(codes.Unimplemented, "FormsFlowsCall: unknown method")
		}
		return err
	})
	if st, ok := status.FromError(err); ok && err != nil && st.Code() == codes.Unimplemented {
		return nil, err
	}
	out := &storev1.CIBACallResult{Error: errToPB(err)}
	enc, e := json.Marshal(r)
	if e != nil {
		return nil, e
	}
	out.Result = enc
	return out, nil
}
