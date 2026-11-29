package store

import (
	"context"
	"time"
)

// FormsFlowsVia returns a FormsFlowsRepo that resolves FormsFlows(ctx, s) on
// every call, so store wrappers (the plugin wrapper, the events decorator)
// forward forms_flows.v1 from the store they wrap, inside transactions too.
func FormsFlowsVia(s Store) FormsFlowsRepo { return ffVia{s} }

type ffVia struct{ s Store }

func (v ffVia) r(ctx context.Context) (FormsFlowsRepo, error) { return FormsFlows(ctx, v.s) }

func (v ffVia) CreateForm(ctx context.Context, f *Form) error {
	r, err := v.r(ctx)
	if err != nil {
		return err
	}
	return r.CreateForm(ctx, f)
}
func (v ffVia) GetForm(ctx context.Context, tid, id string) (*Form, error) {
	r, err := v.r(ctx)
	if err != nil {
		return nil, err
	}
	return r.GetForm(ctx, tid, id)
}
func (v ffVia) UpdateForm(ctx context.Context, f *Form) error {
	r, err := v.r(ctx)
	if err != nil {
		return err
	}
	return r.UpdateForm(ctx, f)
}
func (v ffVia) DeleteForm(ctx context.Context, tid, id string) error {
	r, err := v.r(ctx)
	if err != nil {
		return err
	}
	return r.DeleteForm(ctx, tid, id)
}
func (v ffVia) ListForms(ctx context.Context, tid string, p Page) ([]*Form, int, error) {
	r, err := v.r(ctx)
	if err != nil {
		return nil, 0, err
	}
	return r.ListForms(ctx, tid, p)
}
func (v ffVia) CreateFlow(ctx context.Context, f *Flow) error {
	r, err := v.r(ctx)
	if err != nil {
		return err
	}
	return r.CreateFlow(ctx, f)
}
func (v ffVia) GetFlow(ctx context.Context, tid, id string) (*Flow, error) {
	r, err := v.r(ctx)
	if err != nil {
		return nil, err
	}
	return r.GetFlow(ctx, tid, id)
}
func (v ffVia) UpdateFlow(ctx context.Context, f *Flow) error {
	r, err := v.r(ctx)
	if err != nil {
		return err
	}
	return r.UpdateFlow(ctx, f)
}
func (v ffVia) MarkFlowExecuted(ctx context.Context, tid, id string, at time.Time) error {
	r, err := v.r(ctx)
	if err != nil {
		return err
	}
	return r.MarkFlowExecuted(ctx, tid, id, at)
}
func (v ffVia) DeleteFlow(ctx context.Context, tid, id string) error {
	r, err := v.r(ctx)
	if err != nil {
		return err
	}
	return r.DeleteFlow(ctx, tid, id)
}
func (v ffVia) ListFlows(ctx context.Context, tid string, p Page) ([]*Flow, int, error) {
	r, err := v.r(ctx)
	if err != nil {
		return nil, 0, err
	}
	return r.ListFlows(ctx, tid, p)
}
func (v ffVia) CreateFlowVaultConnection(ctx context.Context, c *FlowVaultConnection) error {
	r, err := v.r(ctx)
	if err != nil {
		return err
	}
	return r.CreateFlowVaultConnection(ctx, c)
}
func (v ffVia) GetFlowVaultConnection(ctx context.Context, tid, id string) (*FlowVaultConnection, error) {
	r, err := v.r(ctx)
	if err != nil {
		return nil, err
	}
	return r.GetFlowVaultConnection(ctx, tid, id)
}
func (v ffVia) UpdateFlowVaultConnection(ctx context.Context, c *FlowVaultConnection) error {
	r, err := v.r(ctx)
	if err != nil {
		return err
	}
	return r.UpdateFlowVaultConnection(ctx, c)
}
func (v ffVia) DeleteFlowVaultConnection(ctx context.Context, tid, id string) error {
	r, err := v.r(ctx)
	if err != nil {
		return err
	}
	return r.DeleteFlowVaultConnection(ctx, tid, id)
}
func (v ffVia) ListFlowVaultConnections(ctx context.Context, tid string, p Page) ([]*FlowVaultConnection, int, error) {
	r, err := v.r(ctx)
	if err != nil {
		return nil, 0, err
	}
	return r.ListFlowVaultConnections(ctx, tid, p)
}
func (v ffVia) CreateFlowExecution(ctx context.Context, e *FlowExecution) error {
	r, err := v.r(ctx)
	if err != nil {
		return err
	}
	return r.CreateFlowExecution(ctx, e)
}
func (v ffVia) UpdateFlowExecution(ctx context.Context, e *FlowExecution) error {
	r, err := v.r(ctx)
	if err != nil {
		return err
	}
	return r.UpdateFlowExecution(ctx, e)
}
func (v ffVia) GetFlowExecution(ctx context.Context, tid, flowID, id string) (*FlowExecution, error) {
	r, err := v.r(ctx)
	if err != nil {
		return nil, err
	}
	return r.GetFlowExecution(ctx, tid, flowID, id)
}
func (v ffVia) DeleteFlowExecution(ctx context.Context, tid, flowID, id string) error {
	r, err := v.r(ctx)
	if err != nil {
		return err
	}
	return r.DeleteFlowExecution(ctx, tid, flowID, id)
}
func (v ffVia) ListFlowExecutions(ctx context.Context, tid, flowID string, p Page) ([]*FlowExecution, int, error) {
	r, err := v.r(ctx)
	if err != nil {
		return nil, 0, err
	}
	return r.ListFlowExecutions(ctx, tid, flowID, p)
}
func (v ffVia) DeleteExpiredFlowExecutions(ctx context.Context, before time.Time) (int, error) {
	r, err := v.r(ctx)
	if err != nil {
		return 0, err
	}
	return r.DeleteExpiredFlowExecutions(ctx, before)
}
