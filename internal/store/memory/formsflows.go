package memory

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// The memory store implements store.FormsFlowsRepo (Plan 38b).

func (s *Store) FormsFlows() store.FormsFlowsRepo { return formsFlows{s} }

type formsFlows struct{ s *Store }

func ffCreate[V any](s *Store, m map[key]V, k key, v V) error {
	s.lock()
	defer s.unlock()
	if _, ok := m[k]; ok {
		return store.ErrConflict
	}
	m[k] = v
	return nil
}

func ffGet[V any](s *Store, m map[key]V, k key, clone func(V) V) (V, error) {
	s.readLock()
	defer s.readUnlock()
	v, ok := m[k]
	if !ok {
		var zero V
		return zero, store.ErrNotFound
	}
	return clone(v), nil
}

func ffReplace[V any](s *Store, m map[key]V, k key, v V) error {
	s.lock()
	defer s.unlock()
	if _, ok := m[k]; !ok {
		return store.ErrNotFound
	}
	m[k] = v
	return nil
}

func ffRemove[V any](s *Store, m map[key]V, k key) error {
	s.lock()
	defer s.unlock()
	if _, ok := m[k]; !ok {
		return store.ErrNotFound
	}
	delete(m, k)
	return nil
}

// list returns tenant's values matching keep, sorted by less, paged.
func ffList[V any](s *Store, m map[key]V, tenantID string, keep func(V) bool, less func(a, b V) int, clone func(V) V, p store.Page) ([]V, int) {
	s.readLock()
	defer s.readUnlock()
	var all []V
	for k, v := range m {
		if k.tenant == tenantID && (keep == nil || keep(v)) {
			all = append(all, v)
		}
	}
	slices.SortFunc(all, less)
	total := len(all)
	start := min(max(p.Offset, 0), total)
	end := total
	if p.Limit > 0 {
		end = min(start+p.Limit, total)
	}
	out := make([]V, 0, end-start)
	for _, v := range all[start:end] {
		out = append(out, clone(v))
	}
	return out, total
}

func ffByCreated(aT, bT time.Time, aID, bID string) int {
	if c := aT.Compare(bT); c != 0 {
		return c
	}
	return cmp.Compare(aID, bID)
}

func (r formsFlows) CreateForm(_ context.Context, f *store.Form) error {
	return ffCreate(r.s, r.s.forms, key{f.TenantID, f.ID}, f.Clone())
}
func (r formsFlows) GetForm(_ context.Context, tid, id string) (*store.Form, error) {
	return ffGet(r.s, r.s.forms, key{tid, id}, (*store.Form).Clone)
}
func (r formsFlows) UpdateForm(_ context.Context, f *store.Form) error {
	return ffReplace(r.s, r.s.forms, key{f.TenantID, f.ID}, f.Clone())
}
func (r formsFlows) DeleteForm(_ context.Context, tid, id string) error {
	return ffRemove(r.s, r.s.forms, key{tid, id})
}
func (r formsFlows) ListForms(_ context.Context, tid string, p store.Page) ([]*store.Form, int, error) {
	out, total := ffList(r.s, r.s.forms, tid, nil, func(a, b *store.Form) int { return ffByCreated(a.CreatedAt, b.CreatedAt, a.ID, b.ID) }, (*store.Form).Clone, p)
	return out, total, nil
}

func (r formsFlows) CreateFlow(_ context.Context, f *store.Flow) error {
	return ffCreate(r.s, r.s.flows, key{f.TenantID, f.ID}, f.Clone())
}
func (r formsFlows) GetFlow(_ context.Context, tid, id string) (*store.Flow, error) {
	return ffGet(r.s, r.s.flows, key{tid, id}, (*store.Flow).Clone)
}
func (r formsFlows) UpdateFlow(_ context.Context, f *store.Flow) error {
	return ffReplace(r.s, r.s.flows, key{f.TenantID, f.ID}, f.Clone())
}
func (r formsFlows) MarkFlowExecuted(_ context.Context, tid, id string, at time.Time) error {
	r.s.lock()
	defer r.s.unlock()
	f, ok := r.s.flows[key{tid, id}]
	if !ok {
		return store.ErrNotFound
	}
	f.ExecutedAt = &at
	return nil
}

func (r formsFlows) DeleteFlow(_ context.Context, tid, id string) error {
	r.s.lock()
	defer r.s.unlock()
	if _, ok := r.s.flows[key{tid, id}]; !ok {
		return store.ErrNotFound
	}
	delete(r.s.flows, key{tid, id})
	for k, e := range r.s.flowExecutions {
		if k.tenant == tid && e.FlowID == id {
			delete(r.s.flowExecutions, k)
		}
	}
	return nil
}
func (r formsFlows) ListFlows(_ context.Context, tid string, p store.Page) ([]*store.Flow, int, error) {
	out, total := ffList(r.s, r.s.flows, tid, nil, func(a, b *store.Flow) int { return ffByCreated(a.CreatedAt, b.CreatedAt, a.ID, b.ID) }, (*store.Flow).Clone, p)
	return out, total, nil
}

func (r formsFlows) CreateFlowVaultConnection(_ context.Context, v *store.FlowVaultConnection) error {
	return ffCreate(r.s, r.s.flowVault, key{v.TenantID, v.ID}, v.Clone())
}
func (r formsFlows) GetFlowVaultConnection(_ context.Context, tid, id string) (*store.FlowVaultConnection, error) {
	return ffGet(r.s, r.s.flowVault, key{tid, id}, (*store.FlowVaultConnection).Clone)
}
func (r formsFlows) UpdateFlowVaultConnection(_ context.Context, v *store.FlowVaultConnection) error {
	return ffReplace(r.s, r.s.flowVault, key{v.TenantID, v.ID}, v.Clone())
}
func (r formsFlows) DeleteFlowVaultConnection(_ context.Context, tid, id string) error {
	return ffRemove(r.s, r.s.flowVault, key{tid, id})
}
func (r formsFlows) ListFlowVaultConnections(_ context.Context, tid string, p store.Page) ([]*store.FlowVaultConnection, int, error) {
	out, total := ffList(r.s, r.s.flowVault, tid, nil, func(a, b *store.FlowVaultConnection) int { return ffByCreated(a.CreatedAt, b.CreatedAt, a.ID, b.ID) }, (*store.FlowVaultConnection).Clone, p)
	return out, total, nil
}

func (r formsFlows) CreateFlowExecution(_ context.Context, e *store.FlowExecution) error {
	return ffCreate(r.s, r.s.flowExecutions, key{e.TenantID, e.ID}, e.Clone())
}
func (r formsFlows) UpdateFlowExecution(_ context.Context, e *store.FlowExecution) error {
	r.s.lock()
	defer r.s.unlock()
	cur, ok := r.s.flowExecutions[key{e.TenantID, e.ID}]
	if !ok || cur.FlowID != e.FlowID {
		return store.ErrNotFound
	}
	r.s.flowExecutions[key{e.TenantID, e.ID}] = e.Clone()
	return nil
}
func (r formsFlows) GetFlowExecution(_ context.Context, tid, flowID, id string) (*store.FlowExecution, error) {
	e, err := ffGet(r.s, r.s.flowExecutions, key{tid, id}, (*store.FlowExecution).Clone)
	if err == nil && e.FlowID != flowID {
		return nil, store.ErrNotFound
	}
	return e, err
}
func (r formsFlows) DeleteFlowExecution(_ context.Context, tid, flowID, id string) error {
	r.s.lock()
	defer r.s.unlock()
	cur, ok := r.s.flowExecutions[key{tid, id}]
	if !ok || cur.FlowID != flowID {
		return store.ErrNotFound
	}
	delete(r.s.flowExecutions, key{tid, id})
	return nil
}
func (r formsFlows) ListFlowExecutions(_ context.Context, tid, flowID string, p store.Page) ([]*store.FlowExecution, int, error) {
	out, total := ffList(r.s, r.s.flowExecutions, tid, func(e *store.FlowExecution) bool { return e.FlowID == flowID },
		func(a, b *store.FlowExecution) int { return ffByCreated(b.CreatedAt, a.CreatedAt, b.ID, a.ID) }, (*store.FlowExecution).Clone, p)
	return out, total, nil
}
func (r formsFlows) DeleteExpiredFlowExecutions(_ context.Context, before time.Time) (int, error) {
	r.s.lock()
	defer r.s.unlock()
	n := 0
	for k, e := range r.s.flowExecutions {
		if e.CreatedAt.Before(before) {
			delete(r.s.flowExecutions, k)
			n++
		}
	}
	return n, nil
}
