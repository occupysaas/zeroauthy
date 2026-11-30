package memory

import (
	"context"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

type promptRenderings struct{ s *Store }

func (s *Store) PromptRenderings() store.PromptRenderings { return promptRenderings{s} }
func (r promptRenderings) Get(_ context.Context, tid, prompt, screen string) (*store.PromptRendering, error) {
	r.s.readLock()
	defer r.s.readUnlock()
	v := r.s.promptRenderings[renderingKey{tid, prompt, screen}]
	if v == nil {
		return nil, store.ErrNotFound
	}
	return v.Clone(), nil
}
func (r promptRenderings) List(_ context.Context, tid string, f store.RenderingFilter, page, perPage int) ([]*store.PromptRendering, int, error) {
	r.s.readLock()
	defer r.s.readUnlock()
	all := []*store.PromptRendering{}
	for k, v := range r.s.promptRenderings {
		if k.tenant == tid {
			all = append(all, v.Clone())
		}
	}
	return store.PagePromptRenderings(all, f, page, perPage)
}
func (r promptRenderings) Put(ctx context.Context, v *store.PromptRendering) error {
	return r.PutMany(ctx, []*store.PromptRendering{v})
}
func (r promptRenderings) PutMany(_ context.Context, rs []*store.PromptRendering) error {
	for _, v := range rs {
		if err := store.ValidatePromptRendering(v); err != nil {
			return err
		}
	}
	r.s.lock()
	defer r.s.unlock()
	for _, v := range rs {
		r.s.promptRenderings[renderingKey{v.TenantID, v.Prompt, v.Screen}] = v.Clone()
	}
	return nil
}

type renderingKey struct{ tenant, prompt, screen string }
