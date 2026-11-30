package storeplugin

import (
	"context"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

func (s *opened) CheckPromptRenderingsSupport(ctx context.Context) error {
	_, err := store.RenderingStore(ctx, s.Store)
	return err
}
func (s *opened) PromptRenderings() store.PromptRenderings { return renderingProxy{s.Store} }

type renderingProxy struct{ s store.Store }

func (r renderingProxy) Get(ctx context.Context, tid, prompt, screen string) (*store.PromptRendering, error) {
	p, e := store.RenderingStore(ctx, r.s)
	if e != nil {
		return nil, e
	}
	return p.Get(ctx, tid, prompt, screen)
}
func (r renderingProxy) List(ctx context.Context, tid string, f store.RenderingFilter, page, perPage int) ([]*store.PromptRendering, int, error) {
	p, e := store.RenderingStore(ctx, r.s)
	if e != nil {
		return nil, 0, e
	}
	return p.List(ctx, tid, f, page, perPage)
}
func (r renderingProxy) Put(ctx context.Context, v *store.PromptRendering) error {
	p, e := store.RenderingStore(ctx, r.s)
	if e != nil {
		return e
	}
	return p.Put(ctx, v)
}
func (r renderingProxy) PutMany(ctx context.Context, vs []*store.PromptRendering) error {
	p, e := store.RenderingStore(ctx, r.s)
	if e != nil {
		return e
	}
	return p.PutMany(ctx, vs)
}
