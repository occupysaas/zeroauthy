package store

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

type PromptRendering struct {
	TenantID, Prompt, Screen string
	Config                   json.RawMessage
	UpdatedAt                time.Time
}

func (r *PromptRendering) Clone() *PromptRendering {
	if r == nil {
		return nil
	}
	out := *r
	out.Config = slices.Clone(r.Config)
	return &out
}

type RenderingFilter struct{ Prompt, Screen, RenderingMode string }
type PromptRenderings interface {
	Get(context.Context, string, string, string) (*PromptRendering, error)
	List(context.Context, string, RenderingFilter, int, int) ([]*PromptRendering, int, error)
	Put(context.Context, *PromptRendering) error
	PutMany(context.Context, []*PromptRendering) error
}

var ErrPromptRenderingsUnavailable = errors.New("store: prompt renderings unavailable")

type PromptRenderingsProvider interface{ PromptRenderings() PromptRenderings }
type PromptRenderingsSupporter interface{ CheckPromptRenderingsSupport(context.Context) error }

func RenderingStore(ctx context.Context, s Store) (PromptRenderings, error) {
	if c, ok := s.(PromptRenderingsSupporter); ok {
		if err := c.CheckPromptRenderingsSupport(ctx); err != nil {
			return nil, err
		}
	}
	if p, ok := s.(PromptRenderingsProvider); ok {
		return p.PromptRenderings(), nil
	}
	return nil, ErrPromptRenderingsUnavailable
}
func ValidatePromptRendering(r *PromptRendering) error {
	if r == nil || r.TenantID == "" || len(r.TenantID) > 64 || r.Prompt == "" || len(r.Prompt) > 100 || r.Screen == "" || len(r.Screen) > 100 || len(r.Config) > 1<<20 {
		return ErrInvalid
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(r.Config, &obj) != nil || obj == nil {
		return ErrInvalid
	}
	return nil
}

// PagePromptRenderings filters and sorts rows consistently across drivers.
func PagePromptRenderings(all []*PromptRendering, f RenderingFilter, page, perPage int) ([]*PromptRendering, int, error) {
	if page < 0 || perPage < 1 || perPage > 100 {
		return nil, 0, ErrInvalid
	}
	out := []*PromptRendering{}
	for _, r := range all {
		if f.Prompt != "" && f.Prompt != r.Prompt || f.Screen != "" && f.Screen != r.Screen {
			continue
		}
		if f.RenderingMode != "" {
			var c struct {
				Mode string `json:"rendering_mode"`
			}
			if err := json.Unmarshal(r.Config, &c); err != nil {
				return nil, 0, err
			}
			if c.Mode != f.RenderingMode {
				continue
			}
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b *PromptRendering) int {
		return cmp.Or(cmp.Compare(a.Prompt, b.Prompt), cmp.Compare(a.Screen, b.Screen))
	})
	n := len(out)
	start := n
	if page <= n/perPage {
		start = min(page*perPage, n)
	}
	return out[start:min(start+perPage, n)], n, nil
}
