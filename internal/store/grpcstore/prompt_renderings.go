package grpcstore

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/store"
	storev1 "github.com/zeroauthy/zeroauthy/proto/store/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (c *Client) CheckPromptRenderingsSupport(ctx context.Context) error {
	switch c.renderingCap.v.Load() {
	case 1:
		return nil
	case 2:
		return store.ErrPromptRenderingsUnavailable
	}
	result, err := c.rpc.PromptRenderingsCapabilities(ctx, &storev1.PingRequest{})
	if err != nil {
		err = rpcErr("prompt_rendering.v1 capability", capabilityError(err, store.ErrPromptRenderingsUnavailable))
	} else {
		err = errFromPB(result.GetError())
		if err == nil && result.GetVersion() < 1 {
			err = store.ErrPromptRenderingsUnavailable
		}
	}
	if errors.Is(err, store.ErrPromptRenderingsUnavailable) {
		c.renderingCap.v.Store(2)
	} else if err == nil {
		c.renderingCap.v.CompareAndSwap(0, 1)
	}
	if c.renderingCap.v.Load() == 2 {
		return store.ErrPromptRenderingsUnavailable
	}
	return err
}

type renderingArgs struct {
	TenantID, Prompt, Screen string
	Filter                   store.RenderingFilter
	Page, PerPage            int
	Rows                     []*store.PromptRendering
}
type renderingResult struct {
	Row   *store.PromptRendering
	Rows  []*store.PromptRendering
	Total int
}
type promptRenderings struct{ c *Client }

func (c *Client) PromptRenderings() store.PromptRenderings { return promptRenderings{c} }
func (r promptRenderings) call(ctx context.Context, method string, a renderingArgs) (renderingResult, error) {
	var out renderingResult
	if err := r.c.CheckPromptRenderingsSupport(ctx); err != nil {
		return out, err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return out, err
	}
	res, err := r.c.rpc.PromptRenderingsCall(ctx, &storev1.CIBACallRequest{TxId: r.c.txID, Method: method, Args: raw})
	if err != nil {
		return out, rpcErr("PromptRenderingsCall", err)
	}
	if err = errFromPB(res.Error); err != nil {
		return out, err
	}
	err = json.Unmarshal(res.Result, &out)
	return out, err
}
func (r promptRenderings) Get(ctx context.Context, tid, prompt, screen string) (*store.PromptRendering, error) {
	v, e := r.call(ctx, "Get", renderingArgs{TenantID: tid, Prompt: prompt, Screen: screen})
	return v.Row, e
}
func (r promptRenderings) List(ctx context.Context, tid string, f store.RenderingFilter, page, perPage int) ([]*store.PromptRendering, int, error) {
	v, e := r.call(ctx, "List", renderingArgs{TenantID: tid, Filter: f, Page: page, PerPage: perPage})
	return v.Rows, v.Total, e
}
func (r promptRenderings) Put(ctx context.Context, v *store.PromptRendering) error {
	return r.PutMany(ctx, []*store.PromptRendering{v})
}
func (r promptRenderings) PutMany(ctx context.Context, vs []*store.PromptRendering) error {
	_, e := r.call(ctx, "PutMany", renderingArgs{Rows: vs})
	return e
}
func (s *Server) PromptRenderingsCapabilities(ctx context.Context, _ *storev1.PingRequest) (*storev1.EventsCapabilitiesResult, error) {
	if _, e := store.RenderingStore(ctx, s.st); e != nil {
		if errors.Is(e, store.ErrPromptRenderingsUnavailable) {
			return &storev1.EventsCapabilitiesResult{}, nil
		}
		return nil, status.Error(codes.Unavailable, "prompt_rendering.v1 backing store probe failed")
	}
	return &storev1.EventsCapabilitiesResult{Version: 1}, nil
}
func (s *Server) PromptRenderingsCall(ctx context.Context, q *storev1.CIBACallRequest) (*storev1.CIBACallResult, error) {
	var a renderingArgs
	if json.Unmarshal(q.Args, &a) != nil {
		return nil, status.Error(codes.InvalidArgument, "malformed arguments")
	}
	var out renderingResult
	err := s.with(q.TxId, func(st store.Store) error {
		r, e := store.RenderingStore(ctx, st)
		if e != nil {
			return e
		}
		switch q.Method {
		case "Get":
			out.Row, e = r.Get(ctx, a.TenantID, a.Prompt, a.Screen)
		case "List":
			out.Rows, out.Total, e = r.List(ctx, a.TenantID, a.Filter, a.Page, a.PerPage)
		case "PutMany":
			e = r.PutMany(ctx, a.Rows)
		default:
			return status.Error(codes.Unimplemented, "unknown rendering method")
		}
		return e
	})
	raw, e := json.Marshal(out)
	if e != nil {
		return nil, e
	}
	return &storev1.CIBACallResult{Error: errToPB(err), Result: raw}, nil
}
