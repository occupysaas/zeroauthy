package grpcstore

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
	storev1 "github.com/zeroauthy/zeroauthy/proto/store/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (c *Client) CheckConnectionIconsSupport(ctx context.Context) error {
	switch c.iconCap.v.Load() {
	case 1:
		return nil
	case 2:
		return store.ErrConnectionIconsUnavailable
	}
	result, err := c.rpc.ConnectionIconsCapabilities(ctx, &storev1.PingRequest{})
	if err != nil {
		err = rpcErr("connection_icons.v1 capability", capabilityError(err, store.ErrConnectionIconsUnavailable))
	} else {
		err = errFromPB(result.GetError())
		if err == nil && result.GetVersion() < 1 {
			err = store.ErrConnectionIconsUnavailable
		}
	}
	if errors.Is(err, store.ErrConnectionIconsUnavailable) {
		c.iconCap.v.Store(2)
	} else if err == nil {
		c.iconCap.v.CompareAndSwap(0, 1)
	}
	if c.iconCap.v.Load() == 2 {
		return store.ErrConnectionIconsUnavailable
	}
	return err
}

type iconArgs struct {
	TenantID, ID string
	Before       time.Time
	After        *store.ConnectionIconCursor
	Limit        int
	Row          *store.ConnectionIcon
}
type iconResult struct {
	Row   *store.ConnectionIcon
	Rows  []*store.ConnectionIcon
	Total int
}
type connectionIcons struct{ c *Client }

func (c *Client) ConnectionIcons() store.ConnectionIcons { return connectionIcons{c} }
func (r connectionIcons) call(ctx context.Context, method string, a iconArgs) (iconResult, error) {
	var out iconResult
	if err := r.c.CheckConnectionIconsSupport(ctx); err != nil {
		return out, err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return out, err
	}
	res, err := r.c.rpc.ConnectionIconsCall(ctx, &storev1.CIBACallRequest{TxId: r.c.txID, Method: method, Args: raw})
	if err != nil {
		return out, rpcErr("ConnectionIconsCall", err)
	}
	if err = errFromPB(res.Error); err != nil {
		return out, err
	}
	err = json.Unmarshal(res.Result, &out)
	return out, err
}
func (r connectionIcons) Get(ctx context.Context, tid, id string) (*store.ConnectionIcon, error) {
	v, e := r.call(ctx, "Get", iconArgs{TenantID: tid, ID: id})
	return v.Row, e
}
func (r connectionIcons) Put(ctx context.Context, v *store.ConnectionIcon) error {
	_, e := r.call(ctx, "Put", iconArgs{Row: v})
	return e
}
func (r connectionIcons) Delete(ctx context.Context, tid, id string) error {
	_, e := r.call(ctx, "Delete", iconArgs{TenantID: tid, ID: id})
	return e
}
func (r connectionIcons) Count(ctx context.Context, tid string) (int, error) {
	v, e := r.call(ctx, "Count", iconArgs{TenantID: tid})
	return v.Total, e
}
func (r connectionIcons) ListOlderThan(ctx context.Context, before time.Time, after *store.ConnectionIconCursor, limit int) ([]*store.ConnectionIcon, error) {
	if err := store.ValidateConnectionIconListLimit(limit); err != nil {
		return nil, err
	}
	v, e := r.call(ctx, "ListOlderThan", iconArgs{Before: before, After: after, Limit: limit})
	return v.Rows, e
}
func (s *Server) ConnectionIconsCapabilities(ctx context.Context, _ *storev1.PingRequest) (*storev1.EventsCapabilitiesResult, error) {
	if _, e := store.IconStore(ctx, s.st); e != nil {
		if errors.Is(e, store.ErrConnectionIconsUnavailable) {
			return &storev1.EventsCapabilitiesResult{}, nil
		}
		return nil, status.Error(codes.Unavailable, "connection_icons.v1 backing store probe failed")
	}
	return &storev1.EventsCapabilitiesResult{Version: 1}, nil
}
func (s *Server) ConnectionIconsCall(ctx context.Context, q *storev1.CIBACallRequest) (*storev1.CIBACallResult, error) {
	var a iconArgs
	if json.Unmarshal(q.Args, &a) != nil {
		return nil, status.Error(codes.InvalidArgument, "malformed arguments")
	}
	var out iconResult
	err := s.with(q.TxId, func(st store.Store) error {
		r, e := store.IconStore(ctx, st)
		if e != nil {
			return e
		}
		switch q.Method {
		case "Get":
			out.Row, e = r.Get(ctx, a.TenantID, a.ID)
		case "Put":
			e = r.Put(ctx, a.Row)
		case "Delete":
			e = r.Delete(ctx, a.TenantID, a.ID)
		case "Count":
			out.Total, e = r.Count(ctx, a.TenantID)
		case "ListOlderThan":
			out.Rows, e = r.ListOlderThan(ctx, a.Before, a.After, a.Limit)
		default:
			return status.Error(codes.Unimplemented, "unknown connection icon method")
		}
		return e
	})
	raw, e := json.Marshal(out)
	if e != nil {
		return nil, e
	}
	return &storev1.CIBACallResult{Error: errToPB(err), Result: raw}, nil
}
