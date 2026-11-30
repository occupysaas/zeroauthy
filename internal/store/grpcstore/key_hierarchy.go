package grpcstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/zeroauthy/zeroauthy/internal/store"
	storev1 "github.com/zeroauthy/zeroauthy/proto/store/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Plan 45a: store.KeyHierarchyStore over the KeyHierarchyCall RPC (method = Go
// method name, JSON arguments and results), available when
// KeyHierarchyCapabilities answers version 1.

type hierarchyArgs struct {
	TenantID, ID, From string
	Key                *store.HierarchyKey
	Revision           int64
	Take               int
	Record             store.SealedRecord
	Data               []byte
}
type hierarchyResult struct {
	Key     *store.HierarchyKey
	Keys    []*store.HierarchyKey
	Records []store.SealedRecord
	Next    string
	Tenants []string
}

func (c *Client) CheckKeyHierarchySupport(ctx context.Context) error {
	switch c.hierarchyCap.v.Load() {
	case 1:
		return nil
	case 2:
		return store.ErrKeyHierarchyUnavailable
	}
	result, err := c.rpc.KeyHierarchyCapabilities(ctx, &storev1.PingRequest{})
	if err != nil {
		err = rpcErr("key_hierarchy.v1 capability", capabilityError(err, store.ErrKeyHierarchyUnavailable))
	} else {
		err = errFromPB(result.GetError())
		if err == nil && result.GetVersion() < 1 {
			err = store.ErrKeyHierarchyUnavailable
		}
	}
	if errors.Is(err, store.ErrKeyHierarchyUnavailable) {
		c.hierarchyCap.v.Store(2)
	} else if err == nil {
		c.hierarchyCap.v.CompareAndSwap(0, 1)
	}
	if c.hierarchyCap.v.Load() == 2 {
		return store.ErrKeyHierarchyUnavailable
	}
	return err
}

func (c *Client) hierarchyCall(ctx context.Context, method string, a hierarchyArgs) (hierarchyResult, error) {
	var out hierarchyResult
	if err := c.CheckKeyHierarchySupport(ctx); err != nil {
		return out, err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return out, err
	}
	r, err := c.rpc.KeyHierarchyCall(ctx, &storev1.CIBACallRequest{TxId: c.txID, Method: method, Args: raw})
	if err != nil {
		return out, rpcErr("KeyHierarchyCall "+method, err)
	}
	if len(r.GetResult()) > 0 {
		if err := json.Unmarshal(r.GetResult(), &out); err != nil {
			return out, fmt.Errorf("KeyHierarchyCall %s: decode result: %w", method, err)
		}
	}
	return out, errFromPB(r.GetError())
}

func (c *Client) CreateHierarchyKey(ctx context.Context, k *store.HierarchyKey) error {
	r, err := c.hierarchyCall(ctx, "CreateHierarchyKey", hierarchyArgs{Key: k})
	_ = r
	return err
}
func (c *Client) GetHierarchyKey(ctx context.Context, t, id string) (*store.HierarchyKey, error) {
	r, err := c.hierarchyCall(ctx, "GetHierarchyKey", hierarchyArgs{TenantID: t, ID: id})
	_ = r
	return r.Key, err
}
func (c *Client) ListHierarchyKeys(ctx context.Context, t string) ([]*store.HierarchyKey, error) {
	r, err := c.hierarchyCall(ctx, "ListHierarchyKeys", hierarchyArgs{TenantID: t})
	_ = r
	return r.Keys, err
}
func (c *Client) CompareAndSwapHierarchyKey(ctx context.Context, k *store.HierarchyKey, rev int64) error {
	r, err := c.hierarchyCall(ctx, "CompareAndSwapHierarchyKey", hierarchyArgs{Key: k, Revision: rev})
	_ = r
	return err
}
func (s *Server) KeyHierarchyCapabilities(ctx context.Context, _ *storev1.PingRequest) (*storev1.EventsCapabilitiesResult, error) {
	if _, err := store.KeyHierarchy(ctx, s.st); err != nil {
		if errors.Is(err, store.ErrKeyHierarchyUnavailable) {
			return &storev1.EventsCapabilitiesResult{}, nil
		}
		return nil, status.Error(codes.Unavailable, "key_hierarchy.v1 backing store probe failed")
	}
	return &storev1.EventsCapabilitiesResult{Version: 1}, nil
}

func (s *Server) KeyHierarchyCall(ctx context.Context, q *storev1.CIBACallRequest) (*storev1.CIBACallResult, error) {
	var a hierarchyArgs
	if err := json.Unmarshal(q.Args, &a); err != nil {
		return nil, status.Error(codes.InvalidArgument, "malformed hierarchy arguments")
	}
	var r hierarchyResult
	err := s.with(q.TxId, func(st store.Store) error {
		repo, err := store.KeyHierarchy(ctx, st)
		if err != nil {
			return err
		}
		switch q.Method {
		case "PendingKeyTenants":
			m, ok := st.(store.KeyHierarchyMaintenance)
			if !ok {
				return store.ErrKeyHierarchyUnavailable
			}
			r.Tenants, err = m.PendingKeyTenants(ctx)
		case "ListHierarchyKeysPage":
			p, ok := st.(store.KeyHierarchyPager)
			if !ok {
				return store.ErrKeyHierarchyUnavailable
			}
			r.Keys, r.Next, err = p.ListHierarchyKeysPage(ctx, a.From, a.Take)
		case "ListSealedRecords":
			rr, ok := st.(store.SealedRecordStore)
			if !ok {
				return store.ErrKeyHierarchyUnavailable
			}
			r.Records, r.Next, err = rr.ListSealedRecords(ctx, a.TenantID, a.From, a.Take)
		case "CompareAndSwapSealedRecord":
			rr, ok := st.(store.SealedRecordStore)
			if !ok {
				return store.ErrKeyHierarchyUnavailable
			}
			return rr.CompareAndSwapSealedRecord(ctx, a.Record, a.Data)

		case "CreateHierarchyKey":
			if a.Key == nil {
				return store.ErrInvalid
			}
			return repo.CreateHierarchyKey(ctx, a.Key)
		case "GetHierarchyKey":
			r.Key, err = repo.GetHierarchyKey(ctx, a.TenantID, a.ID)
		case "ListHierarchyKeys":
			r.Keys, err = repo.ListHierarchyKeys(ctx, a.TenantID)
		case "CompareAndSwapHierarchyKey":
			if a.Key == nil {
				return store.ErrInvalid
			}
			return repo.CompareAndSwapHierarchyKey(ctx, a.Key, a.Revision)
		default:
			return store.ErrInvalid
		}
		return err
	})
	raw, e := json.Marshal(r)
	if e != nil {
		return nil, e
	}
	return &storev1.CIBACallResult{Result: raw, Error: errToPB(err)}, nil
}

func (c *Client) ListSealedRecords(ctx context.Context, t, from string, take int) ([]store.SealedRecord, string, error) {
	r, err := c.hierarchyCall(ctx, "ListSealedRecords", hierarchyArgs{TenantID: t, From: from, Take: take})
	return r.Records, r.Next, err
}
func (c *Client) CompareAndSwapSealedRecord(ctx context.Context, old store.SealedRecord, data []byte) error {
	_, err := c.hierarchyCall(ctx, "CompareAndSwapSealedRecord", hierarchyArgs{Record: old, Data: data})
	return err
}

func (c *Client) ListHierarchyKeysPage(ctx context.Context, from string, take int) ([]*store.HierarchyKey, string, error) {
	r, err := c.hierarchyCall(ctx, "ListHierarchyKeysPage", hierarchyArgs{From: from, Take: take})
	return r.Keys, r.Next, err
}

func (c *Client) PendingKeyTenants(ctx context.Context) ([]string, error) {
	r, err := c.hierarchyCall(ctx, "PendingKeyTenants", hierarchyArgs{})
	return r.Tenants, err
}
