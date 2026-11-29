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

// Plan 38c: store.NetworkACLStore over the NetworkACLsCall RPC (method = Go
// method name, JSON arguments and results), available when
// NetworkACLsCapabilities answers version 1.

type aclArgs struct {
	TenantID, ID string            `json:",omitempty"`
	ACL          *store.NetworkACL `json:",omitempty"`
}

type aclResult struct {
	ACL      *store.NetworkACL   `json:",omitempty"`
	ACLs     []*store.NetworkACL `json:",omitempty"`
	Revision int64
}

// CheckNetworkACLsSupport reports whether the plugin implements
// network_acls.v1. A definite answer is cached; transient probe errors are
// retried.
func (c *Client) CheckNetworkACLsSupport(ctx context.Context) error {
	switch c.aclCap.v.Load() {
	case 1:
		return nil
	case 2:
		return store.ErrNetworkACLsUnavailable
	}
	result, err := c.rpc.NetworkACLsCapabilities(ctx, &storev1.PingRequest{})
	if err != nil {
		err = rpcErr("network_acls.v1 capability", capabilityError(err, store.ErrNetworkACLsUnavailable))
	} else {
		err = errFromPB(result.GetError())
		if err == nil && result.GetVersion() < 1 {
			err = store.ErrNetworkACLsUnavailable
		}
	}
	if errors.Is(err, store.ErrNetworkACLsUnavailable) {
		c.aclCap.v.Store(2)
	} else if err == nil {
		c.aclCap.v.CompareAndSwap(0, 1)
	}
	if c.aclCap.v.Load() == 2 {
		return store.ErrNetworkACLsUnavailable
	}
	return err
}

func (c *Client) aclCall(ctx context.Context, method string, a aclArgs) (aclResult, error) {
	var out aclResult
	if err := c.CheckNetworkACLsSupport(ctx); err != nil {
		return out, err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return out, err
	}
	r, err := c.rpc.NetworkACLsCall(ctx, &storev1.CIBACallRequest{TxId: c.txID, Method: method, Args: raw})
	if err != nil {
		return out, rpcErr("NetworkACLsCall "+method, err)
	}
	if len(r.GetResult()) > 0 {
		if err := json.Unmarshal(r.GetResult(), &out); err != nil {
			return out, fmt.Errorf("NetworkACLsCall %s: decode result: %w", method, err)
		}
	}
	return out, errFromPB(r.GetError())
}

func (c *Client) CreateNetworkACL(ctx context.Context, a *store.NetworkACL) error {
	_, err := c.aclCall(ctx, "CreateNetworkACL", aclArgs{ACL: a})
	return err
}
func (c *Client) GetNetworkACL(ctx context.Context, tid, id string) (*store.NetworkACL, error) {
	r, err := c.aclCall(ctx, "GetNetworkACL", aclArgs{TenantID: tid, ID: id})
	return r.ACL, err
}
func (c *Client) ListNetworkACLs(ctx context.Context, tid string) ([]*store.NetworkACL, error) {
	r, err := c.aclCall(ctx, "ListNetworkACLs", aclArgs{TenantID: tid})
	if err == nil && r.ACLs == nil {
		r.ACLs = []*store.NetworkACL{}
	}
	return r.ACLs, err
}
func (c *Client) UpdateNetworkACL(ctx context.Context, a *store.NetworkACL) error {
	_, err := c.aclCall(ctx, "UpdateNetworkACL", aclArgs{ACL: a})
	return err
}
func (c *Client) DeleteNetworkACL(ctx context.Context, tid, id string) error {
	_, err := c.aclCall(ctx, "DeleteNetworkACL", aclArgs{TenantID: tid, ID: id})
	return err
}
func (c *Client) NetworkACLRevision(ctx context.Context, tid string) (int64, error) {
	r, err := c.aclCall(ctx, "NetworkACLRevision", aclArgs{TenantID: tid})
	return r.Revision, err
}

// NetworkACLsCapabilities answers network_acls.v1 for the backing store.
func (s *Server) NetworkACLsCapabilities(ctx context.Context, _ *storev1.PingRequest) (*storev1.EventsCapabilitiesResult, error) {
	if _, err := store.NetworkACLs(ctx, s.st); err != nil {
		if errors.Is(err, store.ErrNetworkACLsUnavailable) {
			return &storev1.EventsCapabilitiesResult{}, nil
		}
		return nil, status.Error(codes.Unavailable, "network_acls.v1 backing store probe failed")
	}
	return &storev1.EventsCapabilitiesResult{Version: 1}, nil
}

// NetworkACLsCall serves the store.NetworkACLStore methods.
func (s *Server) NetworkACLsCall(ctx context.Context, q *storev1.CIBACallRequest) (*storev1.CIBACallResult, error) {
	var a aclArgs
	if err := json.Unmarshal(q.Args, &a); err != nil {
		return nil, status.Error(codes.InvalidArgument, "NetworkACLsCall: malformed arguments")
	}
	var r aclResult
	err := s.with(q.TxId, func(st store.Store) error {
		repo, err := store.NetworkACLs(ctx, st)
		if err != nil {
			return err
		}
		switch q.Method {
		case "CreateNetworkACL":
			if a.ACL == nil {
				return store.ErrInvalid
			}
			return repo.CreateNetworkACL(ctx, a.ACL)
		case "GetNetworkACL":
			r.ACL, err = repo.GetNetworkACL(ctx, a.TenantID, a.ID)
		case "ListNetworkACLs":
			r.ACLs, err = repo.ListNetworkACLs(ctx, a.TenantID)
		case "UpdateNetworkACL":
			if a.ACL == nil {
				return store.ErrInvalid
			}
			return repo.UpdateNetworkACL(ctx, a.ACL)
		case "DeleteNetworkACL":
			return repo.DeleteNetworkACL(ctx, a.TenantID, a.ID)
		case "NetworkACLRevision":
			r.Revision, err = repo.NetworkACLRevision(ctx, a.TenantID)
		default:
			return status.Error(codes.Unimplemented, "NetworkACLsCall: unknown method")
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
