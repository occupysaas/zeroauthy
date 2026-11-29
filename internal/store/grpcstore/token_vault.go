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

// Plan 43: store.TokenVaultStore over the TokenVaultCall RPC (method = Go
// method name, JSON arguments and results), available when
// TokenVaultCapabilities answers version 1.

type tvArgs struct {
	TenantID, ID, Hash, Field, ConnectionID string `json:",omitempty"`
	From                                    store.ConnectSessionStatus
	Session                                 *store.ConnectSession
	Account                                 *store.ConnectedAccount
	Filter                                  *store.ConnectedAccountFilter
	Version                                 int64
	Sealed                                  []byte
	Status                                  store.ConnectedAccountStatus
	At                                      time.Time `json:",omitzero"`
}

type tvResult struct {
	Session  *store.ConnectSession     `json:",omitempty"`
	Account  *store.ConnectedAccount   `json:",omitempty"`
	Accounts []*store.ConnectedAccount `json:",omitempty"`
	Count    int
}

// CheckTokenVaultSupport reports whether the plugin implements
// token_vault.v1. A definite answer is cached; transient probe errors are
// retried.
func (c *Client) CheckTokenVaultSupport(ctx context.Context) error {
	switch c.tvCap.v.Load() {
	case 1:
		return nil
	case 2:
		return store.ErrTokenVaultUnavailable
	}
	result, err := c.rpc.TokenVaultCapabilities(ctx, &storev1.PingRequest{})
	if err != nil {
		err = rpcErr("token_vault.v1 capability", capabilityError(err, store.ErrTokenVaultUnavailable))
	} else {
		err = errFromPB(result.GetError())
		if err == nil && result.GetVersion() < 1 {
			err = store.ErrTokenVaultUnavailable
		}
	}
	if errors.Is(err, store.ErrTokenVaultUnavailable) {
		c.tvCap.v.Store(2)
	} else if err == nil {
		c.tvCap.v.CompareAndSwap(0, 1)
	}
	if c.tvCap.v.Load() == 2 {
		return store.ErrTokenVaultUnavailable
	}
	return err
}

func (c *Client) tvCall(ctx context.Context, method string, a tvArgs) (tvResult, error) {
	var out tvResult
	if err := c.CheckTokenVaultSupport(ctx); err != nil {
		return out, err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return out, err
	}
	r, err := c.rpc.TokenVaultCall(ctx, &storev1.CIBACallRequest{TxId: c.txID, Method: method, Args: raw})
	if err != nil {
		return out, rpcErr("TokenVaultCall "+method, err)
	}
	if len(r.GetResult()) > 0 {
		if err := json.Unmarshal(r.GetResult(), &out); err != nil {
			return out, fmt.Errorf("TokenVaultCall %s: decode result: %w", method, err)
		}
	}
	return out, errFromPB(r.GetError())
}

func (c *Client) CreateConnectSession(ctx context.Context, s *store.ConnectSession) error {
	_, err := c.tvCall(ctx, "CreateConnectSession", tvArgs{Session: s})
	return err
}
func (c *Client) GetConnectSession(ctx context.Context, tid, hash string) (*store.ConnectSession, error) {
	r, err := c.tvCall(ctx, "GetConnectSession", tvArgs{TenantID: tid, Hash: hash})
	return r.Session, err
}
func (c *Client) GetConnectSessionBy(ctx context.Context, tid, field, hash string) (*store.ConnectSession, error) {
	r, err := c.tvCall(ctx, "GetConnectSessionBy", tvArgs{TenantID: tid, Field: field, Hash: hash})
	return r.Session, err
}
func (c *Client) AdvanceConnectSession(ctx context.Context, from store.ConnectSessionStatus, next *store.ConnectSession) error {
	_, err := c.tvCall(ctx, "AdvanceConnectSession", tvArgs{From: from, Session: next})
	return err
}
func (c *Client) DeleteExpiredConnectSessions(ctx context.Context, before time.Time) (int, error) {
	r, err := c.tvCall(ctx, "DeleteExpiredConnectSessions", tvArgs{At: before})
	return r.Count, err
}
func (c *Client) SaveConnectedAccount(ctx context.Context, a *store.ConnectedAccount) (*store.ConnectedAccount, error) {
	r, err := c.tvCall(ctx, "SaveConnectedAccount", tvArgs{Account: a})
	return r.Account, err
}
func (c *Client) GetConnectedAccount(ctx context.Context, tid, id string) (*store.ConnectedAccount, error) {
	r, err := c.tvCall(ctx, "GetConnectedAccount", tvArgs{TenantID: tid, ID: id})
	return r.Account, err
}
func (c *Client) ListConnectedAccounts(ctx context.Context, tid string, f store.ConnectedAccountFilter) ([]*store.ConnectedAccount, error) {
	r, err := c.tvCall(ctx, "ListConnectedAccounts", tvArgs{TenantID: tid, Filter: &f})
	return r.Accounts, err
}
func (c *Client) ListConnectedAccountsByConnection(ctx context.Context, tid, connectionID string) ([]*store.ConnectedAccount, error) {
	r, err := c.tvCall(ctx, "ListConnectedAccountsByConnection", tvArgs{TenantID: tid, ConnectionID: connectionID})
	return r.Accounts, err
}
func (c *Client) UpdateConnectedAccountTokens(ctx context.Context, tid, id string, version int64, sealed []byte, st store.ConnectedAccountStatus, at time.Time) (*store.ConnectedAccount, error) {
	r, err := c.tvCall(ctx, "UpdateConnectedAccountTokens", tvArgs{TenantID: tid, ID: id, Version: version, Sealed: sealed, Status: st, At: at})
	return r.Account, err
}
func (c *Client) DeleteConnectedAccount(ctx context.Context, tid, id string) (*store.ConnectedAccount, error) {
	r, err := c.tvCall(ctx, "DeleteConnectedAccount", tvArgs{TenantID: tid, ID: id})
	return r.Account, err
}

// TokenVaultCapabilities answers token_vault.v1 for the backing store.
func (s *Server) TokenVaultCapabilities(ctx context.Context, _ *storev1.PingRequest) (*storev1.EventsCapabilitiesResult, error) {
	if _, err := store.TokenVault(ctx, s.st); err != nil {
		if errors.Is(err, store.ErrTokenVaultUnavailable) {
			return &storev1.EventsCapabilitiesResult{}, nil
		}
		return nil, status.Error(codes.Unavailable, "token_vault.v1 backing store probe failed")
	}
	return &storev1.EventsCapabilitiesResult{Version: 1}, nil
}

// TokenVaultCall serves the store.TokenVaultStore methods.
func (s *Server) TokenVaultCall(ctx context.Context, q *storev1.CIBACallRequest) (*storev1.CIBACallResult, error) {
	var a tvArgs
	if err := json.Unmarshal(q.Args, &a); err != nil {
		return nil, status.Error(codes.InvalidArgument, "TokenVaultCall: malformed arguments")
	}
	var r tvResult
	err := s.with(q.TxId, func(st store.Store) error {
		repo, err := store.TokenVault(ctx, st)
		if err != nil {
			return err
		}
		switch q.Method {
		case "CreateConnectSession":
			if a.Session == nil {
				return store.ErrInvalid
			}
			return repo.CreateConnectSession(ctx, a.Session)
		case "GetConnectSession":
			r.Session, err = repo.GetConnectSession(ctx, a.TenantID, a.Hash)
		case "GetConnectSessionBy":
			r.Session, err = repo.GetConnectSessionBy(ctx, a.TenantID, a.Field, a.Hash)
		case "AdvanceConnectSession":
			if a.Session == nil {
				return store.ErrInvalid
			}
			return repo.AdvanceConnectSession(ctx, a.From, a.Session)
		case "DeleteExpiredConnectSessions":
			r.Count, err = repo.DeleteExpiredConnectSessions(ctx, a.At)
		case "SaveConnectedAccount":
			if a.Account == nil {
				return store.ErrInvalid
			}
			r.Account, err = repo.SaveConnectedAccount(ctx, a.Account)
		case "GetConnectedAccount":
			r.Account, err = repo.GetConnectedAccount(ctx, a.TenantID, a.ID)
		case "ListConnectedAccounts":
			if a.Filter == nil {
				return store.ErrInvalid
			}
			r.Accounts, err = repo.ListConnectedAccounts(ctx, a.TenantID, *a.Filter)
		case "ListConnectedAccountsByConnection":
			r.Accounts, err = repo.ListConnectedAccountsByConnection(ctx, a.TenantID, a.ConnectionID)
		case "UpdateConnectedAccountTokens":
			r.Account, err = repo.UpdateConnectedAccountTokens(ctx, a.TenantID, a.ID, a.Version, a.Sealed, a.Status, a.At)
		case "DeleteConnectedAccount":
			r.Account, err = repo.DeleteConnectedAccount(ctx, a.TenantID, a.ID)
		default:
			return status.Error(codes.Unimplemented, "TokenVaultCall: unknown method")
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
