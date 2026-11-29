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

// Plan 38c: store.DeviceCredentialStore over the DeviceCredentialsCall RPC (method = Go
// method name, JSON arguments and results), available when
// DeviceCredentialsCapabilities answers version 1.

type deviceCredentialArgs struct {
	TenantID, ID string                  `json:",omitempty"`
	Credential   *store.DeviceCredential `json:",omitempty"`
}

type deviceCredentialResult struct {
	Credential  *store.DeviceCredential   `json:",omitempty"`
	Credentials []*store.DeviceCredential `json:",omitempty"`
}

// CheckDeviceCredentialsSupport reports whether the plugin implements
// device_credentials.v1. A definite answer is cached; transient probe errors are
// retried.
func (c *Client) CheckDeviceCredentialsSupport(ctx context.Context) error {
	switch c.deviceCredentialCap.v.Load() {
	case 1:
		return nil
	case 2:
		return store.ErrDeviceCredentialsUnavailable
	}
	result, err := c.rpc.DeviceCredentialsCapabilities(ctx, &storev1.PingRequest{})
	if err != nil {
		err = rpcErr("device_credentials.v1 capability", capabilityError(err, store.ErrDeviceCredentialsUnavailable))
	} else {
		err = errFromPB(result.GetError())
		if err == nil && result.GetVersion() < 1 {
			err = store.ErrDeviceCredentialsUnavailable
		}
	}
	if errors.Is(err, store.ErrDeviceCredentialsUnavailable) {
		c.deviceCredentialCap.v.Store(2)
	} else if err == nil {
		c.deviceCredentialCap.v.CompareAndSwap(0, 1)
	}
	if c.deviceCredentialCap.v.Load() == 2 {
		return store.ErrDeviceCredentialsUnavailable
	}
	return err
}

func (c *Client) deviceCredentialCall(ctx context.Context, method string, a deviceCredentialArgs) (deviceCredentialResult, error) {
	var out deviceCredentialResult
	if err := c.CheckDeviceCredentialsSupport(ctx); err != nil {
		return out, err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return out, err
	}
	r, err := c.rpc.DeviceCredentialsCall(ctx, &storev1.CIBACallRequest{TxId: c.txID, Method: method, Args: raw})
	if err != nil {
		return out, rpcErr("DeviceCredentialsCall "+method, err)
	}
	if len(r.GetResult()) > 0 {
		if err := json.Unmarshal(r.GetResult(), &out); err != nil {
			return out, fmt.Errorf("DeviceCredentialsCall %s: decode result: %w", method, err)
		}
	}
	return out, errFromPB(r.GetError())
}

func (c *Client) CreateDeviceCredential(ctx context.Context, a *store.DeviceCredential) error {
	_, err := c.deviceCredentialCall(ctx, "CreateDeviceCredential", deviceCredentialArgs{Credential: a})
	return err
}
func (c *Client) GetDeviceCredential(ctx context.Context, tid, id string) (*store.DeviceCredential, error) {
	r, err := c.deviceCredentialCall(ctx, "GetDeviceCredential", deviceCredentialArgs{TenantID: tid, ID: id})
	return r.Credential, err
}
func (c *Client) ListDeviceCredentials(ctx context.Context, tid string) ([]*store.DeviceCredential, error) {
	r, err := c.deviceCredentialCall(ctx, "ListDeviceCredentials", deviceCredentialArgs{TenantID: tid})
	if err == nil && r.Credentials == nil {
		r.Credentials = []*store.DeviceCredential{}
	}
	return r.Credentials, err
}
func (c *Client) DeleteDeviceCredential(ctx context.Context, tid, id string) error {
	_, err := c.deviceCredentialCall(ctx, "DeleteDeviceCredential", deviceCredentialArgs{TenantID: tid, ID: id})
	return err
}

// DeviceCredentialsCapabilities answers device_credentials.v1 for the backing store.
func (s *Server) DeviceCredentialsCapabilities(ctx context.Context, _ *storev1.PingRequest) (*storev1.EventsCapabilitiesResult, error) {
	if _, err := store.DeviceCredentials(ctx, s.st); err != nil {
		if errors.Is(err, store.ErrDeviceCredentialsUnavailable) {
			return &storev1.EventsCapabilitiesResult{}, nil
		}
		return nil, status.Error(codes.Unavailable, "device_credentials.v1 backing store probe failed")
	}
	return &storev1.EventsCapabilitiesResult{Version: 1}, nil
}

// DeviceCredentialsCall serves the store.DeviceCredentialStore methods.
func (s *Server) DeviceCredentialsCall(ctx context.Context, q *storev1.CIBACallRequest) (*storev1.CIBACallResult, error) {
	var a deviceCredentialArgs
	if err := json.Unmarshal(q.Args, &a); err != nil {
		return nil, status.Error(codes.InvalidArgument, "DeviceCredentialsCall: malformed arguments")
	}
	var r deviceCredentialResult
	err := s.with(q.TxId, func(st store.Store) error {
		repo, err := store.DeviceCredentials(ctx, st)
		if err != nil {
			return err
		}
		switch q.Method {
		case "CreateDeviceCredential":
			if a.Credential == nil {
				return store.ErrInvalid
			}
			return repo.CreateDeviceCredential(ctx, a.Credential)
		case "GetDeviceCredential":
			r.Credential, err = repo.GetDeviceCredential(ctx, a.TenantID, a.ID)
		case "ListDeviceCredentials":
			r.Credentials, err = repo.ListDeviceCredentials(ctx, a.TenantID)
		case "DeleteDeviceCredential":
			return repo.DeleteDeviceCredential(ctx, a.TenantID, a.ID)
		default:
			return status.Error(codes.Unimplemented, "DeviceCredentialsCall: unknown method")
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
