package grpcstore

import (
	"context"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/store"
	storev1 "github.com/zeroauthy/zeroauthy/proto/store/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"testing"
)

type legacyKnownDeviceRPC struct{ storev1.StoreServiceClient }

func (legacyKnownDeviceRPC) MFAClearKnownDevices(context.Context, *storev1.CIBACallRequest, ...grpc.CallOption) (*storev1.CIBACallResult, error) {
	return nil, status.Error(codes.Unimplemented, "older plugin")
}
func TestRiskClearUnsupportedPreservesMFACapability(t *testing.T) {
	c := inProcess(t)
	defer c.Close()
	ctx := t.Context()
	if err := c.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "t"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.MFA().GetGuardian(ctx, "t"); err != nil {
		t.Fatal(err)
	}
	c.rpc = legacyKnownDeviceRPC{c.rpc}
	if err := c.MFA().ClearKnownDevices(ctx, "t", "u", "db"); !errors.Is(err, store.ErrMFAUnavailable) {
		t.Fatal(err)
	}
	if _, err := c.MFA().GetGuardian(ctx, "t"); err != nil {
		t.Fatalf("optional clear poisoned MFA policy reads: %v", err)
	}
}
