package grpcstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
	storev1 "github.com/zeroauthy/zeroauthy/proto/store/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type oldPhoneBackoffClient struct{ storev1.StoreServiceClient }

func (oldPhoneBackoffClient) PhoneReserveBackoff(context.Context, *storev1.PhoneCodeKeyRequest, ...grpc.CallOption) (*storev1.ProtectionResult, error) {
	return nil, status.Error(codes.Unimplemented, "old plugin")
}
func TestOldPluginPhoneBackoffFailsClosed(t *testing.T) {
	c := &Client{rpc: oldPhoneBackoffClient{}}
	a, err := c.Phone().ReservePhoneBackoff(context.Background(), "t", "u", time.Now())
	if a.Allowed || !errors.Is(err, store.ErrPhoneUnavailable) {
		t.Fatalf("admission=%+v err=%v", a, err)
	}
}
