package grpcstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
	storev1 "github.com/zeroauthy/zeroauthy/proto/store/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

type droppingRetryRPC struct{ storev1.StoreServiceClient }

func (droppingRetryRPC) TLSAssetsPut(_ context.Context, q *storev1.TLSAssetRequest, _ ...grpc.CallOption) (*storev1.TLSAssetResult, error) {
	// An older plugin decodes only the pre-retry TLS fields and echoes them.
	row := proto.Clone(q.Value).(*storev1.TLSAsset)
	row.PublicData.RetryAttempts = 0
	row.PublicData.RetryNext = nil
	row.PublicData.RetryErrorClass = ""
	row.Revision = q.ExpectedRevision + 1
	return &storev1.TLSAssetResult{Value: row}, nil
}
func TestCertificateRetryOldPluginFailsClosed(t *testing.T) {
	c := &Client{rpc: droppingRetryRPC{}}
	row := &store.TLSAsset{Key: "retry/hosted/deployment/example.test", Kind: store.TLSAssetRetry, PublicData: store.TLSPublicData{Version: 1, RetryAttempts: 1, RetryNext: time.Now().Add(time.Minute), RetryErrorClass: "interrupted"}}
	if err := c.TLSAssets().Put(context.Background(), row, 0); !errors.Is(err, store.ErrTLSAssetRepositoryUnavailable) {
		t.Fatalf("plugin silently dropped schedule: %v", err)
	}
}
