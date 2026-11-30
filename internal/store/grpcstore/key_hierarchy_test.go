package grpcstore

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	storev1 "github.com/zeroauthy/zeroauthy/proto/store/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"testing"
)

type oldHierarchyPlugin struct{ *Server }

func (oldHierarchyPlugin) KeyHierarchyCapabilities(context.Context, *storev1.PingRequest) (*storev1.EventsCapabilitiesResult, error) {
	return nil, status.Error(codes.Unimplemented, "old plugin")
}
func TestKeyHierarchyCapabilityFallback(t *testing.T) {
	c := serveWith(t, oldHierarchyPlugin{NewServer(memory.New())})
	defer c.Close()
	ctx := context.Background()
	if _, err := store.KeyHierarchy(ctx, c); !errors.Is(err, store.ErrKeyHierarchyUnavailable) {
		t.Fatal(err)
	}
	root := make([]byte, 32)
	rand.Read(root)
	w, err := keys.NewTenantWrapper(ctx, c, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := keys.SealClientSecret(w, "t", "c", "secret")
	if err != nil {
		t.Fatal(err)
	}
	var e struct {
		Version int `json:"v"`
	}
	json.Unmarshal(blob, &e)
	if e.Version != 1 {
		t.Fatalf("legacy plugin got envelope v%d", e.Version)
	}
	if p, err := keys.OpenClientSecret(w, "t", "c", blob); err != nil || p != "secret" {
		t.Fatal("legacy open failed")
	}
}
