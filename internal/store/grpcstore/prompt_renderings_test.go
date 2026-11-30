package grpcstore

import (
	"context"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	storev1 "github.com/zeroauthy/zeroauthy/proto/store/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"testing"
)

type oldRenderingPlugin struct{ *Server }

func (oldRenderingPlugin) PromptRenderingsCapabilities(context.Context, *storev1.PingRequest) (*storev1.EventsCapabilitiesResult, error) {
	return nil, status.Error(codes.Unimplemented, "old plugin")
}

type noRenderingStore struct{ store.Store }

func TestPromptRenderingCapability(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"old", "hidden", "supported"} {
		t.Run(kind, func(t *testing.T) {
			s := memory.New()
			defer s.Close()
			var c *Client
			switch kind {
			case "old":
				c = serveWith(t, oldRenderingPlugin{NewServer(s)})
			case "hidden":
				c = serve(t, noRenderingStore{s})
			default:
				c = serve(t, s)
			}
			defer c.Close()
			_, err := store.RenderingStore(ctx, c)
			if kind == "supported" {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, store.ErrPromptRenderingsUnavailable) {
				t.Fatalf("capability %v", err)
			}
		})
	}
}
