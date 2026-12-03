package grpcstore

import (
	"context"
	"errors"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	storev1 "github.com/zeroauthy/zeroauthy/proto/store/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type oldIconPlugin struct{ *Server }

func (oldIconPlugin) ConnectionIconsCapabilities(context.Context, *storev1.PingRequest) (*storev1.EventsCapabilitiesResult, error) {
	return nil, status.Error(codes.Unimplemented, "old plugin")
}

type noIconStore struct{ store.Store }

func TestOldPluginReportsUnavailable(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"old", "hidden", "supported"} {
		t.Run(kind, func(t *testing.T) {
			s := memory.New()
			defer s.Close()
			var c *Client
			switch kind {
			case "old":
				c = serveWith(t, oldIconPlugin{NewServer(s)})
			case "hidden":
				c = serve(t, noIconStore{s})
			default:
				c = serve(t, s)
			}
			defer c.Close()
			_, err := store.IconStore(ctx, c)
			if kind == "supported" {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, store.ErrConnectionIconsUnavailable) {
				t.Fatalf("capability %v", err)
			}
		})
	}
}
