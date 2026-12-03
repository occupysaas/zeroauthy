package storeplugin

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	"github.com/zeroauthy/zeroauthy/pkg/store"
)

type noIcons struct{ store.Store }

func TestOpenedConnectionIcons(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	defer s.Close()
	wrapped := &opened{Store: s}
	repo, err := store.IconStore(ctx, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	icon := &store.ConnectionIcon{TenantID: "tenant", ID: strings.Repeat("a", 64), ContentType: "image/png", Data: []byte("image"), CreatedAt: time.Unix(1, 0).UTC()}
	if err := store.ValidateConnectionIcon(icon); err != nil {
		t.Fatal(err)
	}
	if err := repo.Put(ctx, icon); err != nil {
		t.Fatal(err)
	}
	if got, err := repo.Get(ctx, icon.TenantID, icon.ID); err != nil || string(got.Data) != "image" {
		t.Fatalf("get: %v %v", got, err)
	}
	if n, err := repo.Count(ctx, icon.TenantID); err != nil || n != 1 {
		t.Fatalf("count: %d %v", n, err)
	}
	if rows, err := repo.ListOlderThan(ctx, time.Unix(2, 0), nil, 1); err != nil || len(rows) != 1 || len(rows[0].Data) != 0 {
		t.Fatalf("list: %v %v", rows, err)
	}
	if err := repo.Delete(ctx, icon.TenantID, icon.ID); err != nil {
		t.Fatal(err)
	}
	hidden := &opened{Store: noIcons{s}}
	if _, err := store.IconStore(ctx, hidden); !errors.Is(err, store.ErrConnectionIconsUnavailable) {
		t.Fatalf("hidden capability: %v", err)
	}
}
