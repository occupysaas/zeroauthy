package events_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/events"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

// The server runs on the events decorator, so connection icons must pass
// through it, outside and inside a transaction; otherwise every upload
// answers 501 connection_icons_unavailable.
func TestDecoratorForwardsConnectionIcons(t *testing.T) {
	ctx := context.Background()
	s := events.Wrap(memory.New(), events.Config{})
	icon := &store.ConnectionIcon{TenantID: "ten_icons", ID: strings.Repeat("a", 64), ContentType: "image/png", Data: []byte{0x89, 'P', 'N', 'G'}, CreatedAt: time.Unix(1700000000, 0).UTC()}
	icons, err := store.IconStore(ctx, s)
	if err != nil {
		t.Fatalf("IconStore through the decorator: %v", err)
	}
	if err := icons.Put(ctx, icon); err != nil {
		t.Fatal(err)
	}
	if got, err := icons.Get(ctx, icon.TenantID, icon.ID); err != nil || string(got.Data) != string(icon.Data) {
		t.Fatalf("Get = %v, %v", got, err)
	}
	err = s.WithTx(ctx, func(tx store.Store) error {
		in, err := store.IconStore(ctx, tx)
		if err != nil {
			return err
		}
		n, err := in.Count(ctx, icon.TenantID)
		if err == nil && n != 1 {
			t.Errorf("Count in tx = %d, want 1", n)
		}
		return err
	})
	if err != nil {
		t.Fatalf("IconStore inside a decorated transaction: %v", err)
	}
}
