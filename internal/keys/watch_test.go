package keys

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

// An unbound wrapper used inside a transaction waits for that transaction
// (the memory store and SQLite serialize them). The watchdog names the call
// site in the log instead of leaving a silent hang (Plan 45a review).
func TestWatchLogsBlockedUnboundLookup(t *testing.T) {
	buf := &lockedBuffer{}
	old, oldAfter := slog.Default(), blockedAfter
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	blockedAfter = 50 * time.Millisecond
	t.Cleanup(func() { slog.SetDefault(old); blockedAfter = oldAfter })

	st := memory.New()
	if err := st.Tenants().Create(context.Background(), &store.Tenant{ID: "t1", Name: "t1"}); err != nil {
		t.Fatal(err)
	}
	w, err := NewTenantWrapper(context.Background(), st, make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	sealed := make(chan error, 1)
	err = st.WithTx(context.Background(), func(tx store.Store) error {
		go func() { _, e := sealTenant(w, "t1", []byte("x"), []byte("aad")); sealed <- e }() // unbound: waits for this tx
		time.Sleep(300 * time.Millisecond)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if e := <-sealed; e != nil {
		t.Fatalf("seal after the transaction: %v", e)
	}
	if !strings.Contains(buf.String(), "key hierarchy lookup is blocked") || !strings.Contains(buf.String(), "TestWatchLogsBlockedUnboundLookup") {
		t.Fatalf("log = %s", buf.String())
	}
	buf.Reset()
	if err := st.WithTx(context.Background(), func(tx store.Store) error {
		_, e := sealTenant(ForStore(w, tx), "t1", []byte("x"), []byte("aad"))
		return e
	}); err != nil || buf.Len() != 0 {
		t.Fatalf("bound seal: %v, log %s", err, buf.String())
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }
func (l *lockedBuffer) Len() int       { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Len() }
func (l *lockedBuffer) Reset()         { l.mu.Lock(); defer l.mu.Unlock(); l.b.Reset() }
