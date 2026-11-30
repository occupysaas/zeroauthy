package adhub

import (
	"testing"
	"time"
)

// A connector told it is authenticated is already routable: the hub attaches
// the socket before sending evAuthenticated, so a call made at once never
// gets ErrUnavailable (TestHubMultiplexer failed this way on loaded CI).
func TestAuthenticatedMeansAttached(t *testing.T) {
	// Widen the gap between the authenticated frame and anything after it.
	pause := func() { time.Sleep(50 * time.Millisecond) }
	afterAuthenticatedSend.Store(&pause)
	t.Cleanup(func() { afterAuthenticatedSend.Store(nil) })
	e := newEnv(t)
	h := newHub(e)
	srv := hubServer(t, e, h, e.ta)
	k := newConnectorKey(t, 2048)
	key := register(t, e, k)
	for i := range 3 {
		c := connect(t, e, srv, k, key, func(string, map[string]any) any { return nil })
		if !h.Connected("ten_a", e.conn.ID) {
			t.Fatalf("attempt %d: authenticated but not attached", i)
		}
		_ = c.ws.Close()
	}
}
