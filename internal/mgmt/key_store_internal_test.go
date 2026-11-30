package mgmt

import (
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

// A transaction-bound copy from withKeyStore shares the handlers' runtime
// state: the Try budget (LR45c-1) and the per-tenant SSE connection count
// cannot be reset by taking a copy before first use.
func TestWithKeyStoreSharesRuntimeState(t *testing.T) {
	h := &Handlers{}
	h.EventsConfig.MaxConnections = 1
	copy := h.withKeyStore(memory.New())
	alice := Caller{Kind: Operator, UserID: "auth0|alice"}
	for i := range tryLimit {
		if !copy.tryAllowed("t1", alice) {
			t.Fatalf("copy run %d refused", i+1)
		}
	}
	if h.tryAllowed("t1", alice) {
		t.Fatal("the original handlers did not see the copy's Try runs")
	}
	if !copy.acquireSSE("t1") {
		t.Fatal("first SSE connection refused")
	}
	if h.acquireSSE("t1") {
		t.Fatal("the original handlers did not see the copy's SSE connection")
	}
}
