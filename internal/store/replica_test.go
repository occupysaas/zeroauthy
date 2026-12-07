package store

import (
	"context"
	"testing"
)

type childKey struct{}

func TestReplicaReadsFlag(t *testing.T) {
	ctx := context.Background()
	if ReplicaReadsAllowed(ctx) {
		t.Fatal("background ctx allows replica reads")
	}
	on := WithReplicaReads(ctx)
	if !ReplicaReadsAllowed(on) {
		t.Fatal("flag not set")
	}
	if !ReplicaReadsAllowed(context.WithValue(on, childKey{}, 1)) {
		t.Fatal("derived ctx lost the flag")
	}
}
