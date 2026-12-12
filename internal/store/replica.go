package store

import "context"

type replicaReadsKey struct{}

// WithReplicaReads marks ctx as tolerant of read-replica lag. A SQL store
// with storage.replica_dsn then serves its allow-listed reads from the
// replica; other stores and other reads ignore the mark. Set it only for a
// read whose result does not feed a write or a security decision.
func WithReplicaReads(ctx context.Context) context.Context {
	return context.WithValue(ctx, replicaReadsKey{}, true)
}

// ReplicaReadsAllowed reports whether ctx was marked by WithReplicaReads.
func ReplicaReadsAllowed(ctx context.Context) bool {
	v, _ := ctx.Value(replicaReadsKey{}).(bool)
	return v
}
