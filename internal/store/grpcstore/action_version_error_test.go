package grpcstore

import (
	"errors"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

func TestActionVersionConflictError(t *testing.T) {
	err := errFromPB(errToPB(store.ErrActionVersionConflict))
	if !errors.Is(err, store.ErrActionVersionConflict) || !errors.Is(err, store.ErrConflict) {
		t.Fatalf("error lost across plugin: %v", err)
	}
}
