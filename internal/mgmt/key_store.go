package mgmt

import (
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

func (h *Handlers) withKeyStore(st store.Store) *Handlers {
	copy := *h
	copy.Wrapper = keys.ForStore(h.Wrapper, st)
	if h.Logout != nil {
		copy.Logout = h.Logout.WithStore(st)
	}
	return &copy
}
