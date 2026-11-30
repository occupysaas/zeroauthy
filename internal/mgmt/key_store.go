package mgmt

import (
	"sync"

	"github.com/zeroauthy/zeroauthy/internal/identity"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// handlerRuntime is the Handlers state that every copy must share.
type handlerRuntime struct {
	tryThrottle *identity.Throttle

	sseMu          sync.Mutex
	sseConnections map[string]int
}

// runtimeInit guards the lazy creation of Handlers.rt; Handlers is built as
// a struct literal, so there is no constructor to do it.
var runtimeInit sync.Mutex

func (h *Handlers) runtime() *handlerRuntime {
	runtimeInit.Lock()
	defer runtimeInit.Unlock()
	if h.rt == nil {
		h.rt = &handlerRuntime{tryThrottle: identity.NewThrottle(tryLimit, tryWindow, tryWindow), sseConnections: map[string]int{}}
	}
	return h.rt
}

// withKeyStore returns a copy of h whose key wrapper (and logout service)
// read and write through st, a transaction. The copy shares h's runtime
// state.
func (h *Handlers) withKeyStore(st store.Store) *Handlers {
	h.runtime()
	copy := *h
	copy.Wrapper = keys.ForStore(h.Wrapper, st)
	if h.Logout != nil {
		copy.Logout = h.Logout.WithStore(st)
	}
	return &copy
}
