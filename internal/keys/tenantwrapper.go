package keys

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// TenantWrapper resolves keys from storage on every operation: replicas never
// keep sealing with a key that another replica has retired.
type TenantWrapper struct {
	Store                            store.Store
	CurrentKID                       string
	roots                            map[string]*LocalWrapper
	enabled                          bool
	TLSDeploymentID, TLSDirectoryURL string
	// bound marks a copy from ForStore: its Store is a transaction view.
	bound bool
}

// blockedAfter is how long an unbound hierarchy lookup may wait before the
// watchdog logs where it was called from. The lookup keeps waiting: a long
// transaction elsewhere is legitimate. Inside a transaction an unbound
// wrapper waits for itself (memory store, SQLite), so the stack names the
// call site that needs keys.ForStore.
var blockedAfter = 5 * time.Second

// watch runs lookup, logging the caller's stack once if it has not returned
// after blockedAfter. Bound wrappers read their own transaction and are not
// watched.
func (w *TenantWrapper) watch(lookup func()) {
	if w.bound {
		lookup()
		return
	}
	pcs := make([]uintptr, 32)
	pcs = pcs[:runtime.Callers(2, pcs)] // cheap; formatted only when blocked
	timer := time.AfterFunc(blockedAfter, func() {
		var b strings.Builder
		frames := runtime.CallersFrames(pcs)
		for {
			f, more := frames.Next()
			fmt.Fprintf(&b, "%s\n\t%s:%d\n", f.Function, f.File, f.Line)
			if !more {
				break
			}
		}
		slog.Error("keys: key hierarchy lookup is blocked; a transaction may be sealing with a wrapper not bound by keys.ForStore",
			"after", blockedAfter.String(), "stack", b.String())
	})
	defer timer.Stop()
	lookup()
}

func RootKID(key []byte) string { sum := sha256.Sum256(key); return hex.EncodeToString(sum[:8]) }
func NewTenantWrapper(ctx context.Context, s store.Store, current []byte, previous [][]byte) (*TenantWrapper, error) {
	w := &TenantWrapper{Store: s, CurrentKID: RootKID(current), roots: map[string]*LocalWrapper{}}
	for _, key := range append([][]byte{current}, previous...) {
		r, err := NewLocalWrapper(key)
		if err != nil {
			return nil, err
		}
		w.roots[RootKID(key)] = r
	}
	_, err := store.KeyHierarchy(ctx, s)
	if err == nil {
		w.enabled = true
	} else if !errors.Is(err, store.ErrKeyHierarchyUnavailable) {
		return nil, err
	}
	return w, nil
}
func (w *TenantWrapper) Wrap(p, a []byte) ([]byte, error) { return w.roots[w.CurrentKID].Wrap(p, a) }
func (w *TenantWrapper) Unwrap(c, a []byte) ([]byte, error) {
	for _, r := range w.roots {
		if p, err := r.Unwrap(c, a); err == nil {
			return p, nil
		}
	}
	return nil, errors.New("keys: no configured root opens ciphertext")
}
func hierarchyAAD(k *store.HierarchyKey) []byte {
	return lengthPrefixed("key-hierarchy/v1", k.TenantID, k.KID, k.Type)
}
func (w *TenantWrapper) rootFor(ctx context.Context, r store.KeyHierarchyStore, t, kid string) (Wrapper, error) {
	if root := w.roots[kid]; root != nil {
		return root, nil
	}
	k, err := r.GetHierarchyKey(ctx, t, kid)
	if err != nil {
		return nil, fmt.Errorf("keys: missing master key root %s", kid)
	}
	if k.Type != store.CustomerRootKey || k.State != "active" {
		return nil, fmt.Errorf("keys: missing master key root %s", kid)
	}
	root := w.roots[k.ParentKID]
	if root == nil {
		return nil, fmt.Errorf("keys: missing master key root %s", k.ParentKID)
	}
	raw, err := root.Unwrap(k.Wrapped, hierarchyAAD(k))
	if err != nil {
		return nil, err
	}
	return NewLocalWrapper(raw)
}
func (w *TenantWrapper) openTMK(ctx context.Context, r store.KeyHierarchyStore, k *store.HierarchyKey) (Wrapper, error) {
	if k.Type != store.TenantMasterKey || k.State == "destroyed" {
		return nil, errors.New("keys: tenant master key unavailable")
	}
	root, err := w.rootFor(ctx, r, k.TenantID, k.ParentKID)
	if err != nil {
		return nil, err
	}
	raw, err := root.Unwrap(k.Wrapped, hierarchyAAD(k))
	if err != nil {
		return nil, err
	}
	return NewLocalWrapper(raw)
}
func (w *TenantWrapper) tenantKey(ctx context.Context, t, kid string) (Wrapper, string, error) {
	r, err := store.KeyHierarchy(ctx, w.Store)
	if err != nil {
		return nil, "", err
	}
	if kid != "" {
		k, err := r.GetHierarchyKey(ctx, t, kid)
		if err != nil {
			return nil, "", err
		}
		key, err := w.openTMK(ctx, r, k)
		return key, k.KID, err
	}
	for attempt := 0; attempt < 8; attempt++ {
		rows, err := r.ListHierarchyKeys(ctx, t)
		if err != nil {
			return nil, "", err
		}
		parent := w.CurrentKID
		for _, k := range rows {
			if k.Type == store.TenantMasterKey && k.State == "active" {
				key, err := w.openTMK(ctx, r, k)
				return key, k.KID, err
			}
			if k.Type == store.CustomerRootKey && k.State == "active" {
				parent = k.KID
			}
		}
		raw := make([]byte, 32)
		if _, err = rand.Read(raw); err != nil {
			return nil, "", err
		}
		id := make([]byte, 16)
		if _, err = rand.Read(id); err != nil {
			return nil, "", err
		}
		now := time.Now().UTC()
		k := &store.HierarchyKey{TenantID: t, KID: hex.EncodeToString(id), Type: store.TenantMasterKey, State: "active", ParentKID: parent, CreatedAt: now, UpdatedAt: now}
		root, err := w.rootFor(ctx, r, t, parent)
		if err != nil {
			return nil, "", err
		}
		k.Wrapped, err = root.Wrap(raw, hierarchyAAD(k))
		if err != nil {
			return nil, "", err
		}
		if err = r.CreateHierarchyKey(ctx, k); errors.Is(err, store.ErrConflict) {
			continue
		} else if err != nil {
			return nil, "", err
		}
		key, err := NewLocalWrapper(raw)
		return key, k.KID, err
	}
	return nil, "", store.ErrConflict
}
func sealTenant(w Wrapper, t string, p, a []byte) ([]byte, error) {
	if tw, ok := w.(*TenantWrapper); ok && tw.enabled {
		if t == "" {
			return nil, errors.New("keys: tenant required")
		}
		var key Wrapper
		var kid string
		var err error
		tw.watch(func() { key, kid, err = tw.tenantKey(context.Background(), t, "") })
		if err != nil {
			return nil, err
		}
		return sealVersion(key, p, a, 2, kid)
	}
	return seal(w, p, a)
}
func unsealTenant(w Wrapper, t string, b, a []byte) ([]byte, error) {
	env, err := parseEnvelope(b)
	if err != nil {
		return nil, err
	}
	if env.Version == 2 {
		tw, ok := w.(*TenantWrapper)
		if !ok || !tw.enabled || env.TMK == "" {
			return nil, errors.New("keys: tenant wrapper required")
		}
		var key Wrapper
		tw.watch(func() { key, _, err = tw.tenantKey(context.Background(), t, env.TMK) })
		if err != nil {
			return nil, err
		}
		return openEnvelope(key, env, a)
	}
	return unseal(w, b, a)
}

// ForStore binds an existing wrapper to the caller's transaction view. Every
// service that seals inside WithTx must pass that view, just as it does for
// other repositories. No process-local key cache or goroutine-local state.
func ForStore(w Wrapper, s store.Store) Wrapper {
	if tw, ok := w.(*TenantWrapper); ok {
		n := *tw
		n.Store = s
		n.bound = true
		return &n
	}
	return w
}
