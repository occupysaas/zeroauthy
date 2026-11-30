package keys

import (
	"context"
	"errors"
	"fmt"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"time"
)

// RewrapRoots validates the entire hierarchy before changing anything, then
// moves root-wrapped material in bounded batches. CAS losers never write twice.
func (w *TenantWrapper) RewrapRoots(ctx context.Context) (int, error) {
	if !w.enabled {
		return 0, nil
	}
	r, err := store.KeyHierarchy(ctx, w.Store)
	if err != nil {
		return 0, err
	}
	pager, ok := w.Store.(store.KeyHierarchyPager)
	if !ok {
		return 0, store.ErrKeyHierarchyUnavailable
	}
	walk := func(fn func(*store.HierarchyKey) error) error {
		from := ""
		for {
			rows, next, err := pager.ListHierarchyKeysPage(ctx, from, 100)
			if err != nil {
				return err
			}
			for _, k := range rows {
				if err = fn(k); err != nil {
					return err
				}
			}
			if next == "" {
				return nil
			}
			if next == from {
				return errors.New("keys: invalid hierarchy cursor")
			}
			from = next
		}
	}
	// Validate all referenced roots before the first write.
	if err = walk(func(k *store.HierarchyKey) error {
		if k.State == "destroyed" || (k.State == "pre-activation" && len(k.WrappingPrivate) == 0) {
			return nil
		}
		_, err := w.rootFor(ctx, r, k.TenantID, k.ParentKID)
		return err
	}); err != nil {
		return 0, err
	}
	n := 0
	err = walk(func(k *store.HierarchyKey) error {
		if k.State == "destroyed" || (k.State == "pre-activation" && len(k.WrappingPrivate) == 0) || k.ParentKID == w.CurrentKID {
			return nil
		}
		old := w.roots[k.ParentKID]
		if old == nil {
			return nil
		} // customer-root-wrapped TMKs stay under that root.
		if len(k.Wrapped) > 0 {
			plain, err := old.Unwrap(k.Wrapped, hierarchyAAD(k))
			if err != nil {
				return fmt.Errorf("keys: root %s cannot open hierarchy record", k.ParentKID)
			}
			k.Wrapped, err = w.roots[w.CurrentKID].Wrap(plain, hierarchyAAD(k))
			if err != nil {
				return err
			}
		}
		if len(k.WrappingPrivate) > 0 {
			p, err := old.Unwrap(k.WrappingPrivate, wrappingAAD(k))
			if err != nil {
				return err
			}
			k.WrappingPrivate, err = w.roots[w.CurrentKID].Wrap(p, wrappingAAD(k))
			if err != nil {
				return err
			}
		}
		k.ParentKID = w.CurrentKID
		k.UpdatedAt = time.Now().UTC()
		if err = r.CompareAndSwapHierarchyKey(ctx, k, k.Revision); errors.Is(err, store.ErrConflict) {
			return nil
		} else if err != nil {
			return err
		}
		n++
		return nil
	})
	if err != nil {
		return n, err
	}
	return n, nil
}
func wrappingAAD(k *store.HierarchyKey) []byte {
	return lengthPrefixed("key-wrapping-private/v1", k.TenantID, k.KID)
}

// RootStatus counts persisted hierarchy references. Legacy records are counted
// separately by the record rewrap pass; zero hierarchy references alone is not
// permission to discard a previous root.
func (w *TenantWrapper) RootStatus(ctx context.Context) (map[string]int, error) {
	pager, ok := w.Store.(store.KeyHierarchyPager)
	if !ok {
		return nil, store.ErrKeyHierarchyUnavailable
	}
	out := map[string]int{}
	for kid := range w.roots {
		out[kid] = 0
	}
	from := ""
	for {
		rows, next, err := pager.ListHierarchyKeysPage(ctx, from, 100)
		if err != nil {
			return nil, err
		}
		for _, k := range rows {
			if k.State != "destroyed" && k.ParentKID != "" && (len(k.Wrapped) > 0 || len(k.WrappingPrivate) > 0) {
				out[k.ParentKID]++
			}
		}
		if next == "" {
			return out, nil
		}
		if next == from {
			return nil, errors.New("keys: invalid hierarchy cursor")
		}
		from = next
	}
}
