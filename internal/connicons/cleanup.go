// Package connicons releases tenant-owned connection icon uploads.
package connicons

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

var iconName = regexp.MustCompile(`^([0-9a-f]{64})\.(png|jpg|webp)$`)

// OwnedID recognizes only the exact canonical URLs returned by uploads.
func OwnedID(t *store.Tenant, iconURL string) (string, bool) {
	origin := tenant.CanonicalOrigin(t)
	if origin == "" {
		return "", false
	}
	name, ok := strings.CutPrefix(iconURL, origin+"/u/icons/")
	if !ok {
		return "", false
	}
	match := iconName.FindStringSubmatch(name)
	if match == nil {
		return "", false
	}
	return match[1], true
}

func referenced(ctx context.Context, s store.Store, tid, iconURL string) (bool, error) {
	for offset := 0; ; {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		rows, total, err := s.Connections().List(ctx, tid, store.ConnectionFilter{}, store.Page{Offset: offset, Limit: 100})
		if err != nil {
			return false, err
		}
		for _, c := range rows {
			if u, _ := c.Extra["icon_url"].(string); u == iconURL {
				return true, nil
			}
		}
		offset += len(rows)
		if len(rows) == 0 || offset >= total {
			return false, nil
		}
	}
}

// ReleaseIfUnused runs after the connection mutation commits. Remote URLs and
// stores predating connection icons need no cleanup.
func ReleaseIfUnused(ctx context.Context, s store.Store, t *store.Tenant, iconURL string) error {
	id, ok := OwnedID(t, iconURL)
	if !ok {
		return nil
	}
	icons, err := store.IconStore(ctx, s)
	if errors.Is(err, store.ErrConnectionIconsUnavailable) {
		return nil
	}
	if err != nil {
		return err
	}
	used, err := referenced(ctx, s, t.ID, iconURL)
	if err != nil || used {
		return err
	}
	err = icons.Delete(ctx, t.ID, id)
	if errors.Is(err, store.ErrConnectionIconsUnavailable) || errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

// Sweep deletes unreferenced uploads strictly older than 24 hours.
func Sweep(ctx context.Context, s store.Store, now time.Time) (int, error) {
	icons, err := store.IconStore(ctx, s)
	if errors.Is(err, store.ErrConnectionIconsUnavailable) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	before := now.Add(-24 * time.Hour)
	total, retained := 0, 0
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		// ListOlderThan has no cursor or offset. Grow the oldest prefix past
		// retained rows, processing at most 100 new records per batch. A fixed
		// limit would loop forever on 100 referenced records and starve later ones.
		limit := retained + 100
		rows, err := icons.ListOlderThan(ctx, before, limit)
		if errors.Is(err, store.ErrConnectionIconsUnavailable) {
			return total, nil
		}
		if err != nil {
			return total, err
		}
		if len(rows) <= retained {
			return total, nil
		}
		batch := rows[retained:]
		done := len(rows) < limit
		for _, v := range batch {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			tn, err := s.Tenants().Get(ctx, v.TenantID)
			if err != nil {
				return total, err
			}
			ext := map[string]string{"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp"}[v.ContentType]
			// Unknown types or an absent canonical origin cannot be matched safely.
			if ext == "" || tenant.CanonicalOrigin(tn) == "" {
				retained++
				continue
			}
			u := tenant.CanonicalOrigin(tn) + "/u/icons/" + v.ID + "." + ext
			used, err := referenced(ctx, s, v.TenantID, u)
			if err != nil {
				return total, err
			}
			if used {
				retained++
				continue
			}
			err = icons.Delete(ctx, v.TenantID, v.ID)
			if errors.Is(err, store.ErrConnectionIconsUnavailable) {
				return total, nil
			}
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return total, err
			}
			total++
		}
		if done {
			return total, nil
		}
	}
}
