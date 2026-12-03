package mgmt

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"sync"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

// Serialize local uploads so concurrent requests cannot race the count check.
// The transaction also keeps the check and insertion together in the store.
var connectionIconUploads sync.Mutex

// UploadConnectionIcon accepts a bounded raw raster image for a managed tenant.
func (h *Handlers) UploadConnectionIcon(w http.ResponseWriter, r *http.Request, name string) {
	t, c, ok := h.systemEmailTarget(w, r, name)
	if !ok {
		return
	}
	if !c.Has("update:connections") {
		WriteError(w, 403, "insufficient_scope", "Update connections scope is required")
		return
	}
	origin := tenant.CanonicalOrigin(t)
	if origin == "" {
		WriteError(w, 500, "internal_error", "Tenant canonical host is unavailable")
		return
	}
	ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	ext := map[string]string{"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp"}[ct]
	if err != nil || ext == "" {
		WriteError(w, 415, "unsupported_media_type", "Only PNG, JPEG and WebP images are supported")
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 262145))
	if err != nil {
		Fail(w, badBody("the body is unreadable"))
		return
	}
	if len(data) > 262144 {
		WriteError(w, 413, "payload_too_large", "Images must not exceed 256 KiB")
		return
	}
	sniffed := http.DetectContentType(data)
	if ct == "image/webp" && len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP" {
		sniffed = "image/webp"
	}
	if sniffed != ct {
		WriteError(w, 415, "unsupported_media_type", "Image bytes must match the declared content type")
		return
	}
	icon := &store.ConnectionIcon{TenantID: t.ID, ID: fmt.Sprintf("%x", sha256.Sum256(data)), ContentType: ct, Data: data, CreatedAt: h.now().UTC()}
	if err := store.ValidateConnectionIcon(icon); err != nil {
		WriteError(w, 415, "unsupported_media_type", "Invalid image")
		return
	}
	if _, err = store.IconStore(r.Context(), h.Store); err != nil {
		h.connectionIconError(w, err)
		return
	}
	err = func() error {
		connectionIconUploads.Lock()
		defer connectionIconUploads.Unlock()
		return h.Store.WithTx(r.Context(), func(tx store.Store) error {
			icons, err := store.IconStore(r.Context(), tx)
			if err != nil {
				return err
			}
			_, err = icons.Get(r.Context(), t.ID, icon.ID)
			if err == nil {
				return nil
			}
			if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			n, err := icons.Count(r.Context(), t.ID)
			if err != nil {
				return err
			}
			if n >= 200 {
				return &Error{Status: 409, Code: "too_many_icons", Message: "The tenant has reached the 200 icon limit"}
			}
			return icons.Put(r.Context(), icon)
		})
	}()
	if err != nil {
		h.connectionIconError(w, err)
		return
	}
	h.log().InfoContext(r.Context(), "management API: upload connection icon", "tenant", t.Name, "id", icon.ID, "size", len(data), "type", ct)
	WriteJSON(w, http.StatusCreated, map[string]string{"icon_url": origin + "/u/icons/" + icon.ID + "." + ext})
}

func (h *Handlers) connectionIconError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrConnectionIconsUnavailable) {
		WriteError(w, 501, "connection_icons_unavailable", "The storage plugin does not support connection icons")
		return
	}
	var apiErr *Error
	if errors.As(err, &apiErr) {
		Fail(w, apiErr)
		return
	}
	WriteError(w, 500, "internal_error", "Unable to store connection icon")
}
