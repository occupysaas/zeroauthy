package mgmt

import (
	"net/http"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// ascendingCheckpoint reuses the existing time/ID cursor encoding for lists
// ordered by an ascending string key. The time component is fixed at zero.
func ascendingCheckpoint[T any](r *http.Request, items []T, key func(T) string) ([]T, string, error) {
	for _, name := range []string{"from", "take"} {
		if len(r.URL.Query()[name]) > 1 {
			return nil, "", badQuery("Repeated parameter %s", name)
		}
	}
	take, err := checkpointTake(r)
	if err != nil {
		return nil, "", err
	}
	from := r.URL.Query().Get("from")
	after := ""
	if len(from) > 1000 {
		return nil, "", errBadCheckpoint
	}
	if from != "" {
		c := decodeTimeCursor(from)
		if c == nil || c.T != 0 {
			return nil, "", errBadCheckpoint
		}
		after = c.ID
	}
	start := 0
	for start < len(items) && strings.Compare(key(items[start]), after) <= 0 {
		start++
	}
	items = items[start:]
	more := len(items) > take
	if more {
		items = items[:take]
	}
	next := ""
	if more {
		next = encodeTimeCursor(time.Unix(0, 0), key(items[len(items)-1]))
	}
	return items, next, nil
}

func ascendingClientCheckpoint(r *http.Request, items []*store.Client) ([]*store.Client, string, error) {
	take, err := checkpointTake(r)
	if err != nil {
		return nil, "", err
	}
	from := r.URL.Query().Get("from")
	if len(from) > 1000 {
		return nil, "", errBadCheckpoint
	}
	if from != "" {
		c := decodeTimeCursor(from)
		if c == nil {
			return nil, "", errBadCheckpoint
		}
		start := 0
		for start < len(items) {
			v := items[start]
			n := v.CreatedAt.UnixNano()
			if n > c.T || n == c.T && v.ClientID > c.ID {
				break
			}
			start++
		}
		items = items[start:]
	}
	more := len(items) > take
	if more {
		items = items[:take]
	}
	next := ""
	if more {
		last := items[len(items)-1]
		next = encodeTimeCursor(last.CreatedAt, last.ClientID)
	}
	return items, next, nil
}
