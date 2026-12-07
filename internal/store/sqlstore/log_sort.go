package sqlstore

import (
	"cmp"
	"container/heap"
	"context"
	"slices"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/logsearch"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

type logSortEntry struct {
	event store.LogEvent
	key   string
}
type logSortHeap struct {
	items     []logSortEntry
	ascending bool
}

func (h logSortHeap) Len() int { return len(h.items) }
func (h logSortHeap) compare(a, b logSortEntry) int {
	n := cmp.Or(strings.Compare(a.key, b.key), cmp.Compare(a.event.Seq, b.event.Seq))
	if !h.ascending {
		return -n
	}
	return n
}

// The worst retained result is the heap root.
func (h logSortHeap) Less(i, j int) bool { return h.compare(h.items[i], h.items[j]) > 0 }
func (h logSortHeap) Swap(i, j int)      { h.items[i], h.items[j] = h.items[j], h.items[i] }
func (h *logSortHeap) Push(v any)        { h.items = append(h.items, v.(logSortEntry)) }
func (h *logSortHeap) Pop() any {
	i := len(h.items) - 1
	v := h.items[i]
	h.items[i] = logSortEntry{}
	h.items = h.items[:i]
	return v
}

// Unprojected fields still sort with Go's JSON semantics, including old records.
// Stream matching rows and retain at most the first 1000 results, the public
// page-depth bound. Raw body JSON may contain numbers/Unicode escapes that a
// database JSON engine cannot represent; no migration or raw JSON casts are used.
func (r logs) searchLogsByBody(ctx context.Context, where string, args []any, p store.LogPage) ([]store.LogEvent, int, error) {
	rows, err := r.s.readQuery(ctx, `SELECT `+logCols+` FROM tenant_logs WHERE tenant_id=? AND (`+where+`)`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	keep := (p.Page + 1) * p.PerPage
	h := &logSortHeap{ascending: p.Ascending}
	total := 0
	for rows.Next() {
		e, err := scanLog(rows)
		if err != nil {
			return nil, 0, err
		}
		total++
		entry := logSortEntry{event: e, key: logsearch.SortKey(e, p.SortField)}
		if h.Len() < keep {
			heap.Push(h, entry)
		} else if h.compare(entry, h.items[0]) < 0 {
			h.items[0] = entry
			heap.Fix(h, 0)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	slices.SortFunc(h.items, h.compare)
	out := []store.LogEvent{}
	for _, v := range h.items[min(p.Page*p.PerPage, h.Len()):] {
		out = append(out, v.event)
	}
	if !p.IncludeTotals {
		total = 0
	}
	return out, total, nil
}
