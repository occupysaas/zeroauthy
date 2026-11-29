package netacl

import (
	"context"
	"encoding/json"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/logs"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

type captured struct {
	mu     sync.Mutex
	events []logs.Event
}

func (c *captured) Record(_ context.Context, e logs.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
}

// TestACLSummary: one acls_summary per rule that matched in the window,
// with its count, action and description and at most 5 distinct client
// IPs; idle rules and empty windows log nothing.
func TestACLSummary(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	if err := st.Tenants().Create(ctx, &store.Tenant{ID: "ten_a", Name: "a"}); err != nil {
		t.Fatal(err)
	}
	for i, rule := range []string{`{"action":{"log":true},"scope":"tenant","match_all":true}`, `{"action":{"block":true},"scope":"tenant","match_all":true}`, `{"action":{"allow":true},"scope":"tenant","match_all":true}`} {
		r, _ := ParseRule([]byte(rule))
		raw, _ := json.Marshal(r)
		id := []string{"watch", "deny", "idle"}[i]
		if err := st.CreateNetworkACL(ctx, &store.NetworkACL{TenantID: "ten_a", ID: id, Description: "rule " + id, Active: true, Priority: i + 1, Rule: raw}); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	rec := &captured{}
	s := &Summary{Store: st, Recorder: rec, Now: func() time.Time { return at }}
	for i := range 8 {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		s.Count("ten_a", "watch", ip)
		s.Count("ten_a", "watch", ip) // the same IP twice
	}
	s.Count("ten_a", "deny", netip.MustParseAddr("2001:db8::1"))
	s.Count("ten_a", "deny", netip.Addr{})
	at = at.Add(10 * time.Minute)
	s.Flush(ctx)
	if len(rec.events) != 2 {
		t.Fatalf("%d events, want 2: %+v", len(rec.events), rec.events)
	}
	byRule := map[string]logs.Event{}
	for _, e := range rec.events {
		if e.Type != "acls_summary" || e.TenantID != "ten_a" || e.Description == "" {
			t.Fatalf("event %+v", e)
		}
		byRule[e.Details["rule_id"].(string)] = e
	}
	w := byRule["watch"].Details
	if w["count"] != 16 || w["action"] != "log" || w["description"] != "rule watch" || len(w["ip_sample"].([]string)) != 5 {
		t.Fatalf("watch summary %+v", w)
	}
	d := byRule["deny"].Details
	if d["count"] != 2 || d["action"] != "block" || len(d["ip_sample"].([]string)) != 1 || d["window_end"] == nil {
		t.Fatalf("deny summary %+v", d)
	}
	rec.events = nil
	s.Flush(ctx)
	if len(rec.events) != 0 {
		t.Fatalf("empty window logged %d events", len(rec.events))
	}
	// A rule deleted before the flush is still summarized, without a description.
	s.Count("ten_a", "gone", netip.MustParseAddr("192.0.2.200"))
	s.Flush(ctx)
	if len(rec.events) != 1 || rec.events[0].Details["rule_id"] != "gone" || rec.events[0].Details["count"] != 1 {
		t.Fatalf("deleted rule %+v", rec.events)
	}
}

// TestEnforcerFeedsSummary: blocked and monitored requests reach the
// summary through Enforcer.Count.
func TestEnforcerFeedsSummary(t *testing.T) {
	e := newMWEnv(t)
	rec := &captured{}
	s := &Summary{Store: e.st, Recorder: rec}
	e.enf.Count = s.Count
	watch := e.add(e.tn.ID, `{"action":{"log":true},"scope":"tenant","match_all":true}`)
	deny := e.add(e.tn.ID, `{"action":{"block":true},"scope":"authentication","match":{"ipv4_cidrs":["203.0.113.0/24"]}}`)
	for range 3 {
		e.serve(e.tn, "acme.example.test", "GET", "/authorize", nil)
	}
	e.serve(e.tn, "acme.example.test", "GET", "/api/v2/clients", nil) // only the monitor matches
	s.Flush(context.Background())
	got := map[string]any{}
	for _, ev := range rec.events {
		got[ev.Details["rule_id"].(string)] = ev.Details["count"]
	}
	if got[watch] != 4 || got[deny] != 3 || len(got) != 2 {
		t.Fatalf("summaries %v", got)
	}
}
