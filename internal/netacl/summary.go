package netacl

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/logs"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// SummaryWindow is the acls_summary reporting window (Auth0 documents 10
// minutes per rule).
const SummaryWindow = 10 * time.Minute

// sampleSize is the number of distinct client IPs kept per rule and window.
const sampleSize = 5

// Summary counts rule matches on this replica and logs one acls_summary
// per rule that matched in each window (N7: per replica).
type Summary struct {
	Store    store.Store
	Recorder logs.Recorder
	Now      func() time.Time

	mu     sync.Mutex
	start  time.Time
	counts map[summaryKey]*summaryCount
}

type summaryKey struct{ tenantID, ruleID string }

type summaryCount struct {
	n   int
	ips []string
}

func (s *Summary) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Count records one match; it is Enforcer.Count.
func (s *Summary) Count(tenantID, ruleID string, client netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.counts == nil {
		s.counts, s.start = map[summaryKey]*summaryCount{}, s.now()
	}
	c, ok := s.counts[summaryKey{tenantID, ruleID}]
	if !ok {
		c = &summaryCount{}
		s.counts[summaryKey{tenantID, ruleID}] = c
	}
	c.n++
	if client.IsValid() && len(c.ips) < sampleSize {
		if ip := client.String(); !slices.Contains(c.ips, ip) {
			c.ips = append(c.ips, ip)
		}
	}
}

// Flush logs the window's summaries and starts a new window.
func (s *Summary) Flush(ctx context.Context) {
	s.mu.Lock()
	counts, start := s.counts, s.start
	s.counts, s.start = nil, time.Time{}
	s.mu.Unlock()
	end := s.now()
	if start.IsZero() {
		start = end.Add(-SummaryWindow)
	}
	byTenant := map[string][]summaryKey{}
	for k := range counts {
		byTenant[k.tenantID] = append(byTenant[k.tenantID], k)
	}
	for tid, keys := range byTenant {
		rules := s.rules(ctx, tid)
		slices.SortFunc(keys, func(a, b summaryKey) int {
			switch {
			case a.ruleID < b.ruleID:
				return -1
			case a.ruleID > b.ruleID:
				return 1
			}
			return 0
		})
		for _, k := range keys {
			c := counts[k]
			details := map[string]any{"rule_id": k.ruleID, "count": c.n, "ip_sample": slices.Clone(c.ips),
				"window_start": start.UTC().Format(time.RFC3339), "window_end": end.UTC().Format(time.RFC3339)}
			if a, ok := rules[k.ruleID]; ok {
				details["description"], details["action"] = a.Description, actionName(a.Rule.Action)
			}
			logs.RecordEvent(ctx, s.Recorder, logs.Event{TenantID: tid, Type: "acls_summary", Date: end, Details: details})
		}
	}
}

// rules is the tenant's ACLs by ID; a store failure leaves descriptions out.
func (s *Summary) rules(ctx context.Context, tid string) map[string]*ACL {
	out := map[string]*ACL{}
	repo, err := store.NetworkACLs(ctx, s.Store)
	if err != nil {
		return out
	}
	rows, err := repo.ListNetworkACLs(ctx, tid)
	if err != nil {
		return out
	}
	for _, a := range rows {
		var rule Rule
		if json.Unmarshal(a.Rule, &rule) == nil {
			out[a.ID] = &ACL{ID: a.ID, Description: a.Description, Rule: rule}
		}
	}
	return out
}

func actionName(a Action) string {
	switch {
	case isTrue(a.Block):
		return "block"
	case isTrue(a.Allow):
		return "allow"
	case isTrue(a.Redirect):
		return "redirect"
	}
	return "log"
}

// Run flushes every SummaryWindow until ctx ends, then once more.
func (s *Summary) Run(ctx context.Context) {
	t := time.NewTicker(SummaryWindow)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			flush, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			s.Flush(flush)
			cancel()
			return
		case <-t.C:
			s.Flush(ctx)
		}
	}
}
