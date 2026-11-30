package acul

import (
	"github.com/zeroauthy/zeroauthy/internal/store"
	"reflect"
)

// Applies combines entity families with OR, then inverts excludes_any.
func (c *Config) Applies(client *store.Client, org *store.Organization, host string) bool {
	if c == nil || c.Filters == nil {
		return true
	}
	f := c.Filters
	matched := false
	match := func(filters []EntityFilter, id string, metadata map[string]string) bool {
		for _, e := range filters {
			if e.ID != "" && e.ID == id {
				return true
			}
			if len(e.Metadata) > 0 {
				yes := true
				for k, v := range e.Metadata {
					got, ok := metadata[k]
					if !ok || !reflect.DeepEqual(got, v) {
						yes = false
						break
					}
				}
				if yes {
					return true
				}
			}
		}
		return false
	}
	if client != nil {
		matched = match(f.Clients, client.ClientID, client.Metadata)
	}
	if org != nil {
		matched = matched || match(f.Organizations, org.ID, org.Metadata)
	}
	matched = matched || match(f.Domains, host, nil)
	if f.MatchType == "excludes_any" {
		return !matched
	}
	return matched
}
