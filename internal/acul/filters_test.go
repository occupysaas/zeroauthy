package acul

import (
	"encoding/json"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"testing"
)

func TestRenderingFilters(t *testing.T) {
	c := &Config{}
	client := &store.Client{ClientID: "a", Metadata: map[string]string{"tier": "gold"}}
	org := &store.Organization{ID: "o"}
	if !c.Applies(nil, nil, "") {
		t.Fatal("no filters")
	}
	for _, tc := range []struct {
		raw    string
		client *store.Client
		org    *store.Organization
		host   string
		want   bool
	}{
		{`{"match_type":"excludes_any","clients":[{"metadata":{"tier":"gold"}}]}`, client, org, "", false},
		{`{"match_type":"includes_any","clients":[{"id":"other"}],"organizations":[{"id":"o"}]}`, client, org, "", true},
		{`{"match_type":"includes_any","clients":[{"id":"other"}],"domains":[{"id":"login.test"}]}`, client, nil, "login.test", true},
		{`{"match_type":"includes_any","clients":[{"id":"other"}]}`, nil, nil, "", false},
	} {
		if err := json.Unmarshal([]byte(tc.raw), &c.Filters); err != nil {
			t.Fatal(err)
		}
		if got := c.Applies(tc.client, tc.org, tc.host); got != tc.want {
			t.Fatalf("%s: %v", tc.raw, got)
		}
	}
}
