// TEMPORARY: replaced by config.go
package acul

import (
	"encoding/json"
	"fmt"
)

type Config struct {
	Mode                    string    `json:"rendering_mode"`
	Context                 []string  `json:"context_configuration"`
	DefaultHeadTagsDisabled bool      `json:"default_head_tags_disabled"`
	UsePageTemplate         bool      `json:"use_page_template"`
	HeadTags                []HeadTag `json:"head_tags"`
	Filters                 *Filters  `json:"filters"`
}
type HeadTag struct {
	Tag        string         `json:"tag"`
	Attributes map[string]any `json:"attributes"`
	Content    string         `json:"content"`
}
type Filters struct {
	MatchType                       string `json:"match_type"`
	Clients, Organizations, Domains []EntityFilter
}
type EntityFilter struct {
	ID       string         `json:"id"`
	Metadata map[string]any `json:"metadata"`
}

func Parse(prompt, screen string, raw json.RawMessage) (*Config, error) {
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	if c.Mode != "standard" && c.Mode != "advanced" {
		return nil, fmt.Errorf("invalid rendering mode")
	}
	return &c, nil
}
