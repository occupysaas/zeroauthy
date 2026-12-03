// Package providers embeds sign-in marks and their provenance. Provider marks
// identify sign-in choices; they do not imply endorsement of zeroauthy.
package providers

import (
	"embed"
	"encoding/json"
	"maps"
)

// FS contains only the SVG assets, suitable for serving by exact file name.
//
//go:embed *.svg
var FS embed.FS

// Entry records a mark's origin, or the reason for an original drawing.
// Aliases name a concrete strategy through AliasOf instead of duplicating File.
type Entry struct {
	File          string `json:"file,omitempty"`
	SourceURL     string `json:"source_url,omitempty"`
	GuidelinesURL string `json:"guidelines_url,omitempty"`
	Retrieved     string `json:"retrieved,omitempty"`
	Kind          string `json:"kind"`
	AliasOf       string `json:"alias_of,omitempty"`
	Notes         string `json:"notes,omitempty"`
}

//go:embed manifest.json
var manifestJSON []byte

var manifest = func() map[string]Entry {
	var entries map[string]Entry
	if err := json.Unmarshal(manifestJSON, &entries); err != nil {
		panic("providers: invalid embedded manifest: " + err.Error())
	}
	return entries
}()

// Manifest returns a copy so callers cannot change resolution for other users.
func Manifest() map[string]Entry { return maps.Clone(manifest) }

// FileFor resolves a built-in mark, including sandbox aliases. Unknown
// strategies receive a generic OAuth mark; no input is used as a file path.
func FileFor(strategy string) string {
	key := strategy
	for range len(manifest) {
		entry, ok := manifest[key]
		if !ok {
			break
		}
		if entry.AliasOf != "" {
			key = entry.AliasOf
			continue
		}
		if entry.File != "" {
			return entry.File
		}
		break
	}
	switch strategy {
	case "samlp":
		return "generic-saml.svg"
	case "oidc":
		return "generic-oidc.svg"
	case "adfs", "ad":
		return "generic-directory.svg"
	default:
		return "generic-oauth2.svg"
	}
}
