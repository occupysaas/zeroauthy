package providers

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	social "github.com/zeroauthy/zeroauthy/internal/federation/providers"
	"github.com/zeroauthy/zeroauthy/internal/federation/rules"
)

// The server exposes descriptor strategies as a list; its remaining federated
// strategies are named constants checked by IsFederated.
func TestEveryFederatedStrategyHasALogo(t *testing.T) {
	strategies := append([]string{rules.Google, rules.GitHub, rules.Apple, rules.WindowsLive, rules.WAAD, rules.OAuth1, rules.OAuth2, rules.OIDC, rules.Okta, rules.SAMLP, rules.ADFS, rules.GoogleApps, rules.AD}, social.Strategies()...)
	for _, strategy := range strategies {
		t.Run(strategy, func(t *testing.T) {
			if !rules.IsFederated(strategy) {
				t.Fatal("not a server federated strategy")
			}
			switch strategy {
			case rules.OAuth1, rules.OAuth2, rules.OIDC, rules.SAMLP, rules.ADFS, rules.AD:
			default:
				if _, ok := Manifest()[strategy]; !ok {
					t.Errorf("missing branded manifest entry for %s", strategy)
				}
			}
			if _, err := FS.ReadFile(FileFor(strategy)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestManifestMatchesFiles(t *testing.T) {
	manifest := Manifest()
	seen := map[string]bool{}
	for strategy, entry := range manifest {
		t.Run(strategy, func(t *testing.T) {
			switch entry.Kind {
			case "official":
				for _, raw := range []string{entry.SourceURL, entry.GuidelinesURL} {
					u, err := url.Parse(raw)
					if err != nil || u.Scheme != "https" || u.Host == "" {
						t.Errorf("invalid provenance URL %q", raw)
					}
				}
				if _, err := time.Parse("2006-01-02", entry.Retrieved); err != nil {
					t.Error(err)
				}
			case "lookalike":
				if strings.TrimSpace(entry.Notes) == "" {
					t.Error("lookalike needs notes")
				}
			case "generic":
			default:
				t.Errorf("invalid kind %q", entry.Kind)
			}
			file := entry.File
			if entry.AliasOf != "" {
				if file != "" {
					t.Error("alias must not duplicate file")
				}
				target, ok := manifest[entry.AliasOf]
				if !ok || target.AliasOf != "" {
					t.Fatal("alias needs a concrete target")
				}
				file = target.File
				if FileFor(strategy) != file {
					t.Error("alias did not resolve to target")
				}
			}
			if !fs.ValidPath(file) || strings.Contains(file, "/") || !strings.HasSuffix(file, ".svg") {
				t.Fatalf("invalid file %q", file)
			}
			seen[file] = true
			if _, err := FS.ReadFile(file); err != nil {
				t.Error(err)
			}
		})
	}
	files, err := fs.Glob(FS, "*.svg")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if !seen[file] {
			t.Errorf("unlisted SVG %s", file)
		}
	}
}

func TestLookalikesForDefunctProviders(t *testing.T) {
	for _, strategy := range []string{"dwolla", "bitly", "thirtysevensignals", "evernote"} {
		if Manifest()[strategy].Kind != "lookalike" {
			t.Errorf("%s must be an original lookalike", strategy)
		}
	}
}

func TestFileForFallbackAndAliases(t *testing.T) {
	for strategy, want := range map[string]string{"samlp": "generic-saml.svg", "oidc": "generic-oidc.svg", "oauth2": "generic-oauth2.svg", "oauth1": "generic-oauth2.svg", "adfs": "generic-directory.svg", "ad": "generic-directory.svg", "unknown": "generic-oauth2.svg", "": "generic-oauth2.svg", "../github": "generic-oauth2.svg", "github": "github.svg", "evernote-sandbox": "evernote.svg", "paypal-sandbox": "paypal.svg", "salesforce-sandbox": "salesforce.svg"} {
		if got := FileFor(strategy); got != want {
			t.Errorf("FileFor(%q) = %q, want %q", strategy, got, want)
		}
	}
}

func TestManifestCannotBeMutated(t *testing.T) {
	m := Manifest()
	delete(m, "github")
	m["unknown"] = Entry{File: "github.svg"}
	if FileFor("github") != "github.svg" || FileFor("unknown") != "generic-oauth2.svg" {
		t.Fatal("caller mutated embedded manifest")
	}
}

func TestSVGsAreInert(t *testing.T) {
	files, err := fs.Glob(FS, "*.svg")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no SVGs")
	}
	forbidden := regexp.MustCompile(`(?i)<script|<foreignobject|\s+on[a-z]+\s*=|(?:xlink:)?href\s*=\s*["']\s*(?:https?:|//)|@import|url\(\s*["']?\s*https?:|<!DOCTYPE|<!ENTITY`)
	for _, file := range files {
		t.Run(file, func(t *testing.T) {
			data, err := FS.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if len(data) >= 16*1024 {
				t.Error("SVG must be under 16 KiB")
			}
			if forbidden.Match(data) {
				t.Error("active or external SVG content")
			}
			dec := xml.NewDecoder(bytes.NewReader(data))
			root := false
			for {
				token, err := dec.Token()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				start, ok := token.(xml.StartElement)
				if !ok {
					continue
				}
				if !root {
					root = true
					if start.Name.Local != "svg" {
						t.Fatal("root is not svg")
					}
					viewBox := false
					for _, a := range start.Attr {
						if a.Name.Local == "viewBox" && strings.TrimSpace(a.Value) != "" {
							viewBox = true
						}
					}
					if !viewBox {
						t.Error("missing viewBox")
					}
				}
				for _, a := range start.Attr {
					if a.Name.Local == "href" && !strings.HasPrefix(a.Value, "#") {
						t.Errorf("external reference %q", a.Value)
					}
				}
			}
			if !root {
				t.Error("missing svg root")
			}
		})
	}
}

// A wordmark shrinks the aura beyond recognition in the square login slot.
func TestOktaUsesCompactMark(t *testing.T) {
	data, err := FS.ReadFile("okta.svg")
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		ViewBox string `xml:"viewBox,attr"`
	}
	if err := xml.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	var x, y, width, height float64
	if _, err := fmt.Sscan(root.ViewBox, &x, &y, &width, &height); err != nil {
		t.Fatal(err)
	}
	if width <= 0 || height <= 0 || width/height < 0.9 || width/height > 1.1 {
		t.Fatalf("Okta mark must fit a square icon slot, viewBox=%q", root.ViewBox)
	}
}
