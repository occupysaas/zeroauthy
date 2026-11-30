package acul

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strings"
)

// PageTemplate wraps the host page's head and body fragments in the tenant's
// Plan 22 page template (use_page_template); nil renders a bare document.
type PageTemplate func(head, widget string) (string, error)

// attrOrder fixes the attribute order so pages are deterministic; Parse has
// already refused any attribute outside the design §6 allowlist.
var attrOrder = []string{"rel", "href", "src", "integrity", "as", "type", "name", "content", "defer", "async"}

// RenderHost writes the ACUL host page for one screen (design §6): the
// operator's head tags in order (scripts and stylesheets with
// crossorigin="anonymous"), the context as an inert JSON data element, and
// one nonce'd bootstrap that sets window.universal_login_context. The CSP
// derives its origins from the head tags and lists formActions (the
// transaction's callback URLs) under form-action.
func RenderHost(w http.ResponseWriter, status int, c *Config, ctx map[string]any, page PageTemplate, nonce string, formActions []string, lang, title string) error {
	if c == nil || c.Mode != "advanced" {
		return errors.New("acul: not an advanced rendering")
	}
	if !nonceSyntax.MatchString(nonce) {
		return errors.New("acul: invalid nonce")
	}
	data, err := embedJSON(ctx)
	if err != nil {
		return err
	}
	var head strings.Builder
	head.WriteString(`<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">`)
	if !c.DefaultHeadTagsDisabled {
		fmt.Fprintf(&head, "<title>%s</title>", html.EscapeString(title))
	}
	for _, t := range c.HeadTags {
		head.WriteString(renderTag(t))
	}
	fmt.Fprintf(&head, `<script type="application/json" id="universal-login-context">%s</script>`, data)
	fmt.Fprintf(&head, `<script nonce="%s">window.universal_login_context=JSON.parse(document.getElementById("universal-login-context").textContent);</script>`, nonce)
	body := `<div id="root"></div>`

	var doc string
	if c.UsePageTemplate && page != nil {
		if doc, err = page(head.String(), body); err != nil {
			return err
		}
	} else {
		doc = fmt.Sprintf(`<!DOCTYPE html><html lang="%s"><head>%s</head><body>%s</body></html>`, html.EscapeString(lang), head.String(), body)
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", c.CSP(nonce, formActions))
	// same-origin, not no-referrer: under no-referrer browsers send
	// "Origin: null" on form posts, which the ACUL post check (LR44-6)
	// refuses; cross-origin requests still get no referrer.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
	w.WriteHeader(status)
	_, err = w.Write([]byte(doc))
	return err
}

// embedJSON encodes ctx for a <script type="application/json"> element.
// encoding/json escapes <, > and & (so "</script>" and "<!--" cannot close
// or comment the element) and U+2028/U+2029.
func embedJSON(ctx map[string]any) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(true)
	if err := enc.Encode(ctx); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

func renderTag(t HeadTag) string {
	var b strings.Builder
	b.WriteString("<" + t.Tag)
	for _, name := range attrOrder {
		v, ok := t.Attributes[name]
		if !ok {
			continue
		}
		switch v := v.(type) {
		case bool:
			if v {
				b.WriteString(" " + name)
			}
		case string:
			fmt.Fprintf(&b, ` %s="%s"`, name, html.EscapeString(v))
		}
	}
	if t.Tag == "script" || t.Tag == "link" {
		b.WriteString(` crossorigin="anonymous"`)
	}
	b.WriteString(">")
	if t.Tag == "script" {
		b.WriteString("</script>")
	}
	return b.String()
}
