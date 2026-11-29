package forms

import (
	"html/template"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/zeroauthy/zeroauthy/internal/ffschema"
	"github.com/zeroauthy/zeroauthy/internal/i18n"
	"github.com/zeroauthy/zeroauthy/internal/ui"
)

// ViewOptions are the request-specific parts of a rendered step.
type ViewOptions struct {
	Language, State, CSRF, Action string
	Localizer                     *i18n.Localizer
}

// View builds the step page for out (which must name a step). Labels,
// hints and block content resolve {{ … }} against the journey (fields,
// vars and context are visible to the browser here, as Auth0 warns), then
// HTML is sanitized (Review Focus 2).
func View(d *Definition, j *Journey, out *Outcome, o ViewOptions) ui.FormStepData {
	l := o.Localizer
	if l == nil {
		l = i18n.New(nil, o.Language)
	}
	data := ui.FormStepData{Action: o.Action, State: o.State, CSRF: o.CSRF, CSS: safeCSS(d.CSS)}
	if out == nil || out.Step == nil {
		return data
	}
	data.FormError = d.message(l, out.FormError)
	sc := j.scope()
	htmlText := func(s string) template.HTML {
		out, err := sc.Interpolate(s, html.EscapeString)
		if err != nil {
			return ""
		}
		return sanitize(out)
	}
	text := func(s string) string {
		v, err := sc.Eval(s)
		if err != nil {
			return ""
		}
		return toString(v)
	}
	for _, c := range out.Step.Components {
		tr := d.translation(o.Language, c.ID)
		pickRaw := func(key, def string) string {
			if v, ok := tr[key].(string); ok && v != "" {
				return v
			}
			return def
		}
		pick := func(key, def string) string {
			if v, ok := tr[key].(string); ok && v != "" {
				return text(v)
			}
			return text(def)
		}
		v := ui.FormComponentView{ID: c.ID, Kind: c.Type, Label: pick("label", c.Label), Hint: pick("hint", c.Hint), Required: c.Required,
			Placeholder: pick("placeholder", toString(c.Config["placeholder"]))}
		if code := out.Errors[c.ID]; code != "" {
			v.Error = d.message(l, code)
		}
		if ffschema.ComponentSupport(c.Type) != ffschema.Supported {
			v.Unavailable = true
			data.Components = append(data.Components, v)
			continue
		}
		cfgN := func(k string) string {
			if f, ok := c.Config[k].(float64); ok {
				return strconv.FormatFloat(f, 'f', -1, 64)
			}
			return ""
		}
		switch c.Type {
		case "RICH_TEXT", "HTML":
			v.HTML = htmlText(pickRaw("content", toString(c.Config["content"])))
		case "IMAGE":
			if u, err := url.Parse(text(toString(c.Config["src"]))); err == nil && u.Scheme == "https" && u.Host != "" {
				v.Src = u.String()
			}
		case "NEXT_BUTTON", "PREVIOUS_BUTTON":
			v.ButtonText = pick("text", toString(c.Config["text"]))
		case "JUMP_BUTTON":
			v.ButtonText, v.Nav = pick("text", toString(c.Config["text"])), "jump:"+c.ID
		case "RESEND_BUTTON":
			v.ButtonText, v.Nav = pick("button_text", toString(c.Config["button_text"])), "resend:"+c.ID
		case "RECAPTCHA":
			data.CaptchaSiteKey = toString(c.Config["site_key"])
		case "LEGAL":
			v.HTML = htmlText(pickRaw("text", toString(c.Config["text"])))
			v.Value = boolValue(j.Fields[c.ID])
		case "BOOLEAN":
			v.Value = boolValue(j.Fields[c.ID])
		case "CHOICE", "DROPDOWN", "CARDS":
			v.Multiple, _ = c.Config["multiple"].(bool)
			opts, _ := c.Config["options"].([]any)
			for _, x := range opts {
				m, _ := x.(map[string]any)
				val := toString(m["value"])
				v.Options = append(v.Options, ui.FormOption{Value: val, Label: text(toString(m["label"])), Selected: selected(j.Fields[c.ID], val)})
			}
		default:
			v.InputType = map[string]string{"TEXT": "text", "EMAIL": "email", "NUMBER": "number", "PASSWORD": "password", "DATE": "date", "TEL": "tel", "URL": "url"}[c.Type]
			if c.Type == "DATE" && toString(c.Config["format"]) == "TIME" {
				v.InputType = "time"
			}
			v.Multiline, _ = c.Config["multiline"].(bool)
			v.MinLength, v.MaxLength, v.Min, v.Max = cfgN("min_length"), cfgN("max_length"), cfgN("min_value"), cfgN("max_value")
			if c.Type != "PASSWORD" {
				if cur, ok := j.Fields[c.ID]; ok {
					v.Value = toString(cur)
				} else {
					v.Value = text(toString(c.Config["default_value"]))
				}
			}
		}
		data.Components = append(data.Components, v)
	}
	return data
}

func boolValue(v any) string {
	if b, _ := v.(bool); b {
		return "true"
	}
	return ""
}

func selected(cur any, val string) bool {
	switch t := cur.(type) {
	case string:
		return t == val
	case []any:
		for _, x := range t {
			if toString(x) == val {
				return true
			}
		}
	}
	return false
}

// message localizes an error code: the form's messages.errors override,
// then the catalog; any other text (a flow's ERROR_MESSAGE) is shown as is.
func (d *Definition) message(l *i18n.Localizer, code string) string {
	if code == "" {
		return ""
	}
	if errs, ok := d.Messages["errors"].(map[string]any); ok {
		if s, ok := errs[code].(string); ok && s != "" {
			return s
		}
	}
	if key, ok := i18n.FormErrorKey(code); ok {
		return l.T(key)
	}
	return code
}

// translation is the per-language overlay of a component's texts (FF-13):
// translations["<lang>"]["<component id>"] = {"label": …, "hint": …, …}.
func (d *Definition) translation(lang, id string) map[string]any {
	if lang == "" || d.Translations == nil {
		return nil
	}
	byLang, _ := d.Translations[lang].(map[string]any)
	m, _ := byLang[id].(map[string]any)
	return m
}

// safeCSS keeps the form CSS up to its first "<", so it can never close
// its style element, bounded to 16 KiB.
func safeCSS(css string) template.CSS {
	if i := strings.IndexByte(css, '<'); i >= 0 {
		css = css[:i]
	}
	if len(css) > 16<<10 {
		css = css[:16<<10]
	}
	return template.CSS(css) // #nosec G203 -- cut before any "<"; style-src is nonce-only
}

// allowed are the formatting elements form HTML keeps; every attribute is
// dropped except an https or mailto href on links. The content of script,
// style and other raw elements is dropped too.
var allowed = map[atom.Atom]bool{atom.B: true, atom.Strong: true, atom.I: true, atom.Em: true, atom.U: true, atom.Br: true, atom.P: true, atom.A: true,
	atom.Span: true, atom.Div: true, atom.H1: true, atom.H2: true, atom.H3: true, atom.H4: true, atom.Ul: true, atom.Ol: true, atom.Li: true, atom.Small: true, atom.Hr: true}

var dropContent = map[atom.Atom]bool{atom.Script: true, atom.Style: true, atom.Iframe: true, atom.Object: true, atom.Embed: true, atom.Noscript: true, atom.Template: true, atom.Textarea: true, atom.Title: true, atom.Svg: true, atom.Math: true}

const maxHTMLBytes = 32 << 10

func sanitize(s string) template.HTML {
	if len(s) > maxHTMLBytes {
		s = s[:maxHTMLBytes]
	}
	var b strings.Builder
	z := html.NewTokenizer(strings.NewReader(s))
	var open []atom.Atom
	skip := 0
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			for i := len(open) - 1; i >= 0; i-- {
				b.WriteString("</" + open[i].String() + ">")
			}
			return template.HTML(b.String()) // #nosec G203 -- built only from allowlisted tags and escaped text
		case html.TextToken:
			if skip == 0 {
				b.WriteString(html.EscapeString(string(z.Text())))
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			if dropContent[t.DataAtom] {
				if tt == html.StartTagToken {
					skip++
				}
				continue
			}
			if skip > 0 || !allowed[t.DataAtom] {
				continue
			}
			if t.DataAtom == atom.Br || t.DataAtom == atom.Hr {
				b.WriteString("<" + t.DataAtom.String() + ">")
				continue
			}
			if t.DataAtom == atom.A {
				href := ""
				for _, a := range t.Attr {
					if a.Key == "href" && a.Namespace == "" {
						if u, err := url.Parse(strings.TrimSpace(a.Val)); err == nil && (u.Scheme == "https" && u.Host != "" || u.Scheme == "mailto") {
							href = u.String()
						}
					}
				}
				if href != "" {
					b.WriteString(`<a href="` + html.EscapeString(href) + `" rel="noopener noreferrer" target="_blank">`)
				} else {
					b.WriteString("<a>")
				}
			} else {
				b.WriteString("<" + t.DataAtom.String() + ">")
			}
			if tt == html.StartTagToken {
				open = append(open, t.DataAtom)
			}
		case html.EndTagToken:
			t := z.Token()
			if dropContent[t.DataAtom] {
				if skip > 0 {
					skip--
				}
				continue
			}
			if skip > 0 {
				continue
			}
			for i := len(open) - 1; i >= 0; i-- {
				if open[i] == t.DataAtom {
					for k := len(open) - 1; k >= i; k-- {
						b.WriteString("</" + open[k].String() + ">")
					}
					open = open[:i]
					break
				}
			}
		}
	}
}
