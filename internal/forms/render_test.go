package forms

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/i18n"
	"github.com/zeroauthy/zeroauthy/internal/ui"
)

func renderStep(t *testing.T, e *env, form map[string]any, out func(*Outcome), lang string) string {
	t.Helper()
	d := e.def(form)
	j, o, err := e.r.Begin(context.Background(), "ten_a", d, Prefill{Vars: map[string]any{"greeting": "Hi <Jane>"}, Context: ctxData})
	if err != nil {
		t.Fatal(err)
	}
	if out != nil {
		out(o)
	}
	l := i18n.Default()
	if lang == "fr" {
		l = i18n.New(nil, "fr")
	}
	view := View(d, j, o, ViewOptions{Language: lang, State: "st-1", CSRF: "csrf-1", Action: "/u/forms/ap_1", Localizer: l})
	w := httptest.NewRecorder()
	ui.RenderFormStep(w, 200, ui.Tenant{Name: "Acme", L: l}, view)
	if w.Code != 200 {
		t.Fatalf("render %d %s", w.Code, w.Body)
	}
	return w.Body.String()
}

func TestFormRenderComponents(t *testing.T) {
	e := newEnv(t)
	form := map[string]any{"start": map[string]any{"next_node": "one"}, "nodes": []any{step("one", "$ending",
		block("intro", "RICH_TEXT", map[string]any{"content": "<p>{{vars.greeting}}</p>"}),
		block("line", "DIVIDER", nil),
		block("logo", "IMAGE", map[string]any{"src": "https://cdn.example.test/logo.png"}),
		block("bad_logo", "IMAGE", map[string]any{"src": "javascript:alert(1)"}),
		field("first", "TEXT", true, map[string]any{"placeholder": "Your name", "max_length": 20}),
		field("mail", "EMAIL", false, nil),
		field("n", "NUMBER", false, map[string]any{"min_value": 1}),
		field("pw", "PASSWORD", false, nil),
		field("terms", "LEGAL", true, map[string]any{"text": "I accept <a href=\"https://acme.test/terms\">the terms</a>"}),
		field("color", "CHOICE", false, map[string]any{"options": []any{map[string]any{"value": "red", "label": "Red"}, map[string]any{"value": "blue", "label": "Blue"}}}),
		field("size", "DROPDOWN", false, map[string]any{"options": []any{map[string]any{"value": "s", "label": "Small"}}}),
		field("when", "DATE", false, nil),
		field("tel", "TEL", false, nil),
		field("site", "URL", false, nil),
		field("card", "PAYMENT", false, nil),
		block("back", "PREVIOUS_BUTTON", map[string]any{"text": "Back"}),
		block("skip", "JUMP_BUTTON", map[string]any{"text": "Skip", "next_node": "$ending"}),
		block("next", "NEXT_BUTTON", map[string]any{"text": "Continue"}),
	)}}
	body := renderStep(t, e, form, nil, "en")
	for _, want := range []string{
		`name="state" value="st-1"`, `name="csrf" value="csrf-1"`, `action="/u/forms/ap_1"`,
		`<p>Hi &lt;Jane&gt;</p>`, `<hr`, `src="https://cdn.example.test/logo.png"`,
		`name="first"`, `placeholder="Your name"`, `maxlength="20"`, `required`,
		`type="email" name="mail"`, `type="number" name="n"`, `min="1"`, `type="password" name="pw"`,
		`type="checkbox" name="terms"`, `href="https://acme.test/terms"`,
		`type="radio" name="color" value="red"`, `<select id="size" name="size"`, `type="date" name="when"`, `type="tel" name="tel"`, `type="url" name="site"`,
		`name="nav" value="previous"`, `name="nav" value="jump:skip"`, `>Continue<`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, "javascript:") || !strings.Contains(body, "This field is not available") {
		t.Errorf("unsafe image or missing unavailable notice")
	}
}

// TestFormHTMLSanitized (Review Focus 2): HTML and rich text blocks keep
// formatting only: no scripts, event handlers or javascript: URLs, and
// form CSS cannot close its style element.
func TestFormHTMLSanitized(t *testing.T) {
	e := newEnv(t)
	evil := `<script>alert(1)</script><img src=x onerror="alert(2)"><a href="javascript:alert(3)">x</a><b onclick="x()">bold</b><iframe src="https://evil.test"></iframe><style>body{}</style>`
	form := map[string]any{"start": map[string]any{"next_node": "one"}, "style": map[string]any{"css": "p{color:red}</style><script>alert(4)</script>"},
		"nodes": []any{step("one", "$ending", block("h", "HTML", map[string]any{"content": evil}), block("r", "RICH_TEXT", map[string]any{"content": evil}))}}
	body := renderStep(t, e, form, nil, "en")
	low := strings.ToLower(body)
	for _, bad := range []string{"alert(1)", "onerror", "javascript:", "onclick", "<iframe", "alert(4)", "body{}"} {
		if strings.Contains(low, bad) {
			t.Errorf("rendered %q", bad)
		}
	}
	if !strings.Contains(body, "<b>bold</b>") || !strings.Contains(body, "p{color:red}") {
		t.Errorf("lost safe content")
	}
}

func TestFormValidationMessagesPerLanguage(t *testing.T) {
	e := newEnv(t)
	form := map[string]any{"start": map[string]any{"next_node": "one"}, "languages": map[string]any{"primary": "en"},
		"translations": map[string]any{"fr": map[string]any{"first": map[string]any{"label": "Prénom"}}},
		"nodes":        []any{step("one", "$ending", map[string]any{"id": "first", "category": "FIELD", "type": "TEXT", "required": true, "label": "First name"}, field("n", "NUMBER", false, nil))}}
	errs := func(o *Outcome) { o.Errors = map[string]string{"first": ErrRequired, "n": ErrInvalidNumber} }
	en := renderStep(t, e, form, errs, "en")
	fr := renderStep(t, e, form, errs, "fr")
	if !strings.Contains(en, "First name") || !strings.Contains(en, "This field is required") || !strings.Contains(en, "Enter a number") {
		t.Errorf("en: %s", en)
	}
	if !strings.Contains(fr, "Prénom") || !strings.Contains(fr, "Ce champ est obligatoire") {
		t.Errorf("fr messages missing")
	}
	form["messages"] = map[string]any{"errors": map[string]any{"required": "Please fill this in"}}
	if custom := renderStep(t, e, form, errs, "en"); !strings.Contains(custom, "Please fill this in") {
		t.Errorf("custom message missing")
	}
}

func TestFormErrorAndRedirectEnding(t *testing.T) {
	e := newEnv(t)
	form := map[string]any{"start": map[string]any{"next_node": "one"}, "nodes": []any{step("one", "$ending", field("first", "TEXT", false, nil))}}
	body := renderStep(t, e, form, func(o *Outcome) { o.FormError = "No <way>" }, "en")
	if !strings.Contains(body, `role="alert"`) || !strings.Contains(body, "No &lt;way&gt;") {
		t.Errorf("form error not shown escaped")
	}
}
