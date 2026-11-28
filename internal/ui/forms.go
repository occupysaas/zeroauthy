package ui

import (
	"github.com/zeroauthy/zeroauthy/internal/i18n"
	"html/template"
	"net/http"
)

// FormStepData is one step of a Forms for Actions form (Plan 38b), already
// localized and sanitized by internal/forms.
type FormStepData struct {
	Action, State, CSRF string
	Title               string
	FormError           string
	Components          []FormComponentView
	// CSS is the form's style.css, cut before any "<" so it cannot leave
	// its style element.
	CSS template.CSS
	// Captcha is the RECAPTCHA widget's site key, if the step has one.
	CaptchaSiteKey string
}

// RenderFormContinue ends the submission before navigating to the local
// continuation endpoint, whose redirects may leave this origin.
func RenderFormContinue(w http.ResponseWriter, l *i18n.Localizer, action string) {
	nonce := newNonce()
	setHeaders(w, nonce, "'none'", "'none'")
	write(w, http.StatusOK, formGet, "form_get.html", map[string]any{"Action": action, "Navigate": true, "Nonce": nonce, "L": l})
}

// FormComponentView is one rendered block, field or widget.
type FormComponentView struct {
	ID, Kind             string // the component type: TEXT, EMAIL, RICH_TEXT, NEXT_BUTTON, …
	Label, Hint, Error   string
	Placeholder, Value   string
	Required, Multiple   bool
	Multiline            bool
	MinLength, MaxLength string
	Min, Max             string
	InputType            string // the HTML input type for simple fields
	Options              []FormOption
	HTML                 template.HTML // sanitized block content or legal text
	Src                  string        // IMAGE, https only
	ButtonText, Nav      string        // buttons: label and the nav value posted
	Unavailable          bool
}

// FormOption is a choice, dropdown or cards option.
type FormOption struct {
	Value, Label string
	Selected     bool
}

// RenderFormStep renders a form step; it posts back to this origin only.
func RenderFormStep(w http.ResponseWriter, status int, t Tenant, d FormStepData) {
	if d.CaptchaSiteKey != "" {
		t.Captcha = &Captcha{Provider: "recaptcha_v2", SiteKey: d.CaptchaSiteKey}
	}
	render(w, status, "form_step", t, d, "'self'")
}
