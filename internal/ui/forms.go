package ui

import (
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
	render(w, status, "form_step", t, d, "'self'")
}
