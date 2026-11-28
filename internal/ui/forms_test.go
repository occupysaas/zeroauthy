package ui

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFormStepCaptchaPolicy(t *testing.T) {
	w := httptest.NewRecorder()
	RenderFormStep(w, 200, Tenant{}, FormStepData{CaptchaSiteKey: "synthetic-site-key"})
	csp := w.Header().Get("Content-Security-Policy")
	for _, directive := range []string{"https://www.gstatic.com/recaptcha/", "frame-src https://www.google.com/recaptcha/", "connect-src https://www.google.com/recaptcha/"} {
		if !strings.Contains(csp, directive) {
			t.Errorf("missing %s", directive)
		}
	}
}
