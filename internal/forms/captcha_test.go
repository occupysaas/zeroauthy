package forms

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRecaptchaVerifier(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		ok := r.PostForm.Get("secret") == "widget-secret" && r.PostForm.Get("response") == "good"
		w.Header().Set("Content-Type", "application/json")
		if ok {
			_, _ = w.Write([]byte(`{"success":true}`))
		} else {
			_, _ = w.Write([]byte(`{"success":false}`))
		}
	}))
	defer srv.Close()
	v := RecaptchaVerifier(srv.URL, srv.Client())
	for _, c := range []struct {
		secret, resp string
		want         bool
	}{{"widget-secret", "good", true}, {"widget-secret", "bad", false}, {"", "good", false}, {"widget-secret", "", false}} {
		if got, _ := v(context.Background(), "site", c.secret, c.resp, ""); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}
