package forms

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/httpx"
)

// recaptchaVerifyURL is Google's documented siteverify endpoint.
const recaptchaVerifyURL = "https://www.google.com/recaptcha/api/siteverify"

// RecaptchaVerifier checks a RECAPTCHA widget response with the widget's
// own secret key (its form config) through the guarded outbound dialer.
// endpoint and client are for tests; empty and nil use Google and a
// private-address-refusing client.
func RecaptchaVerifier(endpoint string, client *http.Client) CaptchaVerifier {
	if endpoint == "" {
		endpoint = recaptchaVerifyURL
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: httpx.GuardedDialer(false)},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return func(ctx context.Context, _, secretKey, response, remoteIP string) (bool, error) {
		if secretKey == "" || response == "" || len(response) > 4096 {
			return false, nil
		}
		form := url.Values{"secret": {secretKey}, "response": {response}}
		if remoteIP != "" {
			form.Set("remoteip", remoteIP)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return false, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			return false, err
		}
		defer resp.Body.Close()
		var out struct {
			Success bool `json:"success"`
		}
		if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out) != nil {
			return false, nil
		}
		return out.Success, nil
	}
}
