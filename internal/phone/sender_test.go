package phone

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

type captured struct {
	method, path, auth string
	form               url.Values
	header             http.Header
	raw                []byte
}

func fake(t *testing.T, status int, ctype, body string) (*httptest.Server, *captured, *int32) {
	t.Helper()
	c := &captured{}
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		raw, _ := io.ReadAll(r.Body)
		c.method, c.path, c.auth, c.header = r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Clone()
		c.form, _ = url.ParseQuery(string(raw))
		c.raw = raw
		w.Header().Set("Content-Type", ctype)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, c, &n
}

func useEndpoints(t *testing.T, twilio, sns string) {
	t.Helper()
	t.Cleanup(SnapshotTestEndpoints())
	SetTestEndpoints(twilio, sns)
}

func useLox24Endpoint(t *testing.T, endpoint string) {
	t.Helper()
	t.Cleanup(SnapshotTestEndpoints())
	SetTestLox24Endpoint(endpoint)
}

func TestTwilioTextRequest(t *testing.T) {
	srv, c, _ := fake(t, 201, "application/json", `{"sid":"SM123"}`)
	useEndpoints(t, srv.URL, "")
	s := NewTwilio(TwilioConfig{SID: "AC1", AuthToken: "tok", DefaultFrom: "+15550001111"}, NewHTTPClient())
	res, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "text", Body: "code 123456"})
	if err != nil || res.ProviderMessageID != "SM123" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if c.method != "POST" || c.path != "/2010-04-01/Accounts/AC1/Messages.json" {
		t.Fatalf("%s %s", c.method, c.path)
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", c.auth)
	if u, p, ok := req.BasicAuth(); !ok || u != "AC1" || p != "tok" {
		t.Fatalf("auth=%q", c.auth)
	}
	if c.form.Get("To") != "+14155550100" || c.form.Get("Body") != "code 123456" || c.form.Get("From") != "+15550001111" || c.form.Get("MessagingServiceSid") != "" {
		t.Fatalf("form=%v", c.form)
	}
	s = NewTwilio(TwilioConfig{SID: "AC1", AuthToken: "tok", MessagingServiceSID: "MG9"}, NewHTTPClient())
	if _, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "text", Body: "x"}); err != nil {
		t.Fatal(err)
	}
	if c.form.Get("MessagingServiceSid") != "MG9" || c.form.Get("From") != "" {
		t.Fatalf("form=%v", c.form)
	}
}

func TestTwilioVoiceRequest(t *testing.T) {
	srv, c, _ := fake(t, 201, "application/json", `{"sid":"CA1"}`)
	useEndpoints(t, srv.URL, "")
	s := NewTwilio(TwilioConfig{SID: "AC1", AuthToken: "tok", DefaultFrom: "+15550001111"}, NewHTTPClient())
	res, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "voice", Body: `a<b & "c"`})
	if err != nil || res.ProviderMessageID != "CA1" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if c.path != "/2010-04-01/Accounts/AC1/Calls.json" || c.form.Get("From") != "+15550001111" {
		t.Fatalf("%s %v", c.path, c.form)
	}
	if got := c.form.Get("Twiml"); got != `<Response><Say>a&lt;b &amp; &#34;c&#34;</Say></Response>` {
		t.Fatalf("twiml=%s", got)
	}
	s = NewTwilio(TwilioConfig{SID: "AC1", AuthToken: "tok", MessagingServiceSID: "MG9"}, NewHTTPClient())
	if _, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "voice", Body: "x"}); ClassOf(err) != ClassUnsupportedDelivery {
		t.Fatalf("err=%v", err)
	}
}

func TestTwilioErrorClasses(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   ErrorClass
	}{
		{400, `{"code":21211,"message":"invalid To"}`, ClassInvalidNumber},
		{401, `{"code":20003,"message":"auth"}`, ClassProviderAuth},
		{429, `{"code":20429}`, ClassRateLimited},
		{429, ``, ClassRateLimited},
		{503, `oops`, ClassTransient},
		{400, `{"code":21610}`, ClassUnreachable},
	}
	for _, tc := range cases {
		srv, _, _ := fake(t, tc.status, "application/json", tc.body)
		useEndpoints(t, srv.URL, "")
		s := NewTwilio(TwilioConfig{SID: "AC1", AuthToken: "tok", DefaultFrom: "+1555"}, NewHTTPClient())
		_, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "text", Body: "x"})
		if ClassOf(err) != tc.want {
			t.Errorf("%d %s: class=%q err=%v", tc.status, tc.body, ClassOf(err), err)
		}
	}
	// Unreachable server is transient.
	srv, _, _ := fake(t, 200, "", "")
	useEndpoints(t, srv.URL, "")
	srv.Close()
	_, err := NewTwilio(TwilioConfig{SID: "AC1", DefaultFrom: "+1"}, NewHTTPClient()).Send(context.Background(), Message{To: "+14155550100", Body: "x"})
	if ClassOf(err) != ClassTransient {
		t.Fatalf("err=%v", err)
	}
}

func TestTwilioNoRedirects(t *testing.T) {
	target, _, n := fake(t, 200, "", "")
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	useEndpoints(t, redir.URL, "")
	_, err := NewTwilio(TwilioConfig{SID: "AC1", DefaultFrom: "+1"}, NewHTTPClient()).Send(context.Background(), Message{To: "+14155550100", Body: "x"})
	if err == nil || atomic.LoadInt32(n) != 0 {
		t.Fatalf("err=%v followed=%d", err, atomic.LoadInt32(n))
	}
}

func TestProductionClientBlocksPrivate(t *testing.T) {
	useEndpoints(t, "", "")
	srv, _, n := fake(t, 200, "", "")
	Endpoints.Twilio = srv.URL // loopback while the guard is on
	_, err := NewTwilio(TwilioConfig{SID: "AC1", DefaultFrom: "+1"}, NewHTTPClient()).Send(context.Background(), Message{To: "+14155550100", Body: "x"})
	if ClassOf(err) != ClassTransient || atomic.LoadInt32(n) != 0 {
		t.Fatalf("err=%v hits=%d", err, atomic.LoadInt32(n))
	}
}

func TestSNSPublishSigned(t *testing.T) {
	srv, c, _ := fake(t, 200, "text/xml", `<PublishResponse><PublishResult><MessageId>mid-1</MessageId></PublishResult></PublishResponse>`)
	useEndpoints(t, "", srv.URL)
	s := NewSNS(SNSConfig{Region: "eu-west-1", AccessKeyID: "AKID", Secret: "sek", SenderID: "ACME", SMSType: "Transactional"}, NewHTTPClient())
	res, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "text", Body: "code 1"})
	if err != nil || res.ProviderMessageID != "mid-1" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	f := c.form
	if c.method != "POST" || f.Get("Action") != "Publish" || f.Get("PhoneNumber") != "+14155550100" || f.Get("Message") != "code 1" {
		t.Fatalf("form=%v", f)
	}
	if f.Get("MessageAttributes.entry.1.Name") != "AWS.SNS.SMS.SenderID" || f.Get("MessageAttributes.entry.1.Value.StringValue") != "ACME" ||
		f.Get("MessageAttributes.entry.2.Name") != "AWS.SNS.SMS.SMSType" || f.Get("MessageAttributes.entry.2.Value.StringValue") != "Transactional" ||
		f.Get("MessageAttributes.entry.2.Value.DataType") != "String" {
		t.Fatalf("attrs=%v", f)
	}
	if !strings.HasPrefix(c.auth, "AWS4-HMAC-SHA256 Credential=AKID/") || !strings.Contains(c.auth, "/eu-west-1/sns/aws4_request") ||
		!strings.Contains(c.auth, "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date") || c.header.Get("X-Amz-Date") == "" {
		t.Fatalf("auth=%s", c.auth)
	}
}

func TestSNSErrorClasses(t *testing.T) {
	cases := map[string]struct {
		status int
		want   ErrorClass
	}{
		"InvalidParameter":   {400, ClassInvalidNumber},
		"AuthorizationError": {403, ClassProviderAuth},
		"Throttling":         {400, ClassRateLimited},
		"InternalFailure":    {500, ClassTransient},
		"OptedOut":           {400, ClassUnreachable},
	}
	for code, tc := range cases {
		srv, _, _ := fake(t, tc.status, "text/xml", `<ErrorResponse><Error><Code>`+code+`</Code></Error></ErrorResponse>`)
		useEndpoints(t, "", srv.URL)
		_, err := NewSNS(SNSConfig{Region: "us-east-1"}, NewHTTPClient()).Send(context.Background(), Message{To: "+14155550100", Body: "x"})
		if ClassOf(err) != tc.want {
			t.Errorf("%s: class=%q", code, ClassOf(err))
		}
	}
}

func TestSNSVoiceUnsupported(t *testing.T) {
	srv, _, n := fake(t, 200, "", "")
	useEndpoints(t, "", srv.URL)
	_, err := NewSNS(SNSConfig{Region: "us-east-1"}, NewHTTPClient()).Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "voice", Body: "x"})
	if ClassOf(err) != ClassUnsupportedDelivery || atomic.LoadInt32(n) != 0 {
		t.Fatalf("err=%v hits=%d", err, atomic.LoadInt32(n))
	}
}

func TestLox24TextRequest(t *testing.T) {
	srv, c, _ := fake(t, 201, "application/json", `{"uuid":"u-1"}`)
	useLox24Endpoint(t, srv.URL+"/")
	s := NewLox24(Lox24Config{Token: "lox-token"}, NewHTTPClient())
	res, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "text", Body: "hello"})
	if err != nil || res.ProviderMessageID != "u-1" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if c.method != "POST" || c.path != "/sms" {
		t.Fatalf("%s %s", c.method, c.path)
	}
	if c.header.Get("Accept") != "application/json" || c.header.Get("Content-Type") != "application/json" || c.header.Get("X-LOX24-AUTH-TOKEN") != "lox-token" {
		t.Fatalf("headers=%v", c.header)
	}
	decode := func() map[string]any {
		t.Helper()
		var body map[string]any
		if err := json.Unmarshal(c.raw, &body); err != nil {
			t.Fatalf("body=%s err=%v", c.raw, err)
		}
		return body
	}
	body := decode()
	if body["sender_id"] != "Auth" || body["service_code"] != "direct" || body["text"] != "hello" || body["phone"] != "+14155550100" {
		t.Fatalf("body=%v", body)
	}
	if _, ok := body["voice_lang"]; ok {
		t.Fatalf("text body must omit voice_lang: %v", body)
	}
	if _, ok := body["attempts_count_max"]; ok {
		t.Fatalf("text body must omit attempts_count_max: %v", body)
	}
	s = NewLox24(Lox24Config{Token: "lox-token", SenderID: "Brand1"}, NewHTTPClient())
	if _, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "text", Body: "x"}); err != nil {
		t.Fatal(err)
	}
	if body = decode(); body["sender_id"] != "Brand1" {
		t.Fatalf("sender_id=%v", body["sender_id"])
	}
	if _, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "text", Body: "x", From: "+15550001111"}); err != nil {
		t.Fatal(err)
	}
	if body = decode(); body["sender_id"] != "+15550001111" {
		t.Fatalf("sender_id=%v", body["sender_id"])
	}
}

func TestLox24VoiceSSMLRequest(t *testing.T) {
	srv, c, _ := fake(t, 201, "application/json", `{"uuid":"u-2"}`)
	useLox24Endpoint(t, srv.URL)
	s := NewLox24(Lox24Config{Token: "lox-token", SenderID: "+491701234567"}, NewHTTPClient())
	ctx := WithRequest(context.Background(), Request{Language: "pl-PL"})
	res, err := s.Send(ctx, Message{To: "+14155550100", DeliveryMethod: "voice", Body: `Your code is 1.2.3.4.5.6 <&>`, Code: "123456", Locale: "de"})
	if err != nil || res.ProviderMessageID != "u-2" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	var body map[string]any
	if err := json.Unmarshal(c.raw, &body); err != nil {
		t.Fatal(err)
	}
	if body["service_code"] != "text2speech_ssml" || body["text"] != `<speak>Your code is <say-as interpret-as="characters">123456</say-as> &lt;&amp;&gt;</speak>` || body["voice_lang"] != "PL" || body["sender_id"] != "+491701234567" || body["attempts_count_max"] != float64(1) {
		t.Fatalf("body=%v", body)
	}
	if _, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "voice", Body: "code 123456 &", Code: "123456", Locale: "uk"}); err != nil {
		t.Fatal(err)
	}
	body = nil
	if err := json.Unmarshal(c.raw, &body); err != nil {
		t.Fatal(err)
	}
	if body["text"] != `<speak>code <say-as interpret-as="characters">123456</say-as> &amp;</speak>` || body["voice_lang"] != "UK" {
		t.Fatalf("body=%v", body)
	}
	for _, tc := range []struct {
		ctx    context.Context
		locale string
		want   string
	}{
		{context.Background(), "pl-PL", "PL"},
		{context.Background(), "uk", "UK"},
		{WithRequest(context.Background(), Request{Language: "de-DE"}), "pl", "DE"},
		{context.Background(), "xx-YY", ""},
		{context.Background(), "", ""},
	} {
		if _, err := s.Send(tc.ctx, Message{To: "+14155550100", DeliveryMethod: "voice", Body: "x", Locale: tc.locale}); err != nil {
			t.Fatal(err)
		}
		body = nil
		if err := json.Unmarshal(c.raw, &body); err != nil {
			t.Fatal(err)
		}
		got, ok := body["voice_lang"]
		if tc.want == "" {
			if ok {
				t.Errorf("locale %q: unexpected voice_lang %v", tc.locale, got)
			}
		} else if !ok || got != tc.want {
			t.Errorf("locale %q: voice_lang=%v want %q", tc.locale, got, tc.want)
		}
	}
}

func TestLox24VoiceRequiresE164SenderID(t *testing.T) {
	srv, c, n := fake(t, 201, "application/json", `{"uuid":"u-3"}`)
	useLox24Endpoint(t, srv.URL)
	for _, cfg := range []Lox24Config{
		{Token: "lox-token"},
		{Token: "lox-token", SenderID: "Brand1"},
		{Token: "lox-token", SenderID: "   "},
	} {
		s := NewLox24(cfg, NewHTTPClient())
		_, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "voice", Body: "x", From: "Acme"})
		if ClassOf(err) != ClassUnsupportedDelivery || atomic.LoadInt32(n) != 0 {
			t.Fatalf("cfg=%+v err=%v hits=%d", cfg, err, atomic.LoadInt32(n))
		}
	}
	// A template from that is E.164 wins over the provider sender_id.
	s := NewLox24(Lox24Config{Token: "lox-token", SenderID: "Brand1"}, NewHTTPClient())
	if _, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "voice", Body: "x", From: "+15550001111"}); err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(c.raw, &body); err != nil {
		t.Fatal(err)
	}
	if body["sender_id"] != "+15550001111" {
		t.Fatalf("sender_id=%v", body["sender_id"])
	}
}

func TestLox24TextSenderIDFallback(t *testing.T) {
	srv, c, _ := fake(t, 201, "application/json", `{"uuid":"u-4"}`)
	useLox24Endpoint(t, srv.URL)
	s := NewLox24(Lox24Config{Token: "lox-token", SenderID: "   "}, NewHTTPClient())
	if _, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "text", Body: "x", From: "   "}); err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(c.raw, &body); err != nil {
		t.Fatal(err)
	}
	if body["sender_id"] != "Auth" {
		t.Fatalf("sender_id=%v", body["sender_id"])
	}
}

func TestLox24TextValidation(t *testing.T) {
	cases := []struct {
		name     string
		delivery string
		body     string
		ok       bool
	}{
		{"blank text", "text", "", false},
		{"whitespace text", "text", "   \n\t", false},
		{"blank voice", "voice", "", false},
		{"whitespace voice", "voice", "   \n\t", false},
		{"invalid utf8", "text", "\xff", false},
		{"1530 gsm", "text", strings.Repeat("a", 1530), true},
		{"1531 gsm", "text", strings.Repeat("a", 1531), false},
		{"1531 marker body", "text", strings.Repeat("Z", 1531), false},
		{"765 extended", "text", strings.Repeat("€", 765), true},
		{"766 extended", "text", strings.Repeat("€", 766), false},
		{"1529 gsm plus extended", "text", strings.Repeat("a", 1529) + "€", false},
		{"670 unicode", "text", strings.Repeat("П", 670), true},
		{"671 unicode", "text", strings.Repeat("П", 671), false},
		{"670 gsm plus unicode", "text", strings.Repeat("a", 670) + "П", false},
		{"voice ssml over unicode limit", "voice", strings.Repeat("П", 660), false},
		{"voice ssml unicode within limit", "voice", strings.Repeat("П", 600), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, n := fake(t, 201, "application/json", `{"uuid":"u-ok"}`)
			useLox24Endpoint(t, srv.URL)
			s := NewLox24(Lox24Config{Token: "secret-token", SenderID: "+491701234567"}, NewHTTPClient())
			_, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: tc.delivery, Body: tc.body, Code: "987654"})
			if tc.ok {
				if err != nil || atomic.LoadInt32(n) != 1 {
					t.Fatalf("err=%v hits=%d", err, atomic.LoadInt32(n))
				}
				return
			}
			if ClassOf(err) != ClassUnsupportedDelivery || atomic.LoadInt32(n) != 0 {
				t.Fatalf("class=%q err=%v hits=%d", ClassOf(err), err, atomic.LoadInt32(n))
			}
			for _, bad := range []string{"secret-token", "987654", "+14155550100", "14155550100", "ZZZZZZZZ"} {
				if strings.Contains(err.Error(), bad) {
					t.Fatalf("error leaks %q: %v", bad, err)
				}
			}
		})
	}
}

func TestLox24ErrorClasses(t *testing.T) {
	sentinelToken := "lox-secret-token"
	for _, tc := range []struct {
		status int
		body   string
		want   ErrorClass
	}{
		{400, `{"violations":[{"propertyPath":"phone","message":"bad +14155550100"}]}`, ClassInvalidNumber},
		{422, `{"detail":"phone is invalid"}`, ClassInvalidNumber},
		{400, `{"violations":[{"propertyPath":"text","message":"long"}]}`, ClassUnreachable},
		{401, `{"detail":"bad token"}`, ClassProviderAuth},
		{403, `{"detail":"forbidden"}`, ClassUnreachable},
		{429, `{"detail":"slow down"}`, ClassRateLimited},
		{402, `{"detail":"no credit"}`, ClassUnreachable},
		{503, `oops`, ClassTransient},
	} {
		srv, _, _ := fake(t, tc.status, "application/json", tc.body)
		useLox24Endpoint(t, srv.URL)
		s := NewLox24(Lox24Config{Token: sentinelToken}, NewHTTPClient())
		_, err := s.Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "text", Body: "x", Code: "424242"})
		if ClassOf(err) != tc.want {
			t.Errorf("%d %s: class=%q err=%v", tc.status, tc.body, ClassOf(err), err)
		}
		if err != nil {
			for _, bad := range []string{sentinelToken, "424242", "+14155550100", "14155550100", "bad token"} {
				if strings.Contains(err.Error(), bad) {
					t.Errorf("%d %s: error leaks %q: %v", tc.status, tc.body, bad, err)
				}
			}
		}
	}
	// Unreachable server is transient.
	srv, _, _ := fake(t, 200, "", "")
	useLox24Endpoint(t, srv.URL)
	srv.Close()
	_, err := NewLox24(Lox24Config{Token: "tok"}, NewHTTPClient()).Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "text", Body: "x"})
	if ClassOf(err) != ClassTransient {
		t.Fatalf("network err=%v", err)
	}
	// Unknown delivery method makes no HTTP call.
	srv, _, n := fake(t, 201, "application/json", `{"uuid":"u"}`)
	useLox24Endpoint(t, srv.URL)
	_, err = NewLox24(Lox24Config{Token: "tok"}, NewHTTPClient()).Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "fax", Body: "x"})
	if ClassOf(err) != ClassUnsupportedDelivery || atomic.LoadInt32(n) != 0 {
		t.Fatalf("err=%v hits=%d", err, atomic.LoadInt32(n))
	}
	// No redirects.
	target, _, followed := fake(t, 201, "application/json", `{"uuid":"u"}`)
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	useLox24Endpoint(t, redir.URL)
	_, err = NewLox24(Lox24Config{Token: "tok"}, NewHTTPClient()).Send(context.Background(), Message{To: "+14155550100", DeliveryMethod: "text", Body: "x"})
	if err == nil || atomic.LoadInt32(followed) != 0 {
		t.Fatalf("err=%v followed=%d", err, atomic.LoadInt32(followed))
	}
}

func TestSenderNeverLogsSecrets(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	srv, _, _ := fake(t, 400, "application/json", `{"code":21211,"message":"bad +14155550100 code 424242"}`)
	useEndpoints(t, srv.URL, srv.URL)
	useLox24Endpoint(t, srv.URL)
	m := Message{To: "+14155550100", DeliveryMethod: "text", Body: "your code is 424242", Code: "424242"}
	_, _ = NewTwilio(TwilioConfig{SID: "AC1", AuthToken: "twilio-secret-token", DefaultFrom: "+1555"}, NewHTTPClient()).Send(context.Background(), m)
	_, _ = NewSNS(SNSConfig{Region: "us-east-1", AccessKeyID: "AKIDSECRETID", Secret: "sns-secret-key"}, NewHTTPClient()).Send(context.Background(), m)
	_, _ = NewLox24(Lox24Config{Token: "lox24-secret-token", SenderID: "Auth"}, NewHTTPClient()).Send(context.Background(), m)
	out := buf.String()
	if out == "" {
		t.Fatal("expected a masked failure log")
	}
	for _, bad := range []string{"twilio-secret-token", "sns-secret-key", "AKIDSECRETID", "lox24-secret-token", "424242", "+14155550100", "14155550100"} {
		if strings.Contains(out, bad) {
			t.Fatalf("log leaks %q: %s", bad, out)
		}
	}
}
