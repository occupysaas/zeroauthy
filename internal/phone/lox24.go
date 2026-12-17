package phone

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

type Lox24Config struct{ Token, SenderID string }

type lox24 struct {
	cfg Lox24Config
	hc  *http.Client
}

var (
	lox24SenderRE = regexp.MustCompile(`^(\+?[1-9]\d{0,14}|[A-Za-z0-9 ]{1,11})$`)
	lox24E164RE   = regexp.MustCompile(`^\+[1-9]\d{1,14}$`)
)

var lox24VoiceLangs = []string{"EN", "DE", "FR", "IT", "ES", "PL", "NL", "RO", "PT", "CS", "HU", "SV", "DA", "FI", "SK", "HR", "TR", "RU", "BG", "UK"}

func lox24SenderIDValid(s string) bool {
	return strings.TrimSpace(s) != "" && lox24SenderRE.MatchString(s)
}

func lox24E164Valid(s string) bool { return lox24E164RE.MatchString(s) }

const (
	lox24MaxGSMChars     = 1530
	lox24MaxUnicodeChars = 670
)

const lox24GSMBasic = "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ" +
	" !\"#$%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§" +
	"¿abcdefghijklmnopqrstuvwxyzäöñüà¤"

const lox24GSMExtended = "^€{}\\[]~|\f"

func lox24TextAllowed(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	gsm, runes := 0, 0
	unicode := false
	for _, r := range s {
		runes++
		switch {
		case strings.ContainsRune(lox24GSMBasic, r):
			gsm++
		case strings.ContainsRune(lox24GSMExtended, r):
			gsm += 2
		default:
			unicode = true
		}
	}
	if unicode {
		return runes <= lox24MaxUnicodeChars
	}
	return gsm <= lox24MaxGSMChars
}

// NewLox24 sends SMS and voice through the LOX24 SMS API. A nil hc uses
// NewHTTPClient.
func NewLox24(cfg Lox24Config, hc *http.Client) Sender {
	if hc == nil {
		hc = NewHTTPClient()
	}
	return &lox24{cfg: cfg, hc: hc}
}

func (l *lox24) Send(ctx context.Context, m Message) (Result, error) {
	if strings.TrimSpace(m.Body) == "" {
		return Result{}, &SendError{Class: ClassUnsupportedDelivery, Err: errors.New("empty message body")}
	}
	payload := struct {
		SenderID         string `json:"sender_id"`
		Text             string `json:"text"`
		Phone            string `json:"phone"`
		ServiceCode      string `json:"service_code"`
		VoiceLang        string `json:"voice_lang,omitempty"`
		AttemptsCountMax int    `json:"attempts_count_max,omitempty"`
	}{Phone: m.To}
	switch m.DeliveryMethod {
	case "text", "":
		payload.ServiceCode = "direct"
		payload.Text = m.Body
		switch {
		case lox24SenderIDValid(m.From):
			payload.SenderID = m.From
		case lox24SenderIDValid(l.cfg.SenderID):
			payload.SenderID = l.cfg.SenderID
		default:
			payload.SenderID = "Auth"
		}
	case "voice":
		payload.ServiceCode = "text2speech_ssml"
		payload.Text = buildLox24SSML(m.Body, m.Code)
		payload.AttemptsCountMax = 1
		payload.VoiceLang = lox24VoiceLang(ctx, m)
		switch {
		case lox24E164Valid(m.From):
			payload.SenderID = m.From
		case lox24E164Valid(l.cfg.SenderID):
			payload.SenderID = l.cfg.SenderID
		default:
			return Result{}, &SendError{Class: ClassUnsupportedDelivery, Err: errors.New("voice needs an E.164 sender_id")}
		}
	default:
		return Result{}, &SendError{Class: ClassUnsupportedDelivery, Err: errors.New("unknown delivery method")}
	}
	if !lox24TextAllowed(payload.Text) {
		return Result{}, &SendError{Class: ClassUnsupportedDelivery, Err: errors.New("message text exceeds LOX24 length limit")}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return Result{}, &SendError{Class: ClassTransient, Err: errors.New("build request")}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(Endpoints.Lox24, "/")+"/sms", bytes.NewReader(body))
	if err != nil {
		return Result{}, &SendError{Class: ClassTransient, Err: errors.New("build request")}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-LOX24-AUTH-TOKEN", l.cfg.Token)
	resp, err := l.hc.Do(req)
	if err != nil {
		return Result{}, failed(m, ClassTransient, errors.New("request failed"))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 == 2 {
		var out struct {
			UUID string `json:"uuid"`
		}
		_ = json.Unmarshal(raw, &out)
		return Result{ProviderMessageID: out.UUID}, nil
	}
	return Result{}, failed(m, lox24Class(resp.StatusCode, raw), errors.New("lox24 status "+http.StatusText(resp.StatusCode)))
}

func buildLox24SSML(body, code string) string {
	escape := func(s string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	text := escape(body)
	if code != "" {
		escapedCode := escape(code)
		escapedSpoken := escape(SpokenCode(code))
		wrapped := `<say-as interpret-as="characters">` + escapedCode + `</say-as>`
		if strings.Contains(text, escapedSpoken) {
			text = strings.ReplaceAll(text, escapedSpoken, wrapped)
		} else {
			text = strings.ReplaceAll(text, escapedCode, wrapped)
		}
	}
	return "<speak>" + text + "</speak>"
}

func lox24VoiceLang(ctx context.Context, m Message) string {
	lang := RequestFrom(ctx).Language
	if lang == "" {
		lang = m.Locale
	}
	if i := strings.IndexAny(lang, "-_"); i >= 0 {
		lang = lang[:i]
	}
	lang = strings.ToUpper(strings.TrimSpace(lang))
	if slices.Contains(lox24VoiceLangs, lang) {
		return lang
	}
	return ""
}

func lox24Class(status int, raw []byte) ErrorClass {
	switch {
	case status == http.StatusUnauthorized:
		return ClassProviderAuth
	case status == http.StatusForbidden:
		// LOX24 answers 403 when the account is not activated.
		return ClassUnreachable
	case status == http.StatusTooManyRequests:
		return ClassRateLimited
	case status == http.StatusBadRequest || status == http.StatusUnprocessableEntity:
		if lox24PhoneViolation(raw) {
			return ClassInvalidNumber
		}
		return ClassUnreachable
	case status == http.StatusPaymentRequired:
		return ClassUnreachable
	case status >= 500:
		return ClassTransient
	}
	return ClassUnreachable
}

// lox24PhoneViolation detects the destination-phone validation failure. LOX24
// API v2 is built on API Platform with rfc_7807_compliant_errors: false and
// returns ConstraintViolationList JSON on 400/422 validation failures, with a
// detail such as "phone: Destination phone number is wrong!" and
// violations[].propertyPath.
func lox24PhoneViolation(raw []byte) bool {
	var doc struct {
		Detail     string `json:"detail"`
		Violations []struct {
			PropertyPath string `json:"propertyPath"`
		} `json:"violations"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return false
	}
	for _, v := range doc.Violations {
		if strings.Contains(strings.ToLower(v.PropertyPath), "phone") {
			return true
		}
	}
	return strings.Contains(strings.ToLower(doc.Detail), "phone")
}
