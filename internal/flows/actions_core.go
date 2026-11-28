package flows

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func jsonAction(name string, p map[string]any) (any, error) {
	switch name {
	case "CREATE_JSON":
		return p["object"], nil
	case "PARSE_JSON":
		var v any
		if err := json.Unmarshal([]byte(toString(p["json"])), &v); err != nil {
			return nil, errors.New("PARSE_JSON: the value is not JSON")
		}
		return v, nil
	case "SERIALIZE_JSON":
		if s, ok := p["object"].(string); ok {
			return s, nil
		}
		b, err := json.Marshal(p["object"])
		return string(b), err
	}
	return nil, fmt.Errorf("unsupported JSON action %s", name)
}

// XML: elements become object members; repeated elements a list; an
// element with only text its string; attributes "@name".
func xmlAction(name string, p map[string]any) (any, error) {
	switch name {
	case "PARSE_XML":
		dec := xml.NewDecoder(strings.NewReader(toString(p["xml"])))
		dec.Strict = true
		out := map[string]any{}
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, errors.New("PARSE_XML: the value is not XML")
			}
			if se, ok := tok.(xml.StartElement); ok {
				v, err := xmlElement(dec, se, 0)
				if err != nil {
					return nil, err
				}
				out[se.Name.Local] = v
				return out, nil
			}
		}
	case "SERIALIZE_XML":
		if s, ok := p["object"].(string); ok {
			return s, nil
		}
		var b strings.Builder
		m, _ := p["object"].(map[string]any)
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if err := xmlWrite(&b, k, m[k], 0); err != nil {
				return nil, err
			}
		}
		return b.String(), nil
	}
	return nil, fmt.Errorf("unsupported XML action %s", name)
}

func xmlElement(dec *xml.Decoder, se xml.StartElement, depth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("PARSE_XML: nested too deeply")
	}
	obj := map[string]any{}
	for _, a := range se.Attr {
		obj["@"+a.Name.Local] = a.Value
	}
	var text strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, errors.New("PARSE_XML: the value is not XML")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			v, err := xmlElement(dec, t, depth+1)
			if err != nil {
				return nil, err
			}
			if prev, ok := obj[t.Name.Local]; ok {
				list, isList := prev.([]any)
				if !isList {
					list = []any{prev}
				}
				obj[t.Name.Local] = append(list, v)
			} else {
				obj[t.Name.Local] = v
			}
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			s := strings.TrimSpace(text.String())
			if len(obj) == 0 {
				return s, nil
			}
			if s != "" {
				obj["#text"] = s
			}
			return obj, nil
		}
	}
}

func xmlWrite(b *strings.Builder, name string, v any, depth int) error {
	if depth > maxDepth || b.Len() > maxStringBytes {
		return errors.New("SERIALIZE_XML: value too large")
	}
	if name == "" || strings.ContainsAny(name, " <>&\"'/") {
		return fmt.Errorf("SERIALIZE_XML: invalid element name")
	}
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			if err := xmlWrite(b, name, x, depth+1); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		b.WriteString("<" + name + ">")
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if err := xmlWrite(b, k, t[k], depth+1); err != nil {
				return err
			}
		}
		b.WriteString("</" + name + ">")
		return nil
	}
	b.WriteString("<" + name + ">")
	_ = xml.EscapeText(stringWriter{b}, []byte(toString(v)))
	b.WriteString("</" + name + ">")
	return nil
}

type stringWriter struct{ b *strings.Builder }

func (w stringWriter) Write(p []byte) (int, error) { return w.b.Write(p) }

var jwtAlgs = map[string]jose.SignatureAlgorithm{"HS256": jose.HS256, "HS384": jose.HS384, "HS512": jose.HS512, "RS256": jose.RS256, "RS384": jose.RS384, "RS512": jose.RS512,
	"ES256": jose.ES256, "ES384": jose.ES384, "ES512": jose.ES512, "PS256": jose.PS256, "PS384": jose.PS384, "PS512": jose.PS512}

// jwtKeys reads a JWT vault setup: "secret" for HMAC, "private_key" and
// "public_key" (PEM) otherwise (FF-11).
func jwtKeys(setup map[string]any) (jose.SignatureAlgorithm, any, any, error) {
	alg, ok := jwtAlgs[toString(setup["algorithm"])]
	if !ok {
		return "", nil, nil, errors.New("JWT connection algorithm is not supported")
	}
	if strings.HasPrefix(string(alg), "HS") {
		secret := []byte(toString(setup["secret"]))
		if len(secret) < 32 {
			return "", nil, nil, errors.New("JWT connection secret must be at least 32 bytes")
		}
		return alg, secret, secret, nil
	}
	var signKey, verifyKey any
	if pem := toString(setup["private_key"]); pem != "" {
		k, err := parsePrivatePEM(pem)
		if err != nil {
			return "", nil, nil, err
		}
		signKey = k
		verifyKey = publicOf(k)
	}
	if pem := toString(setup["public_key"]); pem != "" {
		k, err := parsePublicPEM(pem)
		if err != nil {
			return "", nil, nil, err
		}
		verifyKey = k
	}
	if signKey == nil && verifyKey == nil {
		return "", nil, nil, errors.New("JWT connection has no key")
	}
	return alg, signKey, verifyKey, nil
}

func (r *runner) jwtAction(name string, p map[string]any) (any, error) {
	if name == "DECODE_JWT" {
		tok, err := jwt.ParseSigned(toString(p["token"]), slices.Collect(func(yield func(jose.SignatureAlgorithm) bool) {
			for _, a := range jwtAlgs {
				if !yield(a) {
					return
				}
			}
		}))
		if err != nil {
			return nil, errors.New("DECODE_JWT: the token is malformed")
		}
		var claims map[string]any
		if err := tok.UnsafeClaimsWithoutVerification(&claims); err != nil {
			return nil, errors.New("DECODE_JWT: the token is malformed")
		}
		h := tok.Headers[0]
		return map[string]any{"header": map[string]any{"alg": h.Algorithm, "kid": h.KeyID, "typ": h.ExtraHeaders["typ"]}, "payload": claims}, nil
	}
	setup, err := r.vaultSetup(p, "JWT")
	if err != nil {
		return nil, err
	}
	alg, signKey, verifyKey, err := jwtKeys(setup)
	if err != nil {
		return nil, err
	}
	switch name {
	case "SIGN_JWT":
		if signKey == nil {
			return nil, errors.New("JWT connection cannot sign")
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: signKey}, (&jose.SignerOptions{}).WithType("JWT"))
		if err != nil {
			return nil, err
		}
		claims := map[string]any{}
		if extra, ok := p["payload"].(map[string]any); ok {
			for k, v := range extra {
				claims[k] = v
			}
		}
		now := r.e.now()
		claims["iat"] = now.Unix()
		for k, src := range map[string]string{"sub": "subject", "iss": "issuer", "aud": "audience"} {
			if v := toString(p[src]); v != "" {
				claims[k] = v
			}
		}
		if exp := toString(p["expires_in"]); exp != "" {
			d, err := time.ParseDuration(exp)
			if err != nil {
				secs, e2 := strconv.Atoi(exp)
				if e2 != nil {
					return nil, errors.New("SIGN_JWT: expires_in must be a duration")
				}
				d = time.Duration(secs) * time.Second
			}
			claims["exp"] = now.Add(d).Unix()
		}
		tok, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			return nil, err
		}
		r.run.Scope.Mask(tok)
		return map[string]any{"token": tok}, nil
	case "VERIFY_JWT":
		if verifyKey == nil {
			return nil, errors.New("JWT connection cannot verify")
		}
		tok, err := jwt.ParseSigned(toString(p["token"]), []jose.SignatureAlgorithm{alg})
		if err != nil {
			return nil, errors.New("VERIFY_JWT: the token is malformed")
		}
		var std jwt.Claims
		var claims map[string]any
		if err := tok.Claims(verifyKey, &std, &claims); err != nil {
			return nil, errors.New("VERIFY_JWT: the signature is invalid")
		}
		exp := jwt.Expected{Time: r.e.now()}
		if iss := toString(p["issuer"]); iss != "" {
			exp.Issuer = iss
		}
		if aud := toString(p["audience"]); aud != "" {
			exp.AnyAudience = jwt.Audience{aud}
		}
		if err := std.ValidateWithLeeway(exp, time.Minute); err != nil {
			return nil, errors.New("VERIFY_JWT: the token claims are not valid")
		}
		return map[string]any{"header": map[string]any{"alg": tok.Headers[0].Algorithm, "kid": tok.Headers[0].KeyID}, "payload": claims}, nil
	}
	return nil, fmt.Errorf("unsupported JWT action %s", name)
}

// OTP codes live in the journey state as keyed hashes, 5 minutes, 5
// attempts, one successful use (FF-12).
const (
	otpLifetime = 5 * time.Minute
	otpAttempts = 5
)

func otpHash(ref, code string) string {
	m := hmac.New(sha256.New, []byte("flows-otp/v1:"+ref))
	m.Write([]byte(code))
	return hex.EncodeToString(m.Sum(nil))
}

func (r *runner) otpAction(name string, p map[string]any) (any, error) {
	ref := toString(p["reference"])
	if ref == "" || len(ref) > 256 {
		return nil, errors.New("OTP reference must be 1 to 256 characters")
	}
	codes, _ := r.run.State["otp"].(map[string]any)
	if codes == nil {
		codes = map[string]any{}
		r.run.State["otp"] = codes
	}
	key := otpHash("ref", ref)
	switch name {
	case "GENERATE_CODE":
		n, ok := toNumber(p["length"])
		if !ok || n < 4 || n > 10 || n != float64(int(n)) {
			return nil, errors.New("OTP length must be 4 to 10")
		}
		var b strings.Builder
		for range int(n) {
			d, err := rand.Int(rand.Reader, big.NewInt(10))
			if err != nil {
				return nil, err
			}
			b.WriteByte(byte('0' + d.Int64()))
		}
		code := b.String()
		codes[key] = map[string]any{"hash": otpHash(ref, code), "expires": float64(r.e.now().Add(otpLifetime).Unix()), "attempts": float64(0)}
		r.run.Scope.Mask(code)
		return map[string]any{"code": code}, nil
	case "VERIFY_CODE":
		rec, _ := codes[key].(map[string]any)
		valid := false
		if rec != nil {
			attempts, _ := rec["attempts"].(float64)
			expires, _ := rec["expires"].(float64)
			if attempts < otpAttempts && float64(r.e.now().Unix()) < expires {
				want, _ := rec["hash"].(string)
				valid = hmac.Equal([]byte(want), []byte(otpHash(ref, toString(p["code"]))))
				rec["attempts"] = attempts + 1
			}
			if valid || attempts+1 >= otpAttempts {
				delete(codes, key)
			}
		}
		return map[string]any{"valid": valid}, nil
	}
	return nil, fmt.Errorf("unsupported OTP action %s", name)
}

// freeEmailDomains and disposableEmailDomains are small built-in lists
// (FF-2): Auth0 does not publish its lists.
var freeEmailDomains = []string{"gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "aol.com", "icloud.com", "me.com", "gmx.com", "gmx.de", "mail.com", "proton.me", "protonmail.com", "yandex.com", "zoho.com"}
var disposableEmailDomains = []string{"mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com", "temp-mail.org", "trashmail.com", "yopmail.com", "sharklasers.com", "getnada.com", "dispostable.com"}

// verifyEmail checks syntax and the rules; it reports, never fails.
func verifyEmail(ctx context.Context, p map[string]any) (any, error) {
	email := strings.TrimSpace(toString(p["email"]))
	rules, _ := p["rules"].(map[string]any)
	reasons := []any{}
	addr, err := mail.ParseAddress(email)
	local, domain := "", ""
	if err == nil && addr.Address == email {
		local, domain, _ = strings.Cut(email, "@")
		domain = strings.ToLower(domain)
	}
	if local == "" || domain == "" || !strings.Contains(domain, ".") {
		return map[string]any{"email": email, "valid": false, "reasons": []any{"invalid_syntax"}}, nil
	}
	list := func(k string) []string {
		var out []string
		raw, _ := rules[k].([]any)
		for _, x := range raw {
			out = append(out, strings.ToLower(toString(x)))
		}
		return out
	}
	allowed := slices.Contains(list("allowlist"), domain)
	if !allowed {
		if b, _ := rules["block_aliases"].(bool); b && strings.Contains(local, "+") {
			reasons = append(reasons, "alias")
		}
		if b, _ := rules["block_free_emails"].(bool); b && slices.Contains(freeEmailDomains, domain) {
			reasons = append(reasons, "free_email")
		}
		if b, _ := rules["block_disposable_emails"].(bool); b && slices.Contains(disposableEmailDomains, domain) {
			reasons = append(reasons, "disposable_email")
		}
		if slices.Contains(list("blocklist"), domain) {
			reasons = append(reasons, "blocklist")
		}
		if b, _ := rules["require_mx_record"].(bool); b {
			lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			mx, err := net.DefaultResolver.LookupMX(lctx, domain)
			cancel()
			if err != nil || len(mx) == 0 {
				reasons = append(reasons, "no_mx_record")
			}
		}
	}
	return map[string]any{"email": email, "valid": len(reasons) == 0, "reasons": reasons}, nil
}
