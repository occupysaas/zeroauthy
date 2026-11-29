// Package flows runs Forms and Flows (Plan 38b): the `{{ … }}` expression
// evaluator shared by forms and flows, conditions, and the flow engine.
package flows

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Bounds on expressions (Review Focus 4): untrusted tenant definitions and
// submitted values flow through the evaluator.
const (
	maxExprLen     = 4096    // characters inside one {{ … }}
	maxDepth       = 32      // nested parentheses, literals and calls
	maxStringBytes = 1 << 20 // any string the evaluator builds
	maxListLen     = 10000   // any list the evaluator builds
	maxArgs        = 8
	maskGlyph      = "███"
)

// ErrExpression reports an invalid expression or function call.
var ErrExpression = errors.New("flows: invalid expression")

func exprErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrExpression, fmt.Sprintf(format, a...))
}

// Scope is what expressions can reach: the documented roots only (fields,
// vars, actions, context and the helper functions). Values are plain JSON
// (map[string]any, []any, string, float64, bool, nil); nothing else is
// reachable, so vault secrets, Go state and other tenants are not.
type Scope struct {
	Fields, Vars, Actions, Context map[string]any
	Now                            func() time.Time

	masked []string
}

func (s *Scope) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Mask records a value that debug output must hide (functions.mask,
// mask_output, PASSWORD fields, vault-derived values).
func (s *Scope) Mask(v any) {
	str := toString(v)
	if str != "" && !slices.Contains(s.masked, str) {
		s.masked = append(s.masked, str)
	}
}

// Scrub returns a copy of v with every masked value replaced by "███".
func (s *Scope) Scrub(v any) any {
	switch t := v.(type) {
	case string:
		for _, m := range s.masked {
			t = strings.ReplaceAll(t, m, maskGlyph)
		}
		return t
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = s.Scrub(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = s.Scrub(x)
		}
		return out
	default:
		if f, ok := v.(float64); ok {
			if str := toString(f); slices.Contains(s.masked, str) {
				return maskGlyph
			}
		}
		return v
	}
}

// Eval resolves every template in v (recursively through objects and
// arrays). A string that is exactly one {{ … }} keeps the value's type;
// any other string interpolates values as strings.
func (s *Scope) Eval(v any) (any, error) {
	switch t := v.(type) {
	case string:
		return s.evalString(t)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			r, err := s.Eval(x)
			if err != nil {
				return nil, err
			}
			out[k] = r
		}
		return out, nil
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			r, err := s.Eval(x)
			if err != nil {
				return nil, err
			}
			out[i] = r
		}
		return out, nil
	default:
		return v, nil
	}
}

func (s *Scope) evalString(str string) (any, error) { return s.interpolate(str, nil) }

// Interpolate resolves every template in str as text, passing each value
// through esc (for example HTML escaping) before it joins the string.
func (s *Scope) Interpolate(str string, esc func(string) string) (string, error) {
	v, err := s.interpolate(str, esc)
	if err != nil {
		return "", err
	}
	return toString(v), nil
}

func (s *Scope) interpolate(str string, esc func(string) string) (any, error) {
	if !strings.Contains(str, "{{") {
		return str, nil
	}
	var b strings.Builder
	rest := str
	for {
		i := strings.Index(rest, "{{")
		if i < 0 {
			b.WriteString(rest)
			break
		}
		b.WriteString(rest[:i])
		p := &parser{s: s, src: rest[i+2:]}
		v, err := p.expr()
		if err != nil {
			return nil, err
		}
		p.space()
		if !strings.HasPrefix(p.src[p.pos:], "}}") {
			return nil, exprErr("expected }}")
		}
		if p.pos > maxExprLen {
			return nil, exprErr("expression too long")
		}
		after := rest[i+2+p.pos+2:]
		if i == 0 && after == "" && b.Len() == 0 && esc == nil {
			return v, nil // exactly one expression: keep its type
		}
		if esc != nil {
			b.WriteString(esc(toString(v)))
		} else {
			b.WriteString(toString(v))
		}
		if b.Len() > maxStringBytes {
			return nil, exprErr("result too large")
		}
		rest = after
	}
	return b.String(), nil
}

// parser evaluates while it parses (no side effects beyond random values
// and masking).
type parser struct {
	s     *Scope
	src   string
	pos   int
	depth int
}

func (p *parser) space() {
	for p.pos < len(p.src) && strings.ContainsRune(" \t\n\r", rune(p.src[p.pos])) {
		p.pos++
	}
}

func (p *parser) peek(tok string) bool {
	p.space()
	return strings.HasPrefix(p.src[p.pos:], tok)
}

func (p *parser) eat(tok string) bool {
	if p.peek(tok) {
		p.pos += len(tok)
		return true
	}
	return false
}

func (p *parser) enter() error {
	p.depth++
	if p.depth > maxDepth {
		return exprErr("expression nested too deeply")
	}
	if p.pos > maxExprLen {
		return exprErr("expression too long")
	}
	return nil
}

// expr := primary ('??' primary)*
func (p *parser) expr() (any, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	v, err := p.primary()
	if err != nil {
		return nil, err
	}
	for p.eat("??") {
		r, err := p.primary()
		if err != nil {
			return nil, err
		}
		if v == nil {
			v = r
		}
	}
	return v, nil
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdent(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') || c == '-' }

func (p *parser) ident() (string, error) {
	p.space()
	start := p.pos
	if p.pos >= len(p.src) || !isIdentStart(p.src[p.pos]) {
		return "", exprErr("expected a name")
	}
	for p.pos < len(p.src) && isIdent(p.src[p.pos]) {
		p.pos++
	}
	return p.src[start:p.pos], nil
}

func (p *parser) primary() (any, error) {
	p.space()
	if p.pos >= len(p.src) {
		return nil, exprErr("unexpected end")
	}
	switch c := p.src[p.pos]; {
	case c == '(':
		p.pos++
		v, err := p.expr()
		if err != nil {
			return nil, err
		}
		if !p.eat(")") {
			return nil, exprErr("expected )")
		}
		return v, nil
	case c == '[':
		p.pos++
		return p.list()
	case c == '{' && !strings.HasPrefix(p.src[p.pos:], "{{"):
		p.pos++
		return p.object()
	case c == '\'' || c == '"':
		return p.str()
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	case isIdentStart(c):
		return p.path()
	}
	return nil, exprErr("unexpected %q", p.src[p.pos])
}

func (p *parser) list() (any, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	out := []any{}
	if p.eat("]") {
		return out, nil
	}
	for {
		v, err := p.expr()
		if err != nil {
			return nil, err
		}
		if out = append(out, v); len(out) > maxListLen {
			return nil, exprErr("list too long")
		}
		if p.eat("]") {
			return out, nil
		}
		if !p.eat(",") {
			return nil, exprErr("expected , or ]")
		}
	}
}

func (p *parser) object() (any, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	out := map[string]any{}
	if p.eat("}") {
		return out, nil
	}
	for {
		p.space()
		var key string
		if p.pos < len(p.src) && (p.src[p.pos] == '\'' || p.src[p.pos] == '"') {
			k, err := p.str()
			if err != nil {
				return nil, err
			}
			key = k.(string)
		} else {
			k, err := p.ident()
			if err != nil {
				return nil, err
			}
			key = k
		}
		if !p.eat(":") {
			return nil, exprErr("expected :")
		}
		v, err := p.expr()
		if err != nil {
			return nil, err
		}
		out[key] = v
		if p.eat("}") {
			return out, nil
		}
		if !p.eat(",") {
			return nil, exprErr("expected , or }")
		}
	}
}

func (p *parser) str() (any, error) {
	quote := p.src[p.pos]
	p.pos++
	var b strings.Builder
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		switch {
		case c == quote:
			p.pos++
			return b.String(), nil
		case c == '\\' && p.pos+1 < len(p.src):
			p.pos++
			switch e := p.src[p.pos]; e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			default:
				b.WriteByte(e)
			}
		default:
			b.WriteByte(c)
		}
		p.pos++
		if b.Len() > maxExprLen {
			return nil, exprErr("string too long")
		}
	}
	return nil, exprErr("unterminated string")
}

func (p *parser) number() (any, error) {
	start := p.pos
	if p.src[p.pos] == '-' {
		p.pos++
	}
	for p.pos < len(p.src) && strings.ContainsRune("0123456789.eE+-", rune(p.src[p.pos])) {
		if (p.src[p.pos] == '+' || p.src[p.pos] == '-') && !strings.ContainsRune("eE", rune(p.src[p.pos-1])) {
			break
		}
		p.pos++
	}
	f, err := strconv.ParseFloat(p.src[start:p.pos], 64)
	if err != nil || math.IsInf(f, 0) {
		return nil, exprErr("invalid number")
	}
	return f, nil
}

// roots are the documented namespaces; anything else is undefined.
func (p *parser) root(name string) any {
	switch name {
	case "fields":
		return p.s.Fields
	case "vars":
		return p.s.Vars
	case "actions":
		return p.s.Actions
	case "context":
		return p.s.Context
	}
	return nil
}

func (p *parser) path() (any, error) {
	name, err := p.ident()
	if err != nil {
		return nil, err
	}
	switch name {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null", "undefined":
		return nil, nil
	case "functions":
		if !p.eat(".") {
			return nil, exprErr("expected functions.<name>")
		}
		fn, err := p.ident()
		if err != nil {
			return nil, err
		}
		return p.call(fn)
	}
	var v any = p.root(name)
	if m, ok := v.(map[string]any); ok && m == nil {
		v = nil
	}
	for {
		switch {
		case p.peek("??"):
			return v, nil
		case p.eat("."):
			key, err := p.ident()
			if err != nil {
				return nil, err
			}
			v = member(v, key)
		case p.eat("["):
			idx, err := p.expr()
			if err != nil {
				return nil, err
			}
			if !p.eat("]") {
				return nil, exprErr("expected ]")
			}
			v = index(v, idx)
		default:
			return v, nil
		}
	}
}

// member is a plain JSON object lookup: no prototype, methods or Go fields.
func member(v any, key string) any {
	if m, ok := v.(map[string]any); ok {
		return m[key]
	}
	return nil
}

func index(v any, idx any) any {
	switch t := v.(type) {
	case []any:
		f, ok := idx.(float64)
		if !ok || f != math.Trunc(f) || f < 0 || int(f) >= len(t) {
			return nil
		}
		return t[int(f)]
	case map[string]any:
		return t[toString(idx)]
	}
	return nil
}

func (p *parser) call(name string) (any, error) {
	if !p.eat("(") {
		return nil, exprErr("expected ( after functions.%s", name)
	}
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	var args []any
	if !p.eat(")") {
		for {
			v, err := p.expr()
			if err != nil {
				return nil, err
			}
			if args = append(args, v); len(args) > maxArgs {
				return nil, exprErr("too many arguments")
			}
			if p.eat(")") {
				break
			}
			if !p.eat(",") {
				return nil, exprErr("expected , or )")
			}
		}
	}
	f, ok := functions[name]
	if !ok {
		return nil, exprErr("unknown function %s", name)
	}
	if len(args) < f.min || len(args) > f.max {
		return nil, exprErr("functions.%s takes %d to %d arguments", name, f.min, f.max)
	}
	out, err := f.fn(p.s, args)
	if err != nil {
		return nil, err
	}
	return clean(out), nil
}

// clean turns non-JSON numbers into null.
func clean(v any) any {
	if f, ok := v.(float64); ok && (math.IsNaN(f) || math.IsInf(f, 0)) {
		return nil
	}
	return v
}

type function struct {
	min, max int
	fn       func(s *Scope, a []any) (any, error)
}

func str1(f func(string) any) function {
	return function{1, 1, func(_ *Scope, a []any) (any, error) { return f(toString(a[0])), nil }}
}

func hashFn(sum func([]byte) []byte) function {
	return str1(func(s string) any { return hex.EncodeToString(sum([]byte(s))) })
}

// functions are the documented helpers (FF-3).
var functions = map[string]function{
	"toArray": {1, 1, func(_ *Scope, a []any) (any, error) {
		switch t := a[0].(type) {
		case []any:
			return t, nil
		case nil:
			return []any{}, nil
		}
		return []any{a[0]}, nil
	}},
	"toBoolean": {1, 1, func(_ *Scope, a []any) (any, error) { return truthy(a[0]), nil }},
	"length": {1, 1, func(_ *Scope, a []any) (any, error) {
		switch t := a[0].(type) {
		case string:
			return float64(utf8.RuneCountInString(t)), nil
		case []any:
			return float64(len(t)), nil
		}
		return nil, nil
	}},
	"mask": {1, 1, func(s *Scope, a []any) (any, error) { s.Mask(a[0]); return a[0], nil }},
	"toNumber": {1, 1, func(_ *Scope, a []any) (any, error) {
		if f, ok := toNumber(a[0]); ok {
			return f, nil
		}
		return nil, nil
	}},
	"random": {2, 3, func(_ *Scope, a []any) (any, error) {
		lo, ok1 := toNumber(a[0])
		hi, ok2 := toNumber(a[1])
		if !ok1 || !ok2 || hi < lo {
			return nil, exprErr("functions.random takes min <= max")
		}
		r, err := rand.Int(rand.Reader, big.NewInt(1<<53))
		if err != nil {
			return nil, err
		}
		u := float64(r.Int64()) / float64(1<<53)
		if len(a) == 3 && truthy(a[2]) {
			return lo + u*(hi-lo), nil
		}
		lo, hi = math.Ceil(lo), math.Floor(hi)
		if hi < lo {
			return nil, exprErr("functions.random has no integer in range")
		}
		return math.Min(hi, lo+math.Floor(u*(hi-lo+1))), nil
	}},
	"slice":     {2, 3, func(_ *Scope, a []any) (any, error) { return sliceFn(a, false) }},
	"substring": {2, 3, func(_ *Scope, a []any) (any, error) { return sliceFn(a, true) }},
	"toString":  str1(func(s string) any { return s }),
	"toTimestamp": {0, 1, func(s *Scope, a []any) (any, error) {
		if len(a) == 0 {
			return float64(s.now().Unix()), nil
		}
		if f, ok := a[0].(float64); ok {
			return f, nil
		}
		t, err := time.Parse(time.RFC3339Nano, toString(a[0]))
		if err != nil {
			return nil, nil
		}
		return float64(t.Unix()), nil
	}},
	"toLowerCase": str1(func(s string) any { return strings.ToLower(s) }),
	"toUpperCase": str1(func(s string) any { return strings.ToUpper(s) }),
	"replaceAll": {3, 3, func(_ *Scope, a []any) (any, error) {
		return boundedReplace(toString(a[0]), toString(a[1]), toString(a[2]), -1)
	}},
	"replace": {3, 3, func(_ *Scope, a []any) (any, error) {
		return boundedReplace(toString(a[0]), toString(a[1]), toString(a[2]), 1)
	}},
	"split": {2, 3, func(_ *Scope, a []any) (any, error) {
		parts := strings.Split(toString(a[0]), toString(a[1]))
		if len(a) == 3 {
			n, ok := toNumber(a[2])
			if !ok || n < 0 {
				return nil, exprErr("functions.split limit must be a number")
			}
			if n < float64(len(parts)) {
				parts = parts[:int(n)]
			}
		}
		if len(parts) > maxListLen {
			return nil, exprErr("list too long")
		}
		out := make([]any, len(parts))
		for i, x := range parts {
			out[i] = x
		}
		return out, nil
	}},
	"now": {0, 0, func(s *Scope, _ []any) (any, error) { return s.now().Format("2006-01-02T15:04:05.000Z"), nil }},
	"includes": {2, 3, func(_ *Scope, a []any) (any, error) {
		i, err := indexOf(a)
		return i >= 0, err
	}},
	"indexOf": {2, 3, func(_ *Scope, a []any) (any, error) {
		i, err := indexOf(a)
		return float64(i), err
	}},
	"merge": {2, 2, func(_ *Scope, a []any) (any, error) {
		switch base := a[0].(type) {
		case []any:
			out := slices.Clone(base)
			if more, ok := a[1].([]any); ok {
				out = append(out, more...)
			} else {
				out = append(out, a[1])
			}
			if len(out) > maxListLen {
				return nil, exprErr("list too long")
			}
			return out, nil
		case map[string]any:
			out := make(map[string]any, len(base))
			for k, v := range base {
				out[k] = v
			}
			if more, ok := a[1].(map[string]any); ok {
				for k, v := range more {
					out[k] = v
				}
			}
			return out, nil
		}
		return bounded(toString(a[0]) + toString(a[1]))
	}},
	"md5":    hashFn(func(b []byte) []byte { s := md5.Sum(b); return s[:] }),
	"sha1":   hashFn(func(b []byte) []byte { s := sha1.Sum(b); return s[:] }),
	"sha256": hashFn(func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }),
	"sha512": hashFn(func(b []byte) []byte { s := sha512.Sum512(b); return s[:] }),
	"uuid": {0, 0, func(_ *Scope, _ []any) (any, error) {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		b[6] = b[6]&0x0f | 0x40
		b[8] = b[8]&0x3f | 0x80
		h := hex.EncodeToString(b[:])
		return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
	}},
}

// boundedReplace checks expansion before strings.Replace allocates its result.
func boundedReplace(s, old, replacement string, limit int) (any, error) {
	count := strings.Count(s, old)
	if limit >= 0 {
		count = min(count, limit)
	}
	size := int64(len(s)) + int64(count)*(int64(len(replacement))-int64(len(old)))
	if size > maxStringBytes {
		return nil, exprErr("result too large")
	}
	return bounded(strings.Replace(s, old, replacement, limit))
}

func bounded(s string) (any, error) {
	if len(s) > maxStringBytes {
		return nil, exprErr("result too large")
	}
	return s, nil
}

// sliceFn is JavaScript's slice (negative indexes count from the end) or
// substring (negative indexes are 0; start and end swap when reversed), on
// strings (by character) and lists.
func sliceFn(a []any, substring bool) (any, error) {
	var n int
	runes := []rune(nil)
	list, isList := a[0].([]any)
	if isList && !substring {
		n = len(list)
	} else {
		runes = []rune(toString(a[0]))
		n = len(runes)
	}
	pos := func(v any, def int) (int, error) {
		if v == nil {
			return def, nil
		}
		f, ok := v.(float64)
		if !ok {
			return 0, exprErr("index must be a number")
		}
		i := int(math.Max(math.Min(f, float64(n)), float64(-n-1)))
		if i < 0 {
			if substring {
				return 0, nil
			}
			i = max(n+i, 0)
		}
		return min(i, n), nil
	}
	start, err := pos(a[1], 0)
	if err != nil {
		return nil, err
	}
	var endArg any
	if len(a) == 3 {
		endArg = a[2]
	}
	end, err := pos(endArg, n)
	if err != nil {
		return nil, err
	}
	if substring && start > end {
		start, end = end, start
	}
	if end < start {
		end = start
	}
	if isList && !substring {
		return slices.Clone(list[start:end]), nil
	}
	return string(runes[start:end]), nil
}

func indexOf(a []any) (int, error) {
	from := 0
	if len(a) == 3 {
		f, ok := a[2].(float64)
		if !ok {
			return -1, exprErr("fromIndex must be a number")
		}
		from = max(int(f), 0)
	}
	switch t := a[0].(type) {
	case []any:
		for i := from; i < len(t); i++ {
			if reflect.DeepEqual(t[i], a[1]) {
				return i, nil
			}
		}
		return -1, nil
	case string:
		runes := []rune(t)
		if from > len(runes) {
			return -1, nil
		}
		i := strings.Index(string(runes[from:]), toString(a[1]))
		if i < 0 {
			return -1, nil
		}
		return from + utf8.RuneCountInString(string(runes[from:])[:i]), nil
	}
	return -1, nil
}

// toString is JavaScript-like: undefined and null are "", numbers print
// without a trailing ".0", lists and objects are JSON.
func toString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1e21 {
			return strconv.FormatFloat(t, 'f', 0, 64)
		}
		return strconv.FormatFloat(t, 'g', -1, 64)
	case int:
		return strconv.Itoa(t)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func toNumber(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, !math.IsNaN(t)
	case int:
		return float64(t), true
	case bool:
		if t {
			return 1, true
		}
		return 0, true
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return 0, true
		}
		f, err := strconv.ParseFloat(s, 64)
		return f, err == nil && !math.IsInf(f, 0)
	}
	return 0, false
}

func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case float64:
		return t != 0 && !math.IsNaN(t)
	case int:
		return t != 0
	case string:
		return t != ""
	}
	return true
}
