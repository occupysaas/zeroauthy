package flows

import (
	"encoding/json"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testScope() *Scope {
	return &Scope{
		Fields:  map[string]any{"first_name": "Jane", "age": float64(41), "tags": []any{"a", "b"}, "consent": true, "empty": ""},
		Vars:    map[string]any{"external_id": "ext-1", "n": float64(3)},
		Actions: map[string]any{"generate_otp": map[string]any{"code": "123456"}},
		Context: map[string]any{"user": map[string]any{"user_id": "auth0|1", "email": "j@example.com", "app_metadata": map[string]any{"plan": "pro"}},
			"tenant": map[string]any{"name": "acme"}},
		Now: func() time.Time { return time.Date(2021, 4, 30, 10, 31, 28, 576e6, time.UTC) },
	}
}

func eval(t *testing.T, s *Scope, v any) any {
	t.Helper()
	out, err := s.Eval(v)
	if err != nil {
		t.Fatalf("eval %v: %v", v, err)
	}
	return out
}

func TestExpressionReferences(t *testing.T) {
	s := testScope()
	for in, want := range map[string]any{
		"{{fields.first_name}}":                               "Jane",
		"{{ fields.age }}":                                    float64(41),
		"{{fields.tags}}":                                     []any{"a", "b"},
		"{{fields.tags[1]}}":                                  "b",
		"{{vars.external_id}}":                                "ext-1",
		"{{actions.generate_otp.code}}":                       "123456",
		"{{context.user.app_metadata.plan}}":                  "pro",
		"{{context.tenant.name}}":                             "acme",
		"{{fields.missing}}":                                  nil,
		"{{fields.missing.deeper}}":                           nil,
		"{{unknown.root}}":                                    nil,
		"{{fields.missing ?? fields.first_name}}":             "Jane",
		"{{fields.empty ?? 'x'}}":                             "",
		"Hello {{fields.first_name}}, you are {{fields.age}}": "Hello Jane, you are 41",
		"missing: [{{fields.missing}}]":                       "missing: []",
		"no template":                                         "no template",
		"{{fields.consent}}":                                  true,
	} {
		got := eval(t, s, in)
		if !jsonEq(got, want) {
			t.Errorf("%q = %#v, want %#v", in, got, want)
		}
	}
	// Templates inside objects and arrays are resolved recursively.
	got := eval(t, s, map[string]any{"user_metadata": map[string]any{"full_name": "{{fields.first_name}}"}, "list": []any{"{{vars.n}}", 2}})
	if !jsonEq(got, map[string]any{"user_metadata": map[string]any{"full_name": "Jane"}, "list": []any{float64(3), float64(2)}}) {
		t.Fatalf("nested %v", got)
	}
}

func TestExpressionFunctions(t *testing.T) {
	s := testScope()
	for in, want := range map[string]any{
		"{{functions.toArray('abc')}}":                                   []any{"abc"},
		"{{functions.toArray(fields.tags)}}":                             []any{"a", "b"},
		"{{functions.toBoolean(1)}}":                                     true,
		"{{functions.toBoolean(0)}}":                                     false,
		"{{functions.toBoolean('')}}":                                    false,
		"{{functions.length('auth0')}}":                                  float64(5),
		"{{functions.length(fields.tags)}}":                              float64(2),
		"{{functions.toNumber('123')}}":                                  float64(123),
		"{{functions.toNumber('1.5')}}":                                  1.5,
		"{{functions.toNumber('abc')}}":                                  nil,
		"{{functions.slice('example', 3, 5)}}":                           "mp",
		"{{functions.slice(fields.tags, 1)}}":                            []any{"b"},
		"{{functions.substring('example', 5, 3)}}":                       "mp",
		"{{functions.toString(123)}}":                                    "123",
		"{{functions.toString(fields.tags)}}":                            `["a","b"]`,
		"{{functions.toTimestamp('2021-04-30T10:02:50.876Z')}}":          float64(1619776970),
		"{{functions.toTimestamp()}}":                                    float64(1619778688),
		"{{functions.toLowerCase('JohnDoe 1234')}}":                      "johndoe 1234",
		"{{functions.toUpperCase('JohnDoe 1234')}}":                      "JOHNDOE 1234",
		"{{functions.replaceAll('2021-04-30', '-', '/')}}":               "2021/04/30",
		"{{functions.replace('2021-04-30', '-', '/')}}":                  "2021/04-30",
		"{{functions.split('2021-04-30', '-')}}":                         []any{"2021", "04", "30"},
		"{{functions.split('a-b-c', '-', 2)}}":                           []any{"a", "b"},
		"{{functions.now()}}":                                            "2021-04-30T10:31:28.576Z",
		"{{functions.includes(['auth0', 'identity'], 'identity')}}":      true,
		"{{functions.includes('identity', 'dent')}}":                     true,
		"{{functions.indexOf(['auth0', 'identity'], 'identity')}}":       float64(1),
		"{{functions.indexOf(['auth0'], 'x')}}":                          float64(-1),
		"{{functions.merge(['auth0', 'identity'], ['authentication'])}}": []any{"auth0", "identity", "authentication"},
		"{{functions.merge({'a': 1}, {'b': 2})}}":                        map[string]any{"a": float64(1), "b": float64(2)},
		"{{functions.merge('ab', 'cd')}}":                                "abcd",
		"{{functions.md5('auth0')}}":                                     "7bbb59770ba3cf6e020790ba5b77e75a",
		"{{functions.sha1('auth0')}}":                                    "b4ec5339db0cc23405c6fd16e113839114f0a07f",
		"{{functions.toString(functions.length(fields.first_name))}}":    "4",
	} {
		got := eval(t, s, in)
		if !jsonEq(got, want) {
			t.Errorf("%q = %#v, want %#v", in, got, want)
		}
	}
	if u, _ := eval(t, s, "{{functions.uuid()}}").(string); !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(u) {
		t.Errorf("uuid %q", u)
	}
	for range 50 {
		n := eval(t, s, "{{functions.random(0, 6)}}").(float64)
		f := eval(t, s, "{{functions.random(0, 6, true)}}").(float64)
		if n != float64(int(n)) || n < 0 || n > 6 || f < 0 || f > 6 {
			t.Fatalf("random %v %v", n, f)
		}
	}
	if got := eval(t, s, "{{functions.sha256('auth0')}}").(string); len(got) != 64 || !strings.HasPrefix(got, "d9082bdc") {
		t.Errorf("sha256 %q", got)
	}
	if got := eval(t, s, "{{functions.sha512('auth0')}}").(string); len(got) != 128 || !strings.HasPrefix(got, "c0d588069d") {
		t.Errorf("sha512 %q", got)
	}
}

// TestExpressionMask: functions.mask keeps the value usable but records it
// so debug output hides it.
func TestExpressionMask(t *testing.T) {
	s := testScope()
	if got := eval(t, s, "{{functions.mask('my_awesome_secret')}}"); got != "my_awesome_secret" {
		t.Fatalf("mask value %v", got)
	}
	scrubbed := s.Scrub(map[string]any{"out": "token my_awesome_secret here", "n": 1})
	if b, _ := json.Marshal(scrubbed); strings.Contains(string(b), "my_awesome_secret") {
		t.Fatalf("scrub %s", b)
	}
}

func TestExpressionErrors(t *testing.T) {
	s := testScope()
	for _, in := range []string{
		"{{functions.nope()}}", "{{functions.length()}}", "{{fields.first_name", "{{ ( }}", "{{'unterminated}}",
		"{{functions.toString(1, 2, 3, 4, 5, 6, 7, 8, 9)}}", "{{fields..x}}", "{{functions.slice('a', 'b')}}",
		"{{" + strings.Repeat("(", 100) + "1" + strings.Repeat(")", 100) + "}}",
		"{{" + strings.Repeat("x", 5000) + "}}",
	} {
		if _, err := s.Eval(in); err == nil {
			t.Errorf("%q: no error", in)
		}
	}
}

// TestExpressionIsolation (Review Focus 4): only the scope's roots resolve;
// Go-side state, vault secrets and other tenants are unreachable, and
// prototype-style paths resolve to nothing.
func TestExpressionIsolation(t *testing.T) {
	s := testScope()
	for _, in := range []string{"{{secrets}}", "{{vault.token}}", "{{fields.__proto__}}", "{{fields.constructor}}", "{{context.user.toString}}", "{{this}}", "{{process.env}}"} {
		if got := eval(t, s, in); got != nil {
			t.Errorf("%q = %v", in, got)
		}
	}
}

func TestConditions(t *testing.T) {
	s := testScope()
	leaf := func(op string, operands ...any) map[string]any {
		return map[string]any{"operator": op, "operands": operands}
	}
	for name, c := range map[string]struct {
		cond any
		want bool
	}{
		"literal":       {true, true},
		"expression":    {"{{fields.consent}}", true},
		"equal":         {leaf("EQUAL", "{{fields.first_name}}", "Jane"), true},
		"not equal":     {leaf("NOT_EQUAL", "{{fields.first_name}}", "Jane"), false},
		"greater":       {leaf("GREATER_THAN", "{{fields.age}}", 40), true},
		"greater or eq": {leaf("GREATER_OR_EQUAL", "{{fields.age}}", "41"), true},
		"less":          {leaf("LESS_THAN", "{{fields.age}}", 41), false},
		"less or eq":    {leaf("LESS_OR_EQUAL", "{{fields.age}}", 41), true},
		"includes":      {leaf("INCLUDES", "{{fields.tags}}", "b"), true},
		"not includes":  {leaf("NOT_INCLUDES", "{{fields.first_name}}", "x"), true},
		"starts":        {leaf("STARTS_WITH", "{{fields.first_name}}", "Ja"), true},
		"ends":          {leaf("ENDS_WITH", "{{fields.first_name}}", "ne"), true},
		"exists":        {leaf("EXISTS", "{{fields.first_name}}"), true},
		"not exists":    {leaf("NOT_EXISTS", "{{fields.missing}}"), true},
		"null":          {leaf("IS_NULL", "{{fields.missing}}"), true},
		"not null":      {leaf("IS_NOT_NULL", "{{fields.age}}"), true},
		"has not value": {leaf("HAS_NOT_VALUE", "{{fields.empty}}"), true},
		"true":          {leaf("IS_TRUE", "{{fields.consent}}"), true},
		"false":         {leaf("IS_FALSE", "{{fields.consent}}"), false},
		"and":           {map[string]any{"operator": "AND", "operands": []any{leaf("EXISTS", "{{fields.age}}"), leaf("IS_TRUE", "{{fields.consent}}")}}, true},
		"or":            {map[string]any{"operator": "OR", "operands": []any{leaf("IS_FALSE", "{{fields.consent}}"), leaf("EQUAL", "{{vars.n}}", 3)}}, true},
	} {
		got, err := s.Condition(c.cond)
		if err != nil || got != c.want {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	for _, bad := range []any{leaf("TELEPORT", 1), map[string]any{"operands": []any{}}, leaf("EQUAL", 1), 42} {
		if _, err := s.Condition(bad); err == nil {
			t.Errorf("%v: no error", bad)
		}
	}
}

func FuzzExpressions(f *testing.F) {
	for _, seed := range []string{"{{fields.first_name}}", "a {{vars.n ?? 1}} b", "{{functions.slice('abc', 1, 2)}}", "{{functions.merge([1,2],[3])}}",
		"{{fields.tags[0]}}", "{{ functions.split(fields.first_name, '') }}", "{{", "}}{{", "{{functions.random(1, 1e308, true)}}", "{{functions.substring('é😀x', -5, 99)}}"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		s := testScope()
		out, err := s.Eval(in)
		if err != nil {
			return
		}
		if _, err := json.Marshal(out); err != nil {
			t.Fatalf("%q: unencodable %#v: %v", in, out, err)
		}
	})
}

func jsonEq(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func TestSplitHugeLimit(t *testing.T) {
	got, err := testScope().Eval("{{functions.split('a,b', ',', 1e100)}}")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got)
	if string(b) != `["a","b"]` {
		t.Fatalf("split %s", b)
	}
}

func TestReplaceAllRejectsExpansionBeforeAllocation(t *testing.T) {
	s := testScope()
	s.Fields["source"] = strings.Repeat("x", 4096)
	s.Fields["replacement"] = strings.Repeat("y", 4096)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := s.Eval("{{functions.replaceAll(fields.source, 'x', fields.replacement)}}")
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatal("oversize expansion accepted")
	}
	if after.TotalAlloc-before.TotalAlloc > 8<<20 {
		t.Fatal("allocated oversized replacement before rejecting it")
	}
}
