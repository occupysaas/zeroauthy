package flows

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
)

type fixture struct {
	t   *testing.T
	st  store.Store
	w   keys.Wrapper
	eng *Engine
	ff  store.FormsFlowsRepo
	now time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st := memory.New()
	w, err := keys.NewLocalWrapper(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := st.Tenants().Create(ctx, &store.Tenant{ID: "ten_a", Name: "acme", Domains: []string{"acme.example.test"}, CanonicalHost: "acme.example.test"}); err != nil {
		t.Fatal(err)
	}
	ff, _ := store.FormsFlows(ctx, st)
	f := &fixture{t: t, st: st, w: w, ff: ff, now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	f.eng = &Engine{Store: st, Wrapper: w, Now: func() time.Time { return f.now }, Sleep: func(context.Context, time.Duration) error { return nil }}
	return f
}

func (f *fixture) flow(actions ...map[string]any) string {
	f.t.Helper()
	raw, _ := json.Marshal(actions)
	id := "af_" + secrets.RandomString(10)
	if err := f.ff.CreateFlow(context.Background(), &store.Flow{TenantID: "ten_a", ID: id, Name: "f", Actions: raw, CreatedAt: f.now, UpdatedAt: f.now}); err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *fixture) vault(app string, setup map[string]any) string {
	f.t.Helper()
	id := "ac_" + secrets.RandomString(10)
	raw, _ := json.Marshal(setup)
	sealed, err := keys.SealFlowVaultSetup(f.w, "ten_a", id, raw)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.ff.CreateFlowVaultConnection(context.Background(), &store.FlowVaultConnection{TenantID: "ten_a", ID: id, AppID: app, Name: app, SetupSealed: sealed, Ready: true, Fingerprint: "x", CreatedAt: f.now, UpdatedAt: f.now}); err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *fixture) run(flowID string, fields map[string]any) (*Result, *Scope, map[string]any) {
	f.t.Helper()
	sc := &Scope{Fields: fields, Vars: map[string]any{}, Context: map[string]any{"user": map[string]any{"user_id": "auth0|u1"}}}
	state := map[string]any{}
	res, err := f.eng.Execute(context.Background(), Run{TenantID: "ten_a", FlowID: flowID, JourneyID: "j1", Scope: sc, State: state})
	if err != nil {
		f.t.Fatalf("execute: %v", err)
	}
	return res, sc, state
}

func (f *fixture) execution(flowID, id string) *store.FlowExecution {
	f.t.Helper()
	e, err := f.ff.GetFlowExecution(context.Background(), "ten_a", flowID, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return e
}

func act(id, typ, action string, params map[string]any) map[string]any {
	return map[string]any{"id": id, "type": typ, "action": action, "params": params}
}

func TestFlowCoreActions(t *testing.T) {
	f := newFixture(t)
	id := f.flow(
		act("store", "FLOW", "STORE_VARS", map[string]any{"vars": map[string]any{"full": "{{fields.first}} {{fields.last}}", "age": "{{fields.age}}"}}),
		act("obj", "JSON", "CREATE_JSON", map[string]any{"object": map[string]any{"name": "{{vars.full}}"}}),
		act("ser", "JSON", "SERIALIZE_JSON", map[string]any{"object": "{{actions.obj}}"}),
		act("parse", "JSON", "PARSE_JSON", map[string]any{"json": "{{actions.ser}}"}),
		act("tier", "FLOW", "MAP_VALUE", map[string]any{"input": "{{fields.plan}}", "cases": map[string]any{"pro": "gold", "free": "tin"}, "fallback": "none"}),
		act("adult", "FLOW", "BOOLEAN_CONDITION", map[string]any{"if": map[string]any{"operator": "GREATER_OR_EQUAL", "operands": []any{"{{vars.age}}", 18}},
			"then": []any{act("yes", "FLOW", "STORE_VARS", map[string]any{"vars": map[string]any{"adult": true}})},
			"else": []any{act("no", "FLOW", "STORE_VARS", map[string]any{"vars": map[string]any{"adult": false}})}}),
		act("xml", "XML", "SERIALIZE_XML", map[string]any{"object": map[string]any{"user": map[string]any{"name": "{{vars.full}}"}}}),
		act("xmlback", "XML", "PARSE_XML", map[string]any{"xml": "{{actions.xml}}"}),
		act("nothing", "FLOW", "DO_NOTHING", map[string]any{}),
	)
	res, sc, _ := f.run(id, map[string]any{"first": "Jane", "last": "Doe", "age": float64(30), "plan": "pro"})
	if res.Status != StatusCompleted || res.Failure != "" {
		t.Fatalf("result %+v", res)
	}
	if sc.Vars["full"] != "Jane Doe" || sc.Vars["age"] != float64(30) || sc.Vars["adult"] != true {
		t.Fatalf("vars %v", sc.Vars)
	}
	if sc.Actions["ser"] != `{"name":"Jane Doe"}` || !jsonEq(sc.Actions["parse"], map[string]any{"name": "Jane Doe"}) || sc.Actions["tier"] != "gold" || sc.Actions["adult"] != true {
		t.Fatalf("actions %v", sc.Actions)
	}
	if !jsonEq(sc.Actions["xmlback"], map[string]any{"user": map[string]any{"name": "Jane Doe"}}) {
		t.Fatalf("xml %v / %v", sc.Actions["xml"], sc.Actions["xmlback"])
	}
	e := f.execution(id, res.ExecutionID)
	if e.Status != StatusCompleted || e.JourneyID != "j1" || e.StartedAt == nil || e.EndedAt == nil || !strings.Contains(string(e.Debug), `"store"`) {
		t.Fatalf("execution %+v %s", e, e.Debug)
	}
	if fl, _ := f.ff.GetFlow(context.Background(), "ten_a", id); fl.ExecutedAt == nil {
		t.Fatal("executed_at not set")
	}
}

func TestFlowErrorsAndFailures(t *testing.T) {
	f := newFixture(t)
	// ERROR_MESSAGE stops the flow with a message for the form.
	id := f.flow(act("err", "FLOW", "ERROR_MESSAGE", map[string]any{"message": "Sorry {{fields.first}}"}), act("after", "FLOW", "STORE_VARS", map[string]any{"vars": map[string]any{"ran": true}}))
	res, sc, _ := f.run(id, map[string]any{"first": "Jane"})
	if res.Status != StatusFailed || res.UserError != "Sorry Jane" || sc.Vars["ran"] != nil {
		t.Fatalf("error message %+v %v", res, sc.Vars)
	}
	// A vendor action fails the execution (LR38b-2); allow_failure continues.
	id = f.flow(act("slack", "SLACK", "POST_MESSAGE", map[string]any{"connection_id": "ac_x", "text": "hi"}))
	res, _, _ = f.run(id, nil)
	if res.Status != StatusFailed || !strings.Contains(res.Failure, "integration not available") || res.UserError != "" {
		t.Fatalf("vendor %+v", res)
	}
	tolerant := act("slack", "SLACK", "POST_MESSAGE", map[string]any{"connection_id": "ac_x", "text": "hi"})
	tolerant["allow_failure"] = true
	id = f.flow(tolerant, act("after", "FLOW", "STORE_VARS", map[string]any{"vars": map[string]any{"ran": true}}))
	res, sc, _ = f.run(id, nil)
	if res.Status != StatusCompleted || sc.Vars["ran"] != true || obj(sc.Actions["slack"])["error"] == nil {
		t.Fatalf("allow_failure %+v %v", res, sc.Actions)
	}
	// RETURN_JSON ends the flow with its payload.
	id = f.flow(act("ret", "FLOW", "RETURN_JSON", map[string]any{"payload": map[string]any{"ok": "{{fields.first}}"}}), act("after", "FLOW", "STORE_VARS", map[string]any{"vars": map[string]any{"ran": true}}))
	res, sc, _ = f.run(id, map[string]any{"first": "J"})
	if res.Status != StatusCompleted || !jsonEq(res.Return, map[string]any{"ok": "J"}) || sc.Vars["ran"] != nil {
		t.Fatalf("return %+v", res)
	}
	// An invalid expression fails the action.
	id = f.flow(act("bad", "FLOW", "STORE_VARS", map[string]any{"vars": map[string]any{"x": "{{functions.nope()}}"}}))
	if res, _, _ = f.run(id, nil); res.Status != StatusFailed {
		t.Fatalf("bad expression %+v", res)
	}
}

func TestFlowLimits(t *testing.T) {
	f := newFixture(t)
	var many []map[string]any
	for i := range 51 {
		many = append(many, act("a"+itoa(i), "FLOW", "DO_NOTHING", map[string]any{}))
	}
	if res, _, _ := f.run(f.flow(many...), nil); res.Status != StatusFailed || !strings.Contains(res.Failure, "50 actions") {
		t.Fatalf("51 actions %+v", res)
	}
	// Nested actions count too.
	nested := act("c", "FLOW", "BOOLEAN_CONDITION", map[string]any{"if": true, "then": func() []any {
		var out []any
		for i := range 50 {
			out = append(out, act("n"+itoa(i), "FLOW", "DO_NOTHING", map[string]any{}))
		}
		return out
	}()})
	if res, _, _ := f.run(f.flow(nested), nil); res.Status != StatusFailed {
		t.Fatalf("nested over limit %+v", res)
	}
	// A delay past the 30 s wall time fails without sleeping it.
	var slept time.Duration
	f.eng.Sleep = func(_ context.Context, d time.Duration) error { slept += d; return nil }
	if res, _, _ := f.run(f.flow(act("d", "FLOW", "DELAY_FLOW", map[string]any{"number": 2, "units": "MINUTES"})), nil); res.Status != StatusFailed || slept != 0 {
		t.Fatalf("long delay %+v slept %v", res, slept)
	}
	if res, _, _ := f.run(f.flow(act("d", "FLOW", "DELAY_FLOW", map[string]any{"number": "{{fields.n}}", "units": "SECONDS"})), map[string]any{"n": float64(2)}); res.Status != StatusCompleted || slept != 2*time.Second {
		t.Fatalf("short delay %+v slept %v", res, slept)
	}
	// More than 1 MiB of variables fails.
	big := strings.Repeat("x", 600<<10)
	if res, _, _ := f.run(f.flow(act("v", "FLOW", "STORE_VARS", map[string]any{"vars": map[string]any{"a": "{{fields.big}}", "b": "{{fields.big}}"}})), map[string]any{"big": big}); res.Status != StatusFailed {
		t.Fatalf("vars limit %+v", res)
	}
}

func TestJWTAndOTPActions(t *testing.T) {
	f := newFixture(t)
	conn := f.vault("JWT", map[string]any{"type": "JWT", "algorithm": "HS256", "secret": "a-very-long-shared-secret-for-tests-0123456789"})
	id := f.flow(
		act("sign", "JWT", "SIGN_JWT", map[string]any{"connection_id": conn, "payload": map[string]any{"plan": "pro"}, "subject": "{{context.user.user_id}}", "issuer": "https://acme.example.test/", "audience": "api", "expires_in": "1h"}),
		act("verify", "JWT", "VERIFY_JWT", map[string]any{"connection_id": conn, "token": "{{actions.sign.token}}", "audience": "api", "issuer": "https://acme.example.test/"}),
		act("decode", "JWT", "DECODE_JWT", map[string]any{"token": "{{actions.sign.token}}"}),
		act("otp", "OTP", "GENERATE_CODE", map[string]any{"reference": "{{fields.email}}", "length": 6}),
		act("check", "OTP", "VERIFY_CODE", map[string]any{"reference": "{{fields.email}}", "code": "{{fields.code}}"}),
	)
	f.eng.Sleep = nil
	sc := &Scope{Fields: map[string]any{"email": "j@example.com", "code": "wrong"}, Vars: map[string]any{}, Context: map[string]any{"user": map[string]any{"user_id": "auth0|u1"}}}
	state := map[string]any{}
	res, err := f.eng.Execute(context.Background(), Run{TenantID: "ten_a", FlowID: id, Scope: sc, State: state})
	if err != nil || res.Status != StatusCompleted {
		t.Fatalf("%+v %v", res, err)
	}
	if p := obj(obj(sc.Actions["verify"])["payload"]); p["sub"] != "auth0|u1" || p["plan"] != "pro" || obj(obj(sc.Actions["decode"])["header"])["alg"] != "HS256" {
		t.Fatalf("jwt %v", sc.Actions)
	}
	code, _ := obj(sc.Actions["otp"])["code"].(string)
	if len(code) != 6 || obj(sc.Actions["check"])["valid"] != false {
		t.Fatalf("otp %v", sc.Actions)
	}
	if b, _ := json.Marshal(state); strings.Contains(string(b), code) {
		t.Fatalf("otp code stored in clear: %s", b)
	}
	// The right code verifies once.
	id2 := f.flow(act("check", "OTP", "VERIFY_CODE", map[string]any{"reference": "j@example.com", "code": code}))
	for i, want := range []bool{true, false} {
		sc2 := &Scope{Vars: map[string]any{}}
		if _, err := f.eng.Execute(context.Background(), Run{TenantID: "ten_a", FlowID: id2, Scope: sc2, State: state}); err != nil || obj(sc2.Actions["check"])["valid"] != want {
			t.Fatalf("verify %d: %v %v", i, sc2.Actions, err)
		}
	}
	// A tampered token does not verify.
	id3 := f.flow(act("verify", "JWT", "VERIFY_JWT", map[string]any{"connection_id": conn, "token": "{{fields.t}}"}))
	tok := obj(sc.Actions["sign"])["token"].(string)
	if res, _, _ := f.run(id3, map[string]any{"t": tok[:len(tok)-2] + "xx"}); res.Status != StatusFailed {
		t.Fatalf("tampered %+v", res)
	}
}

func TestVerifyEmail(t *testing.T) {
	f := newFixture(t)
	rules := map[string]any{"block_aliases": true, "block_free_emails": true, "blocklist": []any{"blocked.test"}}
	id := f.flow(act("v", "EMAIL", "VERIFY_EMAIL", map[string]any{"email": "{{fields.e}}", "rules": rules}))
	for e, want := range map[string]bool{"jane@acme.test": true, "not-an-email": false, "jane+x@acme.test": false, "jane@gmail.com": false, "jane@blocked.test": false} {
		_, sc, _ := f.run(id, map[string]any{"e": e})
		if obj(sc.Actions["v"])["valid"] != want {
			t.Errorf("%s: %v", e, sc.Actions["v"])
		}
	}
}

// TestExecutionDebugScrub (Review Focus 1): a vault bearer secret sent by
// an HTTP action never reaches the execution debug, even when the remote
// echoes it, and neither do masked values.
func TestExecutionDebugScrub(t *testing.T) {
	f := newFixture(t)
	const secret = "VAULT_BEARER_SECRET_42"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": r.Header.Get("Authorization"), "q": r.URL.Query().Get("q"), "got": string(body)})
	}))
	defer srv.Close()
	f.eng.HTTPClient = srv.Client()
	conn := f.vault("HTTP", map[string]any{"type": "BEARER", "token": secret})
	id := f.flow(
		act("call", "HTTP", "SEND_REQUEST", map[string]any{"connection_id": conn, "url": srv.URL + "/hook", "method": "POST", "params": map[string]any{"q": "1"},
			"payload": map[string]any{"pin": "{{functions.mask(fields.pin)}}"}, "content_type": "JSON"}),
	)
	res, sc, _ := f.run(id, map[string]any{"pin": "PIN-998877"})
	if res.Status != StatusCompleted {
		t.Fatalf("%+v", res)
	}
	out := obj(sc.Actions["call"])
	if out["status"] != float64(200) || obj(out["body"])["auth"] != "Bearer "+secret || obj(out["body"])["q"] != "1" {
		t.Fatalf("http output %v", out)
	}
	debug := string(f.execution(id, res.ExecutionID).Debug)
	if strings.Contains(debug, secret) || strings.Contains(debug, "PIN-998877") || !strings.Contains(debug, maskGlyph) {
		t.Fatalf("debug leaks: %s", debug)
	}
	// Plain http and non-2xx fail.
	for _, u := range []string{"http://example.test/x", srv.URL + "/%zz"} {
		if res, _, _ := f.run(f.flow(act("c", "HTTP", "SEND_REQUEST", map[string]any{"url": u})), nil); res.Status != StatusFailed {
			t.Fatalf("%s: %+v", u, res)
		}
	}
}

func TestAuth0Actions(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	sealed, _ := keys.SealClientSecret(f.w, "ten_a", "flows-m2m", "m2m-secret")
	if err := f.st.Clients().Create(ctx, &store.Client{TenantID: "ten_a", ClientID: "flows-m2m", Name: "Flows", AppType: store.AppTypeNonInteractive, Secrets: []store.ClientSecret{{Sealed: sealed}}}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.ClientGrants().Create(ctx, &store.ClientGrant{TenantID: "ten_a", ID: "cg1", ClientID: "flows-m2m", Audience: "https://acme.example.test/api/v2/", SubjectType: store.SubjectTypeClient, Scopes: []string{"read:users", "update:users"}}); err != nil {
		t.Fatal(err)
	}
	type call struct {
		client, method, path string
		scopes               []string
		body                 string
	}
	var calls []call
	f.eng.Management = func(_ context.Context, tenantID, clientID string, scopes []string, method, path string, body []byte) (int, []byte, error) {
		if tenantID != "ten_a" {
			t.Fatalf("tenant %s", tenantID)
		}
		calls = append(calls, call{clientID, method, path, scopes, string(body)})
		return 200, []byte(`{"user_id":"auth0|u1","user_metadata":{"full_name":"Jane"}}`), nil
	}
	good := f.vault("AUTH0", map[string]any{"type": "OAUTH_APP", "client_id": "flows-m2m", "client_secret": "m2m-secret", "domain": "acme.example.test"})
	id := f.flow(act("upd", "AUTH0", "UPDATE_USER", map[string]any{"connection_id": good, "user_id": "{{context.user.user_id}}", "changes": map[string]any{"user_metadata": map[string]any{"full_name": "{{fields.n}}"}}}),
		act("get", "AUTH0", "GET_USER", map[string]any{"connection_id": good, "user_id": "auth0|u1"}))
	res, sc, _ := f.run(id, map[string]any{"n": "Jane"})
	if res.Status != StatusCompleted || len(calls) != 2 || calls[0].method != "PATCH" || calls[0].path != "/api/v2/users/auth0%7Cu1" || calls[0].client != "flows-m2m" ||
		strings.Join(calls[0].scopes, " ") != "read:users update:users" || !strings.Contains(calls[0].body, `"full_name":"Jane"`) || obj(sc.Actions["get"])["user_id"] != "auth0|u1" {
		t.Fatalf("%+v %+v", res, calls)
	}
	// Another tenant's domain, a wrong secret or an unknown client never reach the API.
	calls = nil
	for _, setup := range []map[string]any{
		{"type": "OAUTH_APP", "client_id": "flows-m2m", "client_secret": "m2m-secret", "domain": "other.example.test"},
		{"type": "OAUTH_APP", "client_id": "flows-m2m", "client_secret": "wrong", "domain": "acme.example.test"},
		{"type": "OAUTH_APP", "client_id": "nobody", "client_secret": "m2m-secret", "domain": "acme.example.test"},
	} {
		c := f.vault("AUTH0", setup)
		if res, _, _ := f.run(f.flow(act("g", "AUTH0", "GET_USER", map[string]any{"connection_id": c, "user_id": "auth0|u1"})), nil); res.Status != StatusFailed {
			t.Fatalf("%v: %+v", setup, res)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("calls %+v", calls)
	}
	// SEND_REQUEST is limited to the Management API path.
	if res, _, _ := f.run(f.flow(act("r", "AUTH0", "SEND_REQUEST", map[string]any{"connection_id": good, "pathname": "/oauth/token"})), nil); res.Status != StatusFailed {
		t.Fatalf("path %+v", res)
	}
}

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }

func itoa(i int) string { return toString(float64(i)) }

func TestOTPVerificationDebugScrub(t *testing.T) {
	f := newFixture(t)
	id := f.flow(act("before", "FLOW", "STORE_VARS", map[string]any{"vars": map[string]any{"submitted": "{{fields.code}}"}}), act("check", "OTP", "VERIFY_CODE", map[string]any{"reference": "user", "code": "{{fields.code}}"}))
	res, _, _ := f.run(id, map[string]any{"code": "492715"})
	if bytes.Contains(f.execution(id, res.ExecutionID).Debug, []byte("492715")) {
		t.Fatal("submitted OTP retained in debug")
	}
}

func TestExecutionPreservesFlowEdit(t *testing.T) {
	f := newFixture(t)
	id := f.flow(act("wait", "FLOW", "DELAY_FLOW", map[string]any{"number": 1, "units": "SECONDS"}))
	f.eng.Sleep = func(ctx context.Context, _ time.Duration) error {
		edited, err := f.ff.GetFlow(ctx, "ten_a", id)
		if err != nil {
			return err
		}
		edited.Name = "Edited while running"
		edited.Actions = []byte("[]")
		return f.ff.UpdateFlow(ctx, edited)
	}
	res, _, _ := f.run(id, nil)
	if res.Status != StatusCompleted {
		t.Fatalf("execution %+v", res)
	}
	got, err := f.ff.GetFlow(context.Background(), "ten_a", id)
	if err != nil || got.Name != "Edited while running" || string(got.Actions) != "[]" || got.ExecutedAt == nil {
		t.Fatalf("concurrent edit lost: %+v %v", got, err)
	}
}

func TestHTTPBasicDebugScrub(t *testing.T) {
	for _, vault := range []bool{false, true} {
		f := newFixture(t)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Header.Get("Authorization")) }))
		f.eng.HTTPClient = srv.Client()
		pass := secrets.RandomString(24)
		p := map[string]any{"url": srv.URL, "method": "GET"}
		if vault {
			p["connection_id"] = f.vault("HTTP", map[string]any{"type": "BASIC_AUTH", "username": "synthetic", "password": pass})
		} else {
			p["basic"] = map[string]any{"username": "synthetic", "password": pass}
		}
		id := f.flow(act("call", "HTTP", "SEND_REQUEST", p))
		res, _, _ := f.run(id, nil)
		debug := string(f.execution(id, res.ExecutionID).Debug)
		if strings.Contains(debug, pass) || strings.Contains(debug, basicAuth("synthetic", pass)) {
			t.Errorf("Basic credentials in debug (vault=%v)", vault)
		}
		srv.Close()
	}
}
