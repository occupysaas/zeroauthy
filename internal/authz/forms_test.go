package authz

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/actions"
	"github.com/zeroauthy/zeroauthy/internal/flows"
	"github.com/zeroauthy/zeroauthy/internal/forms"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

func (e *actionsEnv) promptForm(t *testing.T) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"start": map[string]any{"next_node": "one"},
		"nodes": []any{map[string]any{"id": "one", "type": "STEP", "config": map[string]any{"next_node": "$ending", "components": []any{
			map[string]any{"id": "first", "category": "FIELD", "type": "TEXT", "required": true, "label": "First name"},
			map[string]any{"id": "next", "category": "BLOCK", "type": "NEXT_BUTTON", "config": map[string]any{"text": "Continue"}},
		}}}},
		"ending": map[string]any{"resume_flow": true},
	})
	repo, _ := store.FormsFlows(context.Background(), e.st)
	if err := repo.CreateForm(context.Background(), &store.Form{TenantID: e.tenant.ID, ID: "ap_test", Name: "profile", Body: body, CreatedAt: fixedNow(), UpdatedAt: fixedNow()}); err != nil {
		t.Fatal(err)
	}
	e.h.Forms = &forms.Runner{Flows: &flows.Engine{Store: e.st, Wrapper: e.w}}
}

func (e *actionsEnv) form(t *testing.T, method, formID, state string, values url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	target := "https://acme.example.test/u/forms/" + formID
	var req *http.Request
	if method == "GET" {
		req = httptest.NewRequest("GET", target+"?state="+url.QueryEscape(state), nil)
	} else {
		if values == nil {
			values = url.Values{}
		}
		values.Set("state", state)
		req = httptest.NewRequest("POST", target, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	e.h.Form(rec, req.WithContext(tenant.WithResolved(req.Context(), tenant.Resolved{Tenant: e.tenant, Host: "acme.example.test"})), formID)
	return rec
}

// TestPromptRenderResume (Review Focus 3): api.prompt.render sends the user
// to the hosted form; submissions are bound to the suspended login and its
// current step; the Action resumes exactly once with event.prompt.
func TestPromptRenderResume(t *testing.T) {
	e := newActionsEnv(t)
	e.promptForm(t)
	e.actions.PostLogin(t, e.tenant.ID, "prompt", `exports.onExecutePostLogin=(e,a)=>{a.prompt.render('ap_test',{fields:{first:'Jo'},vars:{crm:'c-1'}})};
exports.onContinuePostLogin=(e,a)=>{if(e.prompt.id!=='ap_test')throw Error('id');a.idToken.setCustomClaim('first',e.prompt.fields.first);a.idToken.setCustomClaim('crm',e.prompt.vars.crm)};`)
	ck := e.login(t, fixedNow())
	loc := location(t, e.get(t, goodQuery(), ck))
	state := loc.Query().Get("state")
	if loc.Host != "acme.example.test" || loc.Path != "/u/forms/ap_test" || state == "" || e.codes != 0 {
		t.Fatalf("render redirect %s", loc)
	}
	page := e.form(t, "GET", "ap_test", state, nil, ck)
	if page.Code != 200 || !strings.Contains(page.Body.String(), `value="Jo"`) || !strings.Contains(page.Body.String(), "First name") {
		t.Fatalf("form page %d %s", page.Code, page.Body)
	}
	// A refresh keeps working; another form, a forged or missing state, or
	// no session are refused.
	if again := e.form(t, "GET", "ap_test", state, nil, ck); again.Code != 200 {
		t.Fatalf("refresh %d", again.Code)
	}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"other form":   e.form(t, "GET", "ap_other", state, nil, ck),
		"forged state": e.form(t, "POST", "ap_test", secrets.RandomString(43), url.Values{"first": {"x"}}, ck),
		"no session":   e.form(t, "POST", "ap_test", state, url.Values{"first": {"x"}}, nil),
	} {
		if rec.Code != 400 {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	// A validation error stays on the step.
	if rec := e.form(t, "POST", "ap_test", state, url.Values{"first": {""}}, ck); rec.Code != 400 || !strings.Contains(rec.Body.String(), "This field is required") {
		t.Fatalf("validation %d %s", rec.Code, rec.Body)
	}
	done := e.form(t, "POST", "ap_test", state, url.Values{"first": {"Jane"}}, ck)
	if done.Code != 200 || !strings.Contains(done.Body.String(), `href="https://acme.example.test/continue?state=`) {
		t.Fatalf("ending bridge %d %s", done.Code, done.Body)
	}
	match := regexp.MustCompile(`href="https://acme.example.test/continue\?state=([A-Za-z0-9]+)"`).FindStringSubmatch(done.Body.String())
	if len(match) != 2 || match[1] == state {
		t.Fatalf("ending state missing or reused")
	}
	next := match[1]
	// The form's state is spent once the form completed.
	if rec := e.form(t, "POST", "ap_test", state, url.Values{"first": {"Eve"}}, ck); rec.Code != 400 {
		t.Fatalf("replayed form state %d", rec.Code)
	}
	resume := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "https://acme.example.test/continue?state="+url.QueryEscape(next), nil)
		req.AddCookie(ck)
		rec := httptest.NewRecorder()
		e.h.Continue(rec, req.WithContext(tenant.WithResolved(req.Context(), tenant.Resolved{Tenant: e.tenant, Host: "acme.example.test"})))
		return rec
	}
	loc = location(t, resume())
	if loc.Query().Get("code") == "" || e.codes != 1 {
		t.Fatalf("resume %s", loc)
	}
	ac, err := e.st.AuthCodes().Consume(context.Background(), e.tenant.ID, secrets.HashToken(loc.Query().Get("code")), fixedNow())
	if err != nil {
		t.Fatal(err)
	}
	eff, err := actions.OpenEffects(e.w, e.tenant.ID, actions.SealCode, ac.ActionEffects, ac.CodeHash)
	if err != nil || eff.IDClaims["first"] != "Jane" || eff.IDClaims["crm"] != "c-1" {
		t.Fatalf("effects %+v %v", eff, err)
	}
	if rec := resume(); rec.Code != 400 {
		t.Fatalf("second resume %d", rec.Code)
	}
}

func TestPromptRenderRefusals(t *testing.T) {
	for name, code := range map[string]string{
		"redirect and render": `exports.onExecutePostLogin=(e,a)=>{a.redirect.sendUserTo('https://x.test/');a.prompt.render('ap_test')};`,
		"two forms":           `exports.onExecutePostLogin=(e,a)=>{a.prompt.render('ap_test');a.prompt.render('ap_test')};`,
		"bad id":              `exports.onExecutePostLogin=(e,a)=>{a.prompt.render('ap test')};`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newActionsEnv(t)
			e.promptForm(t)
			e.actions.PostLogin(t, e.tenant.ID, "prompt", code)
			q := location(t, e.get(t, goodQuery(), e.login(t, fixedNow()))).Query()
			if q.Get("error") != "server_error" {
				t.Fatalf("query %v", q)
			}
		})
	}
	// prompt=none cannot show a form.
	e := newActionsEnv(t)
	e.promptForm(t)
	e.actions.PostLogin(t, e.tenant.ID, "prompt", `exports.onExecutePostLogin=(e,a)=>{a.prompt.render('ap_test')};`)
	q := goodQuery()
	q.Set("prompt", "none")
	if got := location(t, e.get(t, q, e.login(t, fixedNow()))).Query(); got.Get("error") != "interaction_required" {
		t.Fatalf("prompt=none %v", got)
	}
}
