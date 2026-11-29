package flows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/ffschema"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// Execution statuses, as the Auth0 debugger names them.
const (
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
)

// Limits per execution (LR38b-6).
const (
	MaxActions     = 50
	MaxDuration    = 30 * time.Second
	MaxVarsBytes   = 1 << 20
	maxDebugBytes  = 256 << 10
	maxHTTPBody    = 1 << 20
	genericFailure = "Something went wrong, please try again later."
)

// ManagementAPI performs one request on the tenant's own Management API as
// the client, with exactly the given scopes (the AUTH0 actions). The server
// wires it to its in-process router.
type ManagementAPI func(ctx context.Context, tenantID, clientID string, scopes []string, method, path string, body []byte) (status int, response []byte, err error)

// Mailer sends a flow's AUTH0 SEND_EMAIL through the tenant's provider.
type Mailer interface {
	SendFlowEmail(ctx context.Context, tenantID, from, to, subject, body string) error
}

// Texter sends a flow's AUTH0 SEND_SMS through the tenant's phone provider.
type Texter interface {
	SendFlowSMS(ctx context.Context, tenantID, from, to, message string) error
}

// Engine runs flows.
type Engine struct {
	Store   store.Store
	Wrapper keys.Wrapper
	// HTTPClient sends HTTP actions; nil uses a client whose dialer refuses
	// private addresses (the outbound policy).
	HTTPClient *http.Client
	Management ManagementAPI
	Mailer     Mailer
	Texter     Texter
	Now        func() time.Time
	// Sleep waits for DELAY_FLOW; nil sleeps on the clock.
	Sleep func(context.Context, time.Duration) error
	Log   *slog.Logger
}

// Run is one flow execution request.
type Run struct {
	TenantID, FlowID, JourneyID string
	// Scope is the journey's fields, vars, context and the actions so far;
	// the engine adds this flow's action outputs and vars to it.
	Scope *Scope
	// State is the journey's server-side state (OTP codes), persisted by the
	// caller between executions; never exposed to expressions.
	State map[string]any
}

// Result is an execution's outcome. UserError is a message the flow chose
// for the end user (ERROR_MESSAGE); Failure is the internal reason, kept
// for debug and logs only.
type Result struct {
	ExecutionID string
	Status      string
	UserError   string
	Failure     string
	Return      any
}

// FailureMessage is what an end user sees for a failed execution.
func (r *Result) FailureMessage() string {
	if r.UserError != "" {
		return r.UserError
	}
	return genericFailure
}

var errStop = errors.New("flows: stop")

type runner struct {
	e        *Engine
	ctx      context.Context
	run      Run
	count    int
	debug    []map[string]any
	deadline time.Time
	result   *Result
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) log() *slog.Logger {
	if e.Log != nil {
		return e.Log
	}
	return slog.Default()
}

// Execute runs the flow and records the execution. The returned error is
// for storage failures only; a failing flow is a Result with StatusFailed.
func (e *Engine) Execute(ctx context.Context, run Run) (*Result, error) {
	repo, err := store.FormsFlows(ctx, e.Store)
	if err != nil {
		return nil, err
	}
	fl, err := repo.GetFlow(ctx, run.TenantID, run.FlowID)
	if err != nil {
		return nil, err
	}
	if run.Scope == nil {
		run.Scope = &Scope{}
	}
	if run.Scope.Now == nil {
		run.Scope.Now = e.now
	}
	if run.Scope.Actions == nil {
		run.Scope.Actions = map[string]any{}
	}
	if run.Scope.Vars == nil {
		run.Scope.Vars = map[string]any{}
	}
	if run.State == nil {
		run.State = map[string]any{}
	}
	start := e.now()
	exec := &store.FlowExecution{TenantID: run.TenantID, ID: "afe_" + secrets.RandomString(22), FlowID: fl.ID, TraceID: secrets.RandomString(24), JourneyID: run.JourneyID,
		Status: StatusRunning, CreatedAt: start, UpdatedAt: start, StartedAt: &start}
	if err := repo.CreateFlowExecution(ctx, exec); err != nil {
		return nil, err
	}
	var actions []any
	if err := json.Unmarshal(fl.Actions, &actions); err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithTimeout(ctx, MaxDuration)
	defer cancel()
	r := &runner{e: e, ctx: runCtx, run: run, deadline: start.Add(MaxDuration), result: &Result{ExecutionID: exec.ID, Status: StatusCompleted}}
	if err := r.list(actions); err != nil && !errors.Is(err, errStop) {
		r.result.Status = StatusFailed
		if r.result.Failure == "" {
			r.result.Failure = err.Error()
		}
	}
	end := e.now()
	exec.Status, exec.UpdatedAt, exec.EndedAt = r.result.Status, end, &end
	exec.Debug = r.debugJSON()
	if err := repo.UpdateFlowExecution(ctx, exec); err != nil {
		return nil, err
	}
	if err := repo.MarkFlowExecuted(ctx, fl.TenantID, fl.ID, end); err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if r.result.Status == StatusFailed {
		e.log().InfoContext(ctx, "flow execution failed", "tenant", run.TenantID, "flow_id", fl.ID, "execution_id", exec.ID)
	}
	return r.result, nil
}

func (r *runner) debugJSON() json.RawMessage {
	// Some secrets are discovered by a later action. Scrub every earlier
	// snapshot again once all masks are known, before persisting debug.
	for i, entry := range r.debug {
		r.debug[i] = r.run.Scope.Scrub(entry).(map[string]any)
	}
	d := map[string]any{"actions": r.debug, "status": r.result.Status}
	if r.result.Failure != "" {
		d["error"] = r.run.Scope.Scrub(r.result.Failure)
	}
	b, err := json.Marshal(d)
	if err != nil || len(b) > maxDebugBytes {
		b, _ = json.Marshal(map[string]any{"status": r.result.Status, "truncated": true})
	}
	return b
}

// list runs actions in order; nested lists (BOOLEAN_CONDITION) share the
// action count.
func (r *runner) list(actions []any) error {
	for _, a := range actions {
		m, ok := a.(map[string]any)
		if !ok {
			return fmt.Errorf("flows: malformed action")
		}
		if err := r.action(m); err != nil {
			return err
		}
	}
	return nil
}

func (r *runner) action(a map[string]any) error {
	r.count++
	if r.count > MaxActions {
		r.result.Failure = fmt.Sprintf("the flow exceeds %d actions", MaxActions)
		return errors.New(r.result.Failure)
	}
	if err := r.ctx.Err(); err != nil {
		r.result.Failure = "the flow exceeded its time limit"
		return err
	}
	id, _ := a["id"].(string)
	typ, _ := a["type"].(string)
	name, _ := a["action"].(string)
	allowFailure, _ := a["allow_failure"].(bool)
	maskOutput, _ := a["mask_output"].(bool)
	rawParams, _ := a["params"].(map[string]any)
	entry := map[string]any{"id": id, "type": typ, "action": name}
	out, err := r.execute(typ, name, rawParams, entry)
	if errors.Is(err, errStop) {
		r.record(entry, out, nil)
		return err
	}
	if err != nil {
		r.record(entry, nil, err)
		if allowFailure {
			r.run.Scope.Actions[id] = map[string]any{"error": map[string]any{"message": err.Error()}}
			return nil
		}
		if r.result.Failure == "" {
			r.result.Failure = fmt.Sprintf("action %s failed: %v", id, err)
		}
		return err
	}
	if maskOutput {
		maskAll(r.run.Scope, out)
	}
	if id != "" {
		r.run.Scope.Actions[id] = out
	}
	r.record(entry, out, nil)
	return nil
}

func maskAll(s *Scope, v any) {
	switch t := v.(type) {
	case map[string]any:
		for _, x := range t {
			maskAll(s, x)
		}
	case []any:
		for _, x := range t {
			maskAll(s, x)
		}
	default:
		s.Mask(v)
	}
}

func (r *runner) record(entry map[string]any, out any, err error) {
	if out != nil {
		entry["output"] = r.run.Scope.Scrub(out)
	}
	if err != nil {
		entry["error"] = r.run.Scope.Scrub(err.Error())
	}
	r.debug = append(r.debug, entry)
}

// params evaluates an action's params; the input recorded in debug is
// scrubbed when the entry is written.
func (r *runner) params(raw map[string]any, entry map[string]any) (map[string]any, error) {
	v, err := r.run.Scope.Eval(raw)
	if err != nil {
		return nil, err
	}
	p, _ := v.(map[string]any)
	if p == nil {
		p = map[string]any{}
	}
	entry["input"] = r.run.Scope.Scrub(p)
	return p, nil
}

func (r *runner) execute(typ, name string, raw map[string]any, entry map[string]any) (any, error) {
	if ffschema.ActionSupport(typ, name) != ffschema.Supported {
		return nil, fmt.Errorf("integration not available: %s %s is stored but not run by zeroauthy", typ, name)
	}
	if typ == "FLOW" && name == "BOOLEAN_CONDITION" {
		ok, err := r.run.Scope.Condition(raw["if"])
		if err != nil {
			return nil, err
		}
		entry["input"] = map[string]any{"if": r.run.Scope.Scrub(raw["if"])}
		branch := raw["else"]
		if ok {
			branch = raw["then"]
		}
		r.run.Scope.Actions[entryID(entry)] = ok
		if list, _ := branch.([]any); len(list) > 0 {
			if err := r.list(list); err != nil {
				return ok, err
			}
		}
		return ok, nil
	}
	p, err := r.params(raw, entry)
	if err != nil {
		return nil, err
	}
	if typ == "OTP" && name == "VERIFY_CODE" {
		r.run.Scope.Mask(p["code"])
	}
	switch typ {
	case "FLOW":
		return r.flowAction(name, p)
	case "JSON":
		return jsonAction(name, p)
	case "XML":
		return xmlAction(name, p)
	case "JWT":
		return r.jwtAction(name, p)
	case "OTP":
		return r.otpAction(name, p)
	case "EMAIL":
		return verifyEmail(r.ctx, p)
	case "HTTP":
		return r.httpAction(p)
	case "AUTH0":
		return r.auth0Action(name, p)
	}
	return nil, fmt.Errorf("unsupported action %s %s", typ, name)
}

func entryID(entry map[string]any) string { id, _ := entry["id"].(string); return id }

func (r *runner) flowAction(name string, p map[string]any) (any, error) {
	switch name {
	case "DO_NOTHING":
		return map[string]any{}, nil
	case "STORE_VARS":
		vars, _ := p["vars"].(map[string]any)
		for k, v := range vars {
			r.run.Scope.Vars[k] = v
		}
		if b, err := json.Marshal(r.run.Scope.Vars); err != nil || len(b) > MaxVarsBytes {
			return nil, fmt.Errorf("variables exceed %d bytes", MaxVarsBytes)
		}
		return vars, nil
	case "MAP_VALUE":
		cases, _ := p["cases"].(map[string]any)
		if v, ok := cases[toString(p["input"])]; ok {
			return v, nil
		}
		return p["fallback"], nil
	case "ERROR_MESSAGE":
		msg := toString(p["message"])
		r.result.Status, r.result.UserError = StatusFailed, msg
		r.result.Failure = "error message: " + msg
		return map[string]any{"message": msg}, errStop
	case "RETURN_JSON":
		payload := p["payload"]
		if s, ok := payload.(string); ok {
			var v any
			if json.Unmarshal([]byte(s), &v) == nil {
				payload = v
			}
		}
		r.result.Return = payload
		return payload, errStop
	case "DELAY_FLOW":
		n, ok := toNumber(p["number"])
		if !ok || n < 0 {
			return nil, errors.New("DELAY_FLOW number must be a non-negative number")
		}
		unit := map[string]time.Duration{"": time.Second, "SECONDS": time.Second, "MINUTES": time.Minute, "HOURS": time.Hour, "DAYS": 24 * time.Hour}[toString(p["units"])]
		d := time.Duration(n * float64(unit))
		// The delay is capped by the execution's wall time (FF-5).
		if d < 0 || r.e.now().Add(d).After(r.deadline) {
			return nil, fmt.Errorf("DELAY_FLOW exceeds the %s execution limit", MaxDuration)
		}
		sleep := r.e.Sleep
		if sleep == nil {
			sleep = func(ctx context.Context, d time.Duration) error {
				t := time.NewTimer(d)
				defer t.Stop()
				select {
				case <-t.C:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
		if err := sleep(r.ctx, d); err != nil {
			return nil, err
		}
		return map[string]any{}, nil
	}
	return nil, fmt.Errorf("unsupported FLOW action %s", name)
}

// vaultSetup opens a vault connection of the tenant for app, masking every
// setup value so debug output can never show it.
func (r *runner) vaultSetup(p map[string]any, app string) (map[string]any, error) {
	id := toString(p["connection_id"])
	if id == "" {
		return nil, errors.New("connection_id is required")
	}
	repo, err := store.FormsFlows(r.ctx, r.e.Store)
	if err != nil {
		return nil, err
	}
	v, err := repo.GetFlowVaultConnection(r.ctx, r.run.TenantID, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("vault connection %s does not exist", id)
	}
	if err != nil {
		return nil, err
	}
	if v.AppID != app || len(v.SetupSealed) == 0 {
		return nil, fmt.Errorf("vault connection %s is not a configured %s connection", id, app)
	}
	plain, err := keys.OpenFlowVaultSetup(r.e.Wrapper, r.run.TenantID, v.ID, v.SetupSealed)
	if err != nil {
		return nil, errors.New("vault connection setup cannot be opened")
	}
	var setup map[string]any
	if err := json.Unmarshal(plain, &setup); err != nil {
		return nil, errors.New("vault connection setup is malformed")
	}
	for k, x := range setup {
		if k != "type" && k != "algorithm" && k != "in" && k != "name" && k != "domain" {
			maskAll(r.run.Scope, x)
		}
	}
	return setup, nil
}
