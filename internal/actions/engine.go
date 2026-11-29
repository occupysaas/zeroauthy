package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zeroauthy/zeroauthy/internal/actionresult"
	"github.com/zeroauthy/zeroauthy/internal/actions/build"
	"github.com/zeroauthy/zeroauthy/internal/actionsrules"
	"github.com/zeroauthy/zeroauthy/internal/customdb"
	"github.com/zeroauthy/zeroauthy/internal/customdomain"
	"github.com/zeroauthy/zeroauthy/internal/events/eventcontext"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/logs"
	"github.com/zeroauthy/zeroauthy/internal/logscrub"
	"github.com/zeroauthy/zeroauthy/internal/noderunner"
	"github.com/zeroauthy/zeroauthy/internal/protection"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/userrules"
)

// flowBudget is Auth0's limit for one trigger flow (all its Actions).
var flowBudget = time.Duration(actionsrules.Inventory().Limits["flow_budget_seconds"]) * time.Second

var (
	// ErrDraftNotBuilt: the test endpoint's draft has no built dependencies
	// (400 at the Management API, D-0053).
	ErrDraftNotBuilt = errors.New("actions: the draft's dependencies are not built")
	// ErrActionNotFound: no such Action in the tenant (404).
	ErrActionNotFound = errors.New("actions: Action not found")
	// ErrInvalidPayload: a test payload that is not a JSON object (400).
	ErrInvalidPayload = errors.New("actions: test payload must be a JSON object")
	// ErrActionError reports an Action that threw or rejected.
	ErrActionError = errors.New("actions: the Action failed")
	// ErrTimeout reports a flow over its budget.
	ErrTimeout = errors.New("actions: the flow exceeded its time limit")
)

type TargetEdit = actionresult.TargetEdit
type RBACSnapshot = actionresult.RBACSnapshot
type MFAEffects = actionresult.MFAEffects
type Effects = actionresult.Effects
type Denial = actionresult.Denial
type NotificationOutcome = actionresult.NotificationOutcome
type Redirect = actionresult.Redirect

// PromptState and PromptResult are api.prompt.render (Plan 38b).
type (
	PromptState  = actionresult.PromptState
	PromptResult = actionresult.PromptResult
)
type Result = actionresult.Result
type MetadataOp = actionresult.MetadataOp
type Revocation = actionresult.Revocation
type SessionEffects = actionresult.SessionEffects
type RefreshTokenEffects = actionresult.RefreshTokenEffects

// ErrFlow is a failed flow: no code or token may be issued. ExecutionID
// names its execution record; it is for operators and the hosted error
// page, never for OAuth error_description.
type ErrFlow struct {
	ExecutionID string
	Cause       error
	// Continuation is trusted caller context from a resumed, opened state.
	Continuation map[string]string
}

func (e *ErrFlow) Error() string {
	return fmt.Sprintf("actions: flow failed (execution %s): %v", e.ExecutionID, e.Cause)
}
func (e *ErrFlow) Unwrap() error { return e.Cause }

// Engine runs Action flows.
type Engine struct {
	BackchannelLogout interface {
		Deliver(context.Context, *store.ActionJob) *store.ActionJob
		Finished(context.Context, *store.ActionJob)
	}
	Recorder        logs.Recorder
	InvitationEmail InvitationEmailDispatcher
	Store           store.Store
	Runner          *noderunner.Pool
	Builds          *build.Manager
	Secrets         keys.Wrapper // opens tenant-bound Action and Module secret snapshots
	Now             func() time.Time
	Log             *slog.Logger
	// FlowBudget bounds one trigger flow; 0 means Auth0's 20 s.
	FlowBudget time.Duration

	caches caches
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

func (e *Engine) budget() time.Duration {
	if e.FlowBudget > 0 {
		return e.FlowBudget
	}
	return flowBudget
}

// roleJSON is a role as api.roles returns it.
type roleJSON struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// groupJSON is a directory group of the user for api.groups (Plan 37c).
type groupJSON struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	ExternalID   string `json:"external_id,omitempty"`
	ConnectionID string `json:"connection_id"`
	CreatedAt    string `json:"created_at"`
}

// wireRequest is the runner.mjs request; the Pool adds "id".
type wireRequest struct {
	VersionKey     string                 `json:"version_key"`
	Code           string                 `json:"code"`
	DepsRoot       string                 `json:"deps_root"`
	Handler        string                 `json:"handler"`
	API            []string               `json:"api"`
	UnsupportedAPI []string               `json:"unsupported_api"`
	Event          map[string]any         `json:"event"`
	Secrets        map[string]string      `json:"secrets"`
	Modules        []wireModule           `json:"modules"`
	Cache          map[string]cacheRecord `json:"cache"`
	Roles          []roleJSON             `json:"roles"`
	Groups         []groupJSON            `json:"groups"`
	State          map[string]any         `json:"state"`
	Hostname       string                 `json:"hostname"`
}

type wireResponse struct {
	Commands []command `json:"commands"`
	Logs     []string  `json:"logs"`
	Error    *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// unit is one Action to run: a pinned deployed version, or a draft.
type unit struct {
	name, actionID, versionKey, code, buildID string
	secrets                                   []store.ActionSecret
	moduleRefs                                []store.ModuleRef
	moduleVersions                            []store.ActionModuleVersion // sealed continuation snapshots; nil uses store
	depsRoot                                  string
	modules                                   []moduleUnit
}

// flow is one trigger execution in progress.
type flow struct {
	logCtx                               context.Context
	jobID                                string
	jobAttempt                           int
	tenantID, trigger, handler, hostname string
	units                                []unit
	roles                                []roleJSON
	groups                               []groupJSON
	acc                                  *accum
	event                                func() map[string]any
	validate                             func(*Effects) error
	cache                                *actionCache
	deadline                             time.Time
	input                                *PostLoginInput
	reset                                *ResetChallengeInput
	redirectCount, position              int
	state                                string
	remaining                            time.Duration
	// redactor masks delivery credentials supplied only at dispatch time.
	redactor *customdb.Redactor
	// outcomes records, per Action run in this attempt, "ok", "error" or
	// the notification kind the Action itself recorded. dropped is the
	// first drop. Job runs use both: drop is terminal, and an attempt in
	// which an Action completed is never retried (it would run again).
	outcomes []string
	dropped  *NotificationOutcome
}

// stepOut is what one Action produced, masked.
type stepOut struct {
	commands     []command
	logs         []string
	denialReason string
	red          *customdb.Redactor
}

// PostLogin runs the tenant's post-login flow.
func (e *Engine) PostLogin(ctx context.Context, in PostLoginInput) (*Result, error) {
	tenantID := in.Tenant.Tenant.ID
	bound, err := e.Store.Actions().Bindings(ctx, tenantID, TriggerPostLogin)
	if err != nil {
		return nil, e.unrecorded(tenantID, TriggerPostLogin, err)
	}
	if len(bound) == 0 {
		return &Result{}, nil
	}
	if in.Prepare != nil {
		if err := in.Prepare(ctx, &in); err != nil {
			return nil, e.unrecorded(tenantID, TriggerPostLogin, err)
		}
	}
	if in.User != nil {
		in.EnrolledFactors, err = e.enrolledFactors(ctx, tenantID, in.User.UserID)
		if err != nil {
			return nil, e.unrecorded(tenantID, TriggerPostLogin, err)
		}
	}
	if in.CustomDomain == nil {
		in.CustomDomain, err = customdomain.PublicContext(ctx, e.Store, tenantID, in.Request.Hostname)
		if err != nil {
			return nil, e.unrecorded(tenantID, TriggerPostLogin, err)
		}
	}
	if !protection.Allowlisted(in.Request.IP, in.Tenant.Tenant.ProtectionSettings.SuspiciousIP.Allowlist) {
		svc := &protection.Service{Store: e.Store, Now: e.Now}
		in.Risk.BlockedIP, err = svc.IPBlocked(ctx, tenantID, in.Request.IP)
		if err != nil {
			return nil, e.unrecorded(tenantID, TriggerPostLogin, err)
		}
	}
	ctx = eventcontext.Enrich(ctx, in.Client, in.Connection)
	// Resolve only the bound ID; caller-provided snapshots cannot select a
	// different organization. The input is sealed unchanged on suspension.
	in.Organization = nil
	if in.OrganizationID != "" {
		org, err := e.Store.Organizations().Get(ctx, tenantID, in.OrganizationID)
		if err != nil {
			return nil, e.unrecorded(tenantID, TriggerPostLogin, err)
		}
		in.Organization = org
	}
	// event.transaction.id names this login; a redirect's sealed input keeps it.
	if in.Transaction.ID == "" {
		in.Transaction.ID = secrets.RandomString(24)
	}
	if in.Transaction.LinkingID == "" {
		in.Transaction.LinkingID = secrets.RandomString(24)
	}
	var roles []roleJSON
	var groups []groupJSON
	if in.User != nil {
		if roles, err = e.organizationRoleSnapshot(ctx, tenantID, in.User.UserID, in.OrganizationID); err != nil {
			return nil, e.unrecorded(tenantID, TriggerPostLogin, err)
		}
		if groups, err = e.groupSnapshot(ctx, tenantID, in.User.UserID); err != nil {
			return nil, e.unrecorded(tenantID, TriggerPostLogin, err)
		}
	}
	for _, id := range in.PendingInvitationRoleIDs {
		if slices.ContainsFunc(roles, func(r roleJSON) bool { return r.ID == id }) {
			continue
		}
		role, err := e.Store.RBAC().GetRole(ctx, tenantID, id)
		if err != nil {
			return nil, e.unrecorded(tenantID, TriggerPostLogin, err)
		}
		roles = append(roles, roleJSON{ID: role.ID, Name: role.Name, Description: role.Description})
	}
	names := make([]string, len(roles))
	for i, r := range roles {
		names[i] = r.Name
	}
	f := &flow{tenantID: tenantID, trigger: TriggerPostLogin, handler: handlerFor(TriggerPostLogin), hostname: in.Tenant.Host,
		units: pinned(bound), roles: roles, groups: groups, acc: newAccum(TriggerPostLogin, in.TargetScopes, nil, in.CanRedirect),
		cache: e.caches.get(tenantID, TriggerPostLogin), input: &in}
	if in.User != nil && in.ResourceServer != nil && !in.ResourceServer.IsSystem && in.ResourceServer.EnforcePolicies {
		snapshotOrg := in.OrganizationID
		if in.PendingMembership {
			snapshotOrg = ""
		}
		snapshot, err := store.OrganizationAuthorizationSnapshot(ctx, e.Store, tenantID, in.User.UserID, snapshotOrg, in.ResourceServer.Identifier)
		if err != nil {
			return nil, e.unrecorded(tenantID, TriggerPostLogin, err)
		}
		if snapshot == nil || snapshot.API == nil {
			return nil, e.unrecorded(tenantID, TriggerPostLogin, errors.New("missing RBAC snapshot"))
		}
		f.acc.eff.RBAC = &RBACSnapshot{Audience: in.ResourceServer.Identifier, Permissions: append([]string{}, snapshot.Permissions...)}
	}
	f.acc.eff.FlowExecuted = true
	f.acc.customizeMFA, _ = in.Tenant.Tenant.SettingsExtra["customize_mfa_in_postlogin_action"].(bool)
	f.event = func() map[string]any { return postLoginEvent(&in, names, f.acc) }
	return e.run(ctx, f, in.User)
}

// CredentialsExchange runs the tenant's credentials-exchange flow.
func (e *Engine) CredentialsExchange(ctx context.Context, in CredentialsInput) (*Result, error) {
	tenantID := in.Tenant.Tenant.ID
	bound, err := e.Store.Actions().Bindings(ctx, tenantID, TriggerCredentialsExchange)
	if err != nil {
		return nil, e.unrecorded(tenantID, TriggerCredentialsExchange, err)
	}
	if len(bound) == 0 {
		return &Result{}, nil
	}
	f := &flow{tenantID: tenantID, trigger: TriggerCredentialsExchange, handler: handlerFor(TriggerCredentialsExchange),
		hostname: in.Tenant.Host, units: pinned(bound), acc: newAccum(TriggerCredentialsExchange, in.TargetScopes, nil, false),
		cache: e.caches.get(tenantID, TriggerCredentialsExchange)}
	f.event = func() map[string]any { return credentialsEvent(&in, f.acc) }
	return e.run(ctx, f, nil)
}

// unrecorded fails a flow that could not start (no execution record).
func (e *Engine) unrecorded(tenantID, trigger string, err error) error {
	e.log().Warn("actions flow failed before it started", "tenant", tenantID, "trigger", trigger, "error", err)
	return &ErrFlow{Cause: err}
}

// pinned turns one Bindings snapshot into the flow's fixed Action list.
func pinned(bound []store.BoundVersion) []unit {
	out := make([]unit, len(bound))
	for i, b := range bound {
		out[i] = unit{name: b.Action.Name, actionID: b.Action.ID, versionKey: b.Version.ID, code: b.Version.Code,
			buildID: b.Version.BuildID, secrets: b.Version.Secrets, moduleRefs: b.Version.Modules}
	}
	return out
}

// roleSnapshot reads the user's direct roles once (Plan 26 store).
func (e *Engine) roleSnapshot(ctx context.Context, tenantID, userID string) ([]roleJSON, error) {
	out := []roleJSON{}
	for page := 0; page < 1000; page++ {
		res, err := e.Store.RBAC().UserRoles(ctx, tenantID, userID, store.RBACPage{Page: page, PerPage: 100})
		if errors.Is(err, store.ErrNotFound) {
			return []roleJSON{}, nil
		}
		if err != nil {
			return nil, err
		}
		for _, r := range res.Items {
			out = append(out, roleJSON{ID: r.ID, Name: r.Name, Description: r.Description})
		}
		if len(res.Items) == 0 || len(out) >= res.Total {
			break
		}
	}
	groupRoles, err := store.UserGroupRoles(ctx, e.Store, tenantID, userID, "")
	if err != nil {
		return nil, err
	}
	return e.appendRoles(ctx, tenantID, out, groupRoles)
}

// appendRoles adds the roles of ids not already in out (Plan 37c group
// roles); a role deleted meanwhile is skipped.
func (e *Engine) appendRoles(ctx context.Context, tenantID string, out []roleJSON, ids []string) ([]roleJSON, error) {
	for _, id := range ids {
		if slices.ContainsFunc(out, func(r roleJSON) bool { return r.ID == id }) {
			continue
		}
		r, err := e.Store.RBAC().GetRole(ctx, tenantID, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, roleJSON{ID: r.ID, Name: r.Name, Description: r.Description})
	}
	return out, nil
}

// groupSnapshot reads the user's directory groups once, oldest membership
// first (Plan 37c); empty when the store has no directory.
func (e *Engine) groupSnapshot(ctx context.Context, tenantID, userID string) ([]groupJSON, error) {
	out := []groupJSON{}
	if !store.DirectoryAvailable(e.Store) {
		return out, nil
	}
	ms, err := e.Store.Directory().ListUserGroups(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		g, err := e.Store.Directory().GetGroup(ctx, tenantID, m.GroupID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, groupJSON{ID: g.ID, Name: g.Name, ExternalID: g.ExternalID, ConnectionID: g.ConnectionID, CreatedAt: g.CreatedAt.UTC().Format(time.RFC3339Nano)})
	}
	return out, nil
}

// errorID classifies a failure for the execution record.
func errorID(err error) string {
	switch {
	case errors.Is(err, ErrUnsupported):
		return "unsupported_api"
	case errors.Is(err, ErrInvalidCommand):
		return "invalid_api_call"
	case errors.Is(err, ErrRedirectNotAllowed):
		return "redirect_not_allowed"
	case errors.Is(err, ErrNoUserSelected):
		return "no_user_selected"
	case errors.Is(err, ErrTimeout):
		return "timeout"
	case errors.Is(err, ErrClaimsTooLarge):
		return "claims_too_large"
	case errors.Is(err, ErrActionError):
		return "runtime_error"
	case errors.Is(err, build.ErrNotBuilt), errors.Is(err, build.ErrCorruptArtifact):
		return "build_error"
	}
	return "internal_error"
}

// run executes f's Actions in order, then commits metadata and writes the
// execution record. Any failure fails the whole flow closed.
func (e *Engine) run(ctx context.Context, f *flow, user *store.User) (*Result, error) {
	f.logCtx = ctx
	execID := newExecutionID()
	logs.AddExecution(ctx, execID)
	budget := f.remaining
	if budget == 0 {
		budget = e.budget()
	}
	f.deadline = time.Now().Add(budget)
	// Event streams carry a sealed delivery deadline. Both Go cancellation and
	// the independent Node watchdog must enforce that earlier boundary.
	if f.trigger == TriggerEventStream {
		if deadline, ok := ctx.Deadline(); ok && deadline.Before(f.deadline) {
			f.deadline = deadline
		}
	}
	fctx, cancel := context.WithDeadline(ctx, f.deadline)
	defer cancel()
	ex := &store.Execution{TenantID: f.tenantID, ID: execID, Trigger: f.trigger, Status: "final", CreatedAt: e.now()}
	var failure error
	failed := ""
	for i, u := range f.units {
		started := e.now()
		before := f.acc.notification
		step, err := e.step(fctx, f, u, f.event())
		switch n := f.acc.notification; {
		case err != nil:
			f.outcomes = append(f.outcomes, "error")
		case n != nil && n != before:
			f.outcomes = append(f.outcomes, n.Kind)
			if n.Kind == "drop" && f.dropped == nil {
				f.dropped = n
			}
		default:
			f.outcomes = append(f.outcomes, "ok")
		}
		r := store.ExecutionResult{JobID: f.jobID, JobAttempt: f.jobAttempt, ActionID: u.actionID, ActionName: u.name, StartedAt: started, EndedAt: e.now()}
		if step != nil {
			r.Logs = capPersistedConsole(step.logs)
			if err == nil {
				for _, c := range step.commands {
					if strings.HasPrefix(c.Op, "session.") || strings.HasPrefix(c.Op, "refreshToken.") || c.Op == "authentication.setPrimaryUser" || c.Op == "authentication.recordMethod" {
						if !slices.Contains(r.RequestedEffects, c.Op) {
							r.RequestedEffects = append(r.RequestedEffects, c.Op)
						}
					}
				}
			}
			if err == nil {
				r.DenialReason = step.denialReason
			}
		}
		if err != nil {
			r.ErrorID, r.ErrorMsg = errorID(err), err.Error()
			failure, failed = err, u.name
		}
		ex.Results = append(ex.Results, r)
		// api.session.revoke ends the flow like a deny: no later Action runs
		// and no redirect suspends it (Plan 40 Review Focus 3).
		revoked := f.acc.eff.Session != nil && f.acc.eff.Session.Revoke != nil
		if failure == nil && f.acc.denied == nil && !revoked && f.acc.redirect != nil {
			f.remaining = time.Until(f.deadline)
			var redirect *Redirect
			err := e.Store.WithTx(fctx, func(tx store.Store) error {
				var err error
				redirect, err = e.suspend(fctx, tx, f, i)
				if err != nil {
					return err
				}
				ex.Status, ex.UpdatedAt = "suspended", e.now()
				return tx.Actions().CreateExecution(fctx, ex)
			})
			if err == nil {
				return &Result{Redirect: redirect, ExecutionID: execID, Continuation: continuationOf(f)}, nil
			}
			ex.Status = "final"
			failure, failed = err, u.name
			ex.Results[len(ex.Results)-1].ErrorID = errorID(err)
			ex.Results[len(ex.Results)-1].ErrorMsg = err.Error()
		}
		// Only the redirecting Action resumes onContinuePostLogin; the tail
		// always starts with onExecutePostLogin.
		f.handler = handlerFor(f.trigger)
		if failure != nil || f.acc.denied != nil || revoked {
			break
		}
	}
	if failure == nil && f.acc.denied == nil && f.validate != nil {
		if err := f.validate(&f.acc.eff); err != nil {
			failure = err
			last := &ex.Results[len(ex.Results)-1]
			last.ErrorID, last.ErrorMsg = "internal_error", "the flow's metadata is invalid"
			if errors.Is(err, ErrNoUserSelected) {
				last.ErrorID, last.ErrorMsg = errorID(err), err.Error()
			}
			failed = last.ActionName
		}
	}
	ex.UpdatedAt = e.now()
	// Metadata commits at flow end on success, deny or validation.error and
	// is discarded on failure (spec §6), atomically with the execution
	// record. The record is written even when the flow's deadline passed.
	wctx, wcancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer wcancel()
	var commitErr, recordErr error
	if failure == nil && hasMetadata(user, &f.acc.eff) {
		recordErr = e.Store.WithTx(wctx, func(tx store.Store) error {
			if commitErr = e.commitMetadata(wctx, tx, f.tenantID, user, &f.acc.eff); commitErr != nil {
				return commitErr
			}
			return tx.Actions().CreateExecution(wctx, ex)
		})
	} else {
		recordErr = e.Store.Actions().CreateExecution(wctx, ex)
	}
	switch {
	case commitErr != nil:
		// The transaction rolled back: record the flow as failed instead.
		failure = fmt.Errorf("actions: committing metadata: %w", commitErr)
		last := &ex.Results[len(ex.Results)-1]
		last.ErrorID, last.ErrorMsg = "internal_error", "the flow's metadata could not be committed"
		failed = last.ActionName
		if err := e.Store.Actions().CreateExecution(wctx, ex); err != nil {
			e.log().Warn("actions: recording a failed execution", "tenant", f.tenantID, "execution_id", execID, "error", err)
		}
	case recordErr != nil && failure == nil:
		failure = fmt.Errorf("actions: recording the execution: %w", recordErr)
	case recordErr != nil:
		e.log().Warn("actions: recording a failed execution", "tenant", f.tenantID, "execution_id", execID, "error", recordErr)
	}
	if failure != nil {
		// Durable jobs emit once, only after their terminal FinishJob write. A
		// synchronous invocation owns this completed execution failure instead.
		if f.jobID == "" {
			event := executionFailureEvent(f)
			event.Date, event.ExecutionIDs = e.now(), []string{execID}
			recorder := e.Recorder
			if recorder == nil {
				recorder = logs.RecorderFromContext(ctx)
			}
			logs.RecordEvent(f.logCtx, recorder, event)
		}
		e.log().WarnContext(f.logCtx, "actions flow failed", "tenant", f.tenantID, "trigger", f.trigger, "action", failed,
			"execution_id", execID, "error", errorID(failure))
		return nil, &ErrFlow{ExecutionID: execID, Cause: failure, Continuation: continuationOf(f)}
	}
	if d := f.acc.denied; d != nil {
		e.log().InfoContext(f.logCtx, "actions flow denied", "tenant", f.tenantID, "trigger", f.trigger,
			"action", ex.Results[len(ex.Results)-1].ActionName, "execution_id", execID, "code", d.Code)
	}
	return &Result{Effects: f.acc.eff, Denied: f.acc.denied, ResultURL: f.acc.resultURL, Notification: f.acc.notification, ExecutionID: execID, Continuation: continuationOf(f)}, nil
}

func hasMetadata(user *store.User, eff *Effects) bool {
	return user != nil && (len(eff.AppMetadata) > 0 || len(eff.UserMetadata) > 0)
}

// commitMetadata merges the flow's metadata into the user through the
// PATCH /api/v2/users/{id} rules, inside the caller's transaction tx.
func (e *Engine) commitMetadata(ctx context.Context, tx store.Store, tenantID string, user *store.User, eff *Effects) error {
	patch := metadataPatch(eff)
	for _, m := range []struct {
		name string
		v    userrules.Metadata
	}{{"user_metadata", patch.UserMetadata}, {"app_metadata", patch.AppMetadata}} {
		if err := userrules.CheckMetadata(m.name, m.v.Value); err != nil {
			return err
		}
	}
	cur, err := tx.Users().GetForUpdate(ctx, tenantID, user.UserID)
	if err != nil {
		return err
	}
	userrules.ApplyPatch(cur, patch)
	cur.UpdatedAt = e.now()
	return tx.Users().Update(ctx, cur)
}

// step runs one Action and applies its commands to f.acc. Its errors are
// masked with the Action's and its pinned Modules' secrets.
func (e *Engine) step(ctx context.Context, f *flow, u unit, event map[string]any) (*stepOut, error) {
	// Carry only the masks from already opened secrets back to the outcome
	// boundary, including timeout/error returns; never reopen secrets to log.
	defer func() {
		if f.logCtx == nil {
			f.logCtx = ctx
		}
		f.logCtx = logscrub.CopyMasks(f.logCtx, ctx)
	}()

	remaining := time.Until(f.deadline)
	if remaining <= 0 {
		return nil, ErrTimeout
	}
	loaded, err := e.loadUnits(ctx, f.tenantID, []unit{u})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ErrTimeout
		}
		return nil, err
	}
	u = loaded[0]
	vals := make(map[string]string, len(u.secrets))
	for _, s := range u.secrets {
		v, err := keys.OpenActionSecret(e.Secrets, f.tenantID, u.actionID, s.Name, s.Sealed)
		if err != nil {
			return nil, fmt.Errorf("actions: secret %q of %q does not open", s.Name, u.name)
		}
		ctx = logscrub.WithCredentials(ctx, v)
		logs.AddCredentials(ctx, v)
		vals[s.Name] = v
	}
	red := customdb.NewRedactor(vals).Union(f.redactor)
	ctx = red.WithCredentials(ctx)
	modules := make([]wireModule, 0, len(u.modules))
	for _, m := range u.modules {
		mv := make(map[string]string, len(m.version.Secrets))
		for _, s := range m.version.Secrets {
			v, err := keys.OpenModuleSecret(e.Secrets, f.tenantID, m.version.ModuleID, s.Name, s.Sealed)
			if err != nil {
				return nil, fmt.Errorf("actions: secret %q of module %q does not open", s.Name, m.name)
			}
			ctx = logscrub.WithCredentials(ctx, v)
			logs.AddCredentials(ctx, v)
			mv[s.Name] = v
		}
		red = red.Union(customdb.NewRedactor(mv))
		modules = append(modules, wireModule{Name: m.name, VersionKey: m.version.ID, Code: m.version.Code, DepsRoot: m.depsRoot, Secrets: mv})
	}
	// Ensure may have waited on a build lock past the deadline; dispatching
	// now would hit the runner's watchdog and kill the tenant's process.
	if ctx.Err() != nil || time.Until(f.deadline) <= 0 {
		return nil, ErrTimeout
	}
	req := wireRequest{VersionKey: u.versionKey, Code: u.code, DepsRoot: u.depsRoot, Handler: f.handler, Event: event,
		Secrets: vals, Modules: modules, Cache: f.cache.snapshot(e.now()), Roles: f.roles, Groups: f.groups,
		API: triggerSpecs[f.trigger].API, UnsupportedAPI: triggerSpecs[f.trigger].unsupported,
		State: map[string]any{"canRedirect": f.acc.canRedirect, "state": f.state}, Hostname: f.hostname}
	// Each runner call starts fresh; carry metadata accounting from prior
	// Actions without mutating the public event snapshot.
	for name, ops := range map[string][]MetadataOp{"session": nil, "refresh_token": nil} {
		if name == "session" && f.acc.eff.Session != nil {
			ops = f.acc.eff.Session.Metadata
		}
		if name == "refresh_token" && f.acc.eff.RefreshToken != nil {
			ops = f.acc.eff.RefreshToken.Metadata
		}
		if obj, ok := event[name].(map[string]any); ok {
			initial, _ := obj["metadata"].(map[string]string)
			md, e := ApplyMetadataOps(initial, ops)
			if e != nil {
				return nil, e
			}
			req.State[name+"_metadata"] = md
		}
	}

	if req.Roles == nil {
		req.Roles = []roleJSON{}
	}
	if req.Groups == nil {
		req.Groups = []groupJSON{}
	}
	var executed *procState
	raw, err := e.Runner.CallWith(ctx, f.tenantID, req, noderunner.CallOptions{
		// At least 1 ms: a zero Budget would mean the Pool's 20 s default.
		Budget:   max(time.Until(f.deadline), time.Millisecond),
		Isolated: f.trigger == TriggerEventStream,
		Prepare: func(state any) {
			if ps, ok := state.(*procState); ok {
				executed = ps
				ps.add(ctx)
			}
		},
		LogAttrs: []any{"action", u.name},
	})
	switch {
	case errors.Is(err, noderunner.ErrTimeout), err != nil && ctx.Err() != nil:
		return nil, ErrTimeout
	case err != nil:
		return nil, &maskedError{msg: red.RedactLineContext(ctx, fmt.Sprintf("actions: runner: %v", err)), err: err}
	}
	var resp wireResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("actions: invalid runner response")
	}
	resp.Logs = executed.capture(ctx, red, resp.Logs)
	out := &stepOut{commands: resp.Commands, logs: resp.Logs, red: red}
	// An unsupported call fails the flow even when the Action caught it.
	for _, c := range resp.Commands {
		if c.Op == "unsupported" || c.Op == "invalid_api_call" {
			err := f.acc.apply(c)
			return out, &maskedError{msg: red.RedactLineContext(ctx, err.Error()), err: err}
		}
	}
	// Validate MFA calls even if later Action code threw. Invalid arguments
	// have the protocol's invalid_api_call classification, and cannot be hidden.
	trial := *f.acc
	for _, c := range resp.Commands {
		if mfaSchemas[c.Op] != nil {
			if err := trial.apply(c); err != nil {
				return out, &maskedError{msg: red.RedactLineContext(ctx, err.Error()), err: err}
			}
		}
	}
	if resp.Error != nil {
		return out, fmt.Errorf("%w: %s", ErrActionError, red.RedactLineContext(ctx, resp.Error.Message))
	}
	f.acc.cache = nil
	f.acc.handler = f.handler
	for _, c := range resp.Commands {
		// Scrub display-only messages before validation truncates them. Do not
		// mutate business commands (claims, metadata, cache or redirect URLs).
		if c.Op == "access.deny" || c.Op == "validation.error" || c.Op == "refreshToken.revoke" || c.Op == "session.revoke" || strings.HasPrefix(c.Op, "notification.") {
			start := 0
			// A deny code reaches the OAuth error and the logs unmasked, so a
			// code holding a secret value is refused, never rewritten.
			if c.Op == "access.deny" && f.trigger == TriggerCustomTokenExchange && len(c.Args) > 0 {
				var code string
				if json.Unmarshal(c.Args[0], &code) == nil && red.RedactLineContext(ctx, code) != code {
					err := invalid(c.Op, "error code must not contain a secret value")
					return out, &maskedError{msg: err.Error(), err: err}
				}
			}
			if c.Op == "validation.error" || (c.Op == "access.deny" && denyHasCode(f.trigger)) {
				start = 1
			}
			for i := start; i < len(c.Args); i++ {
				raw := c.Args[i]
				var text string
				// null stays null: unmarshalling it into a string succeeds
				// and would turn an absent options argument into "".
				if string(raw) != "null" && json.Unmarshal(raw, &text) == nil {
					c.Args[i], _ = json.Marshal(red.RedactLineContext(ctx, text))
				}
			}
		}
		beforeDenial := f.acc.denied
		if err := f.acc.apply(c); err != nil {
			return out, &maskedError{msg: red.RedactLineContext(ctx, err.Error()), err: err}
		}
		if c.Op == "access.deny" && beforeDenial == nil && f.acc.denied != nil {
			// apply receives the original-credential-masked message, before any
			// protocol truncation. Keep only bounded operator display metadata.
			reasonIndex := 0
			if denyHasCode(f.trigger) {
				reasonIndex = 1
			}
			var reason string
			if len(c.Args) > reasonIndex {
				_ = json.Unmarshal(c.Args[reasonIndex], &reason)
			}
			out.denialReason = truncateChars(reason, maxErrorReasonBytes)
		}
	}
	if f.acc.notification != nil {
		f.acc.notification.Reason = red.RedactLineContext(ctx, f.acc.notification.Reason)
	}
	if f.acc.denied != nil {
		f.acc.denied.Reason = red.RedactLineContext(ctx, f.acc.denied.Reason)
		f.acc.denied.UserMessage = red.RedactLineContext(ctx, f.acc.denied.UserMessage)
	}
	// Oversized claims fail at the Action that made them (spec §7).
	for _, m := range []map[string]any{f.acc.eff.AccessClaims, f.acc.eff.IDClaims} {
		if err := checkClaimsSize(m); err != nil {
			return out, err
		}
	}
	f.cache.apply(e.now(), f.acc.cache)
	f.acc.cache = nil
	return out, nil
}

// denyHasCode reports triggers whose access.deny takes (code, reason).
func denyHasCode(trigger string) bool {
	return trigger == TriggerCredentialsExchange || trigger == TriggerCustomTokenExchange
}

// maskedError keeps a cause for errors.Is with its message masked.
type maskedError struct {
	msg string
	err error
}

func (m *maskedError) Error() string { return m.msg }
func (m *maskedError) Unwrap() error { return m.err }

// testCommand is a recorded command in a test response.
type testCommand struct {
	Op   string            `json:"op"`
	Args []json.RawMessage `json:"args"`
}

// testError is the error of a test run.
type testError struct {
	ID      string `json:"id"`
	Message string `json:"message"`
}

// testOutput is the test endpoint's payload (spec §4): what the draft
// recorded, its console output and error, and its duration.
type testOutput struct {
	Commands   []testCommand `json:"commands"`
	Logs       []string      `json:"logs"`
	Error      *testError    `json:"error,omitempty"`
	DurationMS int64         `json:"duration_ms"`
	// ExecutionID references this run only; no record is written.
	ExecutionID string `json:"execution_id"`
}

// Test runs an Action's built draft once against payload (its event) as a
// dry run: commands, redirects and denials are recorded, not applied; the
// cache is a throwaway one; fetch is real; nothing is written. api.roles
// reads the tenant user's real roles when payload.user.user_id exists.
// ErrActionNotFound and ErrDraftNotBuilt report a request the caller must
// refuse; the Action's own failure is reported in the payload. Secret
// values are masked everywhere in the payload.
func (e *Engine) Test(ctx context.Context, tenantID, actionID string, payload json.RawMessage) (json.RawMessage, error) {
	a, err := e.Store.Actions().GetAction(ctx, tenantID, actionID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrActionNotFound
	}
	if err != nil {
		return nil, err
	}
	b, err := e.Store.Actions().GetBuild(ctx, tenantID, a.DraftBuildID)
	if errors.Is(err, store.ErrNotFound) || err == nil && b.Status != store.BuildBuilt {
		return nil, ErrDraftNotBuilt
	}
	if err != nil {
		return nil, err
	}
	event := map[string]any{}
	if len(payload) > 0 && string(payload) != "null" {
		if err := json.Unmarshal(payload, &event); err != nil || event == nil {
			return nil, ErrInvalidPayload
		}
	}
	roles, groups := []roleJSON{}, []groupJSON{}
	if u, ok := event["user"].(map[string]any); ok {
		if id, ok := u["user_id"].(string); ok && id != "" {
			if roles, err = e.roleSnapshot(ctx, tenantID, id); err != nil {
				return nil, err
			}
			if groups, err = e.groupSnapshot(ctx, tenantID, id); err != nil {
				return nil, err
			}
		}
	}
	authz, _ := event["authorization"].(map[string]any)
	if authz == nil {
		authz = map[string]any{}
		event["authorization"] = authz
	}
	if _, ok := authz["roles"]; !ok {
		names := make([]string, len(roles))
		for i, r := range roles {
			names[i] = r.Name
		}
		authz["roles"] = names
	}
	var target []string
	if txn, ok := event["transaction"].(map[string]any); ok {
		if ts, ok := txn["target_scopes"].([]any); ok {
			for _, s := range ts {
				if str, ok := s.(string); ok {
					target = append(target, str)
				}
			}
		}
	}
	f := &flow{tenantID: tenantID, trigger: a.Trigger, handler: handlerFor(a.Trigger), roles: roles, groups: groups,
		acc:   newAccum(a.Trigger, target, nil, a.Trigger == TriggerPostLogin || a.Trigger == TriggerResetPostChallenge),
		cache: newActionCache(), deadline: time.Now().Add(e.budget())}
	if t, err := e.Store.Tenants().Get(ctx, tenantID); err == nil {
		f.hostname = t.CanonicalHost
	}
	fctx, cancel := context.WithDeadline(ctx, f.deadline)
	defer cancel()
	start := time.Now()
	u := unit{name: a.Name, actionID: a.ID, versionKey: "draft:" + a.ID, code: a.Code, buildID: a.DraftBuildID, secrets: a.Secrets, moduleRefs: a.Modules}
	st, err := e.step(fctx, f, u, event)
	if errors.Is(err, build.ErrNotBuilt) {
		return nil, ErrDraftNotBuilt
	}
	if err != nil && st == nil && !errors.Is(err, ErrTimeout) && !errors.Is(err, build.ErrCorruptArtifact) {
		return nil, err
	}
	out := testOutput{Commands: []testCommand{}, Logs: []string{}, DurationMS: time.Since(start).Milliseconds(), ExecutionID: newExecutionID()}
	var red *customdb.Redactor
	if st != nil {
		red = st.red
		out.Logs = append(out.Logs, capConsole(st.logs)...)
		for _, c := range st.commands {
			out.Commands = append(out.Commands, testCommand(c))
		}
	}
	if err != nil {
		out.Error = &testError{ID: errorID(err), Message: err.Error()}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return red.RedactJSON(raw), nil
}

// PurgeExecutions deletes execution records older than the 10-day
// retention; the jobs worker runs it periodically.
func PurgeExecutions(ctx context.Context, st store.Store, now time.Time) (int, error) {
	days := actionsrules.Inventory().Limits["execution_retention_days"]
	return st.Actions().PurgeExecutions(ctx, now.Add(-time.Duration(days)*24*time.Hour))
}

func newExecutionID() string { return "exe_" + secrets.RandomString(24) }

// organizationRoleSnapshot adds only the current membership's roles to the
// existing tenant role snapshot. It never assigns organization roles to a user
// at tenant scope, and it excludes retained roles after membership removal.
func (e *Engine) organizationRoleSnapshot(ctx context.Context, tid, uid, oid string) ([]roleJSON, error) {
	if oid == "" {
		return e.roleSnapshot(ctx, tid, uid)
	}
	var out []roleJSON
	err := e.Store.WithTx(ctx, func(tx store.Store) error {
		if _, err := tx.Organizations().Get(ctx, tid, oid); err != nil {
			return err
		}
		view := &Engine{Store: tx}
		var err error
		out, err = view.roleSnapshot(ctx, tid, uid)
		if err != nil {
			return err
		}
		member, err := tx.Organizations().IsMember(ctx, tid, oid, uid)
		if err != nil {
			return err
		}
		if !member {
			return nil
		}
		seen := map[string]bool{}
		for _, r := range out {
			seen[r.ID] = true
		}
		for page := 0; ; page++ {
			res, err := tx.Organizations().MemberRoles(ctx, tid, oid, uid, store.OrgPage{Page: page, PerPage: 100})
			if err != nil {
				return err
			}
			for _, id := range res.Items {
				if seen[id] {
					continue
				}
				r, err := tx.RBAC().GetRole(ctx, tid, id)
				if err != nil {
					return err
				}
				seen[id] = true
				out = append(out, roleJSON{ID: r.ID, Name: r.Name, Description: r.Description})
			}
			if len(res.Items) < 100 {
				break
			}
		}
		sources, err := store.UserGroupRoleSources(ctx, tx, tid, uid, oid, true)
		if err != nil {
			return err
		}
		ids := make([]string, 0, len(sources))
		for id := range sources {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		out, err = view.appendRoles(ctx, tid, out, ids)
		return err
	})
	return out, err
}

// capConsole bounds the persisted UTF-8 console, including newline separators
// and the final marker. Inputs have already been scrubbed in their original form.
func capConsole(lines []string) []string {
	const limit = 64 * 1024
	const marker = "… truncated"
	total := 0
	for i, line := range lines {
		size := len(line)
		if i > 0 {
			size++
		}
		if total+size > limit {
			out := append([]string(nil), lines[:i]...)
			for len(out) > 0 && len(strings.Join(out, "\n"))+1+len(marker) > limit {
				out = out[:len(out)-1]
			}
			remaining := limit - len(strings.Join(out, "\n")) - len(marker) - 1
			if len(out) > 0 {
				remaining--
			}
			if remaining > 0 {
				fragment := line[:min(len(line), remaining)]
				for !utf8.ValidString(fragment) {
					fragment = fragment[:len(fragment)-1]
				}
				out = append(out, fragment)
			}
			return append(out, marker)
		}
		total += size
	}
	return append([]string(nil), lines...)
}

// Project only fixed metadata keys from the engine-built canonical event.
// No Action output, exception, request body, or provider payload is retained.
func executionFailureEvent(f *flow) logs.Event {
	source := f.event()
	field := func(object, key string) string {
		objectValue, _ := source[object].(map[string]any)
		value, _ := objectValue[key].(string)
		return value
	}
	event := logs.Event{TenantID: f.tenantID, Type: "actions_execution_failed", Hostname: f.hostname,
		ClientID: field("client", "client_id"), ClientName: field("client", "name"),
		ConnectionID: field("connection", "id"), Connection: field("connection", "name"), Strategy: field("connection", "strategy"),
		OrganizationID: field("organization", "id"), OrganizationName: field("organization", "name"),
		Details: map[string]any{"trigger": f.trigger}}
	event.StrategyType = logs.StrategyType(event.Strategy)
	if f.trigger != TriggerPreUserRegistration {
		event.UserID = field("user", "user_id")
	}
	return event
}

// capPersistedConsole applies the public per-Action character limit only
// after masking. Test output remains transient and keeps its byte bound.
func capPersistedConsole(lines []string) []string {
	safe := capConsole(lines)
	joined := strings.Join(safe, "\n")
	limit := actionsrules.Inventory().Limits["console_log_chars_per_action"]
	if utf8.RuneCountInString(joined) <= limit {
		return safe
	}
	const marker = "… truncated"
	prefix := string([]rune(joined)[:limit-utf8.RuneCountInString(marker)-1])
	return append(strings.Split(prefix, "\n"), marker)
}
