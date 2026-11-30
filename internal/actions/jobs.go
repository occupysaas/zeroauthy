package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/customdb"
	"github.com/zeroauthy/zeroauthy/internal/events/eventcontext"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/logs"
	"github.com/zeroauthy/zeroauthy/internal/logscrub"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

const jobLabel = "action-job/v1"

// AsyncJob carries a canonical trigger event snapshot. Input must encode as a
// JSON object; callers construct it with the trigger event builder, without
// Action secrets (which are injected separately by the runner).
type AsyncJob struct {
	TenantID, Trigger string
	Input             any
	// NotBefore delays the first attempt; zero runs it at once.
	NotBefore time.Time
}

type jobPayload struct {
	// Credential masks travel only inside the same sealed delivery envelope.
	SensitiveValues []string            `json:",omitempty"`
	Kind            string              `json:",omitempty"`
	Invitation      *InvitationDelivery `json:",omitempty"`
	Units           []continueUnit
	Input           map[string]any
	Deadline        time.Time `json:",omitempty"`
}

func asyncTrigger(trigger string) bool {
	return trigger == TriggerPostUserRegistration || trigger == TriggerPostChangePassword || trigger == TriggerCustomEmailProvider || trigger == TriggerCustomPhoneProvider || trigger == TriggerEventStream
}

// Enqueue snapshots the binding order, deployed Actions and immutable Modules
// through tx. It does no build extraction, secret opening or runner work. The
// caller owns the transaction that commits the accompanying user/email change.
func (e *Engine) Enqueue(ctx context.Context, tx store.Store, j AsyncJob) error {
	if j.TenantID == "" || !asyncTrigger(j.Trigger) {
		return store.ErrInvalid
	}
	bound, err := tx.Actions().Bindings(ctx, j.TenantID, j.Trigger)
	if err != nil {
		return err
	}
	return e.enqueueBound(ctx, tx, j, bound)
}

// enqueueBound snapshots bound, the trigger's bindings in order, into a job.
func (e *Engine) enqueueBound(ctx context.Context, tx store.Store, j AsyncJob, bound []store.BoundVersion) error {
	_, err := e.enqueueSnapshot(ctx, tx, j, bound, time.Time{})
	return err
}

// EnqueueEventStream pins the selected deployed Action without using trigger
// bindings. The sealed deadline also prevents execution after the caller dies.
func (e *Engine) EnqueueEventStream(ctx context.Context, tid, id string, message json.RawMessage, deadline time.Time) (*store.ActionJob, error) {
	if tid == "" || id == "" || deadline.IsZero() {
		return nil, store.ErrInvalid
	}
	var job *store.ActionJob
	err := e.Store.WithTx(ctx, func(tx store.Store) error {
		a, err := tx.Actions().GetAction(ctx, tid, id)
		if err != nil {
			return err
		}
		if a.Trigger != TriggerEventStream || a.DeployedVersionID == "" {
			return store.ErrInvalid
		}
		v, err := tx.Actions().GetVersion(ctx, tid, id, a.DeployedVersionID)
		if err != nil {
			return err
		}
		job, err = e.enqueueSnapshot(ctx, tx, AsyncJob{TenantID: tid, Trigger: TriggerEventStream, Input: map[string]any{"message": message}}, []store.BoundVersion{{Action: *a, Version: *v}}, deadline)
		return err
	})
	return job, err
}

func (e *Engine) enqueueSnapshot(ctx context.Context, tx store.Store, j AsyncJob, bound []store.BoundVersion, deadline time.Time) (*store.ActionJob, error) {
	if len(bound) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(j.Input)
	if err != nil {
		return nil, fmt.Errorf("actions: encoding job event: %w", err)
	}
	p := jobPayload{Deadline: deadline}
	if j.Trigger == TriggerCustomEmailProvider || j.Trigger == TriggerCustomPhoneProvider {
		p.SensitiveValues = slices.Collect(logscrub.MaskValues(ctx))
	}
	if err = json.Unmarshal(raw, &p.Input); err != nil || p.Input == nil {
		return nil, ErrInvalidPayload
	}
	var ids []string
	for _, u := range pinned(bound) {
		versions, err := resolveModuleVersions(ctx, tx.Actions(), j.TenantID, u)
		if err != nil {
			return nil, err
		}
		p.Units = append(p.Units, continueUnit{Name: u.name, ActionID: u.actionID, VersionKey: u.versionKey, Code: u.code, BuildID: u.buildID, Secrets: u.secrets, Modules: u.moduleRefs, ModuleVersions: versions})
		for _, v := range versions {
			ids = append(ids, v.ID)
		}
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	now := e.now()
	job := &store.ActionJob{TenantID: j.TenantID, ID: "ajob_" + secrets.RandomString(24), Trigger: j.Trigger, Status: "pending", NextAt: now, CreatedAt: now, UpdatedAt: now, ModuleVersionIDs: ids}
	if j.NotBefore.After(now) {
		job.NextAt = j.NotBefore
	}
	job.Sealed, err = keys.SealBound(keys.ForStore(e.Secrets, tx), jobLabel, []string{job.TenantID, job.ID, job.Trigger}, plain)
	if err != nil {
		return nil, err
	}
	if err := tx.Actions().EnqueueJob(ctx, job); err != nil {
		return nil, err
	}
	return job, nil
}

// RunJob performs one claimed attempt against its sealed snapshot. A nil result
// means the worker was canceled: it must leave the existing lease untouched.
// FinishJob's expected lease must still be supplied by the caller.
func (e *Engine) RunJob(ctx context.Context, j *store.ActionJob) *store.ActionJob {
	ctx = eventcontext.WithContext(ctx, eventcontext.Context{})
	if j == nil || ctx.Err() != nil {
		return nil
	}
	if j.Trigger == "backchannel-logout" {
		if e.BackchannelLogout == nil {
			return nil
		}
		return e.BackchannelLogout.Deliver(ctx, j)
	}
	next := *j
	next.ExecutionIDs = append([]string{}, j.ExecutionIDs...)
	if j.Status != "pending" {
		return &next
	}
	var result *Result
	runCtx := ctx
	var stopRun context.CancelFunc
	var monitorDone chan struct{}
	var runErr error
	var f *flow
	// An envelope that does not open or decode can never succeed: it is
	// failed at once and never retried.
	corrupt := false
	plain, err := keys.OpenBound(e.Secrets, jobLabel, []string{j.TenantID, j.ID, j.Trigger}, j.Sealed)
	var p jobPayload
	sensitive := map[string]string{}
	invitation := err == nil && j.Trigger == InvitationDeliveryTrigger && json.Unmarshal(plain, &p) == nil && p.Kind == "invitation" && p.Invitation != nil && p.Invitation.TenantID == j.TenantID
	if invitation {
		active, readErr := e.Store.OrganizationsII().GetInvitation(ctx, j.TenantID, p.Invitation.OrganizationID, p.Invitation.InvitationID)
		if errors.Is(readErr, store.ErrNotFound) || (readErr == nil && !e.now().Before(active.ExpiresAt)) {
			next.Status = "done"
			next.LeaseUntil = time.Time{}
			next.UpdatedAt = e.now()
			return &next
		}
		if readErr != nil || e.InvitationEmail == nil {
			runErr = errors.New("actions: invitation delivery unavailable")
		} else {
			input, deliveryErr := e.InvitationEmail.DeliverInvitation(ctx, *p.Invitation, active)
			if deliveryErr != nil {
				runErr = errors.New("actions: invitation delivery failed")
			} else if input == nil {
				next.Status = "done"
				next.LeaseUntil = time.Time{}
				next.UpdatedAt = e.now()
				return &next
			} else {
				for i, v := range input.SensitiveValues {
					sensitive[fmt.Sprint(i)] = v
				}
				p.Input = emailEvent(input, newAccum(j.Trigger, nil, nil, false))
			}
		}
	}
	if runErr == nil && (err != nil || !asyncTrigger(j.Trigger) || (!invitation && json.Unmarshal(plain, &p) != nil) || len(p.Units) == 0 || p.Input == nil) {
		runErr, corrupt = errors.New("actions: invalid job envelope"), true
	} else if runErr == nil {
		for i, value := range p.SensitiveValues {
			sensitive[fmt.Sprint(i)] = value
		}
		if j.Trigger == TriggerEventStream {
			state, readErr := e.Store.Actions().GetJob(ctx, j.TenantID, j.ID)
			if readErr != nil || state.Status != "pending" || !state.LeaseUntil.Equal(j.LeaseUntil) {
				runErr = errors.New("actions: event stream job no longer owned")
			} else if p.Deadline.IsZero() {
				runErr, corrupt = errors.New("actions: invalid event stream deadline"), true
			} else {
				runCtx, stopRun = context.WithDeadline(ctx, p.Deadline)
				monitorDone = make(chan struct{})
				go func() {
					defer close(monitorDone)
					timer := time.NewTicker(25 * time.Millisecond)
					defer timer.Stop()
					for {
						select {
						case <-runCtx.Done():
							return
						case <-timer.C:
							state, err := e.Store.Actions().GetJob(runCtx, j.TenantID, j.ID)
							if err != nil || state.Status != "pending" || !state.LeaseUntil.Equal(j.LeaseUntil) {
								stopRun()
								return
							}
						}
					}
				}()
				defer func() { stopRun(); <-monitorDone }()
			}
		}
		f = &flow{redactor: customdb.NewRedactor(sensitive), jobID: j.ID, jobAttempt: j.Attempts, tenantID: j.TenantID, trigger: j.Trigger, handler: handlerFor(j.Trigger), acc: newAccum(j.Trigger, nil, nil, false), cache: e.caches.get(j.TenantID, j.Trigger)}
		for _, u := range p.Units {
			if u.ActionID == "" || u.VersionKey == "" || u.BuildID == "" || len(u.Modules) != len(u.ModuleVersions) {
				runErr, corrupt = errors.New("actions: invalid job snapshot"), true
				break
			}
			f.units = append(f.units, unit{name: u.Name, actionID: u.ActionID, versionKey: u.VersionKey, code: u.Code, buildID: u.BuildID, secrets: u.Secrets, moduleRefs: u.Modules, moduleVersions: u.ModuleVersions})
		}
		if runErr == nil {
			f.event = func() map[string]any { return p.Input }
			result, runErr = e.run(runCtx, f, nil)
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	var executionID string
	if result != nil {
		executionID = result.ExecutionID
	}
	if runErr != nil {
		var flowErr *ErrFlow
		if errors.As(runErr, &flowErr) {
			executionID = flowErr.ExecutionID
		} else {
			executionID = newExecutionID()
			now := e.now()
			ex := &store.Execution{TenantID: j.TenantID, ID: executionID, Trigger: j.Trigger, Status: "final", CreatedAt: now, UpdatedAt: now, Results: []store.ExecutionResult{{JobID: j.ID, JobAttempt: j.Attempts, StartedAt: now, EndedAt: now, ErrorID: "internal_error", ErrorMsg: runErr.Error()}}}
			if err := e.Store.Actions().CreateExecution(ctx, ex); err != nil {
				e.log().Warn("actions: recording a failed job execution", "tenant", j.TenantID, "execution_id", executionID, "error", err)
			}
		}
		if j.Trigger == TriggerEventStream {
			e.log().Warn("actions job failed", "tenant", j.TenantID, "job_id", j.ID, "execution_id", executionID, "error", errorID(runErr))
		} else {
			e.log().Warn("actions job failed", "tenant", j.TenantID, "job_id", j.ID, "execution_id", executionID, "error", runErr)
		}
	}
	next.ExecutionIDs = append(next.ExecutionIDs, executionID)
	next.Status = "done"
	next.LeaseUntil = time.Time{}
	next.UpdatedAt = e.now()
	if corrupt {
		next.Status = "failed"
		return &next
	}
	// A drop recorded by any Action is terminal, even when a later Action
	// failed or asked to retry.
	if f != nil && f.dropped != nil {
		e.log().Info("actions email outcome", "tenant", j.TenantID, "job_id", j.ID, "execution_id", executionID, "outcome", f.dropped.Kind, "reason", f.dropped.Reason)
		next.Status = "dropped"
		return &next
	}
	retry := runErr != nil
	if result != nil && result.Notification != nil {
		outcome := result.Notification
		e.log().Info("actions email outcome", "tenant", j.TenantID, "job_id", j.ID, "execution_id", executionID, "outcome", outcome.Kind, "reason", outcome.Reason)
		retry = outcome.Kind == "retry"
	}
	// A custom-phone-provider job retries only when its Action asks for it;
	// a throw is a delivery failure, as on the first attempt (D-0060 LR15).
	if j.Trigger == TriggerCustomPhoneProvider && (result == nil || result.Notification == nil || result.Notification.Kind != "retry") {
		retry = false
		if runErr != nil {
			next.Status = "failed"
		}
	}
	if retry {
		next.Status = "failed"
		// A retry reruns every pinned Action; one that already completed
		// (and may have delivered the email) must not run again.
		completed := f != nil && slices.Contains(f.outcomes, "ok")
		if completed && j.Trigger == TriggerCustomEmailProvider {
			e.log().Warn("actions email not retried: an Action in the flow already completed", "tenant", j.TenantID, "job_id", j.ID, "execution_id", executionID)
		}
		if j.Trigger == TriggerCustomEmailProvider && j.Attempts <= 5 && !completed {
			next.Status = "pending"
			next.NextAt = e.now().Add(retryDelays[max(j.Attempts, 1)-1])
		}
		// The first custom-phone-provider attempt ran synchronously; its
		// jobs are the documented retries only.
		if j.Trigger == TriggerCustomPhoneProvider && j.Attempts < phoneRetries && !completed {
			next.Status = "pending"
			next.NextAt = e.now().Add(retryDelays[min(max(j.Attempts, 1), len(retryDelays)-1)])
		}
	}
	return &next
}

// retryDelays space the attempts of notification provider retries.
var retryDelays = [...]time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute}

// Worker runs claimed jobs without holding any storage transaction across Node,
// dependency extraction or network I/O. Each goroutine owns only one lease.
type Worker struct {
	Engine      *Engine
	Store       store.Store
	Workers     int
	Poll, Lease time.Duration
}

func (w *Worker) Run(ctx context.Context) {
	workers := w.Workers
	if workers <= 0 {
		workers = 2
	}
	poll := w.Poll
	if poll <= 0 {
		poll = time.Second
	}
	lease := w.Lease
	if lease <= 0 {
		lease = time.Minute
	}
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			timer := time.NewTimer(0)
			defer timer.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				}
				jobs, err := w.Store.Actions().ClaimJobs(ctx, w.Engine.now(), lease, 1)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					w.Engine.log().Warn("actions: claiming jobs", "error", err)
				}
				for i := range jobs {
					job := &jobs[i]
					next := w.Engine.RunJob(ctx, job)
					if next == nil || ctx.Err() != nil {
						return
					}
					if err := w.Store.Actions().FinishJob(ctx, next, job.LeaseUntil); err != nil {
						w.Engine.log().Warn("actions: finishing job", "tenant", job.TenantID, "job_id", job.ID, "error", err)
					} else if next.Trigger == "backchannel-logout" {
						if w.Engine.BackchannelLogout != nil {
							w.Engine.BackchannelLogout.Finished(ctx, next)
						}
					} else if next.Status == "failed" {
						logs.RecordEvent(ctx, w.Engine.Recorder, logs.Event{TenantID: next.TenantID, Type: "actions_execution_failed", Date: w.Engine.now(), ExecutionIDs: next.ExecutionIDs, Details: map[string]any{"job_id": next.ID, "trigger": next.Trigger}})
					}
				}
				// Drain a backlog promptly; polling only delays empty or failed claims.
				delay := poll
				if err == nil && len(jobs) > 0 {
					delay = 0
				}
				timer.Reset(delay)
			}
		}()
	}
	wg.Wait()
}

// PurgeJobs removes terminal jobs and their execution records after ten days.
func PurgeJobs(ctx context.Context, st store.Store, now time.Time) (int, error) {
	return st.Actions().PurgeJobs(ctx, now.Add(-10*24*time.Hour))
}
