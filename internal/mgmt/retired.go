package mgmt

import (
	"net/http"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
)

// GetRules preserves the finite collection export surface. Rule scripts are
// retired and are neither stored nor executed by zeroauthy.
func (h *Handlers) GetRules(w http.ResponseWriter, r *http.Request, _ mgmtapi.GetRulesParams) {
	page, perPage, totals, err := Page(r)
	if err != nil {
		Fail(w, err)
		return
	}
	if _, _, err := Fields(r); err != nil {
		Fail(w, err)
		return
	}
	if _, err := boolParam(r, "enabled", false); err != nil {
		Fail(w, err)
		return
	}
	WriteList(w, "rules", []map[string]any{}, page, perPage, totals)
}

// GetRulesConfigs exposes only the documented collection shape with no
// values; writes and per-key operations are intentionally absent.
func (h *Handlers) GetRulesConfigs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, []map[string]any{})
}

// GetHooks preserves the finite collection export surface. Hook scripts are
// retired and are neither stored nor executed by zeroauthy.
func (h *Handlers) GetHooks(w http.ResponseWriter, r *http.Request, _ mgmtapi.GetHooksParams) {
	page, perPage, totals, err := Page(r)
	if err != nil {
		Fail(w, err)
		return
	}
	if _, _, err := Fields(r); err != nil {
		Fail(w, err)
		return
	}
	if _, err := boolParam(r, "enabled", false); err != nil {
		Fail(w, err)
		return
	}
	WriteList(w, "hooks", []map[string]any{}, page, perPage, totals)
}

// Rules, rules-configs and Hooks are retired (Auth0 ended them; roadmap
// §5): nothing can exist. Creates are refused naming Actions, reads and
// updates of an ID are 404, deletes succeed (Plan 38d, LR38d-7, G8).
var (
	errRetired     = &Error{Status: http.StatusForbidden, Code: "feature_retired", Message: "Rules and Hooks are retired; use Actions instead"}
	errNoRule      = &Error{Status: http.StatusNotFound, Code: "inexistent_rule", Message: "The rule does not exist"}
	errNoHook      = &Error{Status: http.StatusNotFound, Code: "inexistent_hook", Message: "The hook does not exist"}
	retiredDeleted = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	retiredRefused = func(w http.ResponseWriter, _ *http.Request) { Fail(w, errRetired) }
	retiredNoRule  = func(w http.ResponseWriter, _ *http.Request) { Fail(w, errNoRule) }
	retiredNoHook  = func(w http.ResponseWriter, _ *http.Request) { Fail(w, errNoHook) }
)

func (h *Handlers) PostRule(w http.ResponseWriter, r *http.Request) { retiredRefused(w, r) }
func (h *Handlers) PostHook(w http.ResponseWriter, r *http.Request) { retiredRefused(w, r) }
func (h *Handlers) PutRulesConfig(w http.ResponseWriter, r *http.Request, _ string) {
	retiredRefused(w, r)
}
func (h *Handlers) GetRule(w http.ResponseWriter, r *http.Request, _ string, _ mgmtapi.GetRuleParams) {
	if _, _, err := Fields(r); err != nil {
		Fail(w, err)
		return
	}
	retiredNoRule(w, r)
}
func (h *Handlers) PatchRule(w http.ResponseWriter, r *http.Request, _ string)  { retiredNoRule(w, r) }
func (h *Handlers) DeleteRule(w http.ResponseWriter, r *http.Request, _ string) { retiredDeleted(w, r) }
func (h *Handlers) DeleteRulesConfig(w http.ResponseWriter, r *http.Request, _ string) {
	retiredDeleted(w, r)
}
func (h *Handlers) GetHook(w http.ResponseWriter, r *http.Request, _ string, _ mgmtapi.GetHookParams) {
	if _, _, err := Fields(r); err != nil {
		Fail(w, err)
		return
	}
	retiredNoHook(w, r)
}
func (h *Handlers) PatchHook(w http.ResponseWriter, r *http.Request, _ string)  { retiredNoHook(w, r) }
func (h *Handlers) DeleteHook(w http.ResponseWriter, r *http.Request, _ string) { retiredDeleted(w, r) }
func (h *Handlers) GetHookSecrets(w http.ResponseWriter, r *http.Request, _ string) {
	retiredNoHook(w, r)
}
func (h *Handlers) PostHookSecrets(w http.ResponseWriter, r *http.Request, _ string) {
	retiredNoHook(w, r)
}
func (h *Handlers) PatchHookSecrets(w http.ResponseWriter, r *http.Request, _ string) {
	retiredNoHook(w, r)
}
func (h *Handlers) DeleteHookSecrets(w http.ResponseWriter, r *http.Request, _ string) {
	retiredDeleted(w, r)
}
