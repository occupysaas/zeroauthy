package myorg

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/zeroauthy/zeroauthy/internal/logs"
)

// resources maps the first segment of an operation's path to the resource
// in its my_organization_api_* log event types (the guide's table).
var resources = map[string]string{
	"config": "config", "details": "org_details", "roles": "role", "user-stores": "user_stores",
	"members": "member", "delete-memberships": "member",
	"member-invitations": "invitation", "delete-member-invitations": "invitation",
	"domains": "domain", "identity-providers": "idp",
}

// outcome watches a response for its log event: the status, and the type
// of the problem a refused request answers.
type outcome struct {
	middleware.WrapResponseWriter
	reason string
}

// target names something the operation changed, for its log event: IDs,
// never email addresses, options, secrets or tokens (LR42b-24).
func (c *Caller) target(key string, value any) {
	if c.changed == nil {
		c.changed = map[string]any{}
	}
	c.changed[key] = value
}

// record writes the operation's one log event, so that no handler can
// leave it out: _succeeded for a change, _failed for any refused request.
// Successful reads are not logged; Auth0 has no such code for its
// read-only resources.
func (h *Handlers) record(r *http.Request, c *Caller, o *outcome) {
	status, reason := o.Status(), o.reason
	if reason == "" {
		reason = c.failure
	}
	failed := status >= http.StatusBadRequest || reason != ""
	if !failed && r.Method == http.MethodGet {
		return
	}
	ctx := r.Context()
	route := chi.RouteContext(ctx)
	path := strings.TrimPrefix(route.RoutePattern(), Path)
	first, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	typ := "my_organization_api_" + resources[first] + "_succeeded"
	details := map[string]any{"operation": r.Method + " " + path, "status": status}
	if failed {
		typ = "my_organization_api_" + resources[first] + "_failed"
		details["reason"] = reason
	}
	for i, key := range route.URLParams.Keys {
		switch key {
		case "*":
			continue
		case "idp_scim_token_id":
			// The scrubber masks every value whose name contains "token".
			key = "idp_scim_id"
		}
		value := route.URLParams.Values[i]
		if len(value) > maxTarget {
			value = strings.ToValidUTF8(value[:maxTarget], "")
		}
		c.target(key, value)
	}
	if len(c.changed) > 0 {
		details["target"] = c.changed
	}
	ev := logs.FromRequest(r)
	ev.TenantID, ev.UserID, ev.ClientID = c.TenantID, c.UserID, c.ClientID
	ev.OrganizationID, ev.OrganizationName = c.Org.ID, c.Org.Name
	ev.Type, ev.Date, ev.Details = typ, h.now(), details
	logs.RecordEvent(ctx, logs.RecorderFromContext(ctx), ev)
}

// maxTarget bounds a path parameter in a log event.
const maxTarget = 256
