package myorg

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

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
	http.ResponseWriter
	status int
	reason string
}

func (o *outcome) WriteHeader(status int) {
	if o.status == 0 {
		o.status = status
	}
	o.ResponseWriter.WriteHeader(status)
}

func (o *outcome) Write(b []byte) (int, error) {
	if o.status == 0 {
		o.status = http.StatusOK
	}
	return o.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the real writer.
func (o *outcome) Unwrap() http.ResponseWriter { return o.ResponseWriter }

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
	reason := o.reason
	if reason == "" {
		reason = c.failure
	}
	failed := o.status >= http.StatusBadRequest || reason != ""
	if !failed && r.Method == http.MethodGet {
		return
	}
	ctx := r.Context()
	route := chi.RouteContext(ctx)
	path := strings.TrimPrefix(route.RoutePattern(), Path)
	first, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	typ := "my_organization_api_" + resources[first] + "_succeeded"
	details := map[string]any{"operation": r.Method + " " + path, "status": o.status}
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
