package acul

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/ui"
)

// BuildContext projects only presentation fields from the already-authorized
// standard page. It never reads storage or authorizes an identity. Wire names
// follow auth0/universal-login auth0-acul-js-v1.11.0,
// packages/auth0-acul-js/src/interfaces/models/*.ts (D-0230).
func BuildContext(v ui.ScreenView, c *Config) (map[string]any, error) {
	r, ok := Screens[v.Screen]
	if !ok || r.Prompt != v.Prompt {
		return nil, errors.New("unknown screen context")
	}
	if c == nil {
		return nil, errors.New("missing rendering config")
	}
	screen := map[string]any{"name": v.Screen, "links": v.Links, "data": v.Data}
	if v.Captcha != nil {
		screen["captcha"] = map[string]any{"provider": v.Captcha.Provider, "siteKey": v.Captcha.SiteKey}
	}
	transaction := map[string]any{"state": v.State, "locale": v.Locale}
	if len(v.Errors) > 0 {
		transaction["errors"] = v.Errors
	}
	if v.Connection != nil {
		transaction["connection"] = publicConnection(v.Connection)
	}
	if len(v.AlternateConnections) > 0 {
		a := []any{}
		for _, conn := range v.AlternateConnections {
			a = append(a, publicConnection(conn))
		}
		transaction["alternate_connections"] = a
	}
	ctx := map[string]any{"client": project(v.Client, "id", "name"), "prompt": map[string]any{"name": v.Prompt}, "screen": screen, "transaction": transaction}
	if v.Organization != nil {
		ctx["organization"] = project(v.Organization, "id", "name")
	}
	if v.User != nil {
		ctx["user"] = project(v.User, "id", "email", "username", "phone_number", "picture", "enrolled_factors")
	}
	sources := map[string]any{"client": v.Client, "organization": v.Organization, "tenant": v.Tenant, "user": v.User, "screen": map[string]any{"texts": v.Texts}, "branding": v.Branding, "transaction": map[string]any{"custom_domain": v.CustomDomain}, "country_codes": v.CountryCodes, "untrusted_data": map[string]any{"submitted_form_data": publicSubmitted(v.SubmittedFormData), "authorization_params": v.AuthorizationParams}}
	for _, item := range c.Context {
		// Config may come from a programmatic caller rather than Parse. Do not let
		// arbitrary paths widen this boundary even when the config is malformed.
		if !validContextItem(item) {
			return nil, errors.New("invalid context configuration")
		}
		if item == "experiment" {
			continue
		} // Experiment Center is stored-only.
		path := strings.Split(item, ".")
		if value, ok := contextValue(sources, path); ok {
			setContextValue(ctx, path, value)
		}
	}
	// Optional organization lists still contain only public presentation, never
	// metadata, membership policy or store annotations.
	if u, ok := ctx["user"].(map[string]any); ok {
		if orgs, exists := u["organizations"]; exists {
			u["organizations"] = publicOrganizations(orgs)
		}
	}
	// Deep copy through the same safe JSON encoder used by the host renderer.
	// This also rejects non-JSON values and prevents aliases back into the flow.
	b, err := MarshalContext(ctx)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, errors.New("invalid context JSON")
	}
	if data, ok := out["screen"].(map[string]any)["data"].(map[string]any); ok {
		if orgs, exists := data["organizations"]; exists {
			data["organizations"] = publicOrganizations(orgs)
		}
	}
	return out, nil
}
func validContextItem(item string) bool {
	for _, s := range contextStatic {
		if s == item {
			return true
		}
	}
	return len(item) <= 2048 && contextDynamic.MatchString(item)
}
func project(m map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	return out
}
func publicConnection(m map[string]any) map[string]any {
	out := project(m, "name", "strategy")
	if opts, ok := m["options"].(map[string]any); ok {
		clean := project(opts, "icon_url", "signup_enabled", "forgot_password_enabled", "username_required", "flexible_identifiers_active")
		// Only the SDK's username validation and password/passkey policy members.
		if validation, ok := opts["validation"].(map[string]any); ok {
			if username, ok := validation["username"].(map[string]any); ok {
				clean["validation"] = map[string]any{"username": project(username, "min_length", "max_length")}
			}
		}
		if methods, ok := opts["authentication_methods"].(map[string]any); ok {
			a := map[string]any{}
			for _, name := range []string{"password", "passkey"} {
				if method, ok := methods[name].(map[string]any); ok {
					a[name] = project(method, "enabled", "policy", "min_length", "showPasskeyAutofill")
				}
			}
			clean["authentication_methods"] = a
		}
		if complexity, ok := opts["password_options"].(map[string]any); ok {
			if policy, ok := complexity["complexity"].(map[string]any); ok {
				clean["password_options"] = map[string]any{"complexity": project(policy, "character_type_rule", "character_types", "min_length", "identical_characters", "sequential_characters", "max_length_exceeded")}
			}
		}
		out["options"] = clean
	}
	return out
}
func publicOrganizations(value any) []any {
	// Normalize typed slices to JSON before selecting organization properties.
	b, err := json.Marshal(value)
	if err != nil {
		return []any{}
	}
	var orgs []map[string]any
	if json.Unmarshal(b, &orgs) != nil {
		return []any{}
	}
	out := []any{}
	for _, org := range orgs {
		out = append(out, project(org, "id", "name", "display_name", "branding"))
	}
	return out
}
func publicSubmitted(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		allowed := false
		switch k {
		case "username", "email", "phone_number", "phoneNumber", "phoneCountryCode", "organizationName", "organization", "rememberDevice", "action", "connection", "type":
			allowed = true
		}
		if strings.HasPrefix(k, "ulp_") && len(k) <= 256 {
			allowed = true
			for _, secret := range []string{"password", "secret", "token", "code", "captcha", "csrf", "credential"} {
				if strings.Contains(strings.ToLower(k), secret) {
					allowed = false
				}
			}
		}
		if !allowed {
			continue
		}
		switch x := v.(type) {
		case string:
			if len(x) <= 2048 {
				out[k] = x
			}
		case bool, nil:
			out[k] = x
		}
	}
	return out
}
func contextValue(root map[string]any, path []string) (any, bool) {
	var value any = root
	for _, k := range path {
		switch m := value.(type) {
		case map[string]any:
			var ok bool
			value, ok = m[k]
			if !ok {
				return nil, false
			}
		case map[string]string:
			var ok bool
			value, ok = m[k]
			if !ok {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	return value, value != nil
}
func setContextValue(root map[string]any, path []string, value any) {
	for _, k := range path[:len(path)-1] {
		next, ok := root[k].(map[string]any)
		if !ok {
			next = map[string]any{}
			root[k] = next
		}
		root = next
	}
	root[path[len(path)-1]] = value
}

// MarshalContext returns HTML-safe JSON for a non-executable application/json
// script element. Never disable EscapeHTML or cast arbitrary tenant text to
// template.JS. The bootstrap reads this element's textContent and JSON.parse.
func MarshalContext(ctx map[string]any) ([]byte, error) {
	b, err := json.Marshal(ctx)
	if err != nil {
		return nil, errors.New("context contains non-JSON data")
	}
	if len(b) > 512<<10 {
		return nil, errors.New("context size limit exceeded")
	}
	return b, nil
}
