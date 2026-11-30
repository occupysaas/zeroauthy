package keys

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"strings"
)

// RewrapRecords traverses ciphertext-bearing records in bounded batches. It
// changes only wrapped DEKs; payload ciphertext and its authenticated binding
// stay byte-identical. Complete-row CAS preserves concurrent application writes.
func (w *TenantWrapper) RewrapRecords(ctx context.Context, t string) (int, error) {
	if !w.enabled {
		return 0, store.ErrKeyHierarchyUnavailable
	}
	repo, ok := w.Store.(store.SealedRecordStore)
	if !ok {
		return 0, store.ErrKeyHierarchyUnavailable
	}
	count := 0
	from := ""
	for {
		rows, next, err := repo.ListSealedRecords(ctx, t, from, 100)
		if err != nil {
			return count, err
		}
		for _, row := range rows {
			data, n, err := w.rewriteRecord(ctx, row, nil)
			if err != nil {
				return count, err
			}
			if n == 0 {
				continue
			}
			if err = repo.CompareAndSwapSealedRecord(ctx, row, data); errors.Is(err, store.ErrConflict) {
				continue
			} else if err != nil {
				return count, err
			}
			count += n
		}
		if next == "" {
			return count, nil
		}
		if next == from {
			return count, errors.New("keys: invalid record cursor")
		}
		from = next
	}
}
func (w *TenantWrapper) rewriteRecord(ctx context.Context, row store.SealedRecord, refs map[string]int) ([]byte, int, error) {
	var value any
	dec := json.NewDecoder(bytes.NewReader(row.Data))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil {
		return nil, 0, err
	}
	n := 0
	if row.TenantID == "" && normalized(row.Kind) == "tlsassets" {
		tn, err := w.Store.Tenants().GetByName(ctx, "system")
		if err != nil {
			return nil, 0, err
		}
		row.TenantID = tn.ID
	}
	var walk func(any, []map[string]any, int, string) (any, error)
	walk = func(v any, ancestors []map[string]any, depth int, name string) (any, error) {
		if depth > 64 {
			return nil, errors.New("keys: record nesting exceeds limit")
		}
		switch x := v.(type) {
		case map[string]any:
			if version, ok := x["v"]; ok && (fmt.Sprint(version) == "1" || fmt.Sprint(version) == "2") && x["dek"] != nil && x["ct"] != nil {
				raw, _ := json.Marshal(x)
				var env envelope
				if json.Unmarshal(raw, &env) != nil {
					return nil, errors.New("keys: malformed stored envelope")
				}
				var binding []byte

				if env.Version == 2 {
					var err error
					binding, _, err = dekBinding(env.DEK)
					if err != nil {
						return nil, err
					}
				} else {
					var err error
					binding, err = w.legacyBinding(row, env, ancestors)
					if err != nil {
						return nil, err
					}
				}

				// Action jobs/continuations retain encrypted Action/module and
				// email-provider snapshots inside their encrypted payload. Move
				// those inner DEKs too before considering a generation unused.
				label := bindingLabel(binding)
				if label == "action-job/v1" || label == "action-continue/v1" || label == "action-reset-continue/v1" {
					var source Wrapper = w
					wrapped := env.DEK
					if env.Version == 2 {
						var err error
						source, _, err = w.tenantKey(ctx, row.TenantID, env.TMK)
						if err != nil {
							return nil, err
						}
						_, wrapped, err = dekBinding(env.DEK)
						if err != nil {
							return nil, err
						}
					}
					dek, err := source.Unwrap(wrapped, binding)
					if err != nil {
						return nil, errors.New("keys: cannot open snapshot DEK")
					}
					aead, err := newGCM(dek)
					if err != nil {
						return nil, err
					}
					plain, err := gcmOpen(aead, env.CT, binding)
					if err != nil {
						return nil, err
					}
					var payload any
					d := json.NewDecoder(bytes.NewReader(plain))
					d.UseNumber()
					if err = d.Decode(&payload); err != nil {
						return nil, errors.New("keys: malformed encrypted snapshot")
					}
					before := n
					payload, err = walk(payload, ancestors, depth+1, "snapshot/")
					if err != nil {
						return nil, err
					}
					if refs == nil && n != before {
						plain, err = json.Marshal(payload)
						if err != nil {
							return nil, err
						}
						env.CT, err = gcmSeal(aead, plain, binding)
						if err != nil {
							return nil, err
						}
						x["ct"] = base64.StdEncoding.EncodeToString(env.CT)
					}
				}
				if refs != nil {
					if env.Version == 2 {
						refs["tmk:"+env.TMK]++
					} else {
						found := false
						for kid, root := range w.roots {
							if _, err := root.Unwrap(env.DEK, binding); err == nil {
								refs[kid]++
								found = true
								break
							}
						}
						if !found {
							return nil, errors.New("keys: missing legacy root")
						}
					}
					return x, nil
				}
				key, kid, err := w.tenantKey(ctx, row.TenantID, "")
				if err != nil {
					return nil, err
				}
				if env.Version == 2 && env.TMK == kid {
					return x, nil
				}
				var old Wrapper = w
				wrapped := env.DEK
				if env.Version == 2 {
					old, _, err = w.tenantKey(ctx, row.TenantID, env.TMK)
					if err != nil {
						return nil, err
					}
					_, wrapped, err = dekBinding(env.DEK)
					if err != nil {
						return nil, err
					}
				}
				dek, err := old.Unwrap(wrapped, binding)
				if err != nil {
					return nil, errors.New("keys: cannot open stored DEK")
				}
				ct, err := key.Wrap(dek, binding)
				if err != nil {
					return nil, err
				}
				env.Version = 2
				env.TMK = kid
				env.DEK = append(binary.BigEndian.AppendUint32(nil, uint32(len(binding))), append(bytes.Clone(binding), ct...)...)
				raw, err = json.Marshal(env)
				if err != nil {
					return nil, err
				}
				var out any
				d := json.NewDecoder(bytes.NewReader(raw))
				d.UseNumber()
				if err = d.Decode(&out); err != nil {
					return nil, err
				}
				n++
				return out, nil
			}
			path := append(ancestors, x)
			out := make(map[string]any, len(x))
			for k, v := range x {
				if k != "$bytes" && ((normalized(k) == "binding" && field(x, "Kind") != "my-account") || (depth == 0 && !sealedField(k)) || (strings.HasPrefix(name, "snapshot/") && !snapshotField(k)) ||
					(normalized(name) == "secrets" && normalized(k) != "sealed") ||
					((normalized(name) == "payload" || normalized(name) == "data") && !sealedField(k)) ||
					(normalized(name) == "params" && k != "za_mfa_pending" && k != "za_action_effects")) {
					out[k] = v
					continue
				}
				next, err := walk(v, path, depth+1, childName(name, k))
				if err != nil {
					return nil, err
				}
				out[k] = next
			}
			return out, nil
		case []any:
			out := make([]any, len(x))
			for i, v := range x {
				next, err := walk(v, ancestors, depth+1, name)
				if err != nil {
					return nil, err
				}
				out[i] = next
			}
			return out, nil
		case string:
			if strings.HasPrefix(name, "protection/") && !strings.HasPrefix(x, captchaPrefix) {
				return x, nil
			}
			// Sealed byte slices appear as base64 in Go records, and JSON columns or
			// raw envelopes as strings in SQL records. Preserve the original encoding.
			if len(x) > 16*1024*1024 {
				return x, nil
			}
			prefix := ""
			payload := x
			enc := (*base64.Encoding)(nil)
			for _, p := range []string{captchaPrefix, configValuePrefix} {
				if strings.HasPrefix(x, p) {
					prefix = p
					payload = strings.TrimPrefix(x, p)
					enc = base64.RawURLEncoding
				}
			}
			if enc == nil && json.Valid([]byte(payload)) {
				var inner any
				d := json.NewDecoder(strings.NewReader(payload))
				d.UseNumber()
				if d.Decode(&inner) == nil {
					before := n
					next, err := walk(inner, ancestors, depth+1, name)
					if err != nil {
						return nil, err
					}
					if n != before {
						raw, err := json.Marshal(next)
						return string(raw), err
					}
					return x, nil
				}
			}
			if enc == nil {
				enc = base64.StdEncoding
			}
			raw, err := enc.DecodeString(payload)
			if err != nil && prefix == "" {
				for _, candidate := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
					if b, e := candidate.DecodeString(payload); e == nil {
						raw = b
						enc = candidate
						err = nil
						break
					}
				}
			}
			if err != nil {
				return x, nil
			}
			tag := ""
			if bytes.HasPrefix(raw, []byte(splitEmailProviderTag)) {
				tag = splitEmailProviderTag
				raw = raw[len(tag):]
			}
			if !json.Valid(raw) {
				binding, known, err := w.rawLegacyBinding(row, ancestors, name, tag)
				if err != nil {
					return nil, err
				}
				if !known {
					return x, nil
				}
				if len(raw) == 0 {
					return x, nil
				}
				var plain []byte
				found := ""
				for kid, root := range w.roots {
					if p, e := root.Unwrap(raw, binding); e == nil {
						plain = p
						found = kid
						break
					}
				}
				if found == "" {
					return nil, errors.New("keys: cannot open legacy raw ciphertext")
				}
				if refs != nil {
					refs[found]++
					return x, nil
				}
				tid := row.TenantID
				if tid == "" {
					tn, err := w.Store.Tenants().GetByName(ctx, "system")
					if err != nil {
						return nil, err
					}
					tid = tn.ID
				}
				blob, err := sealTenant(w, tid, plain, binding)
				if err != nil {
					return nil, err
				}
				n++
				return prefix + enc.EncodeToString(append([]byte(tag), blob...)), nil
			}
			var inner any
			d := json.NewDecoder(bytes.NewReader(raw))
			d.UseNumber()
			if d.Decode(&inner) != nil {
				return x, nil
			}
			before := n
			next, err := walk(inner, ancestors, depth+1, name)
			if err != nil {
				return nil, err
			}
			if before == n {
				return x, nil
			}
			raw, err = json.Marshal(next)
			if err != nil {
				return nil, err
			}
			return prefix + enc.EncodeToString(append([]byte(tag), raw...)), nil
		}
		return v, nil
	}
	out, err := walk(value, nil, 0, "")
	if err != nil {
		return nil, n, err
	}
	if n == 0 {
		return row.Data, 0, nil
	}
	data, err := json.Marshal(out)
	return data, n, err
}
func normalized(s string) string { return strings.ToLower(strings.ReplaceAll(s, "_", "")) }
func field(m map[string]any, names ...string) string {
	for _, name := range names {
		for k, v := range m {
			if normalized(k) == normalized(name) {
				if s, ok := v.(string); ok {
					return s
				}
				if b, ok := v.(map[string]any); ok {
					if encoded, ok := b["$bytes"].(string); ok {
						raw, _ := base64.StdEncoding.DecodeString(encoded)
						return string(raw)
					}
				}
			}
		}
	}
	return ""
}

// Legacy bindings are explicit, never guessed by accepting unauthenticated
// plaintext. Unknown legacy domains stop the migration rather than lose data.
func (w *TenantWrapper) legacyBinding(row store.SealedRecord, env envelope, parents []map[string]any) ([]byte, error) {
	if len(parents) == 0 {
		return nil, errors.New("keys: legacy binding unavailable")
	}
	m := parents[0]
	for _, p := range parents {
		if field(p, "TenantID") != "" && (field(p, "ID", "ConnectionID", "KID") != "") {
			m = p
		}
	}
	t := row.TenantID
	id := field(m, "ID")
	var candidates [][]byte
	add := func(label string, fields ...string) {
		candidates = append(candidates, lengthPrefixed(append([]string{label, t}, fields...)...))
	}
	switch normalized(row.Kind) {
	case "clients":
		candidates = append(candidates, clientSecretAAD(t, field(m, "ClientID", "client_id")))
	case "signingkeys":
		candidates = append(candidates, aad(t, field(m, "KID")))
	case "connections":
		cid := field(m, "ID")
		candidates = append(candidates, connectionConfigAAD(t, cid))
		add("federation-credentials/v1", cid)
	case "resourceservers":
		add(apiSigningSecretLabel, id)
	case "actions", "actionversions", "modules", "moduleversions", "actionmodules", "actionmoduleversions":
		owner := field(m, "ActionID", "ModuleID", "ID")
		label := actionSecretLabel
		if strings.Contains(normalized(row.Kind), "module") {
			label = moduleSecretLabel
		}
		for _, p := range parents {
			if name := field(p, "Name"); name != "" {
				add(label, owner, name)
			}
		}
	case "passwordlesscodes":
		add("passwordless-link/v1", field(m, "CodeHash"))
		add("identifier-code/v1", field(m, "ConnectionID"), field(m, "Identifier"), strings.TrimPrefix(field(m, "Kind"), "phone-"))
	case "transactions", "authtransactions":
		session := field(m, "SessionID")
		for _, p := range parents {
			if sid := field(p, "za_session", "za_session_id", "za_sid", "session_id"); sid != "" {
				session = sid
			}
		}
		add("action-effects/v1", "consent", id, session, field(m, "ClientID"))
		add("hosted-mfa/v1", id, session, field(m, "ClientID"), field(m, "Origin"))
		add("hosted-reset-mfa-pass/v1", id, field(m, "Origin"))
	case "continues", "actioncontinues":
		if !strings.HasPrefix(field(m, "SessionID"), "reset:") {
			if tn, err := w.Store.Tenants().Get(context.Background(), t); err == nil {
				for _, host := range append([]string{tn.CanonicalHost}, tn.Domains...) {
					if host != "" {
						add("action-continue/v1", field(m, "StateHash"), field(m, "SessionID"), "https://"+host)
					}
				}
			}
		}
	case "authcodes":
		add("action-effects/v1", "code", field(m, "CodeHash"))
	case "devicecodes":
		add("action-effects/v1", "device", field(m, "DeviceCodeHash"))
	case "cibarequests":
		add("action-effects/v1", "ciba", field(m, "IDHash"))
	case "directoryprovisionings":
		add("directory-admin-grant/v1", field(m, "ConnectionID"))
	case "orginvitations", "organizationinvitations":
		add("organization-invitation/v1", field(m, "OrganizationID"), id)
	case "adprovisionings":
		add("zeroauthy/ad-ticket/v1", field(m, "ConnectionID"))
		add("zeroauthy/ad-signing-key/v1", field(m, "ConnectionID"))
	case "connectedaccounts":
		add("zeroauthy/tokenvault-tokens/v1", field(m, "ConnectionID"), store.ConnectedAccountKey(field(m, "Subject"), field(m, "UserID")))
	case "connectsessions":
		add("zeroauthy/tokenvault-connect-proof/v1", field(m, "SessionHash"))
		add("zeroauthy/tokenvault-connect-result/v1", field(m, "SessionHash"))
	case "fedtokens", "federatedtokens":
		add("federation-tokens/v1", field(m, "ConnectionID"), field(m, "Subject"))
	case "phoneproviders":
		add("phone-provider/v1", field(m, "Name"))
	case "guardian", "mfaguardian":
		for _, p := range parents {
			for route := range p {
				add("guardian-provider/v1", route)
			}
		}
	case "actionjobs":
		add("action-job/v1", id, field(m, "Trigger", "TriggerID"))
		add("backchannel-logout/v1", id, "backchannel-logout")
	case "flowvault", "flowvaultconnections":
		add(flowVaultLabel, id)
	case "emailproviders":
		name := field(m, "Name")
		candidates = append(candidates, emailProviderAAD(splitEmailProviderTag, t, name), emailProviderAAD("email-provider/v1", t, name))
	case "jobs":
		add("users-import/v1", id)
	case "logstreams":
		add("log-stream/v1", id, field(m, "Type"))
	case "eventstreams":
		add("event-stream/v1", id, field(m, "DestType", "dest_type"))
	case "connectionkeys":
		add("connection-key/v1", field(m, "ConnectionID"), field(m, "KID"), field(m, "Use", "key_use"), field(m, "Alg"))
	case "fedattempts", "federationattempts":
		add("federation-attempt/v1", field(m, "StateHash"))
	case "flowexecutions": // only the known envelopes below can be rewritten
	}
	// CAPTCHA fields are nested in tenant settings; their stored binding names
	// are fixed and contain no user-controlled secrets.
	if normalized(row.Kind) == "tenants" {
		for f := range captchaCredentials(&store.CAPTCHAPolicy{}) {
			candidates = append(candidates, lengthPrefixed("captcha/v1", t, f))
		}
	}
	for i, p := range parents {
		name := field(p, "Name")
		if name == "" {
			continue
		}
		for j := i; j >= 0; j-- {
			owner := field(parents[j], "ActionID")
			if owner != "" {
				add(actionSecretLabel, owner, name)
			}
			owner = field(parents[j], "ModuleID")
			if owner != "" {
				add(moduleSecretLabel, owner, name)
			}
		}
	}

	if normalized(row.Kind) == "actionjobs" {
		for _, p := range parents {
			if provider := field(p, "Name"); provider != "" && p["SealedCredentials"] != nil {
				candidates = append(candidates, emailProviderAAD(splitEmailProviderTag, t, provider), emailProviderAAD("email-provider/v1", t, provider))
			}
		}
	}

	for _, a := range candidates {
		if _, err := w.Unwrap(env.DEK, a); err == nil {
			return a, nil
		}
	}
	return nil, fmt.Errorf("keys: legacy envelope binding unavailable for %s; migration stopped", row.Kind)
}

func childName(parent, child string) string {
	if child == "$bytes" {
		return parent
	}
	if normalized(parent) == "protectionsettings" || strings.HasPrefix(parent, "protection/") {
		return "protection/" + child
	}
	if strings.HasPrefix(parent, "snapshot/") {
		if child == "$bytes" {
			return parent
		}
		return "snapshot/" + child
	}
	if child == "$bytes" {
		return parent
	}
	return child
}
func sealedField(name string) bool {
	switch normalized(name) {
	case "binding", "data", "privatekey", "privatesealed", "admingrant", "actioneffects", "request", "protectionsettings", "secrets", "configurationsealed", "federationsecretssealed", "signingsecretsealed", "sealed", "sealedsecret", "sealedcredentials", "sealedtokens", "sealedproof", "sealedresult", "setupsealed", "wrappedticket", "ticketsealed", "signingkeysealed", "input", "ciphertext", "sealedsecrets", "payload", "protection", "settings", "params":
		return true
	}
	return false
}
func (w *TenantWrapper) rawLegacyBinding(row store.SealedRecord, parents []map[string]any, name, tag string) ([]byte, bool, error) {
	if len(parents) == 0 {
		return nil, false, nil
	}
	m := parents[0]
	for _, p := range parents {
		if field(p, "TenantID") != "" && (field(p, "ID", "ConnectionID", "KID") != "") {
			m = p
		}
	}
	t := row.TenantID
	kind := normalized(row.Kind)
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	name = normalized(name)
	if (kind == "authenticators" || kind == "mfaauthenticators") && name == "sealedsecret" {
		a, _ := json.Marshal([]string{"mfa-totp", t, field(m, "UserID"), field(m, "ID")})
		return a, true, nil
	}
	if kind == "actionjobs" && name == "sealedcredentials" {
		for _, p := range parents {
			if provider := field(p, "Name"); provider != "" && p["SealedCredentials"] != nil {
				label := "email-provider/v1"
				if tag != "" {
					label = tag
				}
				return emailProviderAAD(label, t, provider), true, nil
			}
		}
	}

	if kind == "emailproviders" && name == "sealedcredentials" {
		label := "email-provider/v1"
		if tag != "" {
			label = tag
		}
		return emailProviderAAD(label, t, field(m, "Name")), true, nil
	}
	if kind == "tlsassets" && name == "ciphertext" {
		if w.TLSDeploymentID == "" || w.TLSDirectoryURL == "" {
			return nil, false, errors.New("keys: TLS legacy migration requires deployment ID and directory URL")
		}
		for _, p := range parents {
			if field(p, "Kind") != "" {
				m = p
			}
		}
		owner := field(m, "TenantID")
		generation := fmt.Sprint(m["Generation"])
		if generation == "<nil>" {
			generation = "0"
		}
		return lengthPrefixed("zeroauthy-tls-asset/v1", w.TLSDeploymentID, w.TLSDirectoryURL, field(m, "Kind"), field(m, "Key"), owner, field(m, "DomainID"), generation), true, nil
	}
	return nil, false, nil
}
func (w *TenantWrapper) RecordReferences(ctx context.Context, t string) (map[string]int, error) {
	r, ok := w.Store.(store.SealedRecordStore)
	if !ok {
		return nil, store.ErrKeyHierarchyUnavailable
	}
	refs := map[string]int{}
	from := ""
	for {
		rows, next, err := r.ListSealedRecords(ctx, t, from, 100)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if _, _, err = w.rewriteRecord(ctx, row, refs); err != nil {
				return nil, err
			}
		}
		if next == "" {
			return refs, nil
		}
		if next == from {
			return nil, errors.New("keys: invalid record cursor")
		}
		from = next
	}
}

func bindingLabel(aad []byte) string {
	if len(aad) < 4 {
		return ""
	}
	n := uint64(binary.BigEndian.Uint32(aad))
	if n > uint64(len(aad)-4) {
		return ""
	}
	return string(aad[4 : 4+int(n)])
}

func snapshotField(k string) bool {
	switch normalized(k) {
	case "units", "secrets", "moduleversions", "invitation", "provider", "sealedcredentials", "sealed":
		return true
	}
	return false
}
