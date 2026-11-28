package seed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/ffschema"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

// Forms and Flows in the seed (Plan 38b): the Auth0 create shapes plus an
// optional stable id, validated against the frozen schemas. Entries are
// create-only: an existing id, or a unique existing name, is left as it is.
// Vault setup secrets must be ${ENV} references, never literal values.

var (
	seedFormID  = regexp.MustCompile(`^ap_[A-Za-z0-9]{1,27}$`)
	seedFlowID  = regexp.MustCompile(`^af_[A-Za-z0-9]{1,27}$`)
	seedVaultID = regexp.MustCompile(`^ac_[A-Za-z0-9]{1,27}$`)
)

// vaultSecretKeys are the setup members that carry credentials.
var vaultSecretKeys = map[string]bool{"token": true, "password": true, "client_secret": true, "api_key": true, "secret_key": true, "private_key": true, "secret": true, "value": true, "code": true}

type ffEntry struct {
	id, name string
	body     map[string]any
}

func ffEntries(kind string, entries []map[string]any, idRE *regexp.Regexp, schema string) ([]ffEntry, error) {
	var out []ffEntry
	ids, names := map[string]bool{}, map[string]bool{}
	for _, raw := range entries {
		body := cloneYAMLMap(raw)
		id, _ := body["id"].(string)
		if _, ok := body["id"]; ok && !idRE.MatchString(id) {
			return nil, fmt.Errorf("%s: invalid id", kind)
		}
		delete(body, "id")
		name, _ := body["name"].(string)
		if name == "" || names[name] || id != "" && ids[id] {
			return nil, fmt.Errorf("%s require unique nonempty names and optional unique ids", kind)
		}
		names[name], ids[id] = true, true
		probe := cloneYAMLMap(body)
		if schema == "CreateFlowsVaultConnectionRequestContent" {
			if err := vaultSetupSecrets(probe, false); err != nil {
				return nil, err
			}
		}
		v, err := jsonValue(probe)
		if err != nil {
			return nil, err
		}
		if err := ffschema.Validate(schema, v); err != nil {
			var ve *ffschema.ValidationError
			if errors.As(err, &ve) {
				return nil, fmt.Errorf("%s %q: %s", kind, name, ve.Message())
			}
			return nil, err
		}
		out = append(out, ffEntry{id: id, name: name, body: body})
	}
	return out, nil
}

// jsonValue turns YAML-decoded values into plain JSON values.
func jsonValue(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, store.ErrInvalid
	}
	var out any
	return out, json.Unmarshal(b, &out)
}

// vaultSetupSecrets replaces each credential of a setup with its
// environment value (resolve) or a placeholder (validation only).
func vaultSetupSecrets(body map[string]any, resolve bool) error {
	setup, ok := body["setup"].(map[string]any)
	if !ok {
		return nil
	}
	for k, v := range setup {
		if !vaultSecretKeys[k] {
			continue
		}
		secret, err := streamEnvValue(v, resolve, false)
		if err != nil {
			return fmt.Errorf("flows vault connection setup %s must be a ${ENV} reference", k)
		}
		setup[k] = secret
	}
	return nil
}

func validateFormsFlows(in *Tenant) error {
	if _, err := ffEntries("flows vault connections", in.FlowsVaultConnections, seedVaultID, "CreateFlowsVaultConnectionRequestContent"); err != nil {
		return err
	}
	if _, err := ffEntries("flows", in.Flows, seedFlowID, "CreateFlowRequestContent"); err != nil {
		return err
	}
	_, err := ffEntries("forms", in.Forms, seedFormID, "CreateFormRequestContent")
	return err
}

func applyFormsFlows(ctx context.Context, st store.Store, tid string, in *Tenant, now time.Time, w keys.Wrapper) error {
	if len(in.Forms)+len(in.Flows)+len(in.FlowsVaultConnections) == 0 {
		return nil
	}
	repo, err := store.FormsFlows(ctx, st)
	if err != nil {
		return err
	}
	vault, err := ffEntries("flows vault connections", in.FlowsVaultConnections, seedVaultID, "CreateFlowsVaultConnectionRequestContent")
	if err != nil {
		return err
	}
	existingVault, _, err := repo.ListFlowVaultConnections(ctx, tid, store.Page{})
	if err != nil {
		return err
	}
	for _, e := range vault {
		if seen(e, func(yield func(id, name string)) {
			for _, v := range existingVault {
				yield(v.ID, v.Name)
			}
		}) {
			continue
		}
		id := e.id
		if id == "" {
			id = "ac_" + secrets.RandomString(22)
		}
		v := &store.FlowVaultConnection{TenantID: tid, ID: id, Name: e.name, CreatedAt: now, UpdatedAt: now, Fingerprint: fingerprint(nil)}
		v.AppID, _ = e.body["app_id"].(string)
		v.Environment, _ = e.body["environment"].(string)
		v.AccountName, _ = e.body["account_name"].(string)
		if err := vaultSetupSecrets(e.body, true); err != nil {
			return err
		}
		if setup, ok := e.body["setup"]; ok {
			raw, err := json.Marshal(setup)
			if err != nil {
				return err
			}
			if v.SetupSealed, err = keys.SealFlowVaultSetup(w, tid, id, raw); err != nil {
				return err
			}
			v.Fingerprint = fingerprint(v.SetupSealed)
			v.Ready = ffschema.VaultAppSupport(v.AppID) == ffschema.Supported
		}
		if err := repo.CreateFlowVaultConnection(ctx, v); err != nil {
			return err
		}
	}
	flowList, err := ffEntries("flows", in.Flows, seedFlowID, "CreateFlowRequestContent")
	if err != nil {
		return err
	}
	existingFlows, _, err := repo.ListFlows(ctx, tid, store.Page{})
	if err != nil {
		return err
	}
	for _, e := range flowList {
		if seen(e, func(yield func(id, name string)) {
			for _, f := range existingFlows {
				yield(f.ID, f.Name)
			}
		}) {
			continue
		}
		id := e.id
		if id == "" {
			id = "af_" + secrets.RandomString(22)
		}
		actions := []byte("[]")
		if a, ok := e.body["actions"]; ok {
			if actions, err = json.Marshal(a); err != nil {
				return err
			}
		}
		if err := repo.CreateFlow(ctx, &store.Flow{TenantID: tid, ID: id, Name: e.name, Actions: actions, CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
	}
	formList, err := ffEntries("forms", in.Forms, seedFormID, "CreateFormRequestContent")
	if err != nil {
		return err
	}
	existingForms, _, err := repo.ListForms(ctx, tid, store.Page{})
	if err != nil {
		return err
	}
	for _, e := range formList {
		if seen(e, func(yield func(id, name string)) {
			for _, f := range existingForms {
				yield(f.ID, f.Name)
			}
		}) {
			continue
		}
		id := e.id
		if id == "" {
			id = "ap_" + secrets.RandomString(22)
		}
		delete(e.body, "name")
		body, err := json.Marshal(e.body)
		if err != nil {
			return err
		}
		if err := repo.CreateForm(ctx, &store.Form{TenantID: tid, ID: id, Name: e.name, Body: body, CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
	}
	return nil
}

// seen reports whether e already exists: by id, or by a unique name when
// no id is given.
func seen(e ffEntry, rows func(yield func(id, name string))) bool {
	found, names := false, 0
	rows(func(id, name string) {
		if e.id != "" && id == e.id {
			found = true
		}
		if name == e.name {
			names++
		}
	})
	return found || e.id == "" && names == 1
}

// fingerprint matches the Management API's vault fingerprint.
func fingerprint(sealed []byte) string {
	sum := sha256.Sum256(append([]byte("flows-vault-fingerprint/v1:"), sealed...))
	return hex.EncodeToString(sum[:16])
}
