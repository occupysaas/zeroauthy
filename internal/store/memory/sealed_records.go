package memory

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"reflect"
	"sort"
)

func recordID(k any) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%#v", k)))) }
func recordTenant(v any) string {
	if t, ok := v.(*store.Tenant); ok {
		return t.ID
	}
	r := reflect.ValueOf(v).Elem()
	f := r.FieldByName("TenantID")
	if f.IsValid() && f.Kind() == reflect.String {
		return f.String()
	}
	return ""
}
func (s *Store) ListSealedRecords(ctx context.Context, tid, from string, take int) ([]store.SealedRecord, string, error) {
	s.readLock()
	defer s.readUnlock()
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	if take < 1 || take > 100 {
		take = 100
	}
	var out []store.SealedRecord
	add := func(kind string, k, v any) error {
		if !store.SealedRecordKind(kind) {
			return nil
		}
		t := recordTenant(v)
		if kind == "tlsAssets" && t == "" {
			for _, tn := range s.tenants {
				if tn.Name == "system" {
					t = tn.ID
					break
				}
			}
		}
		if tid != "" && t != tid {
			return nil
		}
		id := kind + ":" + recordID(k)
		if id <= from {
			return nil
		}
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		out = append(out, store.SealedRecord{Kind: kind, ID: id, TenantID: t, Data: b})
		if len(out) > take+1 {
			sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
			out = out[:take+1]
		}
		return nil
	}
	for k, v := range s.connectionKeys {
		if err := add("connectionKeys", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.guardian {
		if err := add("guardian", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.challenges {
		if err := add("challenges", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.authenticators {
		if err := add("authenticators", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.phoneProviders {
		if err := add("phoneProviders", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.passwordlessCodes {
		if err := add("passwordlessCodes", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.eventStreams {
		if err := add("eventStreams", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.logStreams {
		if err := add("logStreams", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.orgInvitations {
		if err := add("orgInvitations", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.modules {
		if err := add("modules", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.moduleVersions {
		if err := add("moduleVersions", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.actionJobs {
		if err := add("actionJobs", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.actions {
		if err := add("actions", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.actionVersions {
		if err := add("actionVersions", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.continues {
		if err := add("continues", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.tlsAssets {
		if err := add("tlsAssets", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.tenants {
		if err := add("tenants", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.clients {
		if err := add("clients", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.resourceServers {
		if err := add("resourceServers", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.signingKeys {
		if err := add("signingKeys", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.connections {
		if err := add("connections", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.transactions {
		if err := add("transactions", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.authCodes {
		if err := add("authCodes", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.deviceCodes {
		if err := add("deviceCodes", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.jobs {
		if err := add("jobs", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.emailProviders {
		if err := add("emailProviders", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.fedAttempts {
		if err := add("fedAttempts", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.adProvisionings {
		if err := add("adProvisionings", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.cibaRequests {
		if err := add("cibaRequests", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.flowVault {
		if err := add("flowVault", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.connectedAccounts {
		if err := add("connectedAccounts", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.connectSessions {
		if err := add("connectSessions", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.directory.provisionings {
		if err := add("directoryProvisionings", k, v); err != nil {
			return nil, "", err
		}
	}
	for k, v := range s.fedTokens {
		if err := add("fedTokens", k, &federatedKeyRecord{TenantID: k.TenantID, ConnectionID: k.ConnectionID, Subject: k.Subject, Sealed: v}); err != nil {
			return nil, "", err
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	limit := min(len(out), take)
	size := 0
	for i, r := range out[:limit] {
		if len(r.Data) > store.SealedRecordBatchBytes {
			return nil, "", fmt.Errorf("store: encrypted record exceeds RPC migration limit: %w", store.ErrInvalid)
		}
		if size+len(r.Data) > store.SealedRecordBatchBytes {
			limit = i
			break
		}
		size += len(r.Data)
	}
	next := ""
	if limit < len(out) {
		out = out[:limit]
		next = out[len(out)-1].ID
	}

	return out, next, nil
}
func (s *Store) CompareAndSwapSealedRecord(ctx context.Context, old store.SealedRecord, next []byte) error {
	s.lock()
	defer s.unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	switch old.Kind {
	case "challenges":
		for k, v := range s.challenges {
			if old.ID != "challenges:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.MFAChallenge
			if json.Unmarshal(next, &n) != nil {
				return store.ErrInvalid
			}
			s.challenges[k] = &n
			return nil
		}

	case "directoryProvisionings":
		for k, v := range s.directory.provisionings {
			if old.ID != "directoryProvisionings:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.DirectoryProvisioning
			if json.Unmarshal(next, &n) != nil {
				return store.ErrInvalid
			}
			s.directory.provisionings[k] = &n
			return nil
		}
	case "fedTokens":
		for k, v := range s.fedTokens {
			if old.ID != "fedTokens:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(&federatedKeyRecord{TenantID: k.TenantID, ConnectionID: k.ConnectionID, Subject: k.Subject, Sealed: v})
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n federatedKeyRecord
			if json.Unmarshal(next, &n) != nil {
				return store.ErrInvalid
			}
			s.fedTokens[k] = n.Sealed
			return nil
		}

	case "connectionKeys":
		for k, v := range s.connectionKeys {
			if old.ID != "connectionKeys:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.ConnectionKey
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.connectionKeys[k] = &n
			return nil
		}
	case "guardian":
		for k, v := range s.guardian {
			if old.ID != "guardian:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.GuardianSettings
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.guardian[k] = &n
			return nil
		}
	case "authenticators":
		for k, v := range s.authenticators {
			if old.ID != "authenticators:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.Authenticator
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.authenticators[k] = &n
			return nil
		}
	case "phoneProviders":
		for k, v := range s.phoneProviders {
			if old.ID != "phoneProviders:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.PhoneProvider
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.phoneProviders[k] = &n
			return nil
		}
	case "passwordlessCodes":
		for k, v := range s.passwordlessCodes {
			if old.ID != "passwordlessCodes:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.PasswordlessCode
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.passwordlessCodes[k] = &n
			return nil
		}
	case "eventStreams":
		for k, v := range s.eventStreams {
			if old.ID != "eventStreams:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.EventStream
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.eventStreams[k] = &n
			return nil
		}
	case "logStreams":
		for k, v := range s.logStreams {
			if old.ID != "logStreams:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.LogStream
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.logStreams[k] = &n
			return nil
		}
	case "orgInvitations":
		for k, v := range s.orgInvitations {
			if old.ID != "orgInvitations:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.OrganizationInvitation
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.orgInvitations[k] = &n
			return nil
		}
	case "modules":
		for k, v := range s.modules {
			if old.ID != "modules:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.ActionModule
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.modules[k] = &n
			return nil
		}
	case "moduleVersions":
		for k, v := range s.moduleVersions {
			if old.ID != "moduleVersions:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.ActionModuleVersion
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.moduleVersions[k] = &n
			return nil
		}
	case "actionJobs":
		for k, v := range s.actionJobs {
			if old.ID != "actionJobs:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.ActionJob
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.actionJobs[k] = &n
			return nil
		}
	case "actions":
		for k, v := range s.actions {
			if old.ID != "actions:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.Action
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.actions[k] = &n
			return nil
		}
	case "actionVersions":
		for k, v := range s.actionVersions {
			if old.ID != "actionVersions:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.ActionVersion
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.actionVersions[k] = &n
			return nil
		}
	case "continues":
		for k, v := range s.continues {
			if old.ID != "continues:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.ContinueState
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.continues[k] = &n
			return nil
		}
	case "tlsAssets":
		for k, v := range s.tlsAssets {
			if old.ID != "tlsAssets:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.TLSAsset
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.tlsAssets[k] = &n
			return nil
		}
	case "tenants":
		for k, v := range s.tenants {
			if old.ID != "tenants:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.Tenant
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.tenants[k] = &n
			return nil
		}
	case "clients":
		for k, v := range s.clients {
			if old.ID != "clients:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.Client
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.clients[k] = &n
			return nil
		}
	case "resourceServers":
		for k, v := range s.resourceServers {
			if old.ID != "resourceServers:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.ResourceServer
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.resourceServers[k] = &n
			return nil
		}
	case "signingKeys":
		for k, v := range s.signingKeys {
			if old.ID != "signingKeys:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.SigningKey
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.signingKeys[k] = &n
			return nil
		}
	case "connections":
		for k, v := range s.connections {
			if old.ID != "connections:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.Connection
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.connections[k] = &n
			return nil
		}
	case "transactions":
		for k, v := range s.transactions {
			if old.ID != "transactions:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.AuthTransaction
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.transactions[k] = &n
			return nil
		}
	case "authCodes":
		for k, v := range s.authCodes {
			if old.ID != "authCodes:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.AuthCode
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.authCodes[k] = &n
			return nil
		}
	case "deviceCodes":
		for k, v := range s.deviceCodes {
			if old.ID != "deviceCodes:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.DeviceCode
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.deviceCodes[k] = &n
			return nil
		}
	case "jobs":
		for k, v := range s.jobs {
			if old.ID != "jobs:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.Job
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.jobs[k] = &n
			return nil
		}
	case "emailProviders":
		for k, v := range s.emailProviders {
			if old.ID != "emailProviders:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.EmailProvider
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.emailProviders[k] = &n
			return nil
		}
	case "fedAttempts":
		for k, v := range s.fedAttempts {
			if old.ID != "fedAttempts:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.FederationAttempt
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.fedAttempts[k] = &n
			return nil
		}
	case "adProvisionings":
		for k, v := range s.adProvisionings {
			if old.ID != "adProvisionings:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.ADProvisioning
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.adProvisionings[k] = &n
			return nil
		}
	case "cibaRequests":
		for k, v := range s.cibaRequests {
			if old.ID != "cibaRequests:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.CIBARequest
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.cibaRequests[k] = &n
			return nil
		}
	case "flowVault":
		for k, v := range s.flowVault {
			if old.ID != "flowVault:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.FlowVaultConnection
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.flowVault[k] = &n
			return nil
		}
	case "connectedAccounts":
		for k, v := range s.connectedAccounts {
			if old.ID != "connectedAccounts:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.ConnectedAccount
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.connectedAccounts[k] = &n
			return nil
		}
	case "connectSessions":
		for k, v := range s.connectSessions {
			if old.ID != "connectSessions:"+recordID(k) {
				continue
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if string(b) != string(old.Data) {
				return store.ErrConflict
			}
			var n store.ConnectSession
			if err = json.Unmarshal(next, &n); err != nil {
				return store.ErrInvalid
			}
			s.connectSessions[k] = &n
			return nil
		}
	}
	return store.ErrConflict
}

type federatedKeyRecord struct {
	TenantID, ConnectionID, Subject string
	Sealed                          []byte
}
