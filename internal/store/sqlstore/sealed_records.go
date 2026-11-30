package sqlstore

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"strconv"
	"strings"
)

var sealedRecordTables = []struct{ name, order string }{
	{"action_continues", "tenant_id,state_hash"},
	{"action_jobs", "tenant_id,id"},
	{"action_module_versions", "tenant_id,id"},
	{"action_modules", "tenant_id,id"},
	{"action_versions", "tenant_id,id"},
	{"actions", "tenant_id,id"},
	{"ad_provisionings", "tenant_id,connection_id"},
	{"auth_codes", "tenant_id,code_hash"},
	{"auth_transactions", "tenant_id,id"},
	{"ciba_requests", "tenant_id,id_hash"},
	{"clients", "tenant_id,client_id"},
	{"connect_sessions", "tenant_id,session_hash"},
	{"connected_accounts", "tenant_id,id"},
	{"connection_keys", "tenant_id,connection_id,kid"},
	{"connections", "tenant_id,id"},
	{"device_codes", "tenant_id,device_code_hash"},
	{"directory_provisionings", "tenant_id,connection_id"},
	{"email_providers", "tenant_id"},
	{"event_streams", "tenant_id,id"},
	{"federated_tokens", "tenant_id,connection_id,subject"},
	{"federation_attempts", "tenant_id,state_hash"},
	{"flow_vault_connections", "tenant_id,id"},
	{"jobs", "tenant_id,id"},
	{"log_streams", "tenant_id,id"},
	{"mfa_authenticators", "tenant_id,id"},
	{"mfa_guardian", "tenant_id"},
	{"mfa_challenges", "tenant_id,id"},
	{"organization_invitations", "tenant_id,id"},
	{"passwordless_codes", "tenant_id,connection_id,identifier,kind"},
	{"phone_providers", "tenant_id,id"},
	{"resource_servers", "tenant_id,id"},
	{"signing_keys", "tenant_id,kid"},
	{"tenants", "id"},
	{"tls_assets", "asset_key"},
}

// Rows are read in bounded batches and CAS writes include every original
// column, so concurrent user writes are preserved rather than overwritten.
func (s *Store) ListSealedRecords(ctx context.Context, tid, from string, take int) ([]store.SealedRecord, string, error) {
	if take < 1 || take > 100 {
		take = 100
	}
	tableIndex, offset := 0, 0
	if from != "" {
		parts := strings.Split(from, ":")
		if len(parts) != 2 {
			return nil, "", store.ErrInvalid
		}
		var err error
		tableIndex, err = strconv.Atoi(parts[0])
		if err != nil {
			return nil, "", store.ErrInvalid
		}
		offset, err = strconv.Atoi(parts[1])
		if err != nil || offset < 0 || tableIndex < 0 || tableIndex >= len(sealedRecordTables) {
			return nil, "", store.ErrInvalid
		}
	}
	for tableIndex < len(sealedRecordTables) {
		table := sealedRecordTables[tableIndex]
		if !store.SealedRecordKind(table.name) {
			tableIndex++
			offset = 0
			continue
		}
		systemOwner := ""
		if table.name == "tls_assets" {
			_ = s.queryRow(ctx, `SELECT id FROM tenants WHERE name=?`, "system").Scan(&systemOwner)
		}
		rows, err := s.query(ctx, "SELECT * FROM "+table.name+" ORDER BY "+table.order+" LIMIT ? OFFSET ?", take, offset)
		if err != nil {
			return nil, "", err
		}
		cols, err := rows.Columns()
		if err != nil {
			rows.Close()
			return nil, "", err
		}
		out := []store.SealedRecord{}
		count := 0
		batchBytes := 0
		byteLimit := false
		for rows.Next() {
			count++
			values := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range values {
				ptrs[i] = &values[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				rows.Close()
				return nil, "", err
			}
			obj := map[string]any{}
			tenant := ""
			for i, col := range cols {
				v := values[i]
				if b, ok := v.([]byte); ok {
					v = map[string]any{"$bytes": base64.StdEncoding.EncodeToString(b)}
				}
				obj[col] = v
				if col == "tenant_id" {
					if b, ok := values[i].([]byte); ok {
						tenant = string(b)
					} else {
						tenant = fmt.Sprint(values[i])
					}
				}
			}
			if table.name == "tenants" {
				tenant = recordColumnText(obj["id"])
			}
			if table.name == "tls_assets" && tenant == "" {
				if systemOwner == "" {
					rows.Close()
					return nil, "", store.ErrNotFound
				}
				tenant = systemOwner
			}
			if tid != "" && tenant != tid {
				continue
			}
			data, err := json.Marshal(obj)
			if err != nil {
				rows.Close()
				return nil, "", err
			}
			if len(data) > store.SealedRecordBatchBytes {
				rows.Close()
				return nil, "", fmt.Errorf("store: encrypted record exceeds RPC migration limit: %w", store.ErrInvalid)
			}
			if batchBytes+len(data) > store.SealedRecordBatchBytes {
				count--
				byteLimit = true
				break
			}
			batchBytes += len(data)
			out = append(out, store.SealedRecord{Kind: table.name, TenantID: tenant, Data: data})
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, "", err
		}
		if count == take || byteLimit {
			return out, fmt.Sprintf("%d:%d", tableIndex, offset+count), nil
		}
		tableIndex++
		offset = 0
		if len(out) > 0 {
			next := ""
			if tableIndex < len(sealedRecordTables) {
				next = fmt.Sprintf("%d:0", tableIndex)
			}
			return out, next, nil
		}
	}
	return nil, "", nil
}
func (s *Store) CompareAndSwapSealedRecord(ctx context.Context, old store.SealedRecord, data []byte) error {
	valid := false
	for _, t := range sealedRecordTables {
		if t.name == old.Kind {
			valid = true
			break
		}
	}
	if !valid {
		return store.ErrInvalid
	}
	var before, after map[string]json.RawMessage
	if json.Unmarshal(old.Data, &before) != nil || json.Unmarshal(data, &after) != nil || len(before) != len(after) {
		return store.ErrInvalid
	}
	// Columns must be identical to the trusted read representation; quote names
	// from that representation only after matching live database column names.
	rows, err := s.query(ctx, "SELECT * FROM "+old.Kind+" WHERE 1=0")
	if err != nil {
		return err
	}
	cols, err := rows.Columns()
	rows.Close()
	if err != nil {
		return err
	}
	var sets, wheres []string
	var args, whereArgs []any
	for _, col := range cols {
		a, ok := after[col]
		b, exists := before[col]
		if !ok || !exists {
			return store.ErrInvalid
		}
		var av, bv any
		d := json.NewDecoder(strings.NewReader(string(a)))
		d.UseNumber()
		if err = d.Decode(&av); err != nil {
			return err
		}
		d = json.NewDecoder(strings.NewReader(string(b)))
		d.UseNumber()
		if err = d.Decode(&bv); err != nil {
			return err
		}
		if m, ok := av.(map[string]any); ok {
			b, e := base64.StdEncoding.DecodeString(fmt.Sprint(m["$bytes"]))
			if e != nil {
				return store.ErrInvalid
			}
			av = b
		}
		if m, ok := bv.(map[string]any); ok {
			b, e := base64.StdEncoding.DecodeString(fmt.Sprint(m["$bytes"]))
			if e != nil {
				return store.ErrInvalid
			}
			bv = b
		}
		if n, ok := av.(json.Number); ok {
			av = string(n)
		}
		if n, ok := bv.(json.Number); ok {
			bv = string(n)
		}
		if string(a) != string(b) {
			sets = append(sets, col+"=?")
			args = append(args, av)
		}
		if bv == nil {
			wheres = append(wheres, col+" IS NULL")
		} else {
			wheres = append(wheres, col+"=?")
			whereArgs = append(whereArgs, bv)
		}
	}
	if len(sets) == 0 {
		return nil
	}
	args = append(args, whereArgs...)
	res, err := s.exec(ctx, "UPDATE "+old.Kind+" SET "+strings.Join(sets, ",")+" WHERE "+strings.Join(wheres, " AND "), args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return store.ErrConflict
	}
	return nil
}

func recordColumnText(v any) string {
	if m, ok := v.(map[string]any); ok {
		b, _ := base64.StdEncoding.DecodeString(fmt.Sprint(m["$bytes"]))
		return string(b)
	}
	return fmt.Sprint(v)
}
