package logsearch

import (
	"bytes"
	"cmp"
	"encoding/json"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/logrules"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

var logSortTypes = func() map[string]string {
	fields := map[string]string{}
	for _, f := range logrules.Inventory().LogFields {
		if f.Type == "string" || f.Type == "boolean" {
			fields[f.Name] = f.Type
		}
	}
	return fields
}()

// Sortable limits ordering to public scalar log fields. Objects have no
// documented scalar ordering and cannot be used as a field expression.
func Sortable(field string) bool { return field == "" || logSortTypes[field] != "" }

// SortKey returns the normalized scalar value used for body-field sorting.
func SortKey(e store.LogEvent, field string) string {
	switch field {
	case "type":
		return e.Type
	case "log_id", "_id":
		return e.ID
	case "user_id":
		return e.UserID
	case "client_id":
		return e.ClientID
	case "connection_id":
		return e.ConnectionID
	case "organization_id":
		return e.OrganizationID
	case "ip":
		return e.IP
	}
	var body map[string]any
	d := json.NewDecoder(bytes.NewReader(e.Body))
	d.UseNumber()
	_ = d.Decode(&body)
	switch v := body[field].(type) {
	case string:
		if logSortTypes[field] == "string" {
			return v
		}
	case bool:
		if logSortTypes[field] != "boolean" {
			return ""
		}
		if v {
			return "true"
		}
		return "false"
	}
	return ""
}

// CompareLogs returns the field order, with sequence as a stable tie breaker.
func CompareLogs(a, b store.LogEvent, field string) int {
	n := 0
	if field == "" || field == "date" {
		n = a.Date.Compare(b.Date)
	} else {
		n = strings.Compare(SortKey(a, field), SortKey(b, field))
	}
	return cmp.Or(n, cmp.Compare(a.Seq, b.Seq))
}

// SortSQL uses physical columns or the existing ASCII-hex search projection.
// An empty expression requests the streaming Go fallback for unprojected fields;
// arbitrary raw log JSON must never be parsed by the database's JSON engine.
func SortSQL(field, dialect string) (string, error) {
	if !Sortable(field) {
		return "", store.ErrInvalid
	}
	if field == "" || field == "date" {
		return "date", nil
	}
	column := map[string]string{"log_id": "log_id", "_id": "log_id", "type": "type", "user_id": "user_id", "client_id": "client_id", "connection_id": "connection_id", "organization_id": "organization_id", "ip": "ip"}[field]
	if column == "" {
		projected := false
		for _, f := range logrules.Fields() {
			if f.Name == field && f.Storage == "json-string" {
				projected = true
				break
			}
		}
		if !projected {
			return "", nil
		}
		switch dialect {
		case "postgres":
			column = `COALESCE(searchable_body::jsonb ->> '` + field + `','')`
		case "mysql":
			column = `COALESCE(json_unquote(json_extract(searchable_body,'$.` + field + `')),'')`
		default:
			column = `COALESCE(json_extract(searchable_body,'$.` + field + `'),'')`
		}
	}
	switch dialect {
	case "postgres":
		return "(" + column + `) COLLATE "C"`, nil
	case "mysql":
		return "CAST((" + column + ") AS BINARY)", nil
	default:
		return "(" + column + ") COLLATE BINARY", nil
	}
}
