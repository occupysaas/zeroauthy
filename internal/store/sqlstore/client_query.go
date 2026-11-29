package sqlstore

import (
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// clientQuerySQL binds values and takes column names only from the parser's
// closed field set. Binary collations keep all drivers' matching identical.
func clientQuerySQL(q *store.ClientQuery, dialect string) (string, []any) {
	if q == nil {
		return "1=1", nil
	}
	if q.Op == "and" || q.Op == "or" {
		l, la := clientQuerySQL(q.Left, dialect)
		r, ra := clientQuerySQL(q.Right, dialect)
		return "(" + l + " " + strings.ToUpper(q.Op) + " " + r + ")", append(la, ra...)
	}
	col := map[string]string{"name": "name", "client_id": "client_id", "app_type": "app_type", "is_first_party": "is_first_party"}[q.Field]
	if q.Field == "is_first_party" {
		return col + " = ?", []any{q.Value == "true"}
	}
	switch dialect {
	case "postgres":
		col += ` COLLATE "C"`
	case "mysql":
		col = "CAST(" + col + " AS BINARY)"
	default:
		col += " COLLATE BINARY"
	}
	if q.Op == "eq" {
		return col + " = ?", []any{q.Value}
	}
	pattern := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(q.Value) + "%"
	if dialect == "sqlite" {
		return "(" + col + " LIKE ? ESCAPE '!' AND substr(" + col + ",1,length(?)) = ?)", []any{pattern, q.Value, q.Value}
	}
	return col + " LIKE ? ESCAPE '!'", []any{pattern}
}
