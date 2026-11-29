package store

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ClientQuery is a bounded, case-sensitive Lucene subset: field:value,
// quoted strings, suffix wildcards, AND and OR (AND binds first).
// Only name, client_id, app_type and is_first_party are supported.
type ClientQuery struct {
	Op, Field, Value string
	Left, Right      *ClientQuery
}

var clientTerm = regexp.MustCompile(`^(name|client_id|app_type|is_first_party):("(?:[^"\\]|\\["\\])*"|[^\s:"\\*?()\[\]{}~!^+\-&|/]+\*?)`)

func ParseClientQuery(s string) (*ClientQuery, error) {
	if len(s) > 1000 || !utf8.ValidString(s) || strings.ContainsAny(s, "\x00\r\n") {
		return nil, ErrInvalid
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var or, and *ClientQuery
	for count := 0; ; count++ {
		if count >= 16 {
			return nil, ErrInvalid
		}
		m := clientTerm.FindStringSubmatch(s)
		if m == nil {
			return nil, ErrInvalid
		}
		v := m[2]
		op := "eq"
		if strings.HasPrefix(v, `"`) {
			var err error
			v, err = strconv.Unquote(v)
			if err != nil {
				return nil, ErrInvalid
			}
		} else if strings.HasSuffix(v, "*") {
			v = strings.TrimSuffix(v, "*")
			op = "sw"
		}
		if v == "" || m[1] == "is_first_party" && (op != "eq" || v != "true" && v != "false") {
			return nil, ErrInvalid
		}
		leaf := &ClientQuery{Op: op, Field: m[1], Value: v}
		if and == nil {
			and = leaf
		} else {
			and = &ClientQuery{Op: "and", Left: and, Right: leaf}
		}
		s = s[len(m[0]):]
		if s == "" {
			break
		}
		if s[0] != ' ' && s[0] != '\t' {
			return nil, ErrInvalid
		}
		s = strings.TrimLeft(s, " \t")
		if strings.HasPrefix(s, "AND ") || strings.HasPrefix(s, "AND\t") {
			s = strings.TrimLeft(s[3:], " \t")
			continue
		}
		if strings.HasPrefix(s, "OR ") || strings.HasPrefix(s, "OR\t") {
			if or == nil {
				or = and
			} else {
				or = &ClientQuery{Op: "or", Left: or, Right: and}
			}
			and = nil
			s = strings.TrimLeft(s[2:], " \t")
			continue
		}
		return nil, ErrInvalid
	}
	if or != nil {
		return &ClientQuery{Op: "or", Left: or, Right: and}, nil
	}
	return and, nil
}

func (q *ClientQuery) Matches(c *Client) bool {
	if q == nil {
		return true
	}
	switch q.Op {
	case "and":
		return q.Left.Matches(c) && q.Right.Matches(c)
	case "or":
		return q.Left.Matches(c) || q.Right.Matches(c)
	}
	var v string
	switch q.Field {
	case "name":
		v = c.Name
	case "client_id":
		v = c.ClientID
	case "app_type":
		v = string(c.AppType)
	case "is_first_party":
		v = strconv.FormatBool(c.IsFirstParty)
	default:
		return false
	}
	if q.Op == "sw" {
		return strings.HasPrefix(v, q.Value)
	}
	return q.Op == "eq" && v == q.Value
}
