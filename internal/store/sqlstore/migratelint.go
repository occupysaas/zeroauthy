package sqlstore

import (
	"fmt"
	"strings"
)

// lintFrom is the last migration of v1.0.0-rc.2. Newer migrations must keep
// the previous release working (rolling upgrades) unless they carry the
// breaks-older header.
const lintFrom = 63

// lintStatement reports a statement an older binary might not survive:
// anything but creating tables and indexes, adding nullable or defaulted
// columns, and inserting rows. created holds the tables created earlier in
// the same migration (upper case), where anything goes; it is updated.
// Unknown statements are refused.
func lintStatement(dialect, stmt string, created map[string]bool) error {
	_ = dialect // the rules are the same today; kept for dialect-specific DDL
	refuse := func(why string) error { return fmt.Errorf("%q %s", stmt, why) }
	clean, several := scrub(stmt)
	if several {
		return refuse("holds more than one statement; put each on its own line ending in ;")
	}
	words := strings.Fields(strings.ToUpper(clean))
	at := func(i int) string {
		if i < len(words) {
			return words[i]
		}
		return ""
	}
	skipIfNotExists := func(i int) int {
		if at(i) == "IF" && at(i+1) == "NOT" && at(i+2) == "EXISTS" {
			return i + 3
		}
		return i
	}
	table := func(w string) string {
		w, _, _ = strings.Cut(w, "(")
		return strings.Trim(w, "`\"")
	}
	switch {
	case at(0) == "INSERT":
		joined := " " + strings.Join(words, " ") + " "
		if at(1) == "OR" || strings.Contains(joined, " ON DUPLICATE KEY ") || (strings.Contains(joined, " ON CONFLICT ") && strings.Contains(joined, " DO UPDATE ")) {
			return refuse("may rewrite existing rows")
		}
		return nil
	case at(0) == "CREATE" && at(1) == "TABLE":
		// IF NOT EXISTS may name an existing table: not new for the rules.
		if i := skipIfNotExists(2); i == 2 {
			created[table(at(i))] = true
		}
		return nil
	case at(0) == "CREATE" && at(1) == "INDEX":
		return nil
	case at(0) == "CREATE" && at(1) == "UNIQUE" && at(2) == "INDEX":
		i := skipIfNotExists(3) + 1 // the index name
		if at(i) != "ON" || !created[table(at(i+1))] {
			return refuse("adds a unique index to an existing table, which older binaries may violate")
		}
		return nil
	case at(0) == "ALTER" && at(1) == "TABLE":
		name := table(at(2))
		if created[name] {
			return nil
		}
		rest := strings.TrimSpace(clean[indexAfterWords(clean, 3):])
		for _, clause := range splitTopLevel(rest) {
			if err := lintAddClause(strings.Fields(strings.ToUpper(clause))); err != "" {
				return refuse(err)
			}
		}
		return nil
	}
	return refuse("is not additive")
}

// lintAddClause checks one ALTER TABLE clause; "" means additive.
func lintAddClause(w []string) string {
	if len(w) == 0 || w[0] != "ADD" {
		return "changes or removes existing schema"
	}
	switch {
	case len(w) > 1 && (w[1] == "INDEX" || w[1] == "KEY"):
		return ""
	case len(w) > 1 && (w[1] == "UNIQUE" || w[1] == "CONSTRAINT" || w[1] == "PRIMARY" || w[1] == "FOREIGN" || w[1] == "CHECK"):
		return "adds a constraint older binaries may violate"
	}
	for _, word := range w[1:] {
		for _, k := range []string{"CHECK", "UNIQUE", "REFERENCES", "PRIMARY"} {
			if word == k || strings.HasPrefix(word, k+"(") {
				return "adds a constraint older binaries may violate"
			}
		}
	}
	joined := " " + strings.Join(w, " ") + " "
	if strings.Contains(joined, " NOT NULL ") && !strings.Contains(joined, " DEFAULT ") {
		return "adds a NOT NULL column without a default, which older binaries cannot insert"
	}
	return ""
}

// indexAfterWords is the byte offset in s just after its first n words.
func indexAfterWords(s string, n int) int {
	i := 0
	for ; n > 0; n-- {
		for i < len(s) && isSpace(s[i]) {
			i++
		}
		for i < len(s) && !isSpace(s[i]) {
			i++
		}
	}
	return i
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// splitTopLevel splits on commas outside parentheses and quotes.
func splitTopLevel(s string) []string {
	var out []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ',' && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// scrub returns stmt without comments and with the contents of string
// literals removed, so keywords are matched only in SQL, and reports
// whether a ; outside quotes and comments separates a further statement.
func scrub(stmt string) (string, bool) {
	var b strings.Builder
	several, ended := false, false
	for i := 0; i < len(stmt); i++ {
		c := stmt[i]
		switch {
		case c == '-' && i+1 < len(stmt) && stmt[i+1] == '-':
			for i < len(stmt) && stmt[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
			continue
		case c == '/' && i+1 < len(stmt) && stmt[i+1] == '*':
			end := strings.Index(stmt[i+2:], "*/")
			if end < 0 {
				i = len(stmt)
			} else {
				i += end + 3
			}
			b.WriteByte(' ')
			i-- // the loop's i++
			continue
		case c == '\'':
			// A string literal: keep the quotes, drop the contents ('' escapes).
			b.WriteString("''")
			for i++; i < len(stmt); i++ {
				if stmt[i] == '\'' {
					if i+1 < len(stmt) && stmt[i+1] == '\'' {
						i++
						continue
					}
					break
				}
			}
			continue
		case c == '"' || c == '`':
			// A quoted identifier: keep it as written.
			j := strings.IndexByte(stmt[i+1:], c)
			if j < 0 { // unterminated: keep the rest
				b.WriteString(stmt[i:])
				i = len(stmt)
				continue
			}
			b.WriteString(stmt[i : i+j+2])
			i += j + 1
			continue
		case c == ';':
			ended = true
			b.WriteByte(' ')
			continue
		}
		if ended && !isSpace(c) {
			several = true
		}
		b.WriteByte(c)
	}
	return b.String(), several
}
