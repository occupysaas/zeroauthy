package sqlstore

import (
	"strings"
	"testing"
)

func TestLintStatement(t *testing.T) {
	created := map[string]bool{"NEWTABLE": true}
	for _, d := range []string{"sqlite", "postgres", "mysql"} {
		for _, stmt := range []string{
			"CREATE TABLE x (\n id INT PRIMARY KEY\n)",
			"CREATE TABLE IF NOT EXISTS x (id INT)",
			"CREATE INDEX i ON t (a)",
			"CREATE INDEX IF NOT EXISTS i ON t (a, b)",
			"CREATE UNIQUE INDEX u ON newtable (a)",
			"ALTER TABLE t ADD COLUMN c TEXT",
			"ALTER TABLE t ADD COLUMN c INTEGER NOT NULL DEFAULT 0",
			"ALTER TABLE t ADD c VARCHAR(10) NULL",
			"ALTER TABLE t ADD COLUMN a TEXT, ADD COLUMN b INT NOT NULL DEFAULT 1",
			"ALTER TABLE t ADD INDEX i (a)",
			"INSERT INTO t (a) VALUES ('x')",
		} {
			if err := lintStatement(d, stmt, created); err != nil {
				t.Errorf("%s: %q rejected: %v", d, stmt, err)
			}
		}
		for _, stmt := range []string{
			"DROP TABLE t",
			"DROP INDEX i",
			"ALTER TABLE t DROP COLUMN c",
			"ALTER TABLE t RENAME TO u",
			"ALTER TABLE t RENAME COLUMN a TO b",
			"ALTER TABLE t ALTER COLUMN c TYPE TEXT",
			"ALTER TABLE t MODIFY c TEXT",
			"ALTER TABLE t ADD COLUMN c TEXT NOT NULL",
			"ALTER TABLE t ADD COLUMN a TEXT, DROP COLUMN b",
			"ALTER TABLE t ADD UNIQUE (a)",
			"ALTER TABLE t ADD CONSTRAINT c CHECK (a > 0)",
			"UPDATE t SET a = 1",
			"DELETE FROM t",
			"CREATE UNIQUE INDEX u ON existing (a)",
			"TRUNCATE t",
		} {
			err := lintStatement(d, stmt, created)
			if err == nil {
				t.Errorf("%s: %q accepted", d, stmt)
			} else if !strings.Contains(err.Error(), stmt) {
				t.Errorf("%s: error %q does not name the statement", d, err)
			}
		}
	}
}

// TestMigrationsAreCompatible: every migration after v1.0.0-rc.2 either keeps
// the previous release working or says it does not (rolling upgrades).
func TestMigrationsAreCompatible(t *testing.T) {
	for _, d := range []dialect{dSQLite, dPostgres, dMySQL} {
		ms, err := (&Store{d: d}).migrations()
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ms {
			if m.version <= lintFrom || m.breaksOlder {
				continue
			}
			created := map[string]bool{}
			for _, stmt := range m.statements {
				if err := lintStatement(d.name, stmt, created); err != nil {
					t.Errorf("migration %s/%s: %v; split the change across releases (CONTRIBUTING.md#database-migrations) or mark the file with %q", d.name, m.name, err, breaksOlderHeader+" <reason>")
				}
			}
		}
	}
}
