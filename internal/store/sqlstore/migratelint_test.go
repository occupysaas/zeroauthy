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
			"INSERT INTO t (a) VALUES ('a; b -- c')",
			"INSERT INTO t (a) VALUES (1) ON CONFLICT DO NOTHING",
			"ALTER TABLE t ADD COLUMN c TEXT -- why",
			"ALTER TABLE \"t\" ADD COLUMN \"c;x\" TEXT DEFAULT 'it''s; fine'",
			"ALTER TABLE `t` ADD COLUMN `unique` TEXT",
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
			// Several statements on one line run together on pgx and SQLite.
			"ALTER TABLE t ADD COLUMN c TEXT; DROP TABLE users",
			"CREATE TABLE y (id INT); DELETE FROM users",
			"INSERT INTO t VALUES (1); UPDATE users SET a = 1",
			"ALTER TABLE t ADD COLUMN c TEXT /* x */; DROP TABLE users",
			// A comment cannot supply the default.
			"ALTER TABLE t ADD COLUMN c INT NOT NULL -- DEFAULT later",
			"ALTER TABLE t ADD COLUMN c INT NOT NULL /* DEFAULT 0 */",
			// Inserts that rewrite existing rows.
			"INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET b = 2",
			"INSERT INTO t (a) VALUES (1) ON DUPLICATE KEY UPDATE b = 2",
			"INSERT OR REPLACE INTO t (a) VALUES (1)",
			"REPLACE INTO t (a) VALUES (1)",
			// Inline constraints older binaries may violate.
			"ALTER TABLE t ADD COLUMN c INT DEFAULT 0 CHECK (c > 0)",
			"ALTER TABLE t ADD COLUMN c INT UNIQUE",
			"ALTER TABLE t ADD COLUMN c INT REFERENCES u (id)",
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

// TestLintIfNotExistsIsNotNew: "CREATE TABLE IF NOT EXISTS" may name an
// existing table, so later statements on it are linted as usual.
func TestLintIfNotExistsIsNotNew(t *testing.T) {
	created := map[string]bool{}
	if err := lintStatement("postgres", "CREATE TABLE IF NOT EXISTS users (id INT)", created); err != nil {
		t.Fatal(err)
	}
	if err := lintStatement("postgres", "ALTER TABLE users DROP COLUMN email", created); err == nil {
		t.Fatal("DROP COLUMN after CREATE TABLE IF NOT EXISTS accepted")
	}
	if err := lintStatement("postgres", "CREATE TABLE fresh (id INT)", created); err != nil || !created["FRESH"] {
		t.Fatalf("plain CREATE TABLE: %v %v", err, created)
	}
}

// TestBackfillsAreMarked: a Go data step runs inside its migration, where
// the SQL lint cannot see it; after v1.0.0-rc.2 it must carry the header.
func TestBackfillsAreMarked(t *testing.T) {
	for _, d := range []dialect{dSQLite, dPostgres, dMySQL} {
		ms, err := (&Store{d: d}).migrations()
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ms {
			if _, ok := backfills[m.version]; ok && m.version > lintFrom && !m.breaksOlder {
				t.Errorf("migration %s/%s has a Go backfill but no %q header", d.name, m.name, breaksOlderHeader)
			}
		}
	}
	for _, v := range []int64{20, 21, 29, 41} {
		if _, ok := backfills[v]; !ok {
			t.Errorf("backfill %d missing", v)
		}
	}
}
