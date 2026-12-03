package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/logsearch"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/usersearch"
)

// postgresDSN returns a fresh PostgreSQL database for one test, or skips.
func postgresDSN(t *testing.T) string {
	t.Helper()
	admin := os.Getenv(envPostgres)
	if admin == "" {
		t.Skip(envPostgres + " is not set")
	}
	return freshServerDSN(t, "postgres", admin)
}

func rawPostgres(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// validIndexes lists the valid indexes of the current database.
func validIndexes(t *testing.T, db *sql.DB) map[string]bool {
	t.Helper()
	rows, err := db.Query(`SELECT c.relname FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = current_schema() AND i.indisvalid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		out[name] = true
	}
	return out
}

func trigramInstalled(t *testing.T, db *sql.DB) bool {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pg_extension WHERE extname = 'pg_trgm'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

func TestSearchIndexesBuilt(t *testing.T) {
	dsn := postgresDSN(t)
	mustOpen(t, dsn)
	db := rawPostgres(t, dsn)
	have := validIndexes(t, db)
	for _, ix := range searchIndexes {
		if !have[ix.name] {
			t.Errorf("index %s missing or invalid", ix.name)
		}
	}
	if !trigramInstalled(t, db) {
		t.Fatal("pg_trgm is available in the test image and the test role may create it")
	}
	for _, ix := range trigramIndexes {
		if !have[ix.name] {
			t.Errorf("trigram index %s missing or invalid", ix.name)
		}
	}
}

func TestSearchIndexesRebuildInvalid(t *testing.T) {
	dsn := postgresDSN(t)
	mustOpen(t, dsn)
	db := rawPostgres(t, dsn)
	// An interrupted CREATE INDEX CONCURRENTLY leaves an invalid index that
	// IF NOT EXISTS would keep forever.
	if _, err := db.Exec(`UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'users_search_email'::regclass`); err != nil {
		t.Fatal(err)
	}
	if validIndexes(t, db)["users_search_email"] {
		t.Fatal("setup: index still valid")
	}
	mustOpen(t, dsn)
	if !validIndexes(t, db)["users_search_email"] {
		t.Fatal("invalid index was not rebuilt on the next start")
	}
}

func TestSearchIndexesWithoutTrigramPrivilege(t *testing.T) {
	admin := os.Getenv(envPostgres)
	if admin == "" {
		t.Skip(envPostgres + " is not set")
	}
	adminDB := rawPostgres(t, admin)
	role := "za_noext_" + strings.ToLower(secrets.RandomString(8))
	password := secrets.RandomString(24)
	if _, err := adminDB.Exec(fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD '%s'`, role, password)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = adminDB.Exec(`DROP ROLE IF EXISTS ` + role) })
	dsn := freshServerDSN(t, "postgres", admin) // dropped before the role
	owner := rawPostgres(t, dsn)
	// The role may create tables and indexes in the schema but not
	// extensions: trusted extensions need CREATE on the database.
	for _, q := range []string{`GRANT USAGE, CREATE ON SCHEMA public TO ` + role} {
		if _, err := owner.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, password)
	s := mustOpen(t, u.String())
	have := validIndexes(t, owner)
	for _, ix := range searchIndexes {
		if !have[ix.name] {
			t.Errorf("index %s missing without pg_trgm", ix.name)
		}
	}
	if trigramInstalled(t, owner) {
		t.Fatal("setup: pg_trgm got installed")
	}
	for _, ix := range trigramIndexes {
		if have[ix.name] {
			t.Errorf("trigram index %s built without pg_trgm", ix.name)
		}
	}
	// Contains searches still work, just without an index.
	ctx := context.Background()
	if err := s.Users().Create(ctx, &store.User{TenantID: "ten_x", UserID: "auth0|1", Email: "garcia@example.test", Name: "Ana Garcia",
		Identities: []store.Identity{{Connection: "db", Provider: "auth0", UserID: "1"}}, CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	q, err := usersearch.Parse(`name:*arci*`)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := s.Users().List(ctx, "ten_x", q, store.UserSort{}, store.Page{Limit: 10})
	if err != nil || len(got) != 1 {
		t.Fatalf("contains search without pg_trgm = %d users, %v", len(got), err)
	}
}

// explainUserSearch returns the plan of the page query List would run for
// q, with sequential scans disabled so any usable index is chosen.
func explainUserSearch(t *testing.T, s *Store, db *sql.DB, q string) string {
	t.Helper()
	var tree *store.UserQuery
	if q != "" {
		var err error
		if tree, err = usersearch.Parse(q); err != nil {
			t.Fatal(err)
		}
	}
	b := &queryBuilder{d: s.d}
	where := "users.tenant_id = " + b.arg("ten_x")
	if tree != nil {
		cond, err := b.build(tree)
		if err != nil {
			t.Fatal(err)
		}
		where += " AND " + cond
	}
	sqlText := s.d.rebind(`EXPLAIN SELECT user_id FROM users WHERE ` + where + b.orderBy(store.UserSort{}) + ` LIMIT 50`)
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SET enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	rows, err := conn.QueryContext(ctx, sqlText, b.args...)
	if err != nil {
		t.Fatalf("%s: %v", sqlText, err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, line)
	}
	return strings.Join(plan, "\n")
}

func TestSearchQueriesUseIndexes(t *testing.T) {
	dsn := postgresDSN(t)
	s := mustOpen(t, dsn)
	db := rawPostgres(t, dsn)
	// Enough users that a selective predicate's own index beats walking
	// the default-order index.
	if _, err := db.Exec(`INSERT INTO users (tenant_id,user_id,email,email_verified,username,name,nickname,picture,given_name,family_name,
		user_metadata,blocked,identities,last_login,logins_count,created_at,updated_at,app_metadata)
		SELECT 'ten_x', 'auth0|' || g, 'user' || g || '@d' || g || '.test', false, 'user' || g, 'Ana' || g || 'Garcia', 'nick' || g, '', '', '', '{}', false,
		'[{"Connection":"Conn' || (g % 50) || '","Provider":"auth0","UserID":"' || g || '"}]', 1700000000000000 + g, 0, 0, 0, 'null'
		FROM generate_series(1, 20000) g`); err != nil {
		t.Fatal(err)
	}
	// Contains searches pay off for rare substrings; the generated emails
	// share most trigrams, so one unusual address carries that case.
	if _, err := db.Exec(`INSERT INTO users (tenant_id,user_id,email,email_verified,username,name,nickname,picture,given_name,family_name,
		user_metadata,blocked,identities,last_login,logins_count,created_at,updated_at,app_metadata)
		VALUES ('ten_x','auth0|rare','zqxjvk@wyvpm.example',false,'','','','','','','{}',false,'[{"Connection":"RareConn","Provider":"samlp","UserID":"r"}]',NULL,0,0,0,'null')`); err != nil {
		t.Fatal(err)
	}
	// VACUUM fills in GIN statistics (autovacuum does this in production);
	// a fresh GIN index is otherwise costed pessimistically.
	if _, err := db.Exec(`VACUUM ANALYZE users`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ q, index string }{
		{"", "users_default_order"},
		{`email:"user42@d42.test"`, "users_search_email"},
		{`email:user42*`, "users_search_email"},
		{`username:"user42"`, "users_search_username"},
		{`name:*42garc*`, "users_trgm_name"},
		{`email:*qxjvk@wyv*`, "users_trgm_email"},
		{`user42`, "users_search_name"}, // bare term: name fields OR email prefix/suffix
		{`identities.connection:"rareconn"`, "users_identities"},
		{`identities.user_id:"42"`, "users_identities"},
	} {
		if plan := explainUserSearch(t, s, db, c.q); !strings.Contains(plan, c.index) {
			t.Errorf("q=%q does not use %s:\n%s", c.q, c.index, plan)
		}
	}
}

func TestIdentitySearchPrefilterKeepsResults(t *testing.T) {
	dsn := postgresDSN(t)
	s := mustOpen(t, dsn)
	db := rawPostgres(t, dsn)
	ctx := context.Background()
	now := time.Now()
	for _, u := range []struct {
		id   string
		idts []store.Identity
	}{
		{"auth0|g", []store.Identity{{Connection: "Google-OAuth2", Provider: "google-oauth2", UserID: "MiXeD|123"}}},
		{"auth0|amp", []store.Identity{{Connection: "a<b&c", Provider: "oauth2", UserID: "x"}}},
		{"auth0|uni", []store.Identity{{Connection: "Ünïcode-Conn", Provider: "samlp", UserID: "Ünï"}}},
		{"auth0|two", []store.Identity{{Connection: "db", Provider: "auth0", UserID: "1"}, {Connection: "GitHub", Provider: "github", UserID: "2"}}},
	} {
		// Inserted directly: Create requires the connections to exist.
		ids, err := json.Marshal(u.idts)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO users (tenant_id,user_id,email,email_verified,username,name,nickname,picture,given_name,family_name,
			user_metadata,blocked,identities,last_login,logins_count,created_at,updated_at,app_metadata)
			VALUES ('ten_x',$1,'',false,'','','','','','','{}',false,$2,NULL,0,$3,$3,'null')`, u.id, string(ids), now.UnixMicro()); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		q    string
		want []string
	}{
		{`identities.connection:"google-oauth2"`, []string{"auth0|g"}},
		{`identities.connection:"GOOGLE-OAUTH2"`, []string{"auth0|g"}},
		{`identities.connection:"A<B&C"`, []string{"auth0|amp"}},
		{`identities.connection:"ünïcode-conn"`, []string{"auth0|uni"}},
		{`identities.user_id:"mixed|123"`, []string{"auth0|g"}},
		{`identities.user_id:"ünï"`, []string{"auth0|uni"}},
		{`identities.provider:"GITHUB"`, []string{"auth0|two"}},
		{`identities.connection:"github" AND identities.connection:"db"`, []string{"auth0|two"}},
		{`NOT identities.connection:"github"`, []string{"auth0|amp", "auth0|g", "auth0|uni"}},
		{`identities.connection:"missing"`, nil},
	} {
		q, err := usersearch.Parse(c.q)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := s.Users().List(ctx, "ten_x", q, store.UserSort{Field: "user_id"}, store.Page{Limit: 10})
		if err != nil {
			t.Fatalf("%s: %v", c.q, err)
		}
		var ids []string
		for _, u := range got {
			ids = append(ids, u.UserID)
		}
		if strings.Join(ids, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s = %v, want %v", c.q, ids, c.want)
		}
	}
}

func TestListSkipTotal(t *testing.T) {
	for name, fresh := range dialectsUnderTest(t) {
		t.Run(name, func(t *testing.T) {
			s := fresh(t)
			ctx := context.Background()
			now := time.Now()
			if err := s.Connections().Create(ctx, &store.Connection{TenantID: "ten_x", ID: "con_db", Name: "db", Strategy: store.StrategyDatabase, CreatedAt: now}); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"auth0|1", "auth0|2"} {
				if err := s.Users().Create(ctx, &store.User{TenantID: "ten_x", UserID: id, Email: id[6:] + "@example.test",
					Identities: []store.Identity{{Connection: "db", Provider: "auth0", UserID: id[6:]}}, CreatedAt: now, UpdatedAt: now}); err != nil {
					t.Fatal(err)
				}
			}
			got, total, err := s.Users().List(ctx, "ten_x", nil, store.UserSort{}, store.Page{Limit: 1, SkipTotal: true})
			if err != nil || len(got) != 1 || total != 0 {
				t.Fatalf("SkipTotal: %d users, total %d, %v", len(got), total, err)
			}
			if _, total, err = s.Users().List(ctx, "ten_x", nil, store.UserSort{}, store.Page{Limit: 1}); err != nil || total != 2 {
				t.Fatalf("with total: %d, %v", total, err)
			}
		})
	}
}

// explainPlain returns the plan of sqlText with sequential scans disabled.
func explainPlain(t *testing.T, db *sql.DB, sqlText string, args ...any) string {
	t.Helper()
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SET enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	rows, err := conn.QueryContext(ctx, `EXPLAIN `+sqlText, args...)
	if err != nil {
		t.Fatalf("%s: %v", sqlText, err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, line)
	}
	return strings.Join(plan, "\n")
}

func TestLogSearchUsesIndexes(t *testing.T) {
	dsn := postgresDSN(t)
	s := mustOpen(t, dsn)
	db := rawPostgres(t, dsn)
	if _, err := db.Exec(`INSERT INTO tenant_logs (tenant_id,date,committed_at,type,user_id,client_id,connection_id,organization_id,ip,body,searchable_body)
		SELECT 'ten_x', '2026-01-01T00:00:00.000Z', 0, 's', '', '', '', '', '', '{}',
		json_build_object('user_name', encode(convert_to('user' || g, 'UTF8'), 'hex'), 'client_name', encode(convert_to('app' || g, 'UTF8'), 'hex'))::text
		FROM generate_series(1, 20000) g`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`VACUUM ANALYZE tenant_logs`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ q, index string }{
		{`user_name:"user42"`, "tenant_logs_user_name"},
		{`user_name:user42*`, "tenant_logs_user_name"},
		{`client_name:"app42"`, "tenant_logs_client_name"},
		{`client_name:app42*`, "tenant_logs_client_name"},
	} {
		q, err := logsearch.Parse(c.q)
		if err != nil {
			t.Fatal(err)
		}
		where, args, err := logsearch.SQL(q, "postgres")
		if err != nil {
			t.Fatal(err)
		}
		sqlText := s.d.rebind(`SELECT seq FROM tenant_logs WHERE tenant_id=? AND (` + where + `)`)
		if plan := explainPlain(t, db, sqlText, append([]any{"ten_x"}, args...)...); !strings.Contains(plan, c.index) {
			t.Errorf("q=%q does not use %s:\n%s", c.q, c.index, plan)
		}
	}
}
